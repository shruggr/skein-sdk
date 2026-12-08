//! A block's transaction merkle tree as IPLD nodes (issue #29, "Proof
//! structure"). A node is the 64 bytes left hash ‖ right hash, a
//! `bitcoin-tx` block of exactly 64 bytes (dbl-sha2-256; IPLD's convention,
//! #42: the kernel decodes it as [left, right]): its CID is its merkle hash.
//! The block header's merkle root names the root node; each node names its
//! two children — nodes, or at the bottom transactions (bitcoin-tx CIDs, the
//! txids). The tree is sparse: a wallet holds only the nodes on the paths to
//! its own transactions; other children are hashes it cannot dereference.
//!
//! - Receiving a merkle path (a BUMP, BRC-74) is adding the nodes it
//!   reveals (`reveal`) to the blocks the chain module returns: every node
//!   whose two children it gives or implies, nothing rewritten. Nodes are shared by every
//!   transaction of the block and every merge: two BUMPs of one block give
//!   one set of blocks, deduplicated by CID, whatever order they arrive in.
//! - A proof is rebuilt on demand (read.zig `pathFor`): from the root, one node per
//!   level down to the transaction, turning by the bits of its leaf position
//!   (`Position`, recorded in the wallet's `proofs` when the proof arrived:
//!   #42, decided 2026-09-30) — no search — emitting each level's sibling: a
//!   BUMP again, the minimal one for that transaction.
//! - Verification is the DAG itself: a node's hash is the hash of its children.
const std = @import("std");
const bsvz = @import("bsvz");
const store_mod = @import("store.zig");
pub const MerklePath = bsvz.spv.MerklePath;
const PathElement = std.meta.Elem(std.meta.Elem(@FieldType(MerklePath, "path")));

/// A node's CID: bitcoin-tx over its hash (a leaf's is its txid: the same codec).
pub fn nodeCid(hash: [32]u8) [37]u8 {
    return store_mod.hashCid(.tx, hash);
}

pub const Node = struct { hash: [32]u8, bytes: [64]u8 };

pub const Revealed = struct {
    /// The root the path proves (to be checked against the header's merkle root).
    root: [32]u8,
    /// The nodes it reveals, bottom level first, each level in offset order.
    nodes: []Node,
};

fn parent(left: [32]u8, right: [32]u8) Node {
    const bytes = left ++ right;
    return .{ .hash = bsvz.crypto.hash.hash256(&bytes).bytes, .bytes = bytes };
}

/// The nodes a BUMP reveals: at each level, every pair of siblings it gives
/// (or implies: a `duplicate` right sibling is the left one again) makes a
/// node, whose hash is the parent one level up. A parent the BUMP also gives
/// with another hash is a conflicting node (same position, different hash):
/// refused. A one-transaction block (one level, one leaf) has no nodes: its
/// root is the txid.
pub fn reveal(a: std.mem.Allocator, p: MerklePath) !Revealed {
    const height = p.path.len;
    if (height == 0 or height > 64) return error.BadProof;
    if (height == 1 and p.path[0].len == 1) {
        const h = p.path[0][0].hash orelse return error.BadProof;
        return .{ .root = h.bytes, .nodes = &.{} };
    }
    var nodes: std.ArrayList(Node) = .empty;
    var cur: std.AutoArrayHashMapUnmanaged(u64, [32]u8) = .empty;
    var dup = std.AutoHashMap(u64, void).init(a);
    for (p.path[0]) |e| try take(a, &cur, &dup, e);
    var level: usize = 0;
    while (level < height) : (level += 1) {
        var next: std.AutoArrayHashMapUnmanaged(u64, [32]u8) = .empty;
        var next_dup = std.AutoHashMap(u64, void).init(a);
        if (level + 1 < height) for (p.path[level + 1]) |e| try take(a, &next, &next_dup, e);
        const offsets = try a.dupe(u64, cur.keys());
        std.mem.sort(u64, offsets, {}, std.sort.asc(u64));
        for (offsets) |o| {
            if (o & 1 == 1 and cur.contains(o - 1)) continue; // the pair was made from its left
            const e = o & ~@as(u64, 1);
            const left = cur.get(e) orelse continue; // a right child alone: its sibling is not given
            const right = cur.get(e + 1) orelse if (dup.contains(e + 1)) left else continue;
            const n = parent(left, right);
            try nodes.append(a, n);
            if (next.get(e >> 1)) |given| {
                if (!std.mem.eql(u8, &given, &n.hash)) return error.ConflictingNode;
            } else try next.put(a, e >> 1, n.hash);
        }
        cur = next;
        dup = next_dup;
    }
    const root = cur.get(0) orelse return error.BadProof;
    if (cur.count() != 1) return error.BadProof;
    return .{ .root = root, .nodes = nodes.items };
}

fn take(a: std.mem.Allocator, m: *std.AutoArrayHashMapUnmanaged(u64, [32]u8), dup: *std.AutoHashMap(u64, void), e: PathElement) !void {
    if (e.duplicate orelse false) {
        if (e.offset & 1 == 0) return error.BadProof; // only a right sibling repeats its left
        try dup.put(e.offset, {});
        return;
    }
    const h = e.hash orelse return error.BadProof;
    if (m.get(e.offset)) |had| if (!std.mem.eql(u8, &had, &h.bytes)) return error.ConflictingNode;
    try m.put(a, e.offset, h.bytes);
}

/// A transaction a revealed path covers: its txid and its offset (leaf index) in the block.
pub const Covered = struct { txid: [32]u8, offset: u64 };

/// The transactions a path covers (0.21.0), from the structure `reveal` verified: one descent from
/// the root through the revealed nodes, each the double hash of its two children, down `height`
/// levels — every hash reached at the bottom is a level-0 leaf whose path to the root is those nodes,
/// so it computes to the root. A right child equal to its left is the duplicate (BRC-74), at any
/// level: not descended, not a transaction. A subtree whose node was not revealed (a leaf given with
/// no sibling, a part of the tree the path does not give) is not reached. Linear in the nodes.
pub fn covered(a: std.mem.Allocator, rev: Revealed, height: usize) ![]Covered {
    var out: std.ArrayList(Covered) = .empty;
    if (rev.nodes.len == 0) {
        if (height == 1) try out.append(a, .{ .txid = rev.root, .offset = 0 });
        return out.items;
    }
    var by_hash = std.AutoHashMap([32]u8, [64]u8).init(a);
    for (rev.nodes) |n| try by_hash.put(n.hash, n.bytes);
    const Item = struct { hash: [32]u8, depth: usize, offset: u64 };
    var stack: std.ArrayList(Item) = .empty;
    try stack.append(a, .{ .hash = rev.root, .depth = 0, .offset = 0 });
    while (stack.pop()) |it| {
        const bytes = by_hash.get(it.hash) orelse continue;
        const left: [32]u8 = bytes[0..32].*;
        const right: [32]u8 = bytes[32..64].*;
        const dup = std.mem.eql(u8, &left, &right);
        if (it.depth + 1 == height) {
            try out.append(a, .{ .txid = left, .offset = it.offset << 1 });
            if (!dup) try out.append(a, .{ .txid = right, .offset = (it.offset << 1) | 1 });
        } else {
            if (!dup) try stack.append(a, .{ .hash = right, .depth = it.depth + 1, .offset = (it.offset << 1) | 1 });
            try stack.append(a, .{ .hash = left, .depth = it.depth + 1, .offset = it.offset << 1 });
        }
    }
    return out.items;
}

/// Where a transaction sits in its block's tree: the BUMP's height (the
/// tree's depth, its levels below the root) and the leaf's offset (BRC-74:
/// its index among the block's transactions). Recorded in `proofs` when the
/// proof arrives (#42, decided 2026-09-30), so a proof is rebuilt by descent.
pub const Position = struct { depth: u8, offset: u64 };

/// The position a BUMP gives `txid`: its leaf's offset at level 0, the
/// BUMP's height as the depth. Null when the BUMP does not hold it.
pub fn positionIn(p: MerklePath, txid: [32]u8) ?Position {
    if (p.path.len == 0 or p.path.len > 64) return null;
    for (p.path[0]) |leaf| if (leaf.hash) |h| if (std.mem.eql(u8, &h.bytes, &txid)) return .{ .depth = @intCast(p.path.len), .offset = leaf.offset };
    return null;
}

/// A transaction to prove in a block: its txid and where it sits (`Position`, from `proofs`).
pub const Leaf = struct { txid: [32]u8, pos: Position };
