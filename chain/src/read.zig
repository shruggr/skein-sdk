//! Reading the chain (plan-chain-module.md 5.2.0): the one read interface (`Reader`) the module and
//! instances read the chain area through, and the reading rules every reader shares — where a
//! transaction is proven on our best chain, its status, its spenders, its proof and the BUMPs
//! rebuilt from the tree's nodes, a held transaction's BEEF.
//!
//! The reads: `header(h)` (our best chain's header at h, from the host's memory, with the version and
//! record CID of its fact), `tip()`, `latest(name)` (a fact's latest version), `under(prefix)` (every
//! fact's latest version under a prefix, in name order), `get(cid)` (a chain-area block), and
//! `validated(txid)` (whether the host's set of txids whose scripts this host's module passed holds
//! it: only ever a reason to skip running scripts again, never a fact).
const std = @import("std");
const bsvz = @import("bsvz");
const cbor = @import("cbor.zig");
const hdr = @import("header.zig");
const facts = @import("facts.zig");
const merkle = @import("merkle.zig");
const store = @import("store.zig");
const beef_mod = @import("beef.zig");
const chain = @import("chain.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
pub const MerklePath = merkle.MerklePath;
const PathElement = std.meta.Elem(std.meta.Elem(@FieldType(MerklePath, "path")));

/// One version of a fact: its name, version (from 1), record CID and record.
pub const Fact = struct { name: []const u8, version: u64, cid: []const u8, record: Value };

/// Our best chain's header at a height, as memory holds it.
pub const Header = struct { hash: [32]u8, root: [32]u8, time: u32, bits: u32 };

/// The answer to `header(h)`: the header fact's version and record CID, and the header itself (null:
/// a "no header" fact `{height}`).
pub const HeaderAt = struct { version: u64, cid: []const u8, header: ?Header };

/// The answer to `tip()`: the best chain's tip, and the tip fact's version and record CID.
pub const Tip = struct { height: u32, hash: [32]u8, version: u64, cid: []const u8 };

/// A block getter: a block's bytes by CID, or null when it is not held.
pub const Blocks = struct {
    ptr: *anyopaque,
    getFn: *const fn (ptr: *anyopaque, a: Allocator, cid: []const u8) anyerror!?[]const u8,

    pub fn get(b: Blocks, a: Allocator, cid: []const u8) !?[]const u8 {
        return b.getFn(b.ptr, a, cid);
    }
};

/// The chain area as the module (and an instance) reads it.
pub const Reader = struct {
    ptr: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        header: *const fn (ptr: *anyopaque, a: Allocator, height: u32) anyerror!?HeaderAt,
        tip: *const fn (ptr: *anyopaque, a: Allocator) anyerror!?Tip,
        latest: *const fn (ptr: *anyopaque, a: Allocator, name: []const u8) anyerror!?Fact,
        under: *const fn (ptr: *anyopaque, a: Allocator, prefix: []const u8) anyerror![]const Fact,
        get: *const fn (ptr: *anyopaque, a: Allocator, cid: []const u8) anyerror!?[]const u8,
        validated: *const fn (ptr: *anyopaque, txid: [32]u8) anyerror!bool,
    };

    pub fn header(r: Reader, a: Allocator, height: u32) !?HeaderAt {
        return r.vt.header(r.ptr, a, height);
    }
    pub fn tip(r: Reader, a: Allocator) !?Tip {
        return r.vt.tip(r.ptr, a);
    }
    pub fn latest(r: Reader, a: Allocator, name: []const u8) !?Fact {
        return r.vt.latest(r.ptr, a, name);
    }
    pub fn under(r: Reader, a: Allocator, prefix: []const u8) ![]const Fact {
        return r.vt.under(r.ptr, a, prefix);
    }
    pub fn get(r: Reader, a: Allocator, cid: []const u8) !?[]const u8 {
        return r.vt.get(r.ptr, a, cid);
    }
    pub fn validated(r: Reader, txid: [32]u8) !bool {
        return r.vt.validated(r.ptr, txid);
    }
    /// Its blocks, as a block getter.
    pub fn blocks(r: *const Reader) Blocks {
        return .{ .ptr = @constCast(r), .getFn = struct {
            fn get(ptr: *anyopaque, a: Allocator, cid: []const u8) anyerror!?[]const u8 {
                const rd: *const Reader = @ptrCast(@alignCast(ptr));
                return rd.get(a, cid);
            }
        }.get };
    }
};

/// Our best chain's merkle root at a height, or null: no header there.
pub fn rootAt(r: Reader, a: Allocator, height: u32) !?[32]u8 {
    const h = (try r.header(a, height)) orelse return null;
    return if (h.header) |x| x.root else null;
}

/// The network the chain is (its block 0's), or null before block 0 is taken.
pub fn network(r: Reader, a: Allocator) !?chain.Network {
    const h = (try r.header(a, 0)) orelse return null;
    const x = h.header orelse return error.BadRecord;
    return chain.Network.ofGenesis(x.hash) orelse error.UnknownNetwork;
}

/// Where a transaction is proven on our best chain: of the roots it is proven under, the one our
/// header at its claimed height has.
pub const Proven = struct { height: u32, root: [32]u8 };

pub fn provenAt(r: Reader, a: Allocator, txid: [32]u8) !?Proven {
    for (try r.under(a, try facts.provenPrefix(a, txid))) |f| {
        const root = facts.tailHash(f.name) orelse return error.BadRecord;
        const h = std.math.cast(u32, f.record.getUint("height") orelse return error.BadRecord) orelse return error.BadRecord;
        const ours = (try rootAt(r, a, h)) orelse continue;
        if (std.mem.eql(u8, &ours, &root)) return .{ .height = h, .root = root };
    }
    return null;
}

/// A held transaction's status: proven (on our best chain: a proof overrides every word), else dead
/// (its latest status `rejected` or `lost`), else unproven (pending).
pub const Status = enum { unknown, unproven, proven, dead };

/// Whether a status word is a dead one (`rejected`, `lost`).
pub fn isDead(word: []const u8) bool {
    return std.mem.eql(u8, word, "rejected") or std.mem.eql(u8, word, "lost");
}

/// A transaction's status fact (its latest version), or null: not held.
pub fn txFact(r: Reader, a: Allocator, txid: [32]u8) !?Fact {
    return r.latest(a, try facts.txName(a, txid));
}

pub fn status(r: Reader, a: Allocator, txid: [32]u8) !Status {
    const f = (try txFact(r, a, txid)) orelse return .unknown;
    if ((try provenAt(r, a, txid)) != null) return .proven;
    return if (isDead(f.record.getText("status") orelse "")) .dead else .unproven;
}

/// Held and not dead.
pub fn heldLive(r: Reader, a: Allocator, txid: [32]u8) !bool {
    const s = try status(r, a, txid);
    return s == .unproven or s == .proven;
}

/// A held transaction's bytes, or null: not held, or its block absent.
pub fn txBytes(r: Reader, a: Allocator, txid: [32]u8) !?[]const u8 {
    return r.get(a, &store.hashCid(.tx, txid));
}

fn spendersUnder(r: Reader, a: Allocator, prefix: []const u8) ![][32]u8 {
    var out: std.ArrayList([32]u8) = .empty;
    for (try r.under(a, prefix)) |f| {
        const s = facts.tailHash(f.name) orelse return error.BadRecord;
        for (out.items) |x| {
            if (std.mem.eql(u8, &x, &s)) break;
        } else try out.append(a, s);
    }
    std.mem.sort([32]u8, out.items, {}, lessHash);
    return out.items;
}

fn lessHash(_: void, x: [32]u8, y: [32]u8) bool {
    return std.mem.order(u8, &x, &y) == .lt;
}

/// The held transactions spending `txid:vout` (its spend facts), in txid byte order.
pub fn spenders(r: Reader, a: Allocator, txid: [32]u8, vout: u32) ![][32]u8 {
    return spendersUnder(r, a, try facts.spendOutputPrefix(a, txid, vout));
}

/// The held transactions spending any output of `txid`, each once, in txid byte order.
pub fn spendersOfTx(r: Reader, a: Allocator, txid: [32]u8) ![][32]u8 {
    return spendersUnder(r, a, try facts.spendTxPrefix(a, txid));
}

/// The transaction the latest output fact names while it is spent by a transaction not dead; null when
/// unspent or rolled back.
pub fn liveSpender(r: Reader, a: Allocator, txid: [32]u8, vout: u32) !?[32]u8 {
    const f = (try r.latest(a, try facts.outputName(a, txid, vout))) orelse return null;
    if (!std.mem.eql(u8, f.record.getText("state") orelse "", "spent")) return null;
    const by = facts.txOfLink(f.record.get("spentBy")) orelse return error.BadRecord;
    if ((try status(r, a, by)) == .dead) return null;
    return by;
}

/// Where a transaction is proven on our best chain: its block's height and hash, the root, and its
/// leaf's position (its proof fact).
pub const ProofAt = struct { height: u32, hash: [32]u8, root: [32]u8, pos: merkle.Position };

pub fn proofOf(r: Reader, a: Allocator, txid: [32]u8) !?ProofAt {
    const p = (try provenAt(r, a, txid)) orelse return null;
    const h = (try r.header(a, p.height)) orelse return null;
    const x = h.header orelse return null;
    const leaf = (try r.latest(a, try facts.proofName(a, p.root, txid))) orelse return error.BadRecord;
    const depth = leaf.record.getUint("depth") orelse return error.BadRecord;
    const offset = leaf.record.getUint("offset") orelse return error.BadRecord;
    if (depth > 64) return error.BadRecord;
    return .{ .height = p.height, .hash = x.hash, .root = p.root, .pos = .{ .depth = @intCast(depth), .offset = offset } };
}

/// The BUMP for a transaction proven on our best chain, rebuilt from the tree's nodes; null when it is
/// not proven there.
pub fn pathOf(r: Reader, a: Allocator, txid: [32]u8) !?MerklePath {
    const p = (try proofOf(r, a, txid)) orelse return null;
    return pathFor(a, r.blocks(), p.root, p.height, txid, p.pos);
}

/// The Atomic BEEF (BRC-95 over BRC-96) of a transaction held: proven, the transaction with its BUMP
/// and nothing above it; unproven, its parents each the same way back to proven transactions (their
/// BUMPs one per block, selected from the tree's nodes), parents first, then the transaction. Null:
/// not held.
pub fn beefOf(r: Reader, a: Allocator, txid: [32]u8) !?[]const u8 {
    if ((try txFact(r, a, txid)) == null) return null;
    var acc = BeefAcc{ .r = r, .a = a };
    try acc.visit(txid);
    const paths = try a.alloc(MerklePath, acc.blocks.items.len);
    for (acc.blocks.items, paths) |b, *p| p.* = (try pathsFor(a, r.blocks(), b.root, b.height, b.leaves.items)) orelse return error.MissingProof;
    for (acc.entries.items) |e| {
        const bi = e.bump orelse continue;
        for (paths[bi].path[0]) |*l| if (l.hash) |h| if (std.mem.eql(u8, &h.bytes, &e.txid)) {
            l.txid = true;
        };
    }
    return try beef_mod.serialize(a, .{ .version = beef_mod.V2, .atomic = txid, .bumps = paths, .entries = acc.entries.items });
}

const BeefAcc = struct {
    r: Reader,
    a: Allocator,
    entries: std.ArrayList(beef_mod.Entry) = .empty,
    blocks: std.ArrayList(Block) = .empty,

    const Block = struct { height: u32, root: [32]u8, leaves: std.ArrayList(merkle.Leaf) = .empty };

    fn visit(acc: *BeefAcc, txid: [32]u8) anyerror!void {
        const a = acc.a;
        for (acc.entries.items) |e| if (std.mem.eql(u8, &e.txid, &txid)) return;
        const raw = (try txBytes(acc.r, a, txid)) orelse return error.MissingAncestor;
        const tx = try bsvz.transaction.Transaction.parse(a, raw);
        if (try proofOf(acc.r, a, txid)) |p| {
            const idx = for (acc.blocks.items, 0..) |b, i| {
                if (std.mem.eql(u8, &b.root, &p.root)) break i;
            } else blk: {
                try acc.blocks.append(a, .{ .height = p.height, .root = p.root });
                break :blk acc.blocks.items.len - 1;
            };
            try acc.blocks.items[idx].leaves.append(a, .{ .txid = txid, .pos = p.pos });
            try acc.entries.append(a, .{ .txid = txid, .format = .raw_with_bump, .bump = idx, .raw = raw, .tx = tx });
            return;
        }
        for (tx.inputs) |in| try acc.visit(in.previous_outpoint.txid.bytes);
        try acc.entries.append(a, .{ .txid = txid, .format = .raw, .raw = raw, .tx = tx });
    }
};

// ---------------------------------------------------------------- proofs from the tree's nodes

/// A node we hold (its 64 bytes), or null — also for a transaction we hold (a leaf: under bitcoin-tx
/// too, and never 64 bytes).
pub fn node(a: Allocator, b: Blocks, hash: [32]u8) !?[64]u8 {
    const x = (try b.get(a, &merkle.nodeCid(hash))) orelse return null;
    if (x.len != 64) return null;
    return x[0..64].*;
}

const Step = struct { sibling: [32]u8, dup: bool };

/// The BUMP for `txid` at `pos` in the block at `block_height` whose merkle root is `root`, rebuilt
/// from the nodes we hold: from the root, one node read per level, turning by the offset's bits (most
/// significant first), no search; the siblings read on the way are the BUMP (a right sibling equal to
/// the left is BRC-74's duplicate). Null when a node on the way is not held, or the descent does not
/// end at `txid`. A one-transaction block: the root is the txid, no read.
pub fn pathFor(a: Allocator, b: Blocks, root: [32]u8, block_height: u32, txid: [32]u8, pos: merkle.Position) !?MerklePath {
    if (std.mem.eql(u8, &root, &txid)) {
        if (pos.offset != 0) return null;
        const level = try a.alloc(PathElement, 1);
        level[0] = .{ .offset = 0, .hash = .{ .bytes = txid }, .txid = true };
        const levels = try a.alloc([]PathElement, 1);
        levels[0] = level;
        return .{ .block_height = block_height, .path = levels };
    }
    const h: usize = pos.depth;
    if (h == 0 or h > 64) return null;
    if (h < 64 and pos.offset >> @intCast(h) != 0) return null;
    const offset = pos.offset;
    const trail = try a.alloc(Step, h); // root level first
    var cur = root;
    for (trail, 0..) |*st, level| {
        const n = (try node(a, b, cur)) orelse return null;
        const left: [32]u8 = n[0..32].*;
        const right: [32]u8 = n[32..64].*;
        const same = std.mem.eql(u8, &left, &right);
        const bit: u1 = @truncate(offset >> @intCast(h - 1 - level));
        if (bit == 1 and same) return null; // the duplicate right is no leaf of its own
        st.* = .{ .sibling = if (bit == 0) right else left, .dup = bit == 0 and same };
        cur = if (bit == 0) left else right;
    }
    if (!std.mem.eql(u8, &cur, &txid)) return null;
    const levels = try a.alloc([]PathElement, h);
    for (levels, 0..) |*lv, i| {
        const st = trail[h - 1 - i];
        const sib_off = (offset >> @intCast(i)) ^ 1;
        const sib: PathElement = if (st.dup) .{ .offset = sib_off, .duplicate = true } else .{ .offset = sib_off, .hash = .{ .bytes = st.sibling } };
        if (i == 0) {
            const leaf: PathElement = .{ .offset = offset, .hash = .{ .bytes = txid }, .txid = true };
            lv.* = try a.dupe(PathElement, if (offset & 1 == 0) &.{ leaf, sib } else &.{ sib, leaf });
        } else lv.* = try a.dupe(PathElement, &.{sib});
    }
    return .{ .block_height = block_height, .path = levels };
}

/// ONE BUMP for several transactions of the block at `block_height` whose merkle root is `root`,
/// selected from the nodes we hold in one flow, no merges: the descent of `pathFor` for every leaf at
/// once, from the root, each node read once however many leaves pass under it, turning by the offsets'
/// bits. At each level the entries are every leaf's siblings (BRC-74: a right sibling equal to the left
/// is a duplicate) and, at the bottom, the leaves themselves (flagged txid), each offset once, in offset
/// order. An entry whose two children the level below also gives is left out (it is computable): the
/// rule `MerklePath.combine` applies, so the BUMP is the one `combine` makes of the leaves' one-leaf
/// paths. Null when a node on the way is not held, the leaves disagree on the depth, or a descent does
/// not end at its txid. A one-transaction block: the root is the txid.
pub fn pathsFor(a: Allocator, b: Blocks, root: [32]u8, block_height: u32, leaves: []const merkle.Leaf) !?MerklePath {
    if (leaves.len == 0) return null;
    if (std.mem.eql(u8, &root, &leaves[0].txid)) {
        for (leaves[1..]) |l| if (!std.mem.eql(u8, &l.txid, &leaves[0].txid)) return null;
        return pathFor(a, b, root, block_height, leaves[0].txid, leaves[0].pos);
    }
    const h: usize = leaves[0].pos.depth;
    if (h == 0 or h > 64) return null;
    const sorted = try a.dupe(merkle.Leaf, leaves);
    std.mem.sort(merkle.Leaf, sorted, {}, struct {
        fn lt(_: void, x: merkle.Leaf, y: merkle.Leaf) bool {
            return x.pos.offset < y.pos.offset;
        }
    }.lt);
    // One entry per (txid, offset): the same leaf twice is one leaf; two txids at one offset is no tree.
    var n: usize = 0;
    for (sorted) |l| {
        if (l.pos.depth != h) return null;
        if (h < 64 and l.pos.offset >> @intCast(h) != 0) return null;
        if (n > 0 and sorted[n - 1].pos.offset == l.pos.offset) {
            if (!std.mem.eql(u8, &sorted[n - 1].txid, &l.txid)) return null;
            continue;
        }
        sorted[n] = l;
        n += 1;
    }
    const levels = try a.alloc(std.ArrayList(PathElement), h);
    for (levels) |*lv| lv.* = .empty;
    var d = Descent{ .a = a, .b = b, .h = h, .levels = levels };
    if (!try d.down(root, 0, sorted[0..n])) return null;
    // Leave out what the level below makes (combine's rule: both children given there).
    const out = try a.alloc([]PathElement, h);
    out[0] = levels[0].items;
    for (1..h) |i| {
        const below = levels[i - 1].items;
        var kept: std.ArrayList(PathElement) = .empty;
        for (levels[i].items) |e| if (!(gives(below, 2 * e.offset) and gives(below, 2 * e.offset + 1))) try kept.append(a, e);
        out[i] = kept.items;
    }
    return .{ .block_height = block_height, .path = out };
}

/// Whether a level (in offset order) gives an entry at `offset`.
fn gives(level: []const PathElement, offset: u64) bool {
    var lo: usize = 0;
    var hi: usize = level.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (level[mid].offset == offset) return true;
        if (level[mid].offset < offset) lo = mid + 1 else hi = mid;
    }
    return false;
}

const Descent = struct {
    a: Allocator,
    b: Blocks,
    h: usize,
    /// Bottom level first; each appended in offset order (left subtree before right).
    levels: []std.ArrayList(PathElement),

    /// The node `cur` at `depth` below the root, over `leaves` (non-empty, in offset order, all under
    /// it): read once, split by the bit of this level, each side descended; the side with no leaf is
    /// the other side's sibling.
    fn down(d: *Descent, cur: [32]u8, depth: usize, leaves: []const merkle.Leaf) !bool {
        const level = d.h - 1 - depth; // the children's level, counted from the bottom
        const n = (try node(d.a, d.b, cur)) orelse return false;
        const left: [32]u8 = n[0..32].*;
        const right: [32]u8 = n[32..64].*;
        const same = std.mem.eql(u8, &left, &right);
        var split: usize = 0;
        while (split < leaves.len and (leaves[split].pos.offset >> @intCast(level)) & 1 == 0) split += 1;
        const lo = leaves[0..split];
        const hi = leaves[split..];
        if (hi.len > 0 and same) return false; // the duplicate right is no leaf of its own
        const child = (leaves[0].pos.offset >> @intCast(level)) & ~@as(u64, 1); // the left child's offset
        const lv = &d.levels[level];
        if (level == 0) {
            if (lo.len > 0) {
                if (!std.mem.eql(u8, &left, &lo[0].txid)) return false;
                try lv.append(d.a, .{ .offset = child, .hash = .{ .bytes = left }, .txid = true });
            } else try lv.append(d.a, .{ .offset = child, .hash = .{ .bytes = left } });
            if (hi.len > 0) {
                if (!std.mem.eql(u8, &right, &hi[0].txid)) return false;
                try lv.append(d.a, .{ .offset = child + 1, .hash = .{ .bytes = right }, .txid = true });
            } else if (same) {
                try lv.append(d.a, .{ .offset = child + 1, .duplicate = true });
            } else try lv.append(d.a, .{ .offset = child + 1, .hash = .{ .bytes = right } });
            return true;
        }
        // The left child is the sibling of the leaves under the right; the right child (or the
        // duplicate) is the sibling of the leaves under the left. Both appended here, in offset order,
        // before either side descends: the depth-first walk, left first, keeps every level in offset
        // order.
        if (hi.len > 0) try lv.append(d.a, .{ .offset = child, .hash = .{ .bytes = left } });
        if (lo.len > 0) {
            if (same) try lv.append(d.a, .{ .offset = child + 1, .duplicate = true }) else try lv.append(d.a, .{ .offset = child + 1, .hash = .{ .bytes = right } });
        }
        if (lo.len > 0 and !try d.down(left, depth + 1, lo)) return false;
        if (hi.len > 0 and !try d.down(right, depth + 1, hi)) return false;
        return true;
    }
};
