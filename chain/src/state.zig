//! The chain state (shruggr/skein#78): one instance's view of the chain,
//! global to the instance, written by one app — the chain module
//! (shruggr/skein-chain) — and read by everyone else by CID. Headers and the
//! best chain, every transaction ingested, its proof, its spends, its
//! settlement, and the broadcast each unproven one has registered.
//!
//! One `State` lives for one step: load from the state record (the root of
//! the chain app's head `<app>/state`), apply operations, save (new map
//! nodes, a new state record). The record:
//!
//!   {kind: "chain-state", shape: 2, network: "main" | "test" | "regtest", maps: {<name>: <MST root> | null}}
//!
//! `shape` (0.21.0): 2 = linkages carry their block's height, one `proofHeights` row each. A state
//! record without it was written before (skein-chain before 0.11.0) and is refused when opened
//! (`error.ChainStateBeforeLinkages`): no compatibility read — such an instance is relaunched on a
//! fresh home.
//!
//! The maps (keys bytes, ordered bytewise; the kernel's Merkle search trees):
//!
//!   headers       height (u32 BE) → header (bitcoin-block)            the best chain (chain.zig)
//!   heights       block hash → height                                 the best chain, backwards
//!   txs           txid → transaction (bitcoin-tx)                     every transaction ingested (kept: its
//!                                                                     inputs are the kernel's `spends` edges)
//!   proofs        txid → {block, height, depth, position, overrode?}  its block's header (a bitcoin-block link)
//!                                                                     and its leaf (merkle.zig `Position`)
//!   proofHeights  height (u32 BE) ‖ txid → null                       proofs by height: what a reorg reverts
//!   rejected      txid → settlement record                            will never be mined (reason, at, cause?)
//!   unproven      txid → null                                         derived: held, neither proven nor rejected
//!   spent         txid ‖ vout (u32 BE) → spending txid (bytes)        derived: the first held spender not rejected
//!   broadcasts    txid → broadcast record                             the broadcast each unproven transaction
//!                                                                     has registered (below)
//!   watchTx       txid ‖ watcher id → null                            the node's watchers (below): who is told
//!                                                                     when the transaction changes
//!
//! **Every unproven transaction at rest has a registered broadcast**: a
//! transaction is in `unproven` only while `broadcasts` holds a record for
//! it. The record:
//!
//!   {kind: "broadcast", txid (hex), subject: <tx CID>, since: ms}
//!   (0.21.0: a proof before its header is kept in `parked`)
//!
//! 0.22.0 (David 2026-11-11): a status into the state means only REJECTED (the transaction is
//! invalid) or a proof; the broadcaster's intermediate statuses stay in the host. Proven or
//! rejected, the record goes: the transaction no longer awaits anything; a reorg that turns it back
//! to unproven registers its broadcast again (`blockChanged`). The broadcast record carries no
//! watchers; every state change is a fact the chain app emits.
//!
//! **Watchers** (skein next, step 1: the chain app as the install's one node): an instance that
//! registers a transaction with the node watches it. The node keeps who watches what in `watchTx`,
//! one row per transaction and watcher: key txid ‖ the watcher id `<handle>/<callback>` (its bytes,
//! no length prefix — the txid is fixed length, so a txid's rows are exactly the keys it prefixes),
//! value null. `addWatchTx` adds a row (and says whether it is new), `watches` asks for one,
//! `watchersOf` lists a transaction's watchers. The id is opaque here: the chain app builds it and
//! tells each watcher, after it saves, the changes of the transactions it watches. Rows are never
//! removed (there is no unwatch). Watching an output is not here.
//! `watchTx` is the one map `save` leaves out of the record while it is empty: a chain state that
//! never watches (every instance with its own chain app) saves byte for byte as before the map
//! existed, and a record without it opens with no watchers — no `shape` change, no migration.
//!
//! Status is computed from the records, never stored: proven (its linkage's block
//! is on our best chain), rejected (a settlement record in `rejected`), else
//! unproven. 0.21.0 (David 2026-11-10, "the chain state drives everything"):
//! - a saved path links every transaction it covers (`putProof`, the one writer;
//!   `linked`), and a linkage moves a settlement out of `rejected` (the linkage
//!   keeps it, `overrode`): a proof always overrides a rejection, also after a
//!   reorg; a later rejection is a new settlement;
//! - a rejection rejects only its transaction (`reject`), never one with a proven
//!   descendant; what spends it is re-derived on its parents' facts (`reexamine`:
//!   "input-rejected" by the root, or no longer, `revived`);
//! - what a linkage settles (the broadcast record, double spends: "double-spent",
//!   the inputs' `spent`) is the linked transaction's own step (`settleProven`);
//! - a block a linkage names that leaves or comes back to our best chain is
//!   listed (`blocks`); what was mined in it follows in that block's step
//!   (`blockChanged`).
//! The chain app wires each of these by subscription.
//!
//! Every state change of a transaction with a registered broadcast is listed
//! in `changes`.
//! 0.19.0 (David 2026-11-09): every transaction newly held in a step is listed
//! in `added` (in the order recorded), so the chain app gives each one its
//! status at intake; a rejection names its cause (`by`): the winner of a
//! double spend, the cascade's root for "input-rejected" — on the settlement
//! record (`cause`) and on the change.
const std = @import("std");
const bsvz = @import("bsvz");
const cbor = @import("cbor.zig");
const hdr = @import("header.zig");
const beef_mod = @import("beef.zig");
const spv = @import("spv.zig");
const chain_mod = @import("chain.zig");
const store_mod = @import("store.zig");
const merkle = @import("merkle.zig");
const host_mod = @import("host.zig");
const record_mod = @import("record.zig");

const Store = store_mod.Store;
const Map = store_mod.Map;
const Value = cbor.Value;

pub const Network = chain_mod.Network;

pub const map_names = [_][]const u8{ "headers", "heights", "txs", "proofs", "proofHeights", "rejected", "unproven", "spent", "broadcasts", "parked", "watchTx" };

/// The map `save` leaves out of the record while it is empty (the module doc, "Watchers").
const omitted_when_empty = "watchTx";

pub const Status = enum { proven, unproven, rejected };

/// The state record's `shape` this code writes and reads (0.21.0).
pub const SHAPE: u64 = 2;

/// A state change of a transaction with a registered broadcast.
pub const Change = struct {
    txid: [32]u8,
    /// 0.21.0: `revived` — an `input-rejected` that no longer holds (its parent is not rejected any
    /// more): back to unproven, its broadcast registered again. 0.22.0: no `accepted` (a status other
    /// than a rejection or a proof changes nothing).
    state: enum { proven, rejected, revived },
    /// The rejection's reason.
    detail: []const u8 = "",
    /// A rejection's cause (0.19.0): the proven transaction that spends the same output
    /// ("double-spent"), or the rejected transaction it spends from ("input-rejected": the
    /// cascade's root). Null for a rejection by the network.
    by: ?[32]u8 = null,
};

/// The status texts (Arcade's txStatus) that reject a transaction. 0.22.0: no `DOUBLE_SPEND_ATTEMPTED`
/// (the broadcaster never produces it; a double spend arrives as a plain REJECTED).
pub fn isRejection(tx_status: []const u8) bool {
    for ([_][]const u8{ "REJECTED", "INVALID", "MALFORMED" }) |s| if (std.mem.eql(u8, s, tx_status)) return true;
    return false;
}

/// A transaction linked to where its proof is (0.21.0): its block (hash and height on our best chain
/// when linked) and its leaf's offset in the block.
pub const Link = struct { txid: [32]u8, block: [32]u8, height: u32, position: u64 };

/// A block a linkage names whose place on our best chain changed this step (0.21.0): it left
/// (`active` false) or came back (`active` true). The chain app raises `chain/block/<hash>` for each.
pub const BlockChange = struct { hash: [32]u8, height: u32, active: bool };

/// A held transaction linked to a block whose place changed, as `blockChanged` left it.
pub const BlockTx = struct { txid: [32]u8, proven: bool };

/// What `reexamine` came to.
pub const Reexamined = enum { unchanged, rejected, revived };

/// What an ingest came to.
pub const Ingested = struct {
    txid: [32]u8,
    /// The transaction's CID (bitcoin-tx: its txid).
    tx: []const u8,
    status: Status,
    /// Transactions this ingest recorded unproven and registered a broadcast for, parents first:
    /// the caller broadcasts each and awaits it.
    registered: []const [32]u8,
};

pub const State = struct {
    arena: std.mem.Allocator,
    store: Store,
    network: Network,
    maps: *store_mod.Maps,
    m: [map_names.len]Map,
    /// The step's time (ms): settlement records and broadcasts are stamped with it.
    now: i64 = 0,
    /// 0.21.0: the blocks a linkage names whose place on our best chain changed this step (a reorg;
    /// `pointAt`, `addHeaders`): the chain app raises `chain/block/<hash>` for each, and what was
    /// mined in them follows by subscription (`blockChanged`). The reorg walk at the source goes.
    blocks: std.ArrayList(BlockChange) = .empty,
    /// 0.21.0: transactions whose `input-rejected` no longer held this step (`reexamine`) and that
    /// registered their broadcast again: the caller broadcasts each.
    revived: std.ArrayList([32]u8) = .empty,
    /// State changes this step of transactions with a registered broadcast.
    changes: std.ArrayList(Change) = .empty,
    /// Transactions this step newly held (`putTx` recorded them), in the order recorded (an ingest:
    /// parents first). 0.19.0: each gets its status at intake.
    added: std.ArrayList([32]u8) = .empty,
    /// 0.21.0 (David 2026-11-10): every transaction a merkle path saved this step newly linked to its
    /// block (held or not), in the order linked — the chain app raises `chain/proof/<txid>` for each.
    /// The one writer of the linkage rows is `putProof`; this list is exactly what it wrote.
    linked: std.ArrayList(Link) = .empty,

    /// The state the record names (null: a new one) on `network`; a state made for another network is refused.
    pub fn load(arena: std.mem.Allocator, s: Store, state: ?[]const u8, network: Network) !State {
        const maps = try store_mod.Maps.create(arena, s);
        var st = State{ .arena = arena, .store = s, .network = network, .maps = maps, .m = undefined };
        var roots: ?Value = null;
        if (state) |c| {
            const v = try s.getValue(arena, c);
            if (!std.mem.eql(u8, v.getText("kind") orelse "", "chain-state")) return error.BadState;
            // Written before linkages carried their height (skein-chain before 0.11.0): refused at once,
            // by name — never read on and failed later (a reorg's BadIndex).
            if ((v.getUint("shape") orelse 0) != SHAPE) return error.ChainStateBeforeLinkages;
            if (!std.mem.eql(u8, v.getText("network") orelse "", @tagName(network))) return error.NetworkMismatch;
            roots = v.get("maps") orelse return error.BadState;
        }
        for (map_names, 0..) |n, i| st.m[i] = maps.map(if (roots) |r| r.getCid(n) else null);
        return st;
    }

    pub fn map(self: *State, comptime name: []const u8) *Map {
        inline for (map_names, 0..) |n, i| if (comptime std.mem.eql(u8, n, name)) return &self.m[i];
        @compileError("no map " ++ name);
    }

    pub fn chain(self: *State) chain_mod.Chain {
        return .{ .arena = self.arena, .store = self.store, .headers = self.map("headers"), .heights = self.map("heights"), .network = self.network };
    }

    /// Put every new map node and a state record naming the maps' roots; → its CID. Every map is
    /// named, an empty one as null — except `watchTx`, left out while empty, so a state that never
    /// watches saves exactly as it did before that map existed (`load` reads it absent as empty).
    pub fn save(self: *State) ![]const u8 {
        var es: std.ArrayList(cbor.Entry) = .empty;
        for (map_names, &self.m) |n, *mp| {
            try mp.flush();
            if (mp.root == null and std.mem.eql(u8, n, omitted_when_empty)) continue;
            try es.append(self.arena, .{ .key = n, .value = if (mp.root) |r| .{ .cid = r } else .null });
        }
        return self.store.putValue(self.arena, .{ .map = &.{
            .{ .key = "kind", .value = .{ .text = "chain-state" } },
            .{ .key = "shape", .value = .{ .uint = SHAPE } },
            .{ .key = "network", .value = .{ .text = @tagName(self.network) } },
            .{ .key = "maps", .value = .{ .map = es.items } },
        } });
    }

    pub fn record(self: *State, cid: []const u8) !Value {
        return self.store.getValue(self.arena, cid);
    }

    // ------------------------------------------------------------ transactions

    /// A transaction we hold: a bitcoin-tx block, its CID the txid.
    pub fn txRaw(self: *State, txid: [32]u8) !?[]const u8 {
        const c = (try self.map("txs").link(&txid)) orelse return null;
        return try self.store.get(self.arena, c);
    }

    pub fn holds(self: *State, txid: [32]u8) !bool {
        return self.map("txs").has(&txid);
    }

    /// A transaction, held: its block, kept (each input a `spends` edge, #42), and what that changes in `spent`.
    pub fn putTx(self: *State, txid: [32]u8, raw: []const u8) ![]const u8 {
        if (try self.map("txs").link(&txid)) |c| return c;
        const cid = try self.store.putBitcoin(self.arena, .tx, raw);
        try self.map("txs").putLink(&txid, cid);
        try self.added.append(self.arena, txid);
        const tx = try bsvz.transaction.Transaction.parse(self.arena, raw);
        for (tx.inputs) |in| try self.refreshSpent(store_mod.outpointKey(in.previous_outpoint.txid.bytes, in.previous_outpoint.index));
        try self.resettle(txid);
        // 0.21.0: linked already by a path we saved before it arrived: its linkage fact is in the past,
        // never delivered to the subscription its intake makes, so the intake settles it — the same
        // function the subscription step runs (`settleProven`).
        if ((try self.status(txid)) == .proven) try self.settleProven(txid);
        return cid;
    }

    /// `spent[op]`: the first (lowest txid) held spender of `op` that is not rejected, or none.
    fn refreshSpent(self: *State, op: [36]u8) !void {
        var first: ?[32]u8 = null;
        for (try self.spendersOf(op)) |sp| {
            if ((try self.status(sp)) == .rejected) continue;
            first = sp;
            break;
        }
        if (first) |f| {
            try self.map("spent").put(&op, .{ .bytes = try self.arena.dupe(u8, &f) });
        } else _ = try self.map("spent").remove(&op);
    }

    /// `unproven`: held, neither proven on our best chain nor rejected.
    fn resettle(self: *State, txid: [32]u8) !void {
        if ((try self.holds(txid)) and (try self.status(txid)) == .unproven) {
            try self.map("unproven").add(&txid);
        } else _ = try self.map("unproven").remove(&txid);
    }

    /// The held transactions that spend `op`, lowest txid first (the kernel's `spends` edges).
    pub fn spendersOf(self: *State, op: [36]u8) ![][32]u8 {
        var held: std.ArrayList([32]u8) = .empty;
        for (try self.store.spendersOf(self.arena, op[0..32].*, std.mem.readInt(u32, op[32..36], .big))) |sp| {
            if (try self.holds(sp)) try held.append(self.arena, sp);
        }
        return held.items;
    }

    /// The held transactions that spend any output of `txid`, lowest txid first.
    pub fn spendersOfTx(self: *State, txid: [32]u8) ![][32]u8 {
        var out: std.ArrayList([32]u8) = .empty;
        for (try self.store.edges(self.arena, &store_mod.hashCid(.tx, txid), "spends")) |e| {
            const h = store_mod.bitcoinHash(e.from) orelse continue;
            if (out.items.len > 0 and std.mem.eql(u8, &out.items[out.items.len - 1], &h)) continue;
            if (!(try self.holds(h))) continue;
            try out.append(self.arena, h);
        }
        return out.items;
    }

    /// The spending txid `spent` names for an outpoint, or null.
    pub fn spentBy(self: *State, txid: [32]u8, vout: u32) !?[32]u8 {
        const v = (try self.map("spent").get(&store_mod.outpointKey(txid, vout))) orelse return null;
        if (v != .bytes or v.bytes.len != 32) return error.BadIndex;
        return v.bytes[0..32].*;
    }

    /// An input of a transaction already spent by another held one (skein next, SPEC 6: the chain
    /// app's recheck `chain.unspent`; moved from skein-overlay's state, 0.26.0).
    pub const Spent = struct { op: [36]u8, by: [32]u8 };

    /// The first input of `tx` (`txid`) that a transaction other than it, held here and not
    /// rejected, already spends: the outpoint and its spender; null when none.
    pub fn spentInput(self: *State, txid: [32]u8, tx: bsvz.transaction.Transaction) !?Spent {
        for (tx.inputs) |in| {
            const op = store_mod.outpointKey(in.previous_outpoint.txid.bytes, in.previous_outpoint.index);
            for (try self.spendersOf(op)) |other| {
                if (std.mem.eql(u8, &other, &txid)) continue;
                if ((try self.status(other)) == .rejected) continue;
                return .{ .op = op, .by = other };
            }
        }
        return null;
    }

    /// Held and not rejected (skein next, SPEC 6 [P]): the one thing a BEEF may name by txid alone,
    /// in the chain app's check (`chain.beef`, skein-sdk chaindoor) and in `ingest` alike.
    pub fn heldLive(self: *State, txid: [32]u8) !bool {
        return (try self.holds(txid)) and !(try self.map("rejected").has(&txid));
    }

    // ------------------------------------------------------------ status

    /// A transaction's status is its latest fact (0.18.0, David 2026-11-09): a proof on our best chain
    /// makes it proven, also when it was rejected before (its settlement record stays: the reason is
    /// read from state); else rejected (a settlement record); else unproven.
    pub fn status(self: *State, txid: [32]u8) !Status {
        if ((try self.minedStatus(txid)) == .proven) return .proven;
        if (try self.map("rejected").has(&txid)) return .rejected;
        return .unproven;
    }

    pub fn minedStatus(self: *State, txid: [32]u8) !Status {
        const block = (try self.proofBlock(txid)) orelse return .unproven;
        return if ((try self.chain().heightOf(block)) != null) .proven else .unproven;
    }

    /// The settlement record's CID of a rejected transaction, or null. 0.21.0: also of one a proof
    /// overrode since (its linkage keeps the record it overrode, `overrode`): read for its reason.
    pub fn settlementCid(self: *State, txid: [32]u8) !?[]const u8 {
        if (try self.map("rejected").link(&txid)) |c| return c;
        // The record a proof overrode, only while that proof is on our best chain (unproven again
        // after a reorg, the old rejection is not its state: no reason to read).
        if ((try self.minedStatus(txid)) != .proven) return null;
        const v = (try self.map("proofs").get(&txid)) orelse return null;
        const o = v.get("overrode") orelse return null;
        return if (o == .cid) o.cid else error.BadIndex;
    }

    /// A rejected transaction's reason and cause (0.19.0), from its settlement record; null when it
    /// has none. `by`: the winner of a double spend, or the root of an "input-rejected" cascade.
    pub fn rejectionOf(self: *State, txid: [32]u8) !?struct { reason: []const u8, by: ?[32]u8 } {
        const c = (try self.settlementCid(txid)) orelse return null;
        const r = try self.record(c);
        const by: ?[32]u8 = if (r.getText("cause")) |h| (hdr.fromHex(h) catch return error.BadRecord) else null;
        return .{ .reason = r.getText("reason") orelse "", .by = by };
    }

    // ------------------------------------------------------------ proofs

    const ProofEntry = std.meta.Elem(@FieldType(store_mod.MValue, "map"));

    /// A merkle path proving `txid`: its root must be our best-chain header's at its height. The nodes
    /// it reveals are put as 64-byte bitcoin-tx blocks.
    ///
    /// 0.21.0 (David 2026-11-10: "The proof got saved. The sibling's proof got saved. Therefore the
    /// sibling is proven"): the ONE writer of the linkage between a transaction and where its proof
    /// is. Every transaction the path covers — each level-0 hash whose root, computed through the
    /// path, is the header's merkle root (not a duplicate slot, its first slot only), `txid` among
    /// them — is linked: `proofs` {block, depth, position (its own offset)} and `proofHeights`, held
    /// or not, and listed in `linked`. One already proven on our best chain is not linked again (the
    /// same path twice writes nothing and lists nothing).
    pub fn putProof(self: *State, txid: [32]u8, p: merkle.MerklePath) !void {
        // The path verified once (`reveal`: every node the hash of its children, no conflicting
        // node, one root) — before its header is looked for: a structurally false path is refused
        // (BadProof), never parked — then against the header's merkle root on our best chain.
        const rev = merkle.reveal(self.arena, p) catch |e| switch (e) {
            error.OutOfMemory => return e,
            else => return error.BadProof,
        };
        const leaves = try merkle.covered(self.arena, rev, p.path.len);
        var has_subject = false;
        for (leaves) |lf| has_subject = has_subject or std.mem.eql(u8, &lf.txid, &txid);
        if (!has_subject) return error.BadProof;
        const at = (try self.chain().at(p.block_height)) orelse return error.UnknownHeader;
        const want = (try hdr.Header.parse(&at.raw)).merkle_root;
        if (!std.mem.eql(u8, &rev.root, &want)) return error.RootMismatch;
        try merkle.putNodes(self.store, rev.nodes);
        const block = try self.arena.dupe(u8, &store_mod.hashCid(.block, at.hash));
        const depth: i64 = @intCast(p.path.len);
        for (leaves) |lf| {
            const h = lf.txid;
            if ((try self.minedStatus(h)) == .proven) continue; // linked already, on our best chain
            var es: std.ArrayList(ProofEntry) = .empty;
            try es.appendSlice(self.arena, &.{
                .{ .key = "block", .value = .{ .cid = block } },
                .{ .key = "height", .value = .{ .int = p.block_height } },
                .{ .key = "depth", .value = .{ .int = depth } },
                .{ .key = "position", .value = .{ .int = @intCast(lf.offset) } },
            });
            // Re-linked (its old block off our best chain): ONE height row per linkage — the old one
            // goes; the rejection the old linkage overrode stays (`overrode`).
            var overrode: ?[]const u8 = null;
            if (try self.map("proofs").get(&h)) |old| {
                const oh = old.get("height") orelse return error.BadIndex;
                if (oh != .int) return error.BadIndex;
                _ = try self.map("proofHeights").remove(&(store_mod.be32(@intCast(oh.int)) ++ h));
                if (old.get("overrode")) |o| if (o == .cid) {
                    overrode = o.cid;
                };
            }
            // A proof always overrides a rejection (0.21.0): the settlement leaves `rejected` and the
            // linkage keeps it (`overrode`, read for its reason while the proof is active) — a later
            // reorg makes the transaction unproven, not rejected again; a later rejection is a new
            // settlement.
            if (try self.map("rejected").link(&h)) |prior| {
                overrode = prior;
                _ = try self.map("rejected").remove(&h);
            }
            if (overrode) |o| try es.append(self.arena, .{ .key = "overrode", .value = .{ .cid = o } });
            try self.map("proofs").put(&h, .{ .map = es.items });
            try self.map("proofHeights").add(&(store_mod.be32(p.block_height) ++ h));
            try self.resettle(h);
            try self.linked.append(self.arena, .{ .txid = h, .block = at.hash, .height = p.block_height, .position = lf.offset });
        }
    }

    /// 0.21.0: a held transaction proven by a linkage (`chain/proof/<txid>`'s subscription step, the
    /// chain app's): what its proof settles in the state — every other held transaction spending one
    /// of the same outputs is a double spend; its inputs' `spent` again (a rejection before left it
    /// out); a registered broadcast settled (the change `proven`). Nothing when it is not proven on
    /// our best chain (the block left it since) or not held. Idempotent.
    pub fn settleProven(self: *State, txid: [32]u8) !void {
        if (!(try self.holds(txid))) return;
        if ((try self.status(txid)) != .proven) return;
        try self.rejectConflicting(txid);
        const raw = (try self.txRaw(txid)) orelse return error.UnknownTransaction;
        const tx = try bsvz.transaction.Transaction.parse(self.arena, raw);
        for (tx.inputs) |in| try self.refreshSpent(store_mod.outpointKey(in.previous_outpoint.txid.bytes, in.previous_outpoint.index));
        try self.settled(txid, .proven, "");
    }

    /// The proof record for a txid: its block's header CID and the leaf's position; null when none.
    pub fn proofRecord(self: *State, txid: [32]u8) !?struct { block: []const u8, pos: merkle.Position } {
        const v = (try self.map("proofs").get(&txid)) orelse return null;
        const block = if (v.get("block")) |b| (if (b == .cid) b.cid else return error.BadIndex) else return error.BadIndex;
        const depth = if (v.get("depth")) |d| (if (d == .int and d.int >= 0 and d.int <= 64) d.int else return error.BadIndex) else return error.BadIndex;
        const offset = if (v.get("position")) |o| (if (o == .int and o.int >= 0 and o.int <= std.math.maxInt(u64)) o.int else return error.BadIndex) else return error.BadIndex;
        return .{ .block = block, .pos = .{ .depth = @intCast(depth), .offset = @intCast(offset) } };
    }

    /// The height of the block a linkage names (0.21.0: kept on the linkage, the block's own height).
    pub fn proofHeight(self: *State, txid: [32]u8) !?u32 {
        const v = (try self.map("proofs").get(&txid)) orelse return null;
        const h = v.get("height") orelse return error.BadIndex;
        return if (h == .int and h.int >= 0 and h.int <= std.math.maxInt(u32)) @intCast(h.int) else error.BadIndex;
    }

    pub fn proofBlock(self: *State, txid: [32]u8) !?[32]u8 {
        const r = (try self.proofRecord(txid)) orelse return null;
        return store_mod.bitcoinHash(r.block) orelse error.BadIndex;
    }

    /// The BUMP for a txid, rebuilt from the tree's nodes, when its proof's block is on our best chain.
    pub fn proofFor(self: *State, txid: [32]u8) !?merkle.MerklePath {
        const r = (try self.proofRecord(txid)) orelse return null;
        const hash = store_mod.bitcoinHash(r.block) orelse return error.BadIndex;
        const height = (try self.chain().heightOf(hash)) orelse return null;
        const raw = try self.store.get(self.arena, r.block);
        if (raw.len != hdr.size) return error.BadRecord;
        const root = (try hdr.Header.parse(raw[0..hdr.size])).merkle_root;
        return merkle.pathFor(self.arena, self.store, root, height, txid, r.pos);
    }

    /// The BUMPs of several proven transactions, one per block: gather them (`add`, which gives the
    /// index of the transaction's block, blocks numbered in the order first named), then `build`
    /// selects each block's BUMP from the tree's nodes in one descent (`merkle.pathsFor`), no merges.
    pub fn bumps(self: *State) Bumps {
        return .{ .st = self };
    }

    pub const Bumps = struct {
        st: *State,
        blocks: std.ArrayList(Block) = .empty,

        const Block = struct { hash: [32]u8, height: u32, root: [32]u8, leaves: std.ArrayList(merkle.Leaf) = .empty };

        /// A proven transaction's block's index; error.MissingProof when its proof's block is not on our best chain.
        pub fn add(self: *Bumps, txid: [32]u8) !usize {
            const a = self.st.arena;
            const r = (try self.st.proofRecord(txid)) orelse return error.MissingProof;
            const hash = store_mod.bitcoinHash(r.block) orelse return error.BadIndex;
            for (self.blocks.items, 0..) |*b, i| if (std.mem.eql(u8, &b.hash, &hash)) {
                try b.leaves.append(a, .{ .txid = txid, .pos = r.pos });
                return i;
            };
            const height = (try self.st.chain().heightOf(hash)) orelse return error.MissingProof;
            const raw = try self.st.store.get(a, r.block);
            if (raw.len != hdr.size) return error.BadRecord;
            var b: Block = .{ .hash = hash, .height = height, .root = (try hdr.Header.parse(raw[0..hdr.size])).merkle_root };
            try b.leaves.append(a, .{ .txid = txid, .pos = r.pos });
            try self.blocks.append(a, b);
            return self.blocks.items.len - 1;
        }

        /// One BUMP per block, in index order.
        pub fn build(self: *Bumps) ![]merkle.MerklePath {
            const a = self.st.arena;
            const out = try a.alloc(merkle.MerklePath, self.blocks.items.len);
            for (self.blocks.items, out) |b, *p| p.* = (try merkle.pathsFor(a, self.st.store, b.root, b.height, b.leaves.items)) orelse return error.MissingProof;
            return out;
        }
    };

    /// A merkle path (BRC-74) for a transaction we hold: proven, also when it was rejected first (its
    /// settlement record stays; the proof is the latest fact, and it is a change: `mined`). Every other
    /// held transaction spending one of the same outputs is rejected ("double-spent").
    /// error.UnknownHeader when the header at its height is not held yet.
    pub fn addProof(self: *State, txid: [32]u8, path: []const u8) !Status {
        if (!(try self.holds(txid))) return error.UnknownTransaction;
        const p = bsvz.spv.MerklePath.parse(self.arena, path) catch return error.BadProof;
        return self.addPath(txid, p);
    }

    /// What a merkle path for `txid` comes to against this state, read only (skein next, SPEC 6: the
    /// chain app's event check `chain.proof`, before the entry): ok, or the error `addProof` would
    /// give — UnknownTransaction (not held), BadProof (malformed, conflicting, or not covering it),
    /// UnknownHeader (no header at its height yet: an early proof, refused; the host offers it again),
    /// RootMismatch (not our header's root). Nothing is put.
    pub fn checkProof(self: *State, txid: [32]u8, path: []const u8) !void {
        if (!(try self.holds(txid))) return error.UnknownTransaction;
        const p = bsvz.spv.MerklePath.parse(self.arena, path) catch return error.BadProof;
        const rev = merkle.reveal(self.arena, p) catch |e| switch (e) {
            error.OutOfMemory => return e,
            else => return error.BadProof,
        };
        const leaves = try merkle.covered(self.arena, rev, p.path.len);
        var has_subject = false;
        for (leaves) |lf| has_subject = has_subject or std.mem.eql(u8, &lf.txid, &txid);
        if (!has_subject) return error.BadProof;
        const at = (try self.chain().at(p.block_height)) orelse return error.UnknownHeader;
        if (!std.mem.eql(u8, &rev.root, &(try hdr.Header.parse(&at.raw)).merkle_root)) return error.RootMismatch;
    }

    /// 0.21.0: the path is saved (`putProof`: every transaction it newly covers linked, also when
    /// `txid` was proven already) and nothing else here — what a linkage settles (its broadcast
    /// record, double spends, its inputs' `spent`) is the linked transaction's own subscription step
    /// (`settleProven`), woken by its `chain/proof` fact.
    fn addPath(self: *State, txid: [32]u8, p: merkle.MerklePath) !Status {
        try self.putProof(txid, p);
        return .proven;
    }

    // ------------------------------------------------------------ headers

    /// A run of headers, parents first. A heavier branch that replaces ours reverts the proofs against
    /// the replaced headers: those blocks are listed (`blocks`, what newly changed; what was mined in
    /// them follows in each block's step, `blockChanged`). Proofs that waited for a header (`parked`)
    /// are tried again.
    pub fn addHeaders(self: *State, raws: []const []const u8) !chain_mod.Chain.AddResult {
        // The linked blocks the run can move (at or above the height it attaches at), as they stand.
        var before: []const LinkedBlock = &.{};
        if (raws.len > 0 and raws[0].len == hdr.size) {
            const prev = (try hdr.Header.parse(raws[0][0..hdr.size])).prev_hash;
            if (try self.chain().heightOf(prev)) |h| before = try self.linkedBlocksFrom(h + 1);
        }
        const res = try self.chain().add(raws);
        if (res.added > 0) {
            try self.listChanged(before);
            try self.retryPendingProofs();
        }
        return res;
    }

    /// A block a linkage names: its hash, its own height (kept on the linkage), whether it is on our
    /// best chain.
    const LinkedBlock = struct { hash: [32]u8, height: u32, active: bool };

    /// Every distinct block a linkage at `from` or above names, with its place on our best chain now.
    /// One row per linkage (putProof removes a re-linked transaction's old row), so a row names its
    /// linkage's block; a row with no linkage is a broken index.
    fn linkedBlocksFrom(self: *State, from: u32) ![]const LinkedBlock {
        var out: std.ArrayList(LinkedBlock) = .empty;
        var seen = std.AutoHashMap([32]u8, void).init(self.arena);
        for (try self.map("proofHeights").from(&store_mod.be32(from))) |kv| {
            if (kv.key.len != 36) return error.BadIndex;
            const txid: [32]u8 = kv.key[4..36].*;
            const block = (try self.proofBlock(txid)) orelse return error.BadIndex;
            if ((try seen.getOrPut(block)).found_existing) continue;
            const height = (try self.proofHeight(txid)) orelse return error.BadIndex;
            const active = if (try self.chain().heightOf(block)) |hh| hh == height else false;
            try out.append(self.arena, .{ .hash = block, .height = height, .active = active });
        }
        return out.items;
    }

    /// 0.21.0: of the linked blocks as they stood (`before`), those whose place on our best chain is
    /// now otherwise — it left, or it came back — listed once in `blocks` (only what newly changed:
    /// a block already off our chain is not listed again). Nothing else is done here: what was
    /// mined in it follows by subscription (`chain/block/<hash>` → `blockChanged`).
    fn listChanged(self: *State, before: []const LinkedBlock) !void {
        for (before) |b| {
            const now = if (try self.chain().heightOf(b.hash)) |hh| hh == b.height else false;
            if (now == b.active) continue;
            var listed = false;
            for (self.blocks.items) |x| listed = listed or std.mem.eql(u8, &x.hash, &b.hash);
            if (listed) continue;
            try self.blocks.append(self.arena, .{ .hash = b.hash, .height = b.height, .active = now });
        }
    }

    /// 0.21.0: a block's place changed (`chain/block/<hash>`'s subscription step, the chain app's):
    /// every held transaction linked to it, read from the state — still proven (it came back: its
    /// broadcast settled, its double spends), or unproven again (it left: its broadcast registered
    /// again, as a reorg always did; nothing is broadcast). Idempotent.
    pub fn blockChanged(self: *State, hash: [32]u8, height: u32) ![]BlockTx {
        var out: std.ArrayList(BlockTx) = .empty;
        for (try self.map("proofHeights").prefixed(&store_mod.be32(height))) |kv| {
            if (kv.key.len != 36) return error.BadIndex;
            const txid: [32]u8 = kv.key[4..36].*;
            const block = (try self.proofBlock(txid)) orelse return error.BadIndex;
            if (!std.mem.eql(u8, &block, &hash)) continue; // linked to another block at the same height
            try self.resettle(txid);
            if (!(try self.holds(txid))) continue;
            switch (try self.status(txid)) {
                .proven => {
                    try self.settleProven(txid);
                    try out.append(self.arena, .{ .txid = txid, .proven = true });
                },
                .unproven => {
                    if ((try self.broadcastRecord(txid)) == null) try self.register(txid);
                    try out.append(self.arena, .{ .txid = txid, .proven = false });
                },
                .rejected => {},
            }
        }
        return out.items;
    }

    pub const Pointed = struct {
        /// The host chain's tip height (0 for a chain with only the anchor).
        height: u32,
        /// The highest height where this state's best chain and the host's agree.
        fork: u32,
        /// Whether headers of this state's chain above the fork are not the host's (a reorg).
        replaced: bool,
    };

    /// The host chain (shruggr/skein#156): this state's `headers` and `heights` become the host
    /// chain record's (`host_cid`, skein-sdk `chain.host`) — pointed at, not copied. The fork is the
    /// highest height of this state's best chain whose header the host's best chain holds at the
    /// same height (walked back from this state's tip; an empty state forks at 0). Headers of ours
    /// above it that the host's chain replaced revert the proofs against them, as `addHeaders` does
    /// for a heavier branch: those transactions are unproven again and register their broadcasts
    /// again (`reverted`); proofs that waited for a header are tried again. A record of another
    /// network is refused (`error.NetworkMismatch`).
    pub fn pointAt(self: *State, host_cid: []const u8) !Pointed {
        const r = try host_mod.read(self.arena, self.store, host_cid);
        if (r.network != self.network) return error.NetworkMismatch;
        var hh = self.maps.map(r.headers);
        var hs = self.maps.map(r.heights);
        const theirs = chain_mod.Chain{ .arena = self.arena, .store = self.store, .headers = &hh, .heights = &hs, .network = self.network };
        const host_tip = (try theirs.tip()) orelse 0;
        const ours = self.chain();
        const our_tip = try ours.tip();
        var fork: u32 = 0;
        if (our_tip) |t| {
            var h = t;
            while (true) {
                const at = (try ours.at(h)) orelse return error.BadRecord;
                if ((try theirs.heightOf(at.hash))) |x| if (x == h) {
                    fork = h;
                    break;
                };
                if (h == 0) break;
                h -= 1;
            }
        }
        const replaced = if (our_tip) |t| t > fork else false;
        const same = !replaced and our_tip != null and our_tip.? == host_tip and
            optEq(self.map("headers").root, r.headers) and optEq(self.map("heights").root, r.heights);
        if (same) return .{ .height = host_tip, .fork = fork, .replaced = false };
        const before = try self.linkedBlocksFrom(fork + 1);
        const headers = self.map("headers");
        const heights = self.map("heights");
        headers.root = r.headers;
        heights.root = r.heights;
        headers.dirty = true;
        heights.dirty = true;
        try self.listChanged(before);
        try self.retryPendingProofs();
        return .{ .height = host_tip, .fork = fork, .replaced = replaced };
    }

    /// Proofs that arrived before their header (`parked`, 0.21.0: whatever the transaction's status,
    /// a rejected one's too) are tried again once headers came: put, and unparked.
    fn retryPendingProofs(self: *State) !void {
        for (try self.map("parked").prefixed("")) |kv| {
            if (kv.key.len != 32) return error.BadIndex;
            const txid: [32]u8 = kv.key[0..32].*;
            const path = if (kv.value == .bytes) kv.value.bytes else return error.BadIndex;
            _ = self.addProof(txid, path) catch |e| switch (e) {
                // Our best chain has no header at its height yet: it waits (it is checked when the
                // chain reaches that height).
                error.UnknownHeader => continue,
                // Checked against the header our best chain has at its height and proven FALSE (the
                // root is another block's, or the path is malformed): a decision on a verified-false
                // proof, not a swallowed error — the entry goes and the step goes on. (A path for a
                // block that is off our chain is false for our chain; a later reorg's proof comes
                // again from the broadcaster.)
                error.RootMismatch, error.BadProof => {
                    _ = try self.map("parked").remove(&txid);
                    continue;
                },
                else => return e,
            };
            _ = try self.map("parked").remove(&txid);
        }
    }

    // ------------------------------------------------------------ rejection

    /// Reject a transaction: a settlement record, `unproven` and its inputs' `spent` kept up to date.
    /// 0.21.0 (David 2026-11-10): ONLY the transaction itself — what spends it follows by
    /// subscription (`reexamine`, on its parents' facts). A proven transaction is never rejected, nor
    /// one with a proven descendant (a proven child proves its parents mined). → the transactions
    /// rejected: the given one, or none.
    pub fn reject(self: *State, root: [32]u8, reason: []const u8) ![][32]u8 {
        return self.rejectBy(root, reason, null);
    }

    /// `reject` with its cause (0.19.0): `by` the proven transaction that spends the same output
    /// ("double-spent"), or the root of an "input-rejected" (`reexamine`), recorded as `cause`.
    pub fn rejectBy(self: *State, root: [32]u8, reason: []const u8, root_by: ?[32]u8) ![][32]u8 {
        const a = self.arena;
        if (try self.map("rejected").has(&root)) return &.{};
        if ((try self.minedStatus(root)) == .proven) return &.{};
        if (try self.hasProvenDescendant(root)) return &.{};
        var fields: std.ArrayList(cbor.Entry) = .empty;
        try fields.appendSlice(a, &.{
            .{ .key = "kind", .value = .{ .text = "settlement" } },
            .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &hdr.toHex(root)) } },
            .{ .key = "status", .value = .{ .text = "rejected" } },
            .{ .key = "reason", .value = .{ .text = reason } },
            .{ .key = "at", .value = .{ .uint = @intCast(@max(self.now, 0)) } },
        });
        if (root_by) |cz| try fields.append(a, .{ .key = "cause", .value = .{ .text = try a.dupe(u8, &hdr.toHex(cz)) } });
        const rec = try self.store.putValue(a, .{ .map = fields.items });
        try self.map("rejected").putLink(&root, rec);
        try self.resettle(root);
        const had = (try self.broadcastRecord(root)) != null;
        try self.settledBy(root, .rejected, reason, root_by);
        if (!had) try self.changes.append(a, .{ .txid = root, .state = .rejected, .detail = reason, .by = root_by });
        if (try self.txRaw(root)) |raw| {
            const tx = try bsvz.transaction.Transaction.parse(a, raw);
            for (tx.inputs) |in| try self.refreshSpent(store_mod.outpointKey(in.previous_outpoint.txid.bytes, in.previous_outpoint.index));
        }
        const out = try a.alloc([32]u8, 1);
        out[0] = root;
        return out;
    }

    /// Whether a held transaction spending `txid` (transitively) is proven: then `txid` is mined, and
    /// no rejection of it stands.
    fn hasProvenDescendant(self: *State, txid: [32]u8) !bool {
        const a = self.arena;
        // Each held descendant visited once (a visited set): linear in the held descendants and the
        // `spends` edges among them; bounded by what the instance holds.
        var queue: std.ArrayList([32]u8) = .empty;
        var seen = std.AutoHashMap([32]u8, void).init(a);
        try queue.append(a, txid);
        try seen.put(txid, {});
        var i: usize = 0;
        while (i < queue.items.len) : (i += 1) {
            for (try self.spendersOfTx(queue.items[i])) |s| {
                if ((try seen.getOrPut(s)).found_existing) continue;
                if ((try self.minedStatus(s)) == .proven) return true;
                try queue.append(a, s);
            }
        }
        return false;
    }

    /// The rejected parent a held transaction's `input-rejected` would name (the root: a parent
    /// rejected for its own reason, or the root a parent's own `input-rejected` names), or null when
    /// no input's transaction is rejected.
    pub fn rejectedRoot(self: *State, txid: [32]u8) !?[32]u8 {
        const raw = (try self.txRaw(txid)) orelse return null;
        const tx = try bsvz.transaction.Transaction.parse(self.arena, raw);
        for (tx.inputs) |in| {
            const parent = in.previous_outpoint.txid.bytes;
            if (!(try self.holds(parent))) continue;
            if ((try self.status(parent)) != .rejected) continue;
            const r = (try self.rejectionOf(parent)) orelse return parent;
            if (std.mem.eql(u8, r.reason, "input-rejected")) if (r.by) |root| return root;
            return parent;
        }
        return null;
    }

    /// 0.21.0 (David 2026-11-10: "everything that depends on a changed fact is fired"): a held
    /// transaction re-derived from the state, on a fact of one of its parents (the chain app's
    /// subscription step) or at intake. A proven one is left as it is. A parent rejected: rejected
    /// `input-rejected` by the root (unless a descendant is proven). No parent rejected and its
    /// rejection was `input-rejected`: that no longer holds — the settlement goes, it is looked at
    /// again (a proven spend of the same output rejects it `double-spent`), else unproven with its
    /// broadcast registered again (`revived`, the change `revived`). Idempotent.
    pub fn reexamine(self: *State, txid: [32]u8) !Reexamined {
        if (!(try self.holds(txid))) return .unchanged;
        if ((try self.status(txid)) == .proven) return .unchanged;
        const rej = try self.map("rejected").link(&txid);
        // A proven descendant proves it mined (it is spent in a mined transaction): no rejection of it
        // stands, whatever its reason. We hold no path for it, so it is unproven, not mined: its
        // rejection is lifted and it is looked at again as any revived one.
        if (rej != null and (try self.hasProvenDescendant(txid))) return self.revive(txid);
        if (try self.rejectedRoot(txid)) |root| {
            if (rej != null) return .unchanged;
            return if ((try self.rejectBy(txid, "input-rejected", root)).len > 0) .rejected else .unchanged;
        }
        const cid = rej orelse return .unchanged;
        if (!std.mem.eql(u8, (try self.record(cid)).getText("reason") orelse "", "input-rejected")) return .unchanged;
        return self.revive(txid);
    }

    /// A rejection that no longer holds lifted: the settlement leaves `rejected`, the transaction is
    /// looked at again (a proven spend of the same output rejects it `double-spent`), else unproven
    /// with its broadcast registered again (`revived`, the change `revived`).
    fn revive(self: *State, txid: [32]u8) !Reexamined {
        _ = try self.map("rejected").remove(&txid);
        try self.resettle(txid);
        const raw = (try self.txRaw(txid)) orelse return error.UnknownTransaction;
        const tx = try bsvz.transaction.Transaction.parse(self.arena, raw);
        for (tx.inputs) |in| try self.refreshSpent(store_mod.outpointKey(in.previous_outpoint.txid.bytes, in.previous_outpoint.index));
        if (try self.rejectIfConflicted(txid)) return .rejected;
        if ((try self.broadcastRecord(txid)) == null) {
            try self.register(txid);
            try self.revived.append(self.arena, txid);
        }
        try self.changes.append(self.arena, .{ .txid = txid, .state = .revived, .detail = "" });
        return .revived;
    }

    /// A transaction just proven: every other held transaction spending one of the same outputs is a double spend.
    fn rejectConflicting(self: *State, txid: [32]u8) !void {
        const raw = (try self.txRaw(txid)) orelse return;
        const tx = try bsvz.transaction.Transaction.parse(self.arena, raw);
        for (tx.inputs) |in| {
            const op = store_mod.outpointKey(in.previous_outpoint.txid.bytes, in.previous_outpoint.index);
            for (try self.spendersOf(op)) |other| {
                if (std.mem.eql(u8, &other, &txid)) continue;
                _ = try self.rejectBy(other, "double-spent", txid);
            }
        }
    }

    /// A transaction spending an output a proven held transaction already spends: rejected at once.
    pub fn rejectIfConflicted(self: *State, txid: [32]u8) !bool {
        const raw = (try self.txRaw(txid)) orelse return false;
        const tx = try bsvz.transaction.Transaction.parse(self.arena, raw);
        for (tx.inputs) |in| {
            const op = store_mod.outpointKey(in.previous_outpoint.txid.bytes, in.previous_outpoint.index);
            for (try self.spendersOf(op)) |other| {
                if (std.mem.eql(u8, &other, &txid)) continue;
                if ((try self.status(other)) == .proven) {
                    // Rejected unless that is refused (a proven descendant of it).
                    return (try self.rejectBy(txid, "double-spent", other)).len > 0;
                }
            }
        }
        return false;
    }

    // ------------------------------------------------------------ broadcasts

    pub fn broadcastCid(self: *State, txid: [32]u8) !?[]const u8 {
        return self.map("broadcasts").link(&txid);
    }

    pub fn broadcastRecord(self: *State, txid: [32]u8) !?Value {
        const c = (try self.broadcastCid(txid)) orelse return null;
        return try self.record(c);
    }

    /// Every transaction with a registered broadcast.
    pub fn broadcastTxids(self: *State) ![][32]u8 {
        const kvs = try self.map("broadcasts").prefixed("");
        const out = try self.arena.alloc([32]u8, kvs.len);
        for (kvs, out) |kv, *o| o.* = kv.key[0..32].*;
        return out;
    }

    /// Register the broadcast of an unproven transaction we hold (since now).
    pub fn register(self: *State, txid: [32]u8) !void {
        const a = self.arena;
        const raw = (try self.txRaw(txid)) orelse return error.UnknownTransaction;
        try self.map("broadcasts").putLink(&txid, try self.store.putValue(a, .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "kind", .value = .{ .text = "broadcast" } },
            .{ .key = "txid", .value = .{ .text = try a.dupe(u8, &hdr.toHex(txid)) } },
            .{ .key = "subject", .value = .{ .cid = try a.dupe(u8, &store_mod.bitcoinCid(.tx, raw)) } },
            .{ .key = "since", .value = .{ .uint = @intCast(@max(self.now, 0)) } },
        }) }));
    }

    /// Proven or rejected: the change listed (`changes`) and the broadcast record goes.
    fn settled(self: *State, txid: [32]u8, to: @FieldType(Change, "state"), detail: []const u8) !void {
        return self.settledBy(txid, to, detail, null);
    }

    fn settledBy(self: *State, txid: [32]u8, to: @FieldType(Change, "state"), detail: []const u8, by: ?[32]u8) !void {
        if ((try self.broadcastCid(txid)) == null) return;
        try self.changes.append(self.arena, .{ .txid = txid, .state = to, .detail = detail, .by = by });
        _ = try self.map("broadcasts").remove(&txid);
    }

    pub const Outcome = enum { pending, proven, rejected };

    /// A status for a transaction we hold (a status provider's message, or a proof event as `MINED`
    /// with its path): a path proves it (a header not held yet keeps the path for later), a rejection
    /// rejects it (and what spends it). 0.22.0: nothing else — any other status changes nothing
    /// (`pending`: the transaction stays as it was).
    pub fn applyStatus(self: *State, txid: [32]u8, tx_status: []const u8, merkle_path: ?[]const u8) !Outcome {
        if (!(try self.holds(txid))) return error.UnknownTransaction;
        if (merkle_path) |p| {
            if (self.addProof(txid, p)) |_| {
                return .proven;
            } else |e| switch (e) {
                // 0.21.0: a proof before its header is kept whatever the transaction's status (a rejected
                // one has no broadcast record to keep it in): `parked`, tried again when headers come.
                error.UnknownHeader => try self.map("parked").put(&txid, .{ .bytes = try self.arena.dupe(u8, p) }),
                else => return e,
            }
        } else if (isRejection(tx_status)) {
            _ = try self.reject(txid, tx_status);
        }
        return switch (try self.status(txid)) {
            .proven => .proven,
            .rejected => .rejected,
            .unproven => .pending,
        };
    }

    // ------------------------------------------------------------ watchers

    /// The `watchTx` key: txid ‖ the watcher id's bytes.
    fn watchKey(self: *State, txid: [32]u8, watcher: []const u8) ![]u8 {
        if (watcher.len == 0) return error.BadWatcher;
        const k = try self.arena.alloc(u8, 32 + watcher.len);
        @memcpy(k[0..32], &txid);
        @memcpy(k[32..], watcher);
        return k;
    }

    /// `watcher` (`<handle>/<callback>`) watches `txid`: true when the row is new (written), false
    /// when it was there already (nothing written). An empty id is `error.BadWatcher`.
    pub fn addWatchTx(self: *State, txid: [32]u8, watcher: []const u8) !bool {
        const k = try self.watchKey(txid, watcher);
        if (try self.map("watchTx").has(k)) return false;
        try self.map("watchTx").add(k);
        return true;
    }

    /// Whether `watcher` watches `txid`.
    pub fn watches(self: *State, txid: [32]u8, watcher: []const u8) !bool {
        return self.map("watchTx").has(try self.watchKey(txid, watcher));
    }

    /// The watcher ids of `txid`, in key (bytewise) order; empty when none.
    pub fn watchersOf(self: *State, txid: [32]u8) ![]const []const u8 {
        const kvs = try self.map("watchTx").prefixed(&txid);
        const out = try self.arena.alloc([]const u8, kvs.len);
        for (kvs, out) |kv, *o| {
            if (kv.key.len <= 32) return error.BadIndex;
            o.* = kv.key[32..];
        }
        return out;
    }

    // ------------------------------------------------------------ ingest

    pub const SpvCtx = struct {
        st: *State,
        pub fn rootAt(ptr: *anyopaque, height: u32) anyerror!?[32]u8 {
            const self: *SpvCtx = @ptrCast(@alignCast(ptr));
            return self.st.chain().rootAt(height);
        }
        /// skein next (SPEC 6 [P]): held and not rejected, as the chain app's check reads it.
        pub fn knownRaw(ptr: *anyopaque, arena: std.mem.Allocator, txid: [32]u8) anyerror!?[]const u8 {
            _ = arena;
            const self: *SpvCtx = @ptrCast(@alignCast(ptr));
            if (!(try self.st.heldLive(txid))) return null;
            return self.st.txRaw(txid);
        }
    };

    /// Ingest a BEEF (V1, V2, Atomic, Outpoint or Subject — BRC-233, its other transactions any; its
    /// subject the envelope's txid, else the last transaction): SPV
    /// against our chain (every BUMP's root our header's at its height; every unproven transaction's
    /// inputs held or earlier in the BEEF once sorted parents-first — a writer's order is sorted, not
    /// refused — their scripts verified), then every transaction it carries
    /// recorded, every proof it carries put, and each one left unproven registered for broadcast
    /// (`registered`). A transaction spending what a proven one already spends is rejected at once.
    /// skein next (SPEC 6; the chain stage, 2026-11-30): always verified in full — the chain app's
    /// in-VM `ingest`, for a transaction made inside a handler: its own scripts; a parent is taken
    /// from the BEEF, else from what the instance holds (held and not rejected), not proven again.
    pub fn ingest(self: *State, bytes: []const u8) !Ingested {
        return self.ingestAs(bytes, null);
    }

    /// skein next (SPEC 6; the chain stage, 2026-11-30): a BEEF the chain app already proved before
    /// the entry (`chain.beef` or `validate`, skein-sdk chaindoor) — `envelope` the envelope it
    /// answered, which the kernel carried in the entry's `door.chain` from the chain app's own
    /// answer. Its one caller is the chain app's `record` step over that slot. Recorded exactly as
    /// `ingest` records the same bytes, without `spv.verify`: which transactions a BUMP proves is the
    /// record's `proves` (the check's verifier's). A BUMP's root is still checked against our header
    /// when its path is saved (`putProof`).
    pub fn ingestChecked(self: *State, envelope: Value) !Ingested {
        const e = record_mod.envelopeOf(envelope) orelse return error.InvalidBeef;
        const rec = self.store.getValue(self.arena, e.beef) catch return error.InvalidBeef;
        const bytes = record_mod.wireOf(self.arena, self.store, envelope) catch return error.InvalidBeef;
        return self.ingestAs(bytes, rec);
    }

    /// `ingest`'s body: `checked` the pointer record whose `proves` stand for the verifier's (null:
    /// verify in full).
    fn ingestAs(self: *State, bytes: []const u8, checked_rec: ?Value) !Ingested {
        const a = self.arena;
        const parsed = beef_mod.parse(a, bytes) catch return error.InvalidBeef;
        const subject = parsed.subject() orelse return error.InvalidBeef;
        const entry = parsed.find(subject) orelse return error.InvalidBeef;
        if (entry.raw == null) {
            // A txid-only subject: only a transaction we hold and that is not rejected (SPEC 6 [P]).
            if (!(try self.heldLive(subject))) return error.UnknownTxidOnly;
        }
        // Parents first (a writer's order sorted, not refused): recorded and registered in it.
        const ordered = beef_mod.sorted(a, parsed) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidBeef => return error.NotParentsFirst,
        };
        const held = try self.heldAsTxidOnly(ordered, subject);
        const b = held.beef;
        var ctx = SpvCtx{ .st = self };
        const checked: spv.Result = if (checked_rec) |rec| .{ .proven = try provenOf(a, rec, b) } else try spv.verify(a, b, .{ .ptr = &ctx, .rootAtFn = SpvCtx.rootAt, .knownRawFn = SpvCtx.knownRaw });
        var registered: std.ArrayList([32]u8) = .empty;
        // Each BUMP is saved once (it links every transaction it covers), at the first proven entry it
        // holds: not once per entry.
        const saved = try a.alloc(bool, b.bumps.len);
        @memset(saved, false);
        for (b.entries, checked.proven, held.proof) |e, proven, new_proof| {
            if (e.raw) |raw| _ = try self.putTx(e.txid, raw);
            if (proven) {
                for (b.bumps, 0..) |p, i| if (beef_mod.bumpHas(p, e.txid)) {
                    if (!saved[i]) {
                        _ = try self.addPath(e.txid, p);
                        saved[i] = true;
                    }
                    break;
                };
            } else if (new_proof) |i| if (!saved[i]) {
                // A held entry (txid-only now) the BEEF proves while we hold no proof of it: its BUMP,
                // checked against our header above, saved as any other.
                _ = try self.addPath(e.txid, b.bumps[i]);
                saved[i] = true;
            };
        }
        for (b.entries) |e| {
            if (e.raw == null) continue;
            if ((try self.status(e.txid)) != .unproven) continue;
            if (try self.rejectIfConflicted(e.txid)) continue;
            // 0.21.0: read at intake — a parent rejected already: `input-rejected` (later parents' facts
            // reach it by subscription, `reexamine`).
            if (try self.rejectedRoot(e.txid)) |root| if ((try self.rejectBy(e.txid, "input-rejected", root)).len > 0) continue;
            if ((try self.broadcastRecord(e.txid)) != null) continue;
            try self.register(e.txid);
            try registered.append(a, e.txid);
        }
        return .{
            .txid = subject,
            .tx = try a.dupe(u8, &store_mod.hashCid(.tx, subject)),
            .status = try self.status(subject),
            .registered = registered.items,
        };
    }

    /// A BEEF read with every transaction we hold as its txid-only entry, and the BUMPs to save for them.
    pub const HeldView = struct {
        beef: beef_mod.Beef,
        /// Per entry: for one made txid-only that the BEEF proves while we hold no proof of it (not
        /// proven on our best chain: a rejected one too — a proof overrides a rejection), the index
        /// of the BUMP proving it, in `beef.bumps`.
        proof: []?usize,
    };

    /// Per entry of `b` (a raw one), whether the pointer record's `proves` (the check's verifier, run
    /// over the same BEEF) names its transaction.
    fn provenOf(a: std.mem.Allocator, rec: Value, b: beef_mod.Beef) ![]bool {
        const txs = rec.getArray("txs") orelse return error.InvalidBeef;
        const by = record_mod.provenBy(a, rec) catch return error.InvalidBeef;
        const out = try a.alloc(bool, b.entries.len);
        for (b.entries, out) |e, *o| {
            o.* = false;
            if (e.raw == null) continue;
            for (txs, by) |t, k| if (k != null and t == .cid) if (store_mod.bitcoinHash(t.cid)) |h| if (std.mem.eql(u8, &h, &e.txid)) {
                o.* = true;
            };
        }
        return out;
    }

    /// 0.22.1 (David 2026-11-11: "if it's not just a TXID, we calculate what the TXID is and we look it
    /// up the same way"): every raw entry but the subject whose transaction we hold (`txs`, the lookup
    /// a txid-only entry gets) becomes its txid-only entry — its scripts not run, nothing recorded or
    /// registered again for it. A BUMP stays when it proves an entry that stays raw, or a held entry
    /// we hold no proof of (new information: saved by `addPath` as any BUMP); a BUMP that proves only
    /// held entries already proven is dropped (not checked, nothing put again), the other entries'
    /// BUMP indices remapped. A BUMP proving no entry stays as it was.
    pub fn heldAsTxidOnly(self: *State, b: beef_mod.Beef, subject: [32]u8) !HeldView {
        const a = self.arena;
        const proof = try a.alloc(?usize, b.entries.len);
        @memset(proof, null);
        const Need = enum { none, held_only, keep };
        const need = try a.alloc(Need, b.bumps.len);
        @memset(need, .none);
        var entries: ?[]beef_mod.Entry = null;
        for (b.entries, 0..) |e, i| {
            if (e.raw == null) continue;
            // skein next (SPEC 6 [P]): held and not rejected (a rejected one stays raw: verified, or
            // proven by its BUMP — a proof overrides a rejection).
            const conv = !std.mem.eql(u8, &e.txid, &subject) and try self.heldLive(e.txid);
            const fresh = conv and (try self.minedStatus(e.txid)) != .proven;
            for (b.bumps, 0..) |p, k| {
                const proves = (e.format == .raw_with_bump and e.bump == k) or (beef_mod.bumpHas(p, e.txid) and leafFlagged(p, e.txid));
                if (!proves) continue;
                if (!conv or fresh) need[k] = .keep else if (need[k] == .none) need[k] = .held_only;
                if (fresh and proof[i] == null) proof[i] = k;
            }
            if (conv) {
                const es = entries orelse try a.dupe(beef_mod.Entry, b.entries);
                entries = es;
                es[i] = .{ .txid = e.txid, .format = .txid_only };
            }
        }
        const es = entries orelse return .{ .beef = b, .proof = proof };
        const remap = try a.alloc(?usize, b.bumps.len);
        var kept: std.ArrayList(merkle.MerklePath) = .empty;
        for (b.bumps, need, remap) |p, n, *r| {
            if (n == .held_only) {
                r.* = null;
                continue;
            }
            r.* = kept.items.len;
            try kept.append(a, p);
        }
        for (es) |*e| if (e.bump) |k| {
            e.bump = remap[k] orelse return error.InvalidBeef; // a raw entry's BUMP is kept
        };
        for (proof) |*p| if (p.*) |k| {
            p.* = remap[k] orelse return error.InvalidBeef;
        };
        var out = b;
        out.entries = es;
        out.bumps = kept.items;
        return .{ .beef = out, .proof = proof };
    }

    // ------------------------------------------------------------ BEEF out

    /// The Atomic BEEF (BRC-95 over BRC-96) of a transaction we hold. Proven: the transaction with
    /// its BUMP and nothing above it. Unproven: its parents, each the same way, back to proven
    /// transactions (their BUMPs, merged per block), parents first, then the transaction.
    pub fn beefOf(self: *State, txid: [32]u8) !?[]const u8 {
        if ((try self.txRaw(txid)) == null) return null;
        var acc = BeefAcc{ .st = self, .bumps = self.bumps() };
        try acc.visit(txid);
        const paths = try acc.bumps.build();
        flagLeaves(acc.entries.items, paths);
        return try beef_mod.serialize(self.arena, .{ .version = beef_mod.V2, .atomic = txid, .bumps = paths, .entries = acc.entries.items });
    }

    /// The ancestry walk: proven transactions noted by block (their BUMPs built after, one per block),
    /// unproven ones over their parents, parents first.
    const BeefAcc = struct {
        st: *State,
        entries: std.ArrayList(beef_mod.Entry) = .empty,
        bumps: Bumps,

        fn visit(acc: *BeefAcc, txid: [32]u8) anyerror!void {
            const a = acc.st.arena;
            for (acc.entries.items) |e| if (std.mem.eql(u8, &e.txid, &txid)) return;
            const raw = (try acc.st.txRaw(txid)) orelse return error.MissingAncestor;
            const tx = try bsvz.transaction.Transaction.parse(a, raw);
            if ((try acc.st.status(txid)) == .proven) {
                const idx = try acc.bumps.add(txid);
                try acc.entries.append(a, .{ .txid = txid, .format = .raw_with_bump, .bump = idx, .raw = raw, .tx = tx });
                return;
            }
            for (tx.inputs) |in| try acc.visit(in.previous_outpoint.txid.bytes);
            try acc.entries.append(a, .{ .txid = txid, .format = .raw, .raw = raw, .tx = tx });
        }
    };
};

/// Flag each proven entry's leaf in its BUMP as a transaction (BRC-74 txid).
pub fn flagLeaves(entries: []const beef_mod.Entry, paths: []merkle.MerklePath) void {
    for (entries) |e| {
        const bi = e.bump orelse continue;
        for (paths[bi].path[0]) |*l| if (l.hash) |h| if (std.mem.eql(u8, &h.bytes, &e.txid)) {
            l.txid = true;
        };
    }
}

/// Whether the BUMP flags this txid as a transaction (BRC-74; spv's own test of a raw entry proven).
fn leafFlagged(p: merkle.MerklePath, txid: [32]u8) bool {
    for (p.path[0]) |leaf| if (leaf.hash) |h| if (std.mem.eql(u8, &h.bytes, &txid)) return leaf.txid orelse false;
    return false;
}

fn optEq(x: ?[]const u8, y: ?[]const u8) bool {
    if (x == null or y == null) return x == null and y == null;
    return std.mem.eql(u8, x.?, y.?);
}

/// The chain state the `chain/state` record `state` names, for reading (shruggr/skein-sdk#1: the
/// one opener every reader uses): its network is the record's own; null (no chain state yet) is an
/// empty state on `network`. Nothing is written through it unless the caller saves.
pub fn open(arena: std.mem.Allocator, s: Store, state: ?[]const u8, network: Network) !State {
    var net = network;
    if (state) |c| net = Network.parse((try s.getValue(arena, c)).getText("network") orelse "") orelse return error.BadChainState;
    return State.load(arena, s, state, net);
}

fn contains(xs: []const [32]u8, t: [32]u8) bool {
    for (xs) |x| if (std.mem.eql(u8, &x, &t)) return true;
    return false;
}
