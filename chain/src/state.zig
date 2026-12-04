//! The chain state (shruggr/skein#78): one instance's view of the chain, global to the instance,
//! written by one app — the chain module (shruggr/skein-chain) — and read by everyone else.
//! Headers and the best chain, every transaction ingested, its proofs, its settlement.
//!
//! plan-facts-index step 4 (2026-12-04): the chain app keeps only FACTS. There is no state record,
//! no head and no map: every write is a fact the app emits (facts.zig names them), every read is
//! the kernel's `events` (by name, or every name a prefix starts), which in a step already sees the
//! step's own facts. A later fact of a name replaces the earlier one; nothing is taken away. A
//! status changes by a new fact at the moment it changes (each change its own fact: subscribers
//! and watchers hear each).
//!
//!   held            a `<app>/tx/<txid>` fact exists; its bytes are the bitcoin-tx block by CID
//!                   (kept: its inputs are the kernel's `spends` edges)
//!   proven          a `<app>/proven/<txid>/<root>` fact whose root is our best chain's header's at
//!                   the height it claims (headers: chain.zig over `<app>/header/<h>`, `<app>/tip`);
//!                   its leaf is `<app>/proof/<root>/<txid>` {offset, depth}
//!   rejected        the latest `<app>/tx/<txid>` says rejected (reason, by) — a proof overrides it
//!   unproven        neither: the latest status pending (its broadcast asked for) or seen (reorged)
//!
//! A proof is recorded by the root it proves, whether that root is a header of ours or not: what
//! it makes mined is decided by the header facts — at the proof's own step (the path's claimed
//! height), and at every header step (each new header's root: its proofs are read by prefix). A
//! header that replaces ours reverts what was mined under the replaced root (`seen`, `reorged`).
//!
//! **Watchers** (skein next, step 1: the chain app as the install's one node): an instance that
//! registers a transaction with the node watches it — one fact per transaction and watcher,
//! `<app>/watcher/tx/<txid>/<handle>/<callback>` {}. Never taken away (there is no unwatch).
//!
//! 0.21.0 (David 2026-11-10), kept: a rejection rejects only its transaction (`reject`), never one
//! with a proven descendant; what spends it is re-derived on its parents' facts (`reexamine`:
//! "input-rejected" by the root, or no longer, `revived`); what a proof settles (double spends,
//! "double-spent") is done where it becomes mined (`mine`). 0.19.0: a rejection names its cause
//! (`by`): the winner of a double spend, the cascade's root for "input-rejected".
const std = @import("std");
const bsvz = @import("bsvz");
const cbor = @import("cbor.zig");
const hdr = @import("header.zig");
const beef_mod = @import("beef.zig");
const spv = @import("spv.zig");
const chain_mod = @import("chain.zig");
const store_mod = @import("store.zig");
const merkle = @import("merkle.zig");
const record_mod = @import("record.zig");
const facts = @import("facts.zig");

const Store = store_mod.Store;
const Value = cbor.Value;

pub const Network = chain_mod.Network;

pub const Status = enum { proven, unproven, rejected };

/// The status texts (Arcade's txStatus) that reject a transaction. 0.22.0: no `DOUBLE_SPEND_ATTEMPTED`
/// (the broadcaster never produces it; a double spend arrives as a plain REJECTED).
pub fn isRejection(tx_status: []const u8) bool {
    for ([_][]const u8{ "REJECTED", "INVALID", "MALFORMED" }) |s| if (std.mem.eql(u8, s, tx_status)) return true;
    return false;
}

/// What `reexamine` came to.
pub const Reexamined = enum { unchanged, rejected, revived };

/// What an ingest came to.
pub const Ingested = struct {
    txid: [32]u8,
    /// The transaction's CID (bitcoin-tx: its txid).
    tx: []const u8,
    status: Status,
    /// Transactions this ingest newly held and left unproven (their broadcast asked for), parents
    /// first: the caller broadcasts each.
    registered: []const [32]u8,
};

/// Where a transaction is proven on our best chain: the block's height and hash, the merkle root,
/// and its leaf.
pub const Proven = struct { height: u32, hash: [32]u8, root: [32]u8, pos: merkle.Position };

pub const State = struct {
    arena: std.mem.Allocator,
    store: Store,
    network: Network,
    /// The chain app's name: its facts are under it.
    app: []const u8 = "chain",
    /// The step's time (ms).
    now: i64 = 0,
    /// 0.21.0: transactions whose `input-rejected` no longer held this step (`reexamine`): the
    /// caller broadcasts each.
    revived: std.ArrayList([32]u8) = .empty,
    /// Transactions this step newly held (`putTx`), in the order recorded (an ingest: parents
    /// first): the caller subscribes each.
    added: std.ArrayList([32]u8) = .empty,
    /// The status facts this step emitted, in order: what the caller tells the watchers (never read
    /// for a status: that is the facts').
    emitted: std.ArrayList(Value) = .empty,

    /// The chain state of the app `app` on `network`, over the store's facts.
    pub fn init(arena: std.mem.Allocator, s: Store, network: Network, app: []const u8) State {
        return .{ .arena = arena, .store = s, .network = network, .app = app };
    }

    pub fn chain(self: *State) chain_mod.Chain {
        return .{ .arena = self.arena, .store = self.store, .network = self.network, .app = self.app };
    }

    // ------------------------------------------------------------ facts

    /// The latest `<app>/tx/<txid>`, or null (not held).
    pub fn latestTx(self: *State, txid: [32]u8) !?Value {
        return self.store.latest(self.arena, try facts.txName(self.arena, self.app, txid));
    }

    fn emitFact(self: *State, f: Value) !void {
        try self.store.emit(self.arena, f);
    }

    /// Emit `f` unless the latest fact of its name says the same: → whether it was emitted.
    fn emitChanged(self: *State, f: Value) !bool {
        if (try self.store.latest(self.arena, f.getText("event").?)) |last| if (facts.same(f, last)) return false;
        try self.emitFact(f);
        return true;
    }

    /// A transaction's status as a fact, at the moment it changes (unless the latest says it already).
    fn say(self: *State, f: Value) !void {
        if (try self.emitChanged(f)) try self.emitted.append(self.arena, f);
    }

    /// The record step's restatement of a subject's status as it stands (also when held before, as
    /// `ingest` answers it), unless this step stated that status already: → the fact and whether it
    /// says something other than the latest before it (null: not restated).
    pub fn restate(self: *State, txid: [32]u8) !?struct { fact: Value, changed: bool } {
        const f = try self.statusNow(txid);
        for (self.emitted.items) |e| if (std.mem.eql(u8, e.getText("event").?, f.getText("event").?) and
            std.mem.eql(u8, e.getText("status").?, f.getText("status").?)) return null;
        const last = try self.latestTx(txid);
        const changed = if (last) |l| !facts.same(f, l) else true;
        try self.emitFact(f);
        try self.emitted.append(self.arena, f);
        return .{ .fact = f, .changed = changed };
    }

    // ------------------------------------------------------------ transactions

    /// A transaction we hold: a bitcoin-tx block, its CID the txid.
    pub fn txRaw(self: *State, txid: [32]u8) !?[]const u8 {
        if (!(try self.holds(txid))) return null;
        return try self.store.get(self.arena, &store_mod.hashCid(.tx, txid));
    }

    pub fn holds(self: *State, txid: [32]u8) !bool {
        return (try self.latestTx(txid)) != null;
    }

    /// A transaction, held: its block, kept (each input a `spends` edge, #42), and its status fact at
    /// intake — mined (a path saved before it arrived proves it on our chain: settled here) or
    /// pending.
    pub fn putTx(self: *State, txid: [32]u8, raw: []const u8) ![]const u8 {
        const cid = try self.arena.dupe(u8, &store_mod.hashCid(.tx, txid));
        if (try self.holds(txid)) return cid;
        _ = try self.store.putBitcoin(self.arena, .tx, raw);
        try self.added.append(self.arena, txid);
        if (try self.provenAt(txid)) |p| {
            try self.mine(txid, p.height);
        } else try self.say(try facts.txFact(self.arena, self.app, txid, "pending", null, null, null));
        return cid;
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

    /// The spender the latest `<app>/output/<txid>.<vout>` names while it is spent, or null.
    pub fn spentBy(self: *State, txid: [32]u8, vout: u32) !?[32]u8 {
        const v = (try self.store.latest(self.arena, try facts.outputName(self.arena, self.app, txid, vout))) orelse return null;
        if (!std.mem.eql(u8, v.getText("state") orelse "", "spent")) return null;
        return hdr.fromHex(v.getText("spentBy") orelse return error.BadRecord) catch error.BadRecord;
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
        return (try self.holds(txid)) and (try self.status(txid)) != .rejected;
    }

    // ------------------------------------------------------------ status

    /// A transaction's status: proven (a proof of it under our best chain's header at its height),
    /// else rejected (the latest status fact says so), else unproven.
    pub fn status(self: *State, txid: [32]u8) !Status {
        if ((try self.provenAt(txid)) != null) return .proven;
        const last = (try self.latestTx(txid)) orelse return .unproven;
        return if (std.mem.eql(u8, last.getText("status") orelse "", "rejected")) .rejected else .unproven;
    }

    pub fn minedStatus(self: *State, txid: [32]u8) !Status {
        return if ((try self.provenAt(txid)) != null) .proven else .unproven;
    }

    /// Where `txid` is proven on our best chain: of the roots it is proven under
    /// (`<app>/proven/<txid>/`), the one our header at its claimed height has; null when none.
    pub fn provenAt(self: *State, txid: [32]u8) !?struct { height: u32, root: [32]u8 } {
        const ch = self.chain();
        for (try self.store.facts(self.arena, .{ .name = try facts.provenPrefix(self.arena, self.app, txid), .prefix = true, .latest = true })) |row| {
            const root = facts.tailHash(row.name) orelse return error.BadRecord;
            const h = std.math.cast(u32, row.record.getUint("height") orelse return error.BadRecord) orelse return error.BadRecord;
            const ours = (try ch.rootAt(h)) orelse continue;
            if (std.mem.eql(u8, &ours, &root)) return .{ .height = h, .root = root };
        }
        return null;
    }

    /// A held transaction's status as it stands, as its fact: proven "mined" (its height); rejected
    /// "rejected" (reason, by); unproven "pending" — or "seen" when the latest says so (reorged:
    /// it stays so until it is mined or rejected).
    pub fn statusNow(self: *State, txid: [32]u8) !Value {
        const a = self.arena;
        if (try self.provenAt(txid)) |p| return facts.txFact(a, self.app, txid, "mined", p.height, null, null);
        const last = try self.latestTx(txid);
        const st = if (last) |l| l.getText("status") orelse "" else "";
        if (std.mem.eql(u8, st, "rejected")) {
            const r = (try self.rejectionOf(txid)).?;
            return facts.txFact(a, self.app, txid, "rejected", null, r.reason, r.by);
        }
        if (std.mem.eql(u8, st, "seen")) return facts.txFact(a, self.app, txid, "seen", null, last.?.getText("reason"), null);
        return facts.txFact(a, self.app, txid, "pending", null, null, null);
    }

    /// A rejected transaction's reason and cause (0.19.0), from its latest status fact; null when
    /// it is not rejected. `by`: the winner of a double spend, or the root of an "input-rejected".
    pub fn rejectionOf(self: *State, txid: [32]u8) !?struct { reason: []const u8, by: ?[32]u8 } {
        const last = (try self.latestTx(txid)) orelse return null;
        if (!std.mem.eql(u8, last.getText("status") orelse "", "rejected")) return null;
        const by: ?[32]u8 = if (last.getText("by")) |h| (hdr.fromHex(h) catch return error.BadRecord) else null;
        return .{ .reason = last.getText("reason") orelse "", .by = by };
    }

    // ------------------------------------------------------------ proofs

    /// A merkle path proving `txid` (it covers it): every transaction it covers — each level-0 hash
    /// whose root, computed through the path, is the path's root (not a duplicate slot) — recorded
    /// under that root, held or not: `<app>/proof/<root>/<leaf>` {offset, depth} and
    /// `<app>/proven/<leaf>/<root>` {height: the path's own}, each only when the latest of its name
    /// says otherwise (the same path twice emits nothing). The nodes it reveals are put as 64-byte
    /// bitcoin-tx blocks. When our best chain's header at the path's height has that root, every
    /// held leaf not yet mined there is mined (`mine`); else nothing more — a header step finds it by
    /// its root.
    pub fn putProof(self: *State, txid: [32]u8, p: merkle.MerklePath) !void {
        const a = self.arena;
        const rev = merkle.reveal(a, p) catch |e| switch (e) {
            error.OutOfMemory => return e,
            else => return error.BadProof,
        };
        const leaves = try merkle.covered(a, rev, p.path.len);
        var has_subject = false;
        for (leaves) |lf| has_subject = has_subject or std.mem.eql(u8, &lf.txid, &txid);
        if (!has_subject) return error.BadProof;
        try merkle.putNodes(self.store, rev.nodes);
        const depth: u64 = p.path.len;
        for (leaves) |lf| {
            _ = try self.emitChanged(.{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "event", .value = .{ .text = try facts.proofName(a, self.app, rev.root, lf.txid) } },
                .{ .key = "offset", .value = .{ .uint = lf.offset } },
                .{ .key = "depth", .value = .{ .uint = depth } },
            }) });
            _ = try self.emitChanged(.{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "event", .value = .{ .text = try facts.provenName(a, self.app, lf.txid, rev.root) } },
                .{ .key = "height", .value = .{ .uint = p.block_height } },
            }) });
        }
        const ours = (try self.chain().rootAt(p.block_height)) orelse return;
        if (!std.mem.eql(u8, &ours, &rev.root)) return;
        for (leaves) |lf| if (try self.holds(lf.txid)) try self.mine(lf.txid, p.block_height);
    }

    /// A held transaction proven on our best chain at `height`: its `mined` fact (unless the latest
    /// says so already), and what that settles — every other held transaction spending one of the
    /// same outputs is a double spend. Idempotent.
    fn mine(self: *State, txid: [32]u8, height: u32) !void {
        try self.say(try facts.txFact(self.arena, self.app, txid, "mined", height, null, null));
        try self.rejectConflicting(txid);
    }

    /// Where a held or unheld transaction is proven on our best chain (its block and leaf); null
    /// when it is not.
    pub fn proofOf(self: *State, txid: [32]u8) !?Proven {
        const p = (try self.provenAt(txid)) orelse return null;
        const f = (try self.chain().headerFact(p.height)) orelse return null;
        const leaf = (try self.store.latest(self.arena, try facts.proofName(self.arena, self.app, p.root, txid))) orelse return error.BadRecord;
        const depth = leaf.getUint("depth") orelse return error.BadRecord;
        const offset = leaf.getUint("offset") orelse return error.BadRecord;
        if (depth > 64) return error.BadRecord;
        return .{ .height = p.height, .hash = f.hash, .root = p.root, .pos = .{ .depth = @intCast(depth), .offset = offset } };
    }

    /// The BUMP for a txid, rebuilt from the tree's nodes, when it is proven on our best chain.
    pub fn proofFor(self: *State, txid: [32]u8) !?merkle.MerklePath {
        const p = (try self.proofOf(txid)) orelse return null;
        return merkle.pathFor(self.arena, self.store, p.root, p.height, txid, p.pos);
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

        /// A proven transaction's block's index; error.MissingProof when it is not proven on our best chain.
        pub fn add(self: *Bumps, txid: [32]u8) !usize {
            const a = self.st.arena;
            const p = (try self.st.proofOf(txid)) orelse return error.MissingProof;
            for (self.blocks.items, 0..) |*b, i| if (std.mem.eql(u8, &b.hash, &p.hash)) {
                try b.leaves.append(a, .{ .txid = txid, .pos = p.pos });
                return i;
            };
            var b: Block = .{ .hash = p.hash, .height = p.height, .root = p.root };
            try b.leaves.append(a, .{ .txid = txid, .pos = p.pos });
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

    /// A merkle path (BRC-74) for a transaction we hold, recorded by its root (`putProof`).
    pub fn addProof(self: *State, txid: [32]u8, path: []const u8) !void {
        if (!(try self.holds(txid))) return error.UnknownTransaction;
        const p = bsvz.spv.MerklePath.parse(self.arena, path) catch return error.BadProof;
        try self.putProof(txid, p);
    }

    /// What a merkle path for `txid` comes to, read only (skein next, SPEC 6: the chain app's event
    /// check `chain.proof`, before the entry): ok, or the error `addProof` would give —
    /// UnknownTransaction (not held), BadProof (malformed, conflicting, or not covering it). A path
    /// is true under its own root whatever our headers say (plan-facts-index step 4): no header is
    /// read. Nothing is put.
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
    }

    // ------------------------------------------------------------ headers

    /// A run of headers, parents first; `from` the first one's height (null: it follows our tip;
    /// chain.zig `check`). What is taken is stated as facts, in this order: for each height it
    /// replaces, every held transaction mined under the replaced header's root (read by the prefix
    /// `<app>/proof/<old root>/` before the new header is stated) is `seen`, reason `reorged`; each
    /// height taken `<app>/header/<h>` {height, hash, header, root} (the header kept as its
    /// bitcoin-block), then `<app>/tip` {height, hash}; then, for each new header, every held
    /// transaction proven under its root (`<app>/proof/<root>/`, also a proof saved before the
    /// header came) is mined there (`mine`).
    pub fn addHeaders(self: *State, raws: []const []const u8, from: ?u32) !chain_mod.Chain.AddResult {
        const a = self.arena;
        const ch = self.chain();
        const plan = try ch.check(raws, from);
        var res = plan.res;
        if (plan.take == 0) return res;
        // The heights replaced: from the fork to our tip (none on a plain extension).
        if ((try ch.tip()) != null) {
            var h = plan.start;
            while (h <= plan.old_tip) : (h += 1) {
                const old = (try ch.headerFactAny(h)) orelse continue;
                res.replaced += 1;
                try self.revert(old);
            }
        }
        const run = plan.run[plan.run.len - plan.take ..];
        for (run, 0..) |*b, j| {
            const h = plan.start + @as(u32, @intCast(j));
            const cid = try self.store.putBitcoin(a, .block, b);
            const hash = hdr.hash(b);
            const root = (try hdr.Header.parse(b)).merkle_root;
            try self.emitFact(.{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "event", .value = .{ .text = try facts.headerName(a, self.app, h) } },
                .{ .key = "height", .value = .{ .uint = h } },
                .{ .key = "hash", .value = .{ .text = try a.dupe(u8, &hdr.toHex(hash)) } },
                .{ .key = "header", .value = .{ .cid = cid } },
                .{ .key = "root", .value = .{ .text = try a.dupe(u8, &hdr.toHex(root)) } },
            }) });
        }
        res.added = plan.take;
        res.tip = plan.start + plan.take - 1;
        try self.emitFact(.{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "event", .value = .{ .text = try facts.tipName(a, self.app) } },
            .{ .key = "height", .value = .{ .uint = res.tip } },
            .{ .key = "hash", .value = .{ .text = try a.dupe(u8, &hdr.toHex(hdr.hash(&run[run.len - 1]))) } },
        }) });
        for (run, 0..) |*b, j| {
            const h = plan.start + @as(u32, @intCast(j));
            const root = (try hdr.Header.parse(b)).merkle_root;
            for (try self.store.facts(a, .{ .name = try facts.proofPrefix(a, self.app, root), .prefix = true, .latest = true })) |row| {
                const t = facts.tailHash(row.name) orelse return error.BadRecord;
                if (!(try self.holds(t))) continue;
                // A path claiming another height for this root is not this block's proof of it.
                const pv = (try self.store.latest(a, try facts.provenName(a, self.app, t, root))) orelse continue;
                if (pv.getUint("height") != h) continue;
                try self.mine(t, h);
            }
        }
        return res;
    }

    /// A header our best chain no longer has at its height: every held transaction whose latest
    /// status is mined there under its root is `seen`, reason `reorged` (its broadcast asked for
    /// again: the host follows `seen`).
    fn revert(self: *State, old: chain_mod.HeaderFact) !void {
        const a = self.arena;
        for (try self.store.facts(a, .{ .name = try facts.proofPrefix(a, self.app, old.root), .prefix = true, .latest = true })) |row| {
            const t = facts.tailHash(row.name) orelse return error.BadRecord;
            const last = (try self.latestTx(t)) orelse continue;
            if (!std.mem.eql(u8, last.getText("status") orelse "", "mined") or last.getUint("height") != old.height) continue;
            try self.say(try facts.txFact(a, self.app, t, "seen", null, "reorged", null));
        }
    }

    // ------------------------------------------------------------ rejection

    /// Reject a transaction we hold: its `rejected` fact. 0.21.0 (David 2026-11-10): ONLY the
    /// transaction itself — what spends it follows by subscription (`reexamine`, on its parents'
    /// facts). A proven transaction is never rejected, nor one with a proven descendant (a proven
    /// child proves its parents mined). → the transactions rejected: the given one, or none.
    pub fn reject(self: *State, root: [32]u8, reason: []const u8) ![][32]u8 {
        return self.rejectBy(root, reason, null);
    }

    /// `reject` with its cause (0.19.0): `by` the proven transaction that spends the same output
    /// ("double-spent"), or the root of an "input-rejected" (`reexamine`).
    pub fn rejectBy(self: *State, root: [32]u8, reason: []const u8, root_by: ?[32]u8) ![][32]u8 {
        const a = self.arena;
        if (!(try self.holds(root))) return &.{};
        switch (try self.status(root)) {
            .rejected, .proven => return &.{},
            .unproven => {},
        }
        if (try self.hasProvenDescendant(root)) return &.{};
        try self.say(try facts.txFact(a, self.app, root, "rejected", null, reason, root_by));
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
    /// transaction re-derived from the facts, on a fact of one of its parents (the chain app's
    /// subscription step) or at intake. A proven one is left as it is. A parent rejected: rejected
    /// `input-rejected` by the root (unless a descendant is proven). No parent rejected and its
    /// rejection was `input-rejected`: that no longer holds — it is looked at again (a proven spend
    /// of the same output rejects it `double-spent`), else pending, its broadcast asked for again
    /// (`revived`). Idempotent.
    pub fn reexamine(self: *State, txid: [32]u8) !Reexamined {
        if (!(try self.holds(txid))) return .unchanged;
        const st = try self.status(txid);
        if (st == .proven) return .unchanged;
        const rej = st == .rejected;
        // A proven descendant proves it mined (it is spent in a mined transaction): no rejection of it
        // stands, whatever its reason. We hold no path for it, so it is unproven, not mined: its
        // rejection is lifted and it is looked at again as any revived one.
        if (rej and (try self.hasProvenDescendant(txid))) return self.revive(txid);
        if (try self.rejectedRoot(txid)) |root| {
            if (rej) return .unchanged;
            return if ((try self.rejectBy(txid, "input-rejected", root)).len > 0) .rejected else .unchanged;
        }
        if (!rej) return .unchanged;
        if (!std.mem.eql(u8, (try self.rejectionOf(txid)).?.reason, "input-rejected")) return .unchanged;
        return self.revive(txid);
    }

    /// A rejection that no longer holds lifted: looked at again (a proven spend of the same output
    /// rejects it `double-spent`, unless a descendant is proven), else pending, its broadcast asked
    /// for again (`revived`).
    fn revive(self: *State, txid: [32]u8) !Reexamined {
        if (try self.conflictOf(txid)) |w| if (!(try self.hasProvenDescendant(txid))) {
            try self.say(try facts.txFact(self.arena, self.app, txid, "rejected", null, "double-spent", w));
            return .rejected;
        };
        try self.say(try facts.txFact(self.arena, self.app, txid, "pending", null, null, null));
        try self.revived.append(self.arena, txid);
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

    /// The proven held transaction that spends an output `txid` spends, or null.
    fn conflictOf(self: *State, txid: [32]u8) !?[32]u8 {
        const raw = (try self.txRaw(txid)) orelse return null;
        const tx = try bsvz.transaction.Transaction.parse(self.arena, raw);
        for (tx.inputs) |in| {
            const op = store_mod.outpointKey(in.previous_outpoint.txid.bytes, in.previous_outpoint.index);
            for (try self.spendersOf(op)) |other| {
                if (std.mem.eql(u8, &other, &txid)) continue;
                if ((try self.status(other)) == .proven) return other;
            }
        }
        return null;
    }

    /// A transaction spending an output a proven held transaction already spends: rejected at once.
    pub fn rejectIfConflicted(self: *State, txid: [32]u8) !bool {
        const w = (try self.conflictOf(txid)) orelse return false;
        // Rejected unless that is refused (a proven descendant of it).
        return (try self.rejectBy(txid, "double-spent", w)).len > 0;
    }

    pub const Outcome = enum { pending, proven, rejected };

    /// A status for a transaction we hold (a status provider's message, or a proof event as `MINED`
    /// with its path): a path is recorded by its root (it makes the transaction mined when the root
    /// is our header's), a rejection rejects it. 0.22.0: nothing else — any other status changes
    /// nothing.
    pub fn applyStatus(self: *State, txid: [32]u8, tx_status: []const u8, merkle_path: ?[]const u8) !Outcome {
        if (!(try self.holds(txid))) return error.UnknownTransaction;
        if (merkle_path) |p| {
            try self.addProof(txid, p);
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

    /// `watcher` (`<handle>/<callback>`) watches the fact `watched` names (plan-facts-index step 5: a
    /// watched name, `facts.parseWatched`: `tx/<txid>` or `output/<txid>.<vout>`): true when its fact
    /// `<app>/watcher/<watched>/<watcher>` is new (emitted), false when it was there already. An empty id
    /// is `error.BadWatcher`; a name that is neither form `error.BadWatched`.
    pub fn addWatch(self: *State, watched: []const u8, watcher: []const u8) !bool {
        if (try self.watches(watched, watcher)) return false;
        try self.emitFact(.{ .map = try self.arena.dupe(cbor.Entry, &.{
            .{ .key = "event", .value = .{ .text = try facts.watcherName(self.arena, self.app, watched, watcher) } },
        }) });
        return true;
    }

    /// Whether `watcher` watches `watched`.
    pub fn watches(self: *State, watched: []const u8, watcher: []const u8) !bool {
        if (watcher.len == 0) return error.BadWatcher;
        if (facts.parseWatched(watched) == null) return error.BadWatched;
        return (try self.store.latest(self.arena, try facts.watcherName(self.arena, self.app, watched, watcher))) != null;
    }

    /// The watcher ids of `watched`, in bytewise order; empty when none.
    pub fn watchersOf(self: *State, watched: []const u8) ![]const []const u8 {
        if (facts.parseWatched(watched) == null) return error.BadWatched;
        const pre = try facts.watcherPrefix(self.arena, self.app, watched);
        const rows = try self.store.facts(self.arena, .{ .name = pre, .prefix = true, .latest = true });
        const out = try self.arena.alloc([]const u8, rows.len);
        for (rows, out) |r, *o| {
            if (r.name.len <= pre.len) return error.BadRecord;
            o.* = r.name[pre.len..];
        }
        std.mem.sort([]const u8, out, {}, struct {
            fn lt(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.lt);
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
        // Each BUMP is saved once (it records every transaction it covers), at the first proven entry
        // it holds: not once per entry — and before the transactions are recorded, so each one it
        // proves on our chain is mined at intake (`putTx`), one fact.
        const saved = try a.alloc(bool, b.bumps.len);
        @memset(saved, false);
        for (b.entries, checked.proven, held.proof) |e, proven, new_proof| {
            if (proven) {
                for (b.bumps, 0..) |p, i| if (beef_mod.bumpHas(p, e.txid)) {
                    if (!saved[i]) {
                        try self.putProof(e.txid, p);
                        saved[i] = true;
                    }
                    break;
                };
            } else if (new_proof) |i| if (!saved[i]) {
                // A held entry (txid-only now) the BEEF proves while we hold no proof of it: its BUMP,
                // checked against our header above, saved as any other.
                try self.putProof(e.txid, b.bumps[i]);
                saved[i] = true;
            };
        }
        // Which raw entries this ingest newly holds: only those are asked to be broadcast.
        const fresh = try a.alloc(bool, b.entries.len);
        for (b.entries, fresh) |e, *f| {
            f.* = false;
            const raw = e.raw orelse continue;
            f.* = !(try self.holds(e.txid));
            _ = try self.putTx(e.txid, raw);
        }
        for (b.entries, fresh) |e, f| {
            if (e.raw == null) continue;
            if ((try self.status(e.txid)) != .unproven) continue;
            if (try self.rejectIfConflicted(e.txid)) continue;
            // 0.21.0: read at intake — a parent rejected already: `input-rejected` (later parents' facts
            // reach it by subscription, `reexamine`).
            if (try self.rejectedRoot(e.txid)) |root| if ((try self.rejectBy(e.txid, "input-rejected", root)).len > 0) continue;
            if (!f) continue;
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
    /// we hold no proof of (new information: saved by `putProof` as any BUMP); a BUMP that proves only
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
