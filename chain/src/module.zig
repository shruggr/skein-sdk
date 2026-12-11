//! The chain module (plan-chain-module.md section 5): the chain's rules in one place. It reads the
//! chain area through `read.Reader` and writes nothing: every method returns what it decided — the
//! fact writes (name, the base version it read, the new record's CID), the blocks, the reliances
//! (name, version, record CID: version 0 is "no fact") — and the host turns that into one conditioned write (each base version still the latest, each
//! reliance still holding; else nothing is written and the method is run again from a fresh read).
//! It keeps nothing between calls: the same reads give the same answer.
//!
//! THE METHODS
//!   headers   a run of headers (or block 0 of an empty chain): header facts and the tip, the blocks;
//!             what the follow-on owes (the roots replaced and taken); decided from memory alone
//!   follow    the follow-on of a header write: back (mined where our chain no longer proves it →
//!             pending, reorged) for the replaced roots, forward (proven, not yet mined → mined) for
//!             the taken ones
//!   proof     a merkle path for a held transaction: its nodes, proof and proven facts per covered
//!             leaf, and when the root is our header's, mined and the cascade
//!   check     the built-in check `chain.beef` (an instance's CHECK): the BEEF proven, taken apart into
//!             blocks and its pointer record, the envelope where the bytes were; nothing written
//!   record    the recording at an instance's COMMIT: the chain part for the pointer record the check
//!             made (fresh transactions, spends, outputs, proofs, statuses, the cascade)
//!   reject    the rejection's check (`kernel.reject`, the chain instance's CHECK) and its recording at COMMIT
//!   checkBeef one BEEF whole (the host's `chain.check`): the check and its recording from the same
//!             reads — the pass and the part — and the subject's status after it
//!   statusOf  a followed transaction's status as held, with the proof behind its word where it has
//!             one (the host's status deliveries)
//!
//! Every root compared with our header is a reliance on that height's header fact; every status fact a
//! decision read is a reliance (a write over it, or a fact a decision stood on, refuses the part when
//! it changed since). Reads by prefix are not conditions.
const std = @import("std");
const bsvz = @import("bsvz");
const cbor = @import("cbor.zig");
const hdr = @import("header.zig");
const chain = @import("chain.zig");
const daa = @import("daa.zig");
const facts = @import("facts.zig");
const merkle = @import("merkle.zig");
const beef = @import("beef.zig");
const record = @import("record.zig");
const spv = @import("spv.zig");
const read = @import("read.zig");
const store = @import("store.zig");

const Value = cbor.Value;
const Entry = cbor.Entry;
const Allocator = std.mem.Allocator;
const Reader = read.Reader;
const MerklePath = merkle.MerklePath;

/// A fact write: a new version of `name` over `base` (the latest version read: 0 none; `was` its
/// record CID), its record `cid`. Several writes of one name in a part follow each other.
pub const Write = struct { name: []const u8, base: u64, was: ?[]const u8, cid: []const u8 };
/// A reliance: the fact `name` is still at `version` (0: no fact) holding `cid`.
pub const Reliance = struct { name: []const u8, version: u64, cid: ?[]const u8 };
pub const Block = struct { cid: []const u8, bytes: []const u8 };

/// What a method decided.
pub const Part = struct {
    writes: []const Write = &.{},
    relied: []const Reliance = &.{},
    blocks: []const Block = &.{},
};

/// A refusal: the HTTP status, the code (the old chain app's), why.
pub const Refusal = struct { status: u16, code: []const u8, reason: []const u8 };

// ---------------------------------------------------------------- the in-call view

const FactState = struct {
    base: u64 = 0,
    base_cid: ?[]const u8 = null,
    latest: ?read.Fact = null,
    wrote: u64 = 0,
    pinned: bool = false,
};

/// One method's view of the chain area: the reads (each fact read once), its own writes on top (reads
/// see them), and the part it makes.
const View = struct {
    a: Allocator,
    r: Reader,
    /// Every status fact read is relied on (every writing method).
    rely_tx: bool,
    states: std.StringHashMapUnmanaged(*FactState) = .empty,
    headers: std.AutoHashMapUnmanaged(u32, ?read.HeaderAt) = .empty,
    writes: std.ArrayList(Write) = .empty,
    relied: std.ArrayList(Reliance) = .empty,
    blocks: std.ArrayList(Block) = .empty,
    held_blocks: std.StringHashMapUnmanaged([]const u8) = .empty,
    changed: std.ArrayList([32]u8) = .empty,

    fn init(a: Allocator, r: Reader, rely_tx: bool) View {
        return .{ .a = a, .r = r, .rely_tx = rely_tx };
    }

    fn state(v: *View, name: []const u8) !*FactState {
        if (v.states.get(name)) |f| return f;
        const f = try v.a.create(FactState);
        f.* = .{};
        if (try v.r.latest(v.a, name)) |x| f.* = .{ .base = x.version, .base_cid = x.cid, .latest = x };
        try v.states.put(v.a, try v.a.dupe(u8, name), f);
        return f;
    }

    /// The fact's state taken from an answer the caller read itself (a header fact or the tip, from
    /// memory): its version and record CID.
    fn seed(v: *View, name: []const u8, version: u64, cid: ?[]const u8) !void {
        if (v.states.contains(name)) return;
        const f = try v.a.create(FactState);
        f.* = .{ .base = version, .base_cid = cid };
        try v.states.put(v.a, try v.a.dupe(u8, name), f);
    }

    fn latest(v: *View, name: []const u8) !?read.Fact {
        return (try v.state(name)).latest;
    }

    /// The fact as read, relied on: still at that version (or still none) when the part is written.
    fn rely(v: *View, name: []const u8) !?read.Fact {
        const f = try v.state(name);
        if (!f.pinned and f.wrote == 0) {
            f.pinned = true;
            try v.relied.append(v.a, .{ .name = try v.a.dupe(u8, name), .version = f.base, .cid = f.base_cid });
        }
        return f.latest;
    }

    /// The latest version of every fact a prefix starts, in name order (its own writes included).
    fn under(v: *View, prefix: []const u8) ![]const read.Fact {
        for (try v.r.under(v.a, prefix)) |row| if (!v.states.contains(row.name)) {
            const f = try v.a.create(FactState);
            f.* = .{ .base = row.version, .base_cid = row.cid, .latest = row };
            try v.states.put(v.a, try v.a.dupe(u8, row.name), f);
        };
        var names: std.ArrayList([]const u8) = .empty;
        var it = v.states.iterator();
        while (it.next()) |e| if (e.value_ptr.*.latest != null and std.mem.startsWith(u8, e.key_ptr.*, prefix)) try names.append(v.a, e.key_ptr.*);
        std.mem.sort([]const u8, names.items, {}, struct {
            fn lt(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.lt);
        const out = try v.a.alloc(read.Fact, names.items.len);
        for (names.items, out) |n, *o| o.* = v.states.get(n).?.latest.?;
        return out;
    }

    /// Our best chain's header at a height (memory), relied on: its fact still that version.
    fn header(v: *View, height: u32) !?read.HeaderAt {
        if (v.headers.get(height)) |h| return h;
        const h = try v.r.header(v.a, height);
        try v.headers.put(v.a, height, h);
        const name = try facts.headerName(v.a, height);
        try v.seed(name, if (h) |x| x.version else 0, if (h) |x| x.cid else null);
        _ = try v.rely(name);
        return h;
    }

    fn putBlock(v: *View, cid: []const u8, bytes: []const u8) !void {
        const g = try v.held_blocks.getOrPut(v.a, cid);
        if (g.found_existing) return;
        g.key_ptr.* = try v.a.dupe(u8, cid);
        g.value_ptr.* = bytes;
        try v.blocks.append(v.a, .{ .cid = g.key_ptr.*, .bytes = bytes });
    }

    fn get(v: *View, cid: []const u8) !?[]const u8 {
        if (v.held_blocks.get(cid)) |b| return b;
        return v.r.get(v.a, cid);
    }

    /// A new version of the fact, unless its latest says the same: → whether written.
    fn emit(v: *View, name: []const u8, fields: []const Entry) !bool {
        const f = try v.state(name);
        const owned = try v.a.dupe(u8, name);
        const rec = try facts.record(v.a, owned, fields);
        if (f.latest) |l| if (facts.same(l.record, rec)) return false;
        const bytes = try cbor.encode(v.a, rec);
        const cid = try v.a.dupe(u8, &cbor.cidOf(bytes));
        const base = f.base + f.wrote;
        const was = if (f.wrote == 0) f.base_cid else f.latest.?.cid;
        try v.writes.append(v.a, .{ .name = owned, .base = base, .was = was, .cid = cid });
        try v.putBlock(cid, bytes);
        f.wrote += 1;
        f.pinned = true;
        f.latest = .{ .name = owned, .version = base + 1, .cid = cid, .record = rec };
        return true;
    }

    /// The part. A fact read and then written is conditioned by its write alone (its base version
    /// still holding what was read; its next version absent or this very record): the same part made
    /// twice from one snapshot — the same transaction from two instances — lands twice as one record.
    fn part(v: *View) !Part {
        var relied: std.ArrayList(Reliance) = .empty;
        for (v.relied.items) |r| if (v.states.get(r.name).?.wrote == 0) try relied.append(v.a, r);
        return .{ .writes = v.writes.items, .relied = relied.items, .blocks = v.blocks.items };
    }

    /// The view as a reader: the read rules (read.zig) over it, its own writes visible, a status fact
    /// read relied on when the method writes.
    fn reader(v: *View) Reader {
        return .{ .ptr = v, .vt = &vtable };
    }

    const vtable = Reader.VTable{
        .header = struct {
            fn f(ptr: *anyopaque, _: Allocator, height: u32) anyerror!?read.HeaderAt {
                const v: *View = @ptrCast(@alignCast(ptr));
                return v.header(height);
            }
        }.f,
        .tip = struct {
            fn f(ptr: *anyopaque, a: Allocator) anyerror!?read.Tip {
                const v: *View = @ptrCast(@alignCast(ptr));
                return v.r.tip(a);
            }
        }.f,
        .latest = struct {
            fn f(ptr: *anyopaque, _: Allocator, name: []const u8) anyerror!?read.Fact {
                const v: *View = @ptrCast(@alignCast(ptr));
                if (v.rely_tx and std.mem.startsWith(u8, name, facts.tx_prefix)) return v.rely(name);
                return v.latest(name);
            }
        }.f,
        .under = struct {
            fn f(ptr: *anyopaque, _: Allocator, prefix: []const u8) anyerror![]const read.Fact {
                const v: *View = @ptrCast(@alignCast(ptr));
                return v.under(prefix);
            }
        }.f,
        .get = struct {
            fn f(ptr: *anyopaque, _: Allocator, cid: []const u8) anyerror!?[]const u8 {
                const v: *View = @ptrCast(@alignCast(ptr));
                return v.get(cid);
            }
        }.f,
        .validated = struct {
            fn f(ptr: *anyopaque, txid: [32]u8) anyerror!bool {
                const v: *View = @ptrCast(@alignCast(ptr));
                return v.r.validated(txid);
            }
        }.f,
    };
};

// ---------------------------------------------------------------- the status rules

fn link(a: Allocator, txid: [32]u8) !Value {
    return facts.txLink(a, txid);
}

fn txOf(v: *View, txid: [32]u8) !bsvz.transaction.Transaction {
    const raw = (try v.get(&store.hashCid(.tx, txid))) orelse return error.NotHeld;
    return bsvz.transaction.Transaction.parse(v.a, raw);
}

fn held(v: *View, txid: [32]u8) !bool {
    return (try read.txFact(v.reader(), v.a, txid)) != null;
}

/// A status, when it changes. A change restates its inputs' output facts and is reexamined in its
/// held spenders (`settle`). A status fact saying pending is what asks for its broadcast: the
/// broadcaster reads it from the fact (plan-host-events.md section 9); the part lists no hand-off.
fn say(v: *View, txid: [32]u8, fields: []const Entry) !void {
    const name = try facts.txName(v.a, txid);
    if (!try v.emit(name, fields)) return;
    try v.changed.append(v.a, txid);
    try restateOutputs(v, txid);
}

/// Each output a held transaction spends, as it now stands: spent by its live spender (a proven one
/// first, else one not dead), else rolled back naming this one.
fn restateOutputs(v: *View, txid: [32]u8) !void {
    const rd = v.reader();
    const tx = try txOf(v, txid);
    for (tx.inputs) |in| {
        const src = in.previous_outpoint.txid.bytes;
        const vout = in.previous_outpoint.index;
        var live: ?[32]u8 = null;
        for (try read.spenders(rd, v.a, src, vout)) |o| {
            switch (try read.status(rd, v.a, o)) {
                .proven => {
                    live = o;
                    break;
                },
                .unproven => if (live == null) {
                    live = o;
                },
                else => {},
            }
        }
        const fields: []const Entry = if (live) |l|
            &.{ .{ .key = "state", .value = .{ .text = "spent" } }, .{ .key = "spentBy", .value = try link(v.a, l) } }
        else
            &.{ .{ .key = "state", .value = .{ .text = "rolledBack" } }, .{ .key = "spentBy", .value = try link(v.a, txid) } };
        _ = try v.emit(try facts.outputName(v.a, src, vout), try v.a.dupe(Entry, fields));
    }
}

/// The record CID of a proven transaction's proof fact on our best chain.
fn proofRecord(v: *View, txid: [32]u8, p: read.Proven) ![]const u8 {
    const f = (try v.latest(try facts.proofName(v.a, p.root, txid))) orelse return error.BadRecord;
    return f.cid;
}

/// A held transaction proven on our best chain at `p`: mined, and every other held spender of one of
/// its outputs' sources is lost to it.
fn mine(v: *View, txid: [32]u8, p: read.Proven) !void {
    const h = (try v.header(p.height)) orelse return error.BadRecord;
    const proof_cid = try proofRecord(v, txid, p);
    try say(v, txid, try v.a.dupe(Entry, &.{
        .{ .key = "status", .value = .{ .text = "mined" } },
        .{ .key = "height", .value = .{ .uint = p.height } },
        .{ .key = "header", .value = .{ .cid = h.cid } },
        .{ .key = "proof", .value = .{ .cid = proof_cid } },
    }));
    const tx = try txOf(v, txid);
    for (tx.inputs) |in| {
        for (try read.spenders(v.reader(), v.a, in.previous_outpoint.txid.bytes, in.previous_outpoint.index)) |o| {
            if (std.mem.eql(u8, &o, &txid)) continue;
            _ = try rejectBy(v, o, .{ .lost = .{ .by = txid, .proof = proof_cid } });
        }
    }
}

/// A dead word: lost to a proven spend, rejected by a signed statement, or the cascade of a dead input.
const Word = union(enum) {
    lost: struct { by: [32]u8, proof: []const u8 },
    rejected: struct { reason: []const u8, statement: []const u8 },
    cascade: Cascade,
};

const Cascade = struct { word: []const u8, root: [32]u8, cause: []const u8 };

fn fieldsOf(a: Allocator, w: Word) ![]const Entry {
    return switch (w) {
        .lost => |l| try a.dupe(Entry, &.{
            .{ .key = "status", .value = .{ .text = "lost" } },
            .{ .key = "by", .value = try link(a, l.by) },
            .{ .key = "proof", .value = .{ .cid = l.proof } },
        }),
        .rejected => |r| try a.dupe(Entry, &.{
            .{ .key = "status", .value = .{ .text = "rejected" } },
            .{ .key = "reason", .value = .{ .text = r.reason } },
            .{ .key = "statement", .value = .{ .cid = r.statement } },
        }),
        .cascade => |c| try a.dupe(Entry, &.{
            .{ .key = "status", .value = .{ .text = c.word } },
            .{ .key = "reason", .value = .{ .text = "input" } },
            .{ .key = "root", .value = try link(a, c.root) },
            .{ .key = "cause", .value = .{ .cid = c.cause } },
        }),
    };
}

/// A held unproven transaction made dead (only it: its spenders follow in `settle`), unless one of its
/// descendants is proven. → whether it was.
fn rejectBy(v: *View, txid: [32]u8, w: Word) !bool {
    if ((try read.status(v.reader(), v.a, txid)) != .unproven) return false;
    if (try hasProvenDescendant(v, txid)) return false;
    try say(v, txid, try fieldsOf(v.a, w));
    return true;
}

/// The held transactions spending any output of `txid`.
fn heldSpendersOfTx(v: *View, txid: [32]u8) ![][32]u8 {
    var out: std.ArrayList([32]u8) = .empty;
    for (try read.spendersOfTx(v.reader(), v.a, txid)) |o| if (try held(v, o)) try out.append(v.a, o);
    return out.items;
}

fn hasProvenDescendant(v: *View, txid: [32]u8) !bool {
    var seen: std.AutoHashMapUnmanaged([32]u8, void) = .empty;
    try seen.put(v.a, txid, {});
    var q: std.ArrayList([32]u8) = .empty;
    try q.append(v.a, txid);
    var i: usize = 0;
    while (i < q.items.len) : (i += 1) {
        for (try heldSpendersOfTx(v, q.items[i])) |o| {
            if ((try seen.getOrPut(v.a, o)).found_existing) continue;
            if ((try read.provenAt(v.reader(), v.a, o)) != null) return true;
            try q.append(v.a, o);
        }
    }
    return false;
}

/// The cascade a dead parent gives `txid`: the parent's word, the root (a cascading parent's own root),
/// the parent's status record; null when no held parent is dead.
fn deadParent(v: *View, txid: [32]u8) !?Cascade {
    const rd = v.reader();
    const tx = try txOf(v, txid);
    for (tx.inputs) |in| {
        const p = in.previous_outpoint.txid.bytes;
        if ((try read.status(rd, v.a, p)) != .dead) continue;
        const last = (try read.txFact(rd, v.a, p)).?;
        const word = last.record.getText("status").?;
        const root = if (std.mem.eql(u8, last.record.getText("reason") orelse "", "input"))
            facts.txOfLink(last.record.get("root")) orelse return error.BadRecord
        else
            p;
        return .{ .word = word, .root = root, .cause = last.cid };
    }
    return null;
}

/// The proven held transaction that spends an output `txid` spends, or null.
fn conflictOf(v: *View, txid: [32]u8) !?[32]u8 {
    const rd = v.reader();
    const tx = try txOf(v, txid);
    for (tx.inputs) |in| {
        for (try read.spenders(rd, v.a, in.previous_outpoint.txid.bytes, in.previous_outpoint.index)) |o| {
            if (std.mem.eql(u8, &o, &txid)) continue;
            if ((try read.status(rd, v.a, o)) == .proven) return o;
        }
    }
    return null;
}

/// A held transaction re-derived from its parents' facts: a parent dead → the cascade (unless a
/// descendant is proven); no parent dead and its death was a cascade, or a descendant is proven →
/// looked at again (`revive`).
fn reexamine(v: *View, txid: [32]u8) !void {
    if (!try held(v, txid)) return;
    const st = try read.status(v.reader(), v.a, txid);
    if (st == .proven) return;
    const dead = st == .dead;
    if (dead and try hasProvenDescendant(v, txid)) return revive(v, txid);
    if (try deadParent(v, txid)) |c| {
        if (dead) return;
        _ = try rejectBy(v, txid, .{ .cascade = c });
        return;
    }
    if (!dead) return;
    const last = (try read.txFact(v.reader(), v.a, txid)).?;
    if (!std.mem.eql(u8, last.record.getText("reason") orelse "", "input")) return;
    return revive(v, txid);
}

/// A death that no longer holds lifted: a proven spend of the same output makes it lost (unless a
/// descendant is proven), else pending (its broadcast asked for again by the status fact).
fn revive(v: *View, txid: [32]u8) !void {
    if (try conflictOf(v, txid)) |w| {
        if (!try hasProvenDescendant(v, txid)) {
            const p = (try read.provenAt(v.reader(), v.a, w)).?;
            return say(v, txid, try fieldsOf(v.a, .{ .lost = .{ .by = w, .proof = try proofRecord(v, w, p) } }));
        }
    }
    try say(v, txid, try v.a.dupe(Entry, &.{.{ .key = "status", .value = .{ .text = "pending" } }}));
}

/// Every held spender of a transaction whose status changed, reexamined, until nothing more changes.
fn settle(v: *View) !void {
    var i: usize = 0;
    while (i < v.changed.items.len) : (i += 1) {
        if (i > 1 << 20) return error.NoSettle;
        for (try heldSpendersOfTx(v, v.changed.items[i])) |o| try reexamine(v, o);
    }
}

/// A merkle path proving `txid`: its nodes; every transaction it covers (held or not) recorded under
/// its root — `proof/<root>/<leaf>` {offset, depth, root} and `proven/<leaf>/<root>` {height}; when our
/// best chain's header at the path's height has that root, every held leaf mined.
fn putProof(v: *View, txid: [32]u8, mp: MerklePath) !void {
    const rev = merkle.reveal(v.a, mp) catch |e| return if (e == error.OutOfMemory) e else error.BadProof;
    const cov = try merkle.covered(v.a, rev, mp.path.len);
    var has = false;
    for (cov) |c| has = has or std.mem.eql(u8, &c.txid, &txid);
    if (!has) return error.BadProof;
    for (rev.nodes) |n| try v.putBlock(try v.a.dupe(u8, &merkle.nodeCid(n.hash)), try v.a.dupe(u8, &n.bytes));
    const root_link: Value = .{ .cid = try v.a.dupe(u8, &merkle.nodeCid(rev.root)) };
    for (cov) |c| {
        _ = try v.emit(try facts.proofName(v.a, rev.root, c.txid), try v.a.dupe(Entry, &.{
            .{ .key = "offset", .value = .{ .uint = c.offset } },
            .{ .key = "depth", .value = .{ .uint = mp.path.len } },
            .{ .key = "root", .value = root_link },
        }));
        _ = try v.emit(try facts.provenName(v.a, c.txid, rev.root), try v.a.dupe(Entry, &.{
            .{ .key = "height", .value = .{ .uint = mp.block_height } },
        }));
    }
    const ours = (try v.header(mp.block_height)) orelse return;
    const x = ours.header orelse return;
    if (!std.mem.eql(u8, &x.root, &rev.root)) return;
    for (cov) |c| if (try held(v, c.txid)) try mine(v, c.txid, .{ .height = mp.block_height, .root = rev.root });
}

// ---------------------------------------------------------------- headers

pub const HeadersArgs = struct {
    /// The height of the run's first header; 0: following our tip (or block 0 itself).
    from: u32 = 0,
    raws: []const []const u8,
    /// An empty chain's network (its block 0); else, when given, it must be the chain's.
    network: ?chain.Network = null,
};

pub const HeadersResult = struct { added: u32 = 0, replaced: u32 = 0, known: u32 = 0, ignored: u32 = 0, tip: u32 = 0 };

/// A root at a height (what the follow-on owes).
pub const RootAt = struct { height: u32, root: [32]u8 };

/// The follow-on a header write owes: the roots of the headers our best chain no longer has, and of
/// the headers it took.
pub const Owed = struct { replaced: []const RootAt = &.{}, taken: []const RootAt = &.{} };

/// A header taken, as memory holds it.
pub const Taken = struct { height: u32, hash: [32]u8, root: [32]u8, time: u32, bits: u32 };

pub const Failure = struct { code: []const u8, reason: []const u8 };

pub const HeadersOut = union(enum) {
    ok: struct { result: HeadersResult, part: Part, owed: Owed, headers: []const Taken },
    err: Failure,
};

fn headerFields(a: Allocator, height: u32, hash: [32]u8, root: [32]u8) ![]const Entry {
    return a.dupe(Entry, &.{
        .{ .key = "height", .value = .{ .uint = height } },
        .{ .key = "hash", .value = .{ .text = try a.dupe(u8, &hdr.toHex(hash)) } },
        .{ .key = "header", .value = .{ .cid = try a.dupe(u8, &store.hashCid(.block, hash)) } },
        .{ .key = "root", .value = .{ .cid = try a.dupe(u8, &merkle.nodeCid(root)) } },
    });
}

fn tipFields(a: Allocator, height: u32, hash: [32]u8) ![]const Entry {
    return a.dupe(Entry, &.{
        .{ .key = "height", .value = .{ .uint = height } },
        .{ .key = "hash", .value = .{ .text = try a.dupe(u8, &hdr.toHex(hash)) } },
    });
}

/// A run of raw headers, parents first, stated as facts: each header taken, "no header" above a
/// shorter branch's tip, then the tip. Decided from memory alone (`header(h)`, `tip()`); only header
/// facts and the tip are written. An empty chain takes block 0 first (`network` names it).
pub fn headers(a: Allocator, r: Reader, args: HeadersArgs) !HeadersOut {
    const tip0 = try r.tip(a);
    const net = if (tip0 == null)
        args.network orelse return .{ .err = .{ .code = "ERR_NO_CHAIN", .reason = "an empty chain takes block 0 first: name its network" } }
    else blk: {
        const n = try read.network(r, a) orelse return error.NoBlockZero;
        if (args.network) |given| if (given != n)
            return .{ .err = .{ .code = "ERR_NETWORK", .reason = try std.fmt.allocPrint(a, "the chain is {s} (its block 0); {s} was named", .{ @tagName(n), @tagName(given) }) } };
        break :blk n;
    };
    return headersRule(a, r, args, net, net.rule());
}

/// `headers` under a given header rule (the network's; a test's own DAA height).
pub fn headersRule(a: Allocator, r: Reader, args: HeadersArgs, net: chain.Network, rule: chain.Rule) !HeadersOut {
    var v = View.init(a, r, false);
    var res = HeadersResult{};
    var taken_out: std.ArrayList(Taken) = .empty;
    var mem = Memory{ .a = a, .r = r };
    if (try r.tip(a)) |t| {
        mem.tip = t;
    } else {
        // Block 0, stated as every header is, and the tip at it.
        const g = net.genesis();
        const gh = try hdr.Header.parse(&g);
        const hash = hdr.hash(&g);
        try v.seed(try facts.headerName(a, 0), 0, null);
        try v.seed(facts.tip_name, 0, null);
        try v.putBlock(try a.dupe(u8, &store.hashCid(.block, hash)), try a.dupe(u8, &g));
        _ = try v.emit(try facts.headerName(a, 0), try headerFields(a, 0, hash, gh.merkle_root));
        _ = try v.emit(facts.tip_name, try tipFields(a, 0, hash));
        mem.block0 = .{ .hash = hash, .root = gh.merkle_root, .time = gh.time, .bits = gh.bits };
        try taken_out.append(a, .{ .height = 0, .hash = hash, .root = gh.merkle_root, .time = gh.time, .bits = gh.bits });
        res.added = 1;
    }
    const old_tip: u32 = mem.tipHeight();
    res.tip = old_tip;
    const ok = struct {
        fn f(rs: HeadersResult, vw: *View, tk: []const Taken, ow: Owed) !HeadersOut {
            return .{ .ok = .{ .result = rs, .part = try vw.part(), .owed = ow, .headers = tk } };
        }
    }.f;
    if (args.raws.len == 0) return try ok(res, &v, taken_out.items, .{});
    const hs = try a.alloc(hdr.Header, args.raws.len);
    const raws = try a.alloc([hdr.size]u8, args.raws.len);
    for (args.raws, hs, raws, 0..) |raw, *h, *rw, i| {
        if (raw.len != hdr.size) return .{ .err = .{ .code = "ERR_HEADER", .reason = try std.fmt.allocPrint(a, "header {d}: malformed (not 80 bytes)", .{i}) } };
        rw.* = raw[0..hdr.size].*;
        chain.checkHeaderWith(rule.pow_limit, rw) catch |e|
            return .{ .err = .{ .code = "ERR_HEADER", .reason = try std.fmt.allocPrint(a, "header {d}: {s}: its target (within the pow limit) or proof of work", .{ i, @errorName(e) }) } };
        h.* = try hdr.Header.parse(rw);
        if (i > 0 and !std.mem.eql(u8, &h.prev_hash, &hdr.hash(&raws[i - 1])))
            return .{ .err = .{ .code = "ERR_HEADER", .reason = try std.fmt.allocPrint(a, "header {d} does not link to the one before", .{i}) } };
    }
    const unconnected: HeadersOut = .{ .err = .{ .code = "ERR_UNCONNECTED", .reason = "the run does not connect to our best chain" } };
    var first: usize = 0;
    var at0: u32 = args.from;
    if ((try mem.hashAt(0))) |g| if (std.mem.eql(u8, &hdr.hash(&raws[0]), &g)) {
        if (args.from != 0) return unconnected;
        res.known += 1;
        first = 1;
        at0 = 1;
        if (raws.len == 1) return try ok(res, &v, taken_out.items, .{});
    };
    if (first == 0 and args.from == 0) at0 = old_tip + 1;
    if (at0 == 0 or at0 > old_tip + 1) return unconnected;
    const parent = (try mem.hashAt(at0 - 1)) orelse return unconnected;
    if (!std.mem.eql(u8, &hs[first].prev_hash, &parent)) return unconnected;
    var i: usize = first;
    while (i < raws.len) : (i += 1) {
        const have = (try mem.hashAt(at0 + @as(u32, @intCast(i - first)))) orelse break;
        if (!std.mem.eql(u8, &have, &hdr.hash(&raws[i]))) break;
        res.known += 1;
    }
    if (i == raws.len) return try ok(res, &v, taken_out.items, .{});
    const start = at0 + @as(u32, @intCast(i - first));
    const run_h = hs[i..];
    const run_r = raws[i..];
    const rh = try a.alloc(daa.RunHeader, run_h.len);
    for (run_h, rh) |h, *x| x.* = .{ .time = h.time, .bits = h.bits };
    if (try daa.checkTargets(a, rule, mem.below(), start, rh)) |bad| {
        const k = i + bad.index;
        return .{ .err = .{ .code = "ERR_HEADER", .reason = try std.fmt.allocPrint(a, "header {d}: its target {x:0>8} is not the one the chain requires at height {d} ({x:0>8})", .{ k, hs[k].bits, start + @as(u32, @intCast(bad.index)), bad.want }) } };
    }
    var new_work: u256 = 0;
    for (run_h) |h| new_work += hdr.work(hdr.target(h.bits).?);
    var old_work: u256 = 0;
    var replaced: std.ArrayList(RootAt) = .empty;
    var h: u32 = start;
    while (h <= old_tip) : (h += 1) {
        const e = (try mem.at(h)) orelse return error.MemoryGap;
        old_work += hdr.work(hdr.target(e.bits) orelse 0);
        try replaced.append(a, .{ .height = h, .root = e.root });
    }
    if (new_work <= old_work) {
        res.ignored = @intCast(run_h.len);
        return try ok(res, &v, taken_out.items, .{});
    }
    res.replaced = @intCast(replaced.items.len);
    var taken: std.ArrayList(RootAt) = .empty;
    for (run_h, run_r, 0..) |x, *raw, j| {
        const height = start + @as(u32, @intCast(j));
        const hash = hdr.hash(raw);
        const name = try facts.headerName(a, height);
        if (try mem.fact(height)) |f| try v.seed(name, f.version, f.cid) else try v.seed(name, 0, null);
        try v.putBlock(try a.dupe(u8, &store.hashCid(.block, hash)), try a.dupe(u8, raw));
        _ = try v.emit(name, try headerFields(a, height, hash, x.merkle_root));
        try taken.append(a, .{ .height = height, .root = x.merkle_root });
        try taken_out.append(a, .{ .height = height, .hash = hash, .root = x.merkle_root, .time = x.time, .bits = x.bits });
    }
    res.added += @intCast(run_h.len);
    res.tip = start + @as(u32, @intCast(run_h.len)) - 1;
    h = res.tip + 1;
    while (h <= old_tip) : (h += 1) { // a shorter branch: our chain has no header there now
        const name = try facts.headerName(a, h);
        if (try mem.fact(h)) |f| try v.seed(name, f.version, f.cid) else try v.seed(name, 0, null);
        _ = try v.emit(name, try a.dupe(Entry, &.{.{ .key = "height", .value = .{ .uint = h } }}));
    }
    if (mem.tip) |t| try v.seed(facts.tip_name, t.version, t.cid);
    _ = try v.emit(facts.tip_name, try tipFields(a, res.tip, hdr.hash(&run_r[run_r.len - 1])));
    return try ok(res, &v, taken_out.items, .{ .replaced = replaced.items, .taken = taken.items });
}

/// Memory as the header method reads it: `header(h)` and `tip()`, plus block 0 when this call takes it.
const Memory = struct {
    a: Allocator,
    r: Reader,
    tip: ?read.Tip = null,
    block0: ?read.Header = null,

    fn tipHeight(m: *const Memory) u32 {
        return if (m.tip) |t| t.height else 0;
    }
    fn fact(m: *Memory, height: u32) !?read.HeaderAt {
        if (m.block0 != null) return null;
        return m.r.header(m.a, height);
    }
    fn at(m: *Memory, height: u32) !?read.Header {
        if (m.block0) |b| return if (height == 0) b else null;
        if (height > m.tipHeight()) return null;
        const f = (try m.r.header(m.a, height)) orelse return null;
        return f.header;
    }
    fn hashAt(m: *Memory, height: u32) !?[32]u8 {
        return if (try m.at(height)) |x| x.hash else null;
    }
    fn below(m: *Memory) daa.Below {
        return .{ .ptr = m, .atFn = struct {
            fn f(ptr: *anyopaque, height: u32) anyerror!?daa.At {
                const mm: *Memory = @ptrCast(@alignCast(ptr));
                const x = (try mm.at(height)) orelse return null;
                return .{ .time = x.time, .bits = x.bits };
            }
        }.f };
    }
};

// ---------------------------------------------------------------- the follow-on

/// What header writes that have landed mean for the transactions: each transaction proven under a
/// replaced header's root goes back when our chain no longer proves it where it was mined; then each
/// held transaction proven under a taken header's root is mined. Its prefix reads are not conditions:
/// every write that marks a transaction mined relies on its header's fact.
pub fn follow(a: Allocator, r: Reader, owed: Owed) !Part {
    var v = View.init(a, r, true);
    for (owed.replaced) |x| for (try v.under(try facts.proofPrefix(a, x.root))) |p| try back(&v, facts.tailHash(p.name) orelse return error.BadRecord);
    for (owed.taken) |x| for (try v.under(try facts.proofPrefix(a, x.root))) |p| try forward(&v, facts.tailHash(p.name) orelse return error.BadRecord);
    try settle(&v);
    return try v.part();
}

/// A held transaction mined at a height where our best chain no longer proves it: pending, reorged,
/// linking the header fact now at that height (its broadcast asked for again by the status fact).
fn back(v: *View, txid: [32]u8) !void {
    const last = (try read.txFact(v.reader(), v.a, txid)) orelse return;
    if (!std.mem.eql(u8, last.record.getText("status") orelse "", "mined")) return;
    const h = std.math.cast(u32, last.record.getUint("height") orelse return error.BadRecord) orelse return error.BadRecord;
    if (try read.provenAt(v.reader(), v.a, txid)) |p| if (p.height == h) return;
    var fields: std.ArrayList(Entry) = .empty;
    try fields.appendSlice(v.a, &.{ .{ .key = "status", .value = .{ .text = "pending" } }, .{ .key = "reason", .value = .{ .text = "reorged" } } });
    if (try v.header(h)) |now| try fields.append(v.a, .{ .key = "header", .value = .{ .cid = now.cid } });
    try say(v, txid, fields.items);
}

/// A held transaction our best chain proves, not yet mined where it proves it: mined there.
fn forward(v: *View, txid: [32]u8) !void {
    const last = (try read.txFact(v.reader(), v.a, txid)) orelse return;
    const p = (try read.provenAt(v.reader(), v.a, txid)) orelse return;
    if (std.mem.eql(u8, last.record.getText("status") orelse "", "mined") and last.record.getUint("height") == p.height) return;
    try mine(v, txid, p);
}

// ---------------------------------------------------------------- a proof

pub const PartOut = union(enum) { ok: Part, refused: Refusal };

/// A merkle path (BRC-74 bytes) for a held transaction, recorded under its own root (whatever our
/// headers say: a path is true under its own root); mined, with the cascade, when that root is our
/// header's at its height.
pub fn proof(a: Allocator, r: Reader, txid: [32]u8, path: []const u8) !PartOut {
    var v = View.init(a, r, true);
    if (!try held(&v, txid)) return .{ .refused = .{ .status = 404, .code = "ERR_PROOF", .reason = try std.fmt.allocPrint(a, "UnknownTransaction: {s} is not held here", .{&hdr.toHex(txid)}) } };
    const bad: PartOut = .{ .refused = .{ .status = 422, .code = "ERR_PROOF", .reason = "BadProof: the path is malformed, conflicting, or does not cover the transaction" } };
    var cur: usize = 0;
    const mp = MerklePath.parseFromCursor(a, path, &cur) catch |e| return if (e == error.OutOfMemory) e else bad;
    if (cur != path.len) return bad;
    putProof(&v, txid, mp) catch |e| return if (e == error.BadProof) bad else e;
    try settle(&v);
    return .{ .ok = try v.part() };
}

// ---------------------------------------------------------------- the transaction check (chain.beef)

/// The check's refusal of a package whose body is not a BEEF.
pub const NOT_A_BEEF_BODY = "the body is not a BEEF (chain.beef takes a request whose whole body is a BEEF)";
/// The check's refusal of an event record (or any package that is not a request).
pub const NOT_A_REQUEST = "not a request: chain.beef takes a request whose whole body is a BEEF";
/// `pointerOf`'s refusal of bytes that start with no BEEF pattern.
pub const NOT_A_BEEF = "not a BEEF: the bytes start with no BEEF pattern";

/// What the check came to for one BEEF: the envelope for where the bytes were, the blocks to store
/// (each transaction it carries, the nodes its BUMPs reveal, the pointer record), the pointer record's
/// CID, the subject, and the transactions whose scripts were run here and passed.
pub const Pass = struct { envelope: Value, blocks: []const Block, pointer: []const u8, txid: [32]u8, verified: []const [32]u8 };

pub const Pointed = union(enum) { pass: Pass, refused: Refusal };

fn refuse(a: Allocator, status: u16, code: []const u8, comptime f: []const u8, args: anytype) !Pointed {
    return .{ .refused = .{ .status = status, .code = code, .reason = try std.fmt.allocPrint(a, f, args) } };
}

/// One BEEF's bytes proven against the chain (no chain yet, refused): its envelope, the blocks and its
/// pointer record. Nothing is written. The check: it parses (one parser, beef.zig) and comes back to
/// the same bytes from its record (lossless); every BUMP's root our header's at its height; every
/// transaction no BUMP proves spends only transactions before it in the BEEF or held here and not
/// dead, its scripts verified under the node's word for each input; a txid-only entry only for a
/// transaction held and not dead (spv.zig); no carried transaction relies on a dead held one; no
/// output a new unproven transaction spends is spent by another live transaction (ERR_SPENT), nor by
/// another of this BEEF (ERR_CONFLICT).
pub fn pointerOf(a: Allocator, r: Reader, bytes: []const u8) !Pointed {
    if (beef.recognize(bytes) == null) return .{ .refused = .{ .status = 400, .code = "ERR_BEEF", .reason = NOT_A_BEEF } };
    const b = beef.parse(a, bytes) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuse(a, 400, "ERR_BEEF", "InvalidBeef: a BEEF that does not decode (it starts with a BEEF pattern)", .{}),
    };
    const subject = b.subject() orelse return refuse(a, 400, "ERR_BEEF", "the BEEF carries no transaction", .{});
    if ((b.find(subject) orelse return refuse(a, 400, "ERR_BEEF", "the BEEF carries no transaction", .{})).raw == null)
        return refuse(a, 400, "ERR_BEEF", "the BEEF's subject is named by txid alone", .{});
    const tip = (try r.tip(a)) orelse return refuse(a, 409, "ERR_HELD", "no chain state (the chain has taken no header)", .{});
    const net = (try read.network(r, a)) orelse return error.NoBlockZero;
    var v = View.init(a, r, false);
    const rd = v.reader();

    // SPV (spv.zig) against our chain, scripts under the node's word for each input.
    const Ctx = struct {
        v: *View,
        fn rootAt(ptr: *anyopaque, height: u32) anyerror!?[32]u8 {
            const c: *@This() = @ptrCast(@alignCast(ptr));
            return read.rootAt(c.v.reader(), c.v.a, height);
        }
        fn knownRaw(ptr: *anyopaque, al: Allocator, txid: [32]u8) anyerror!?[]const u8 {
            const c: *@This() = @ptrCast(@alignCast(ptr));
            if (!try read.heldLive(c.v.reader(), al, txid)) return null;
            return c.v.get(&store.hashCid(.tx, txid));
        }
        fn coinHeight(ptr: *anyopaque, txid: [32]u8) anyerror!?u32 {
            const c: *@This() = @ptrCast(@alignCast(ptr));
            return if (try read.provenAt(c.v.reader(), c.v.a, txid)) |p| p.height else null;
        }
        fn validated(ptr: *anyopaque, txid: [32]u8) anyerror!bool {
            const c: *@This() = @ptrCast(@alignCast(ptr));
            return c.v.r.validated(txid);
        }
    };
    var ctx = Ctx{ .v = &v };
    const got = spv.verify(a, b, .{
        .ptr = &ctx,
        .rootAtFn = Ctx.rootAt,
        .knownRawFn = Ctx.knownRaw,
        .coinHeightFn = Ctx.coinHeight,
        .validatedFn = Ctx.validated,
        .heights = net.heights(),
        .spend_height = tip.height + 1,
        .median_time_past = try medianTimePast(r, a, tip.height),
    }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.MissingInput, error.UnknownTxidOnly => return refuse(a, 409, "ERR_HELD", "{s}: {s}", .{ @errorName(e), spvWhy(e) }),
        else => return refuse(a, 400, "ERR_BEEF", "{s}: {s}", .{ @errorName(e), spvWhy(e) }),
    };

    // The carried transactions, which are new here (not held), and what a new unproven one relies on:
    // a source the BEEF proves, or brings in new, or one held here and not dead.
    const fresh = try a.alloc(bool, b.entries.len);
    for (b.entries, fresh) |e, *f| f.* = e.raw != null and !try held(&v, e.txid);
    for (b.entries, fresh, got.proven) |e, f, p| {
        if (!f or p) continue;
        for (e.tx.?.inputs) |in| {
            const src = in.previous_outpoint.txid.bytes;
            if (b.indexOf(src)) |j| if (got.proven[j] or fresh[j]) continue;
            if (!try read.heldLive(rd, a, src))
                return refuse(a, 409, "ERR_HELD", "NotHeld: {s}, the source of an input of {s}, is not held here or is dead", .{ &hdr.toHex(src), &hdr.toHex(e.txid) });
        }
    }
    // Spends: no output a new unproven transaction spends is spent by another live transaction, nor
    // by another new unproven one of this BEEF.
    var claimed: std.AutoHashMapUnmanaged([36]u8, [32]u8) = .empty;
    for (b.entries, fresh, got.proven) |e, f, p| {
        if (!f or p) continue;
        for (e.tx.?.inputs) |in| {
            const src = in.previous_outpoint.txid.bytes;
            const vout = in.previous_outpoint.index;
            const g = try claimed.getOrPut(a, store.outpointKey(src, vout));
            if (g.found_existing) return refuse(a, 409, "ERR_CONFLICT", "Conflict: {s} and {s} both spend {s}.{d}", .{ &hdr.toHex(g.value_ptr.*), &hdr.toHex(e.txid), &hdr.toHex(src), vout });
            g.value_ptr.* = e.txid;
            if (try read.liveSpender(rd, a, src, vout)) |by| if (!std.mem.eql(u8, &by, &e.txid))
                return refuse(a, 409, "ERR_SPENT", "InputSpent: input {s}.{d} is already spent by {s}", .{ &hdr.toHex(src), vout, &hdr.toHex(by) });
        }
    }

    // The blocks: each transaction carried, each BUMP's nodes when its root is our header's, the
    // pointer record (each BUMP inline: no raw block).
    var out = View.init(a, r, false);
    for (b.entries) |e| if (e.raw) |raw| try out.putBlock(try a.dupe(u8, &store.hashCid(.tx, e.txid)), raw);
    const checked = try a.alloc(record.Checked, b.bumps.len);
    for (b.bumps, checked, 0..) |p, *c, i| {
        const rev = merkle.reveal(a, p) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return refuse(a, 400, "ERR_BEEF", "BUMP {d} (height {d}): malformed, or its nodes conflict", .{ i, p.block_height }),
        };
        var ps: std.ArrayList(usize) = .empty;
        for (b.entries, got.proven, 0..) |e, ok, k| if (ok) switch (e.format) {
            .raw_with_bump => if (e.bump.? == i) try ps.append(a, k),
            .raw => if (beef.bumpHas(p, e.txid) and flagged(p, e.txid)) try ps.append(a, k),
            .txid_only => {},
        };
        c.* = .{ .block = null, .proves = ps.items, .root = rev.root };
        const ours = (try read.rootAt(rd, a, p.block_height)) orelse continue;
        if (!std.mem.eql(u8, &ours, &rev.root)) continue; // a BUMP proving nothing here (spv's "harmless")
        const hh = (try r.header(a, p.block_height)).?.header.?;
        c.block = try a.dupe(u8, &store.hashCid(.block, hh.hash));
        for (rev.nodes) |n| try out.putBlock(try a.dupe(u8, &merkle.nodeCid(n.hash)), try a.dupe(u8, &n.bytes));
    }
    const rec_bytes = try cbor.encode(a, try record.pointerRecord(a, b, checked));
    const pointer = try a.dupe(u8, &cbor.cidOf(rec_bytes));
    try out.putBlock(pointer, rec_bytes);
    const env = try record.envelope(a, b, pointer);
    // Lossless: the record and the blocks give the bytes back exactly, else refused.
    var bb = BlockList{ .blocks = out.blocks.items };
    const back_bytes = record.wireOf(a, bb.getter(), env) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuse(a, 400, "ERR_BEEF", "NotCanonical: the BEEF does not come back from its record ({s})", .{@errorName(e)}),
    };
    if (!std.mem.eql(u8, back_bytes, bytes))
        return refuse(a, 400, "ERR_BEEF", "NotCanonical: the BEEF is not in its canonical encoding (a varint not minimal, or BUMP flags beyond BRC-74's two bits): the sender re-encodes it", .{});
    return .{ .pass = .{ .envelope = env, .blocks = out.blocks.items, .pointer = pointer, .txid = subject, .verified = got.verified } };
}

/// The median time past at `tip` (Q-L; bitcoin-sv block_index.h:720-733): the median of the times of
/// the 11 headers of our best chain ending at it (fewer near block 0), from memory.
fn medianTimePast(r: Reader, a: Allocator, tip: u32) !u32 {
    var times: [11]u32 = undefined;
    var n: usize = 0;
    var h: u32 = tip;
    while (n < 11) : (n += 1) {
        const at = (try r.header(a, h)) orelse return error.MemoryGap;
        times[n] = (at.header orelse return error.MemoryGap).time;
        if (h == 0) {
            n += 1;
            break;
        }
        h -= 1;
    }
    std.mem.sort(u32, times[0..n], {}, std.sort.asc(u32));
    return times[n / 2];
}

/// Blocks as a getter.
const BlockList = struct {
    blocks: []const Block,
    fn get(ptr: *anyopaque, _: Allocator, cid: []const u8) anyerror!?[]const u8 {
        const s: *BlockList = @ptrCast(@alignCast(ptr));
        for (s.blocks) |x| if (std.mem.eql(u8, x.cid, cid)) return x.bytes;
        return null;
    }
    fn getter(s: *BlockList) read.Blocks {
        return .{ .ptr = s, .getFn = get };
    }
};

fn flagged(p: MerklePath, txid: [32]u8) bool {
    for (p.path[0]) |leaf| if (leaf.hash) |h| if (std.mem.eql(u8, &h.bytes, &txid)) return leaf.txid orelse false;
    return false;
}

/// What each of the verifier's errors means, for the refusal's reason (its name first).
fn spvWhy(e: anyerror) []const u8 {
    return switch (e) {
        error.UnknownHeader => "a BUMP's height has no header on our chain",
        error.RootMismatch => "a BUMP's merkle root is not our header's at its height",
        error.NotInBump => "a transaction marked with a BUMP is not in it",
        error.MissingInput => "a transaction no BUMP proves spends an output of a transaction neither before it in the BEEF nor held here (and not dead)",
        error.UnknownTxidOnly => "a txid-only entry for a transaction not held here (or dead): only a held one may be named by txid alone",
        error.ScriptFailed => "an unlocking script of a transaction no BUMP proves does not verify",
        error.NotParentsFirst => "its transactions spend in a cycle: no order puts parents first",
        error.SpendHeightOutOfRange, error.SpendBeforeGenesis => "the chain's next block is outside the eras the transaction rules cover",
        error.Coinbase => "a coinbase transaction is valid only as a block's first",
        error.NoInputs => "a transaction with no inputs",
        error.NoOutputs => "a transaction with no outputs",
        error.Oversize => "a transaction above the size limit",
        error.NegativeOutput => "an output with a negative amount",
        error.OutputTooLarge => "an output above MAX_MONEY",
        error.OutputTotalTooLarge => "outputs totalling above MAX_MONEY",
        error.P2SHOutput => "a P2SH output, not allowed after Genesis",
        error.NullPrevout => "an input spending the null outpoint",
        error.DuplicateInput => "an outpoint spent twice by one transaction",
        error.NonFinal => "a transaction not final in the next block (its lock time, by height or by the median time past)",
        error.InputsUnavailable => "an input whose coin is unavailable",
        error.ConfiscationTransaction => "a confiscation transaction (the whitelist is not seen here)",
        error.PrematureCoinbaseSpend => "a spend of a coinbase output before 100 confirmations",
        error.PrematureConfiscationSpend => "a spend of a confiscation output before 1000 confirmations",
        error.InputValueOutOfRange => "an input amount, or the input total, outside MAX_MONEY",
        error.InputsBelowOutputs => "inputs below outputs",
        else => "the BEEF's check failed",
    };
}

/// What the check came to for a package: the package to hand on (the body replaced by the envelope,
/// or as received when refused) and the pass or the refusal.
pub const CheckOut = struct { package: Value, pass: ?Pass = null, refused: ?Refusal = null };

/// The built-in check `chain.beef`: a request record `{kind: "request", payload: {…, body}, …}` whose
/// WHOLE body is a BEEF (no field of a body is looked into; an event record is refused), proven
/// (`pointerOf`); passed, the body is replaced by the envelope.
pub fn check(a: Allocator, r: Reader, package: Value) !CheckOut {
    const no = struct {
        fn f(p: Value, why: []const u8) CheckOut {
            return .{ .package = p, .refused = .{ .status = 400, .code = "ERR_BEEF", .reason = why } };
        }
    }.f;
    if (package != .map) return no(package, "the package is not a map");
    if (!std.mem.eql(u8, package.getText("kind") orelse "", "request")) return no(package, NOT_A_REQUEST);
    const payload = package.get("payload") orelse return no(package, "a request with no payload");
    const body = payload.getBytes("body") orelse return no(package, NOT_A_BEEF_BODY);
    if (beef.recognize(body) == null) return no(package, NOT_A_BEEF_BODY);
    const got = switch (try pointerOf(a, r, body)) {
        .refused => |x| return .{ .package = package, .refused = x },
        .pass => |x| x,
    };
    const p = try a.alloc(Entry, payload.map.len);
    for (payload.map, p) |e, *o| o.* = .{ .key = e.key, .value = if (std.mem.eql(u8, e.key, "body")) got.envelope else e.value };
    const m = try a.alloc(Entry, package.map.len);
    for (package.map, m) |e, *o| o.* = .{ .key = e.key, .value = if (std.mem.eql(u8, e.key, "payload")) .{ .map = p } else e.value };
    return .{ .package = .{ .map = m }, .pass = got };
}

// ---------------------------------------------------------------- the recording at an instance's COMMIT

pub const Recorded = union(enum) { ok: struct { part: Part, txid: [32]u8 }, refused: Refusal };

/// The chain part for the pointer record the check made (`pointer`, read with the transactions from
/// the instance's own blocks), from the chain as it stands now: every transaction it carries that is
/// not held yet, parents first — its bytes; for each input its spend fact and the output spent by it
/// (unclaimed, or already claimed by this same transaction), the parent relied on (still held and not
/// dead); its proof; its status (mined when its proof is our chain's, else pending); the proofs it
/// carries of held transactions not yet proven; the cascade. The chain's STATE only: no script or proof
/// work is done again (the check whose pass the instance's READY carries did it).
pub fn recordBeef(a: Allocator, r: Reader, pointer: []const u8, blocks: read.Blocks) !Recorded {
    const no = struct {
        fn f(al: Allocator, status: u16, code: []const u8, comptime fmt: []const u8, args: anytype) !Recorded {
            return .{ .refused = .{ .status = status, .code = code, .reason = try std.fmt.allocPrint(al, fmt, args) } };
        }
    }.f;
    const rec = try cbor.decode(a, (try blocks.get(a, pointer)) orelse return error.NotFound);
    const b = try beef.parse(a, try record.encode(a, blocks, rec));
    const bumps = rec.getArray("bumps") orelse return error.NotARecord;
    const subject = b.subject() orelse return error.NotARecord;
    var v = View.init(a, r, true);
    const rd = v.reader();

    // Which carried transactions the BEEF proves on our best chain now (the header relied on).
    const proven = try a.alloc(bool, b.entries.len);
    @memset(proven, false);
    const proving = try a.alloc(usize, b.entries.len); // the BUMP proving each, under our root
    for (bumps, 0..) |bp, bi| {
        const height = std.math.cast(u32, bp.getUint("height") orelse return error.NotARecord) orelse return error.NotARecord;
        const root = store.bitcoinHash(bp.getCid("root") orelse return error.NotARecord) orelse return error.NotARecord;
        const ours = (try read.rootAt(rd, a, height)) orelse continue;
        if (!std.mem.eql(u8, &ours, &root)) continue;
        for (bp.getArray("proves") orelse &.{}) |k| {
            if (k != .uint or k.uint >= b.entries.len) return error.NotARecord;
            proven[@intCast(k.uint)] = true;
            proving[@intCast(k.uint)] = bi;
        }
    }
    const fresh = try a.alloc(bool, b.entries.len);
    for (b.entries, fresh) |e, *f| f.* = e.raw != null and !try held(&v, e.txid);
    for (b.entries, fresh, proven) |e, f, p| {
        if (!f or p) continue;
        for (e.tx.?.inputs) |in| {
            const src = in.previous_outpoint.txid.bytes;
            if (b.indexOf(src)) |j| if (proven[j] or fresh[j]) continue;
            if (!try read.heldLive(rd, a, src))
                return no(a, 409, "ERR_HELD", "NotHeld: {s}, the source of an input of {s}, is not held here or is dead", .{ &hdr.toHex(src), &hdr.toHex(e.txid) });
        }
    }
    var claimed: std.AutoHashMapUnmanaged([36]u8, [32]u8) = .empty;
    for (b.entries, fresh, proven) |e, f, p| {
        if (!f or p) continue;
        for (e.tx.?.inputs) |in| {
            const src = in.previous_outpoint.txid.bytes;
            const vout = in.previous_outpoint.index;
            const g = try claimed.getOrPut(a, store.outpointKey(src, vout));
            if (g.found_existing) return no(a, 409, "ERR_CONFLICT", "Conflict: {s} and {s} both spend {s}.{d}", .{ &hdr.toHex(g.value_ptr.*), &hdr.toHex(e.txid), &hdr.toHex(src), vout });
            g.value_ptr.* = e.txid;
            if (try read.liveSpender(rd, a, src, vout)) |by| if (!std.mem.eql(u8, &by, &e.txid))
                return no(a, 409, "ERR_SPENT", "InputSpent: input {s}.{d} is already spent by {s}", .{ &hdr.toHex(src), vout, &hdr.toHex(by) });
        }
    }

    // The new transactions, parents first: bytes, spends, outputs; a held parent relied on.
    const ord = try beef.order(a, b.entries);
    for (ord) |i| {
        const e = b.entries[i];
        if (!fresh[i]) continue;
        try v.putBlock(try a.dupe(u8, &store.hashCid(.tx, e.txid)), e.raw.?);
        for (e.tx.?.inputs) |in| {
            const src = in.previous_outpoint.txid.bytes;
            const vout = in.previous_outpoint.index;
            _ = try v.emit(try facts.spendName(a, src, vout, e.txid), &.{});
            _ = try v.emit(try facts.outputName(a, src, vout), try a.dupe(Entry, &.{
                .{ .key = "state", .value = .{ .text = "spent" } },
                .{ .key = "spentBy", .value = try link(a, e.txid) },
            }));
            const src_new = if (b.indexOf(src)) |j| proven[j] or fresh[j] else false;
            if (!proven[i] and !src_new) _ = try v.rely(try facts.txName(a, src));
        }
    }
    // Each proof it carries of a transaction we hold no proof of yet (a new one, or a held one: a
    // proof overrides a rejection), in txid order.
    var ids: std.ArrayList(usize) = .empty;
    for (proven, 0..) |p, i| if (p) try ids.append(a, i);
    std.mem.sort(usize, ids.items, b.entries, struct {
        fn lt(es: []const beef.Entry, x: usize, y: usize) bool {
            return std.mem.order(u8, &es[x].txid, &es[y].txid) == .lt;
        }
    }.lt);
    for (ids.items) |i| {
        const e = b.entries[i];
        if ((try read.provenAt(rd, a, e.txid)) != null) continue;
        putProof(&v, e.txid, try record.bumpOf(a, bumps[proving[i]])) catch |err| switch (err) {
            error.BadProof => return no(a, 400, "ERR_BEEF", "the path of {s} does not prove it", .{&hdr.toHex(e.txid)}),
            else => return err,
        };
    }
    for (ord) |i| {
        if (!fresh[i]) continue;
        const id = b.entries[i].txid;
        if (try read.provenAt(rd, a, id)) |p| {
            try mine(&v, id, p);
        } else try say(&v, id, try a.dupe(Entry, &.{.{ .key = "status", .value = .{ .text = "pending" } }}));
    }
    try settle(&v);
    return .{ .ok = .{ .part = try v.part(), .txid = subject } };
}

// ---------------------------------------------------------------- one BEEF, whole (the host's chain.check)

/// What `checkBeef` came to for one BEEF: the check's pass, the WHOLE HALF — the recording of that pass
/// over the same reads (the writes with their base versions, the reliances, the blocks) — and the
/// subject's status after it: its `chain/tx/<txid>` version and word.
pub const Beefed = union(enum) {
    pass: struct { pass: Pass, part: Part, version: u64, status: []const u8 },
    refused: Refusal,
};

/// One BEEF's bytes, the check and its recording in one call (kernel-app section 6: one tool, one
/// rule, for a route's check and for a step's submit): `pointerOf`, then `recordBeef` over the blocks
/// the check made, from the chain as the same reader stands. Nothing is written: the caller keeps the
/// part with the call and writes it with the step that carries it (its bases and reliances the
/// conditions of that write). Run again from a fresh read, the scripts the first run passed are not
/// run again (the host's validated set, `Reader.validated`).
pub fn checkBeef(a: Allocator, r: Reader, bytes: []const u8) !Beefed {
    const p = switch (try pointerOf(a, r, bytes)) {
        .refused => |x| return .{ .refused = x },
        .pass => |x| x,
    };
    const Both = struct {
        blocks: []const Block,
        r: Reader,
        fn get(ptr: *anyopaque, al: Allocator, cid: []const u8) anyerror!?[]const u8 {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            for (s.blocks) |x| if (std.mem.eql(u8, x.cid, cid)) return x.bytes;
            return s.r.get(al, cid);
        }
    };
    var both = Both{ .blocks = p.blocks, .r = r };
    const part = switch (try recordBeef(a, r, p.pointer, .{ .ptr = &both, .getFn = Both.get })) {
        .refused => |x| return .{ .refused = x },
        .ok => |x| x.part,
    };
    const name = try facts.txName(a, p.txid);
    var version: u64 = 0;
    var rec_cid: ?[]const u8 = null;
    for (part.writes) |w| if (std.mem.eql(u8, w.name, name)) {
        version = if (rec_cid == null) w.base + 1 else version + 1;
        rec_cid = w.cid;
    };
    var word: ?[]const u8 = null;
    if (rec_cid) |c| {
        for (part.blocks) |b| if (std.mem.eql(u8, b.cid, c)) {
            word = (try cbor.decode(a, b.bytes)).getText("status");
            break;
        };
    } else if (try r.latest(a, name)) |f| {
        version = f.version;
        word = f.record.getText("status");
    }
    return .{ .pass = .{ .pass = p, .part = part, .version = version, .status = word orelse return error.BadRecord } };
}

// ---------------------------------------------------------------- a followed transaction's status

/// A followed transaction's status as the chain holds it now, for the instances following it (the
/// host's status deliveries; kernel-app section 6): dag-cbor-ready
/// `{txid: bytes(32), version, record, tx: bytes, vout?, proof?: {bump: bytes (BRC-74), header:
/// bytes(80)}, spender?: bytes}`.
///   - no `vout`: `chain/tx/<txid>` — its latest version and record. Mined: the BUMP that proves it
///     on our best chain and that block's header. Lost: the proven spender's bytes, its BUMP and
///     header. Every other word (pending, rejected, the cascade, pending after a reorg) carries no
///     proof: it is the chain's word.
///   - `vout`: `chain/output/<txid>.<vout>` — its latest version and record; spent, the spender's
///     bytes. Rolled back carries nothing more.
/// The transaction's own bytes go with each, so its receiver needs nothing stored to check a spend.
/// null: the transaction is not held, or the output has no fact.
pub fn statusOf(a: Allocator, r: Reader, txid: [32]u8, vout: ?u32) !?Value {
    const raw = (try read.txBytes(r, a, txid)) orelse return null;
    const f = (if (vout) |o| try r.latest(a, try facts.outputName(a, txid, o)) else try read.txFact(r, a, txid)) orelse return null;
    var m: std.ArrayList(Entry) = .empty;
    try m.appendSlice(a, &.{
        .{ .key = "txid", .value = .{ .bytes = try a.dupe(u8, &txid) } },
        .{ .key = "version", .value = .{ .uint = f.version } },
        .{ .key = "record", .value = f.record },
        .{ .key = "tx", .value = .{ .bytes = raw } },
    });
    if (vout) |o| {
        try m.append(a, .{ .key = "vout", .value = .{ .uint = o } });
        if (std.mem.eql(u8, f.record.getText("state") orelse "", "spent")) {
            const by = facts.txOfLink(f.record.get("spentBy")) orelse return error.BadRecord;
            try m.append(a, .{ .key = "spender", .value = .{ .bytes = (try read.txBytes(r, a, by)) orelse return error.BadRecord } });
        }
        return .{ .map = m.items };
    }
    const word = f.record.getText("status") orelse return error.BadRecord;
    if (std.mem.eql(u8, word, "mined")) {
        if (try proofValue(a, r, txid)) |p| try m.append(a, .{ .key = "proof", .value = p });
    } else if (std.mem.eql(u8, word, "lost")) {
        const by = facts.txOfLink(f.record.get("by")) orelse return error.BadRecord;
        try m.append(a, .{ .key = "spender", .value = .{ .bytes = (try read.txBytes(r, a, by)) orelse return error.BadRecord } });
        if (try proofValue(a, r, by)) |p| try m.append(a, .{ .key = "proof", .value = p });
    }
    return .{ .map = m.items };
}

/// The BUMP proving `txid` on our best chain and that block's raw header, or null: not proven there.
fn proofValue(a: Allocator, r: Reader, txid: [32]u8) !?Value {
    const p = (try read.proofOf(r, a, txid)) orelse return null;
    const mp = (try read.pathFor(a, r.blocks(), p.root, p.height, txid, p.pos)) orelse return null;
    const head = (try r.get(a, &store.hashCid(.block, p.hash))) orelse return error.BadRecord;
    return .{ .map = try a.dupe(Entry, &.{
        .{ .key = "bump", .value = .{ .bytes = try mp.bytes(a) } },
        .{ .key = "header", .value = .{ .bytes = head } },
    }) };
}

// ---------------------------------------------------------------- a rejection (kernel.reject)

fn rejectRefusal(v: *View, txid: [32]u8) !?Refusal {
    if (!try held(v, txid)) return .{ .status = 404, .code = "ERR_UNKNOWN", .reason = try std.fmt.allocPrint(v.a, "UnknownTransaction: {s} is not held here", .{&hdr.toHex(txid)}) };
    if ((try read.status(v.reader(), v.a, txid)) == .proven) return .{ .status = 409, .code = "ERR_PROVEN", .reason = "Proven: the transaction is proven on our chain (a proof overrides a rejection)" };
    if (try hasProvenDescendant(v, txid)) return .{ .status = 409, .code = "ERR_PROVEN", .reason = "Proven: a descendant of the transaction is proven on our chain" };
    return null;
}

/// The rejection's check (`kernel.reject`, the chain instance's CHECK): a rejection of `txid` is refused when it is
/// not held (404), or it or a descendant is proven on our chain (409). Nothing is written.
pub fn rejectCheck(a: Allocator, r: Reader, txid: [32]u8) !?Refusal {
    var v = View.init(a, r, false);
    return rejectRefusal(&v, txid);
}

/// The rejection's recording at the chain instance's COMMIT: `chain/tx/<txid>` rejected, linking the
/// signed request record (`statement`, its bytes put in the chain area), and the cascade. It relies on
/// the status fact as read (still unproven), each header compared, every held descendant's status fact
/// read and the output facts of the transaction (a descendant proven, or a spender added, in between
/// refuses it).
pub fn rejectRecord(a: Allocator, r: Reader, txid: [32]u8, reason: []const u8, statement: []const u8, statement_bytes: []const u8) !PartOut {
    var v = View.init(a, r, true);
    if (try rejectRefusal(&v, txid)) |x| return .{ .refused = x };
    const tx = try txOf(&v, txid);
    for (0..tx.outputs.len) |o| _ = try v.rely(try facts.outputName(a, txid, @intCast(o)));
    try v.putBlock(statement, statement_bytes);
    try say(&v, txid, try fieldsOf(a, .{ .rejected = .{ .reason = reason, .statement = statement } }));
    try settle(&v);
    return .{ .ok = try v.part() };
}
