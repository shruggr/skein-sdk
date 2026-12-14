//! The chain module (plan-chain-module.md section 5): the chain's rules in one place. It reads the
//! chain area through `read.Reader` and writes nothing: every method returns what it decided — the
//! fact writes (name, the base version it read, the new value's CID), the blocks, the reliances
//! (name, version, value CID: version 0 is "no fact") — and the host turns that into one conditioned
//! write (each base version still the latest, each reliance still holding; else nothing is written
//! and the method is run again from a fresh read). It keeps nothing between calls: the same reads
//! give the same answer. The facts are facts.zig's: transactions, headers and BUMPs are blocks; a
//! fact names one by its CID, or the zero hash.
//!
//! THE METHODS
//!   headers   a run of headers (or block 0 of an empty chain): the header facts and the tip, the
//!             blocks; the proofs under the roots our best chain no longer has stated stale (their
//!             `chain/proof/tx/<txid>` and the spends they proved restated with the zero hash), and
//!             the proofs already recorded under the roots it took stated (`prove`)
//!   proof     a merkle path for a held transaction: its BUMP record and nodes, and for every held
//!             transaction it covers `chain/proof/root/<root>/<txid>` (a path is true under its own
//!             root); when that root is our best chain's at its height, those proven (`prove`). From
//!             a check (a follower's proof route) it passes only a proof on our best chain
//!   header    80 bytes: passed with its height when the header is our best chain's; nothing written
//!   pointerOf a BEEF object (record.zig) proven against the chain, and its stored form (the one shape:
//!             record.storedOf, the same blocks the BEEF type made where it entered); nothing written
//!   record    the recording of the pointer record pointerOf stored: the fresh transactions' blocks
//!             and the proofs it carries
//!   checkBeef one BEEF object whole (the host's chain check): the check and its recording from the
//!             same reads — the pass and the part
//!   follow    the follow-on of a header write that landed (its owed roots): the proofs recorded
//!             under them read again and stated as `headers` states them
//!   bump      a transaction proven on our best chain: its BUMP's bytes (the host's proof message)
//!   spendBeef an output's proven spender: its Atomic BEEF with its BUMP (the host's spend message)
//!
//! PROVEN (`prove`): `chain/proof/tx/<txid>` names the BUMP record, and `chain/spend/<txid>.<vout>`
//! the transaction for each output it spends. A BEEF may spend an output an unproven transaction
//! held here spends too (both are recorded; the proof decides); no unproven transaction of it, held or
//! new, may spend one whose spender is proven on our best chain (ERR_SPENT), nor one another of its own
//! transactions spends (ERR_CONFLICT).
//!
//! Every root compared with our header is a reliance on that height's header fact; every fact a
//! writing method reads is a reliance (a write over it, or a fact a decision stood on, refuses the
//! part when it changed since). Reads by prefix are not conditions.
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
/// value), its value `cid`. Several writes of one name in a part follow each other.
pub const Write = struct { name: []const u8, base: u64, was: ?[]const u8, cid: []const u8 };
/// A reliance: the fact `name` is still at `version` (0: no fact) holding `cid`.
pub const Reliance = struct { name: []const u8, version: u64, cid: ?[]const u8 };
pub const Block = record.Block;

/// What a method decided.
pub const Part = struct {
    writes: []const Write = &.{},
    relied: []const Reliance = &.{},
    blocks: []const Block = &.{},
};

/// A refusal: the HTTP status, the code, why.
pub const Refusal = record.Refusal;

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
    /// Every fact read is relied on (a writing method).
    rely_all: bool,
    states: std.StringHashMapUnmanaged(*FactState) = .empty,
    headers: std.AutoHashMapUnmanaged(u32, ?read.HeaderAt) = .empty,
    writes: std.ArrayList(Write) = .empty,
    relied: std.ArrayList(Reliance) = .empty,
    blocks: std.ArrayList(Block) = .empty,
    held_blocks: std.StringHashMapUnmanaged([]const u8) = .empty,

    fn init(a: Allocator, r: Reader, rely_all: bool) View {
        return .{ .a = a, .r = r, .rely_all = rely_all };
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
    /// memory): its version and value.
    fn seed(v: *View, name: []const u8, version: u64, cid: ?[]const u8) !void {
        if (v.states.contains(name)) return;
        const f = try v.a.create(FactState);
        f.* = .{ .base = version, .base_cid = cid };
        if (cid) |c| f.latest = .{ .name = try v.a.dupe(u8, name), .version = version, .cid = c };
        try v.states.put(v.a, try v.a.dupe(u8, name), f);
    }

    fn latest(v: *View, name: []const u8) !?read.Fact {
        if (v.rely_all) return v.rely(name);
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
        const name = try facts.headerHeightName(v.a, height);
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

    /// A new version of the fact naming `cid`, unless its latest names it already (or it has none and
    /// `cid` is a zero hash: nothing to say is stale): → whether written.
    fn emit(v: *View, name: []const u8, cid: []const u8) !bool {
        const f = try v.state(name);
        if (f.latest) |l| {
            if (std.mem.eql(u8, l.cid, cid)) return false;
        } else if (facts.isZero(cid)) return false;
        const owned = try v.a.dupe(u8, name);
        const c = try v.a.dupe(u8, cid);
        const base = f.base + f.wrote;
        const was = if (f.wrote == 0) f.base_cid else f.latest.?.cid;
        try v.writes.append(v.a, .{ .name = owned, .base = base, .was = was, .cid = c });
        f.wrote += 1;
        f.pinned = true;
        f.latest = .{ .name = owned, .version = base + 1, .cid = c };
        return true;
    }

    /// Whether this view wrote the fact.
    fn wrote(v: *View, name: []const u8) bool {
        return if (v.states.get(name)) |f| f.wrote > 0 else false;
    }

    /// The part. A fact read and then written is conditioned by its write alone (its base version
    /// still holding what was read; its next version absent or this very value): the same part made
    /// twice from one snapshot — the same transaction from two instances — lands twice as one value.
    fn part(v: *View) !Part {
        var relied: std.ArrayList(Reliance) = .empty;
        for (v.relied.items) |r| if (v.states.get(r.name).?.wrote == 0) try relied.append(v.a, r);
        return .{ .writes = v.writes.items, .relied = relied.items, .blocks = v.blocks.items };
    }

    /// The view as a reader: the read rules (read.zig) over it, its own writes visible, every fact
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
        .height = struct {
            fn f(ptr: *anyopaque, a: Allocator, hash: [32]u8) anyerror!?u32 {
                const v: *View = @ptrCast(@alignCast(ptr));
                return v.r.heightOf(a, hash);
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

// ---------------------------------------------------------------- proven, and stale

fn held(v: *View, txid: [32]u8) !bool {
    return (try v.get(&store.hashCid(.tx, txid))) != null;
}

fn txOf(v: *View, txid: [32]u8) !bsvz.transaction.Transaction {
    const raw = (try v.get(&store.hashCid(.tx, txid))) orelse return error.NotHeld;
    return bsvz.transaction.Transaction.parse(v.a, raw);
}

/// Whether an input spends the null outpoint (a coinbase's): it spends no output.
fn isNullOutpoint(txid: [32]u8, vout: u32) bool {
    return vout == 0xffffffff and std.mem.allEqual(u8, &txid, 0);
}

/// The root a BUMP record (by CID) names.
fn recordRoot(v: *View, cid: []const u8) ![32]u8 {
    const rec = try cbor.decode(v.a, (try v.get(cid)) orelse return error.BadRecord);
    return store.bitcoinHash(rec.getCid("root") orelse return error.BadRecord) orelse error.BadRecord;
}

/// A held transaction PROVEN on our best chain under `root` by the BUMP record `rec`:
/// `chain/proof/tx/<txid>` names it (unless it names a record under that root already), and
/// `chain/spend/<src>.<vout>` names the transaction for each output it spends.
fn prove(v: *View, txid: [32]u8, root: [32]u8, rec: []const u8) !void {
    const name = try facts.proofTxName(v.a, txid);
    const same = if (try v.latest(name)) |l| !facts.isZero(l.cid) and std.mem.eql(u8, &(try recordRoot(v, l.cid)), &root) else false;
    if (!same) _ = try v.emit(name, rec);
    const me = store.hashCid(.tx, txid);
    for ((try txOf(v, txid)).inputs) |in| {
        const src = in.previous_outpoint.txid.bytes;
        const vout = in.previous_outpoint.index;
        if (isNullOutpoint(src, vout)) continue;
        _ = try v.emit(try facts.spendName(v.a, src, vout), &me);
    }
}

/// A transaction proven under `root`, a root our best chain no longer has: its `chain/proof/tx/<txid>`
/// (when it names a record under that root) and each spend fact naming it restated with the zero hash
/// — except a fact this view has written already (proven again under a root it took).
fn unprove(v: *View, txid: [32]u8, root: [32]u8) !void {
    const name = try facts.proofTxName(v.a, txid);
    if (v.wrote(name)) return;
    const l = (try v.latest(name)) orelse return;
    if (facts.isZero(l.cid) or !std.mem.eql(u8, &(try recordRoot(v, l.cid)), &root)) return;
    _ = try v.emit(name, facts.zero(.dag_cbor));
    const me = store.hashCid(.tx, txid);
    for ((try txOf(v, txid)).inputs) |in| {
        const src = in.previous_outpoint.txid.bytes;
        const vout = in.previous_outpoint.index;
        if (isNullOutpoint(src, vout)) continue;
        const sn = try facts.spendName(v.a, src, vout);
        if (v.wrote(sn)) continue;
        const sl = (try v.latest(sn)) orelse continue;
        if (std.mem.eql(u8, sl.cid, &me)) _ = try v.emit(sn, facts.zero(.tx));
    }
}

/// What a merkle path recording came to: its root and height, its BUMP record's CID, and whether the
/// root is our best chain's at its height.
const Recorded = struct { root: [32]u8, height: u32, cid: []const u8, best: bool };

/// A merkle path proving `txid` (held): its BUMP record and the nodes it reveals; for every held
/// transaction it covers, `chain/proof/root/<root>/<txid>` (one already recorded under that root
/// stays); when the root is our best chain's header's at its height, each of them proven (`prove`).
/// error.BadProof: malformed, conflicting, or not covering `txid`.
fn putProof(v: *View, txid: [32]u8, mp: MerklePath) !Recorded {
    const rev = merkle.reveal(v.a, mp) catch |e| return if (e == error.OutOfMemory) e else error.BadProof;
    const cov = try merkle.covered(v.a, rev, mp.path.len);
    var has = false;
    for (cov) |c| has = has or std.mem.eql(u8, &c.txid, &txid);
    if (!has) return error.BadProof;
    const rec_bytes = try cbor.encode(v.a, try record.bumpRecord(v.a, mp, rev.root));
    const cid = try v.a.dupe(u8, &cbor.cidOf(rec_bytes));
    try v.putBlock(cid, rec_bytes);
    for (rev.nodes) |n| try v.putBlock(try v.a.dupe(u8, &merkle.nodeCid(n.hash)), try v.a.dupe(u8, &n.bytes));
    const best = if (try v.header(mp.block_height)) |ours| if (ours.header) |x| std.mem.eql(u8, &x.root, &rev.root) else false else false;
    for (cov) |c| {
        if (!try held(v, c.txid)) continue;
        const name = try facts.proofRootName(v.a, rev.root, c.txid);
        const rec = if (try v.latest(name)) |l| l.cid else blk: {
            _ = try v.emit(name, cid);
            break :blk cid;
        };
        if (best) try prove(v, c.txid, rev.root, rec);
    }
    return .{ .root = rev.root, .height = mp.block_height, .cid = cid, .best = best };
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

/// A root at a height.
pub const RootAt = struct { height: u32, root: [32]u8 };

/// A header taken, as memory holds it.
pub const Taken = struct { height: u32, hash: [32]u8, root: [32]u8, time: u32, bits: u32 };

pub const Failure = struct { code: []const u8, reason: []const u8 };

/// The follow-on a header write owes: the roots it replaced and the roots it took (`follow`).
pub const Owed = struct { replaced: []const RootAt = &.{}, taken: []const RootAt = &.{} };

pub const HeadersOut = union(enum) {
    ok: struct { result: HeadersResult, part: Part, owed: Owed = .{}, headers: []const Taken },
    err: Failure,
};

/// A header taken: its block, and `chain/header/hash/<hash>`, `chain/header/root/<root>` and
/// `chain/header/height/<height>` naming it.
fn putHeader(v: *View, height: u32, raw: *const [hdr.size]u8, root: [32]u8) !void {
    const hash = hdr.hash(raw);
    const cid = try v.a.dupe(u8, &store.hashCid(.block, hash));
    try v.putBlock(cid, try v.a.dupe(u8, raw));
    _ = try v.emit(try facts.headerHashName(v.a, hash), cid);
    _ = try v.emit(try facts.headerRootName(v.a, root), cid);
    _ = try v.emit(try facts.headerHeightName(v.a, height), cid);
}

/// The tip: its record put, `chain/tip` naming it.
fn putTip(v: *View, height: u32, hash: [32]u8) !void {
    const bytes = try cbor.encode(v.a, try facts.tipRecord(v.a, height, hash));
    const cid = try v.a.dupe(u8, &cbor.cidOf(bytes));
    try v.putBlock(cid, bytes);
    _ = try v.emit(facts.tip_name, cid);
}

/// A run of raw headers, parents first, stated as facts: each header taken, the zero hash above a
/// shorter branch's tip, then the tip. Which headers are taken is decided from memory alone
/// (`header(h)`, `tip()`); a run that replaces headers then states the proofs under the roots taken
/// (each recorded `chain/proof/root/<root>/` proven) and those under the roots replaced stale. An empty
/// chain takes block 0 first (`network` names it).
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
        try v.seed(try facts.headerHeightName(a, 0), 0, null);
        try v.seed(facts.tip_name, 0, null);
        try putHeader(&v, 0, &g, gh.merkle_root);
        try putTip(&v, 0, hash);
        mem.block0 = .{ .hash = hash, .root = gh.merkle_root, .time = gh.time, .bits = gh.bits };
        try taken_out.append(a, .{ .height = 0, .hash = hash, .root = gh.merkle_root, .time = gh.time, .bits = gh.bits });
        res.added = 1;
    }
    const old_tip: u32 = mem.tipHeight();
    res.tip = old_tip;
    const ok = struct {
        fn f(rs: HeadersResult, vw: *View, tk: []const Taken) !HeadersOut {
            return .{ .ok = .{ .result = rs, .part = try vw.part(), .headers = tk } };
        }
    }.f;
    const owing = struct {
        fn f(rs: HeadersResult, vw: *View, tk: []const Taken, ow: Owed) !HeadersOut {
            return .{ .ok = .{ .result = rs, .part = try vw.part(), .owed = ow, .headers = tk } };
        }
    }.f;
    if (args.raws.len == 0) return try ok(res, &v, taken_out.items);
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
        if (raws.len == 1) return try ok(res, &v, taken_out.items);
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
    if (i == raws.len) return try ok(res, &v, taken_out.items);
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
        return try ok(res, &v, taken_out.items);
    }
    res.replaced = @intCast(replaced.items.len);
    var taken: std.ArrayList(RootAt) = .empty;
    for (run_h, run_r, 0..) |x, *raw, j| {
        const height = start + @as(u32, @intCast(j));
        const hash = hdr.hash(raw);
        const name = try facts.headerHeightName(a, height);
        if (try mem.fact(height)) |f| try v.seed(name, f.version, f.cid) else try v.seed(name, 0, null);
        try putHeader(&v, height, raw, x.merkle_root);
        try taken.append(a, .{ .height = height, .root = x.merkle_root });
        try taken_out.append(a, .{ .height = height, .hash = hash, .root = x.merkle_root, .time = x.time, .bits = x.bits });
    }
    res.added += @intCast(run_h.len);
    res.tip = start + @as(u32, @intCast(run_h.len)) - 1;
    h = res.tip + 1;
    while (h <= old_tip) : (h += 1) { // a shorter branch: our chain has no header there now
        const name = try facts.headerHeightName(a, h);
        if (try mem.fact(h)) |f| try v.seed(name, f.version, f.cid) else try v.seed(name, 0, null);
        _ = try v.emit(name, facts.zero(.block));
    }
    if (mem.tip) |t| try v.seed(facts.tip_name, t.version, t.cid);
    try putTip(&v, res.tip, hdr.hash(&run_r[run_r.len - 1]));
    // The proofs already recorded under each root taken: proven; then those under each root replaced
    // (and not taken again): stale.
    for (taken.items) |x| for (try v.under(try facts.proofRootPrefix(a, x.root))) |p| {
        const txid = facts.tailHash(p.name) orelse return error.BadRecord;
        if (try held(&v, txid)) try prove(&v, txid, x.root, p.cid);
    };
    for (replaced.items) |x| {
        for (taken.items) |t| {
            if (std.mem.eql(u8, &t.root, &x.root)) break;
        } else for (try v.under(try facts.proofRootPrefix(a, x.root))) |p| {
            const txid = facts.tailHash(p.name) orelse return error.BadRecord;
            if (try held(&v, txid)) try unprove(&v, txid, x.root);
        }
    }
    return try owing(res, &v, taken_out.items, .{ .replaced = replaced.items, .taken = taken.items });
}

// ---------------------------------------------------------------- the follow-on

/// The follow-on of a header write that has landed (its owed roots): what `headers` states for the
/// proofs recorded under those roots, read again — a proof recorded between that write's reads and the
/// write itself is not in it. Each root taken that is still our best chain's at its height: the held
/// transactions recorded under it proven (`prove`); then each root replaced that is not our best
/// chain's at its height now: those proven under it stated stale (`unprove`). Every header compared is
/// a reliance; nothing already so is stated again.
pub fn follow(a: Allocator, r: Reader, owed: Owed) !Part {
    var v = View.init(a, r, true);
    for (owed.taken) |x| {
        if (!try bestRoot(&v, x)) continue;
        for (try v.under(try facts.proofRootPrefix(a, x.root))) |p| {
            const txid = facts.tailHash(p.name) orelse return error.BadRecord;
            if (try held(&v, txid)) try prove(&v, txid, x.root, p.cid);
        }
    }
    for (owed.replaced) |x| {
        if (try bestRoot(&v, x)) continue;
        for (try v.under(try facts.proofRootPrefix(a, x.root))) |p| {
            const txid = facts.tailHash(p.name) orelse return error.BadRecord;
            if (try held(&v, txid)) try unprove(&v, txid, x.root);
        }
    }
    return try v.part();
}

/// Whether `x.root` is our best chain's header's at `x.height` (the header relied on).
fn bestRoot(v: *View, x: RootAt) !bool {
    const at = (try v.header(x.height)) orelse return false;
    const h = at.header orelse return false;
    return std.mem.eql(u8, &h.root, &x.root);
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

// ---------------------------------------------------------------- the transaction check (a BEEF's bytes)

/// `pointerOf`'s refusal of a value that is not a BEEF object (record.zig).
pub const NOT_A_BEEF_OBJECT = "not a BEEF: the value is not a BEEF object";

/// What the check came to for one BEEF: its stored form (the envelope, the blocks — each transaction
/// it carries, the nodes its BUMPs reveal, the pointer record — the pointer record's CID: the one
/// shape, record.storedOf), the subject, and the transactions whose scripts were run here and passed.
pub const Pass = struct { envelope: Value, blocks: []const Block, pointer: []const u8, txid: [32]u8, verified: []const [32]u8 };

pub const Pointed = union(enum) { pass: Pass, refused: Refusal };

fn refuse(a: Allocator, status: u16, code: []const u8, comptime f: []const u8, args: anytype) !Pointed {
    return .{ .refused = .{ .status = status, .code = code, .reason = try std.fmt.allocPrint(a, f, args) } };
}

/// One BEEF OBJECT (record.zig: the shape with its nodes resolved) proven against the chain (no chain
/// yet, refused), and its stored form (record.storedOf: the same shape the BEEF type stored where it
/// entered, so the same blocks). Nothing is written. The check: the object a BEEF (record.parseObject;
/// else NOT_A_BEEF_OBJECT); every BUMP's root our header's at its height; every transaction no BUMP
/// proves spends only transactions before it in the BEEF or held here, its scripts
/// verified under the node's word for each input; a txid-only entry only for a transaction held
/// (spv.zig); no output an unproven transaction of the BEEF (held here or new) spends is spent by a
/// transaction proven on our best chain (ERR_SPENT), nor by another of this BEEF (ERR_CONFLICT).
pub fn pointerOf(a: Allocator, r: Reader, obj: Value) !Pointed {
    const b = record.parseObject(a, obj) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuse(a, 400, "ERR_BEEF", NOT_A_BEEF_OBJECT, .{}),
    };
    const subject = b.subject() orelse return refuse(a, 400, "ERR_BEEF", record.NO_TRANSACTION, .{});
    if ((b.find(subject) orelse return refuse(a, 400, "ERR_BEEF", record.NO_TRANSACTION, .{})).raw == null)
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
            _ = al;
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

    // The carried transactions, which are new here (not held), and what a new unproven one stands on:
    // a source the BEEF proves, or brings in new, or one held here.
    const fresh = try a.alloc(bool, b.entries.len);
    for (b.entries, fresh) |e, *f| f.* = e.raw != null and !try held(&v, e.txid);
    for (b.entries, fresh, got.proven) |e, f, p| {
        if (!f or p) continue;
        for (e.tx.?.inputs) |in| {
            const src = in.previous_outpoint.txid.bytes;
            if (b.indexOf(src)) |j| if (got.proven[j] or fresh[j]) continue;
            if (!try read.held(rd, a, src))
                return refuse(a, 409, "ERR_HELD", "NotHeld: {s}, the source of an input of {s}, is not held here", .{ &hdr.toHex(src), &hdr.toHex(e.txid) });
        }
    }
    // Spends: no output an unproven transaction of this BEEF (held here or new) spends is spent by a
    // transaction proven on our best chain, nor by another unproven one of this BEEF.
    var claimed: std.AutoHashMapUnmanaged([36]u8, [32]u8) = .empty;
    for (b.entries, got.proven) |e, p| {
        if (p or e.raw == null) continue;
        for (e.tx.?.inputs) |in| {
            const src = in.previous_outpoint.txid.bytes;
            const vout = in.previous_outpoint.index;
            const g = try claimed.getOrPut(a, store.outpointKey(src, vout));
            if (g.found_existing) return refuse(a, 409, "ERR_CONFLICT", "Conflict: {s} and {s} both spend {s}.{d}", .{ &hdr.toHex(g.value_ptr.*), &hdr.toHex(e.txid), &hdr.toHex(src), vout });
            g.value_ptr.* = e.txid;
            if (try read.provenSpender(rd, a, src, vout)) |by| if (!std.mem.eql(u8, &by, &e.txid))
                return refuse(a, 409, "ERR_SPENT", "InputSpent: input {s}.{d} is already spent by {s}", .{ &hdr.toHex(src), vout, &hdr.toHex(by) });
        }
    }

    // The stored form: the one shape (record.storedOf), the same the BEEF type stored.
    const s = switch (try record.storedOf(a, b)) {
        .refused => |x| return .{ .refused = x },
        .ok => |x| x,
    };
    return .{ .pass = .{ .envelope = s.envelope, .blocks = s.blocks, .pointer = s.pointer, .txid = subject, .verified = got.verified } };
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
        error.MissingInput => "a transaction no BUMP proves spends an output of a transaction neither before it in the BEEF nor held here",
        error.UnknownTxidOnly => "a txid-only entry for a transaction not held here: only a held one may be named by txid alone",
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

// ---------------------------------------------------------------- the recording at an instance's COMMIT

pub const RecordedBeef = union(enum) { ok: struct { part: Part, txid: [32]u8 }, refused: Refusal };

/// The chain part for the pointer record of the check's stored form (`pointer`, read with the
/// transactions from that form's blocks), from the chain as it stands now: every transaction it
/// carries that is not held yet — its block; the proofs it carries of transactions not yet proven on
/// our best chain (`putProof`: the BUMP record and nodes, the proof facts, the spends they prove). The
/// spends are checked again over the chain as it stands (ERR_SPENT, ERR_CONFLICT), every fact read
/// relied on. The chain's STATE only: no script or proof work is done again (the check whose pass the
/// instance's READY carries did it).
pub fn recordBeef(a: Allocator, r: Reader, pointer: []const u8, blocks: read.Blocks) !RecordedBeef {
    const no = struct {
        fn f(al: Allocator, status: u16, code: []const u8, comptime fmt: []const u8, args: anytype) !RecordedBeef {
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
    // A BUMP whose root is ours proves each transaction it carries a path for: one marked with it,
    // or one it flags as a client txid (spv.zig's rule; the check's SPV passed it).
    if (bumps.len != b.bumps.len) return error.NotARecord;
    for (bumps, b.bumps, 0..) |bp, p, bi| {
        const height = std.math.cast(u32, bp.getUint("height") orelse return error.NotARecord) orelse return error.NotARecord;
        const root = store.bitcoinHash(bp.getCid("root") orelse return error.NotARecord) orelse return error.NotARecord;
        const ours = (try read.rootAt(rd, a, height)) orelse continue;
        if (!std.mem.eql(u8, &ours, &root)) continue;
        for (b.entries, 0..) |e, k| {
            const proves = switch (e.format) {
                .raw_with_bump => e.bump.? == bi,
                .raw => beef.bumpHas(p, e.txid) and flagged(p, e.txid),
                .txid_only => false,
            };
            if (!proves) continue;
            proven[k] = true;
            proving[k] = bi;
        }
    }
    const fresh = try a.alloc(bool, b.entries.len);
    for (b.entries, fresh) |e, *f| f.* = e.raw != null and !try held(&v, e.txid);
    for (b.entries, fresh, proven) |e, f, p| {
        if (!f or p) continue;
        for (e.tx.?.inputs) |in| {
            const src = in.previous_outpoint.txid.bytes;
            if (b.indexOf(src)) |j| if (proven[j] or fresh[j]) continue;
            if (!try read.held(rd, a, src))
                return no(a, 409, "ERR_HELD", "NotHeld: {s}, the source of an input of {s}, is not held here", .{ &hdr.toHex(src), &hdr.toHex(e.txid) });
        }
    }
    var claimed: std.AutoHashMapUnmanaged([36]u8, [32]u8) = .empty;
    for (b.entries, proven) |e, p| {
        if (p or e.raw == null) continue;
        for (e.tx.?.inputs) |in| {
            const src = in.previous_outpoint.txid.bytes;
            const vout = in.previous_outpoint.index;
            const g = try claimed.getOrPut(a, store.outpointKey(src, vout));
            if (g.found_existing) return no(a, 409, "ERR_CONFLICT", "Conflict: {s} and {s} both spend {s}.{d}", .{ &hdr.toHex(g.value_ptr.*), &hdr.toHex(e.txid), &hdr.toHex(src), vout });
            g.value_ptr.* = e.txid;
            if (try read.provenSpender(rd, a, src, vout)) |by| if (!std.mem.eql(u8, &by, &e.txid))
                return no(a, 409, "ERR_SPENT", "InputSpent: input {s}.{d} is already spent by {s}", .{ &hdr.toHex(src), vout, &hdr.toHex(by) });
        }
    }

    // The new transactions, parents first: their blocks.
    const ord = try beef.order(a, b.entries);
    for (ord) |i| {
        const e = b.entries[i];
        if (!fresh[i]) continue;
        try v.putBlock(try a.dupe(u8, &store.hashCid(.tx, e.txid)), e.raw.?);
    }
    // Each proof it carries of a transaction not proven on our best chain yet (a new one, or a held
    // one), in txid order.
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
        _ = putProof(&v, e.txid, try record.bumpOf(a, bumps[proving[i]])) catch |err| switch (err) {
            error.BadProof => return no(a, 400, "ERR_BEEF", "the path of {s} does not prove it", .{&hdr.toHex(e.txid)}),
            else => return err,
        };
    }
    return .{ .ok = .{ .part = try v.part(), .txid = subject } };
}

// ---------------------------------------------------------------- one BEEF, whole (the host's chain check)

/// What `checkBeef` came to for one BEEF: the check's pass and the WHOLE HALF — the recording of that
/// pass over the same reads (the writes with their base versions, the reliances, the blocks).
pub const Beefed = union(enum) {
    pass: struct { pass: Pass, part: Part },
    refused: Refusal,
};

/// One BEEF object, the check and its recording in one call (one tool, one rule, for a route's check
/// and for a step's submit): `pointerOf`, then `recordBeef` over the blocks of its stored form, from
/// the chain as the same reader stands. Nothing is written: the caller keeps the part with the call and
/// writes it with the step that carries it (its bases and reliances the conditions of that write). Run
/// again from a fresh read, the scripts the first run passed are not run again (the host's validated
/// set, `Reader.validated`).
pub fn checkBeef(a: Allocator, r: Reader, obj: Value) !Beefed {
    const p = switch (try pointerOf(a, r, obj)) {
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
    return .{ .pass = .{ .pass = p, .part = part } };
}

// ---------------------------------------------------------------- a proof

/// Where a proof comes from: the host (the broadcaster's, recorded under its own root whatever our
/// headers say), or a check (a follower's proof route: it passes only a proof on our best chain).
pub const ProofFrom = enum { host, check };

/// What a proof came to: the part and where it proves the transaction (its height), or a refusal.
pub const ProofOut = union(enum) { ok: struct { part: Part, height: u32 }, refused: Refusal };

/// A merkle path for a held transaction (`putProof`). Refused: not held (404), malformed, conflicting
/// or not covering it (422); from a check, a root that is not our best chain's at its height (422,
/// the verifier's words for a BUMP: UnknownHeader, RootMismatch).
pub fn proof(a: Allocator, r: Reader, txid: [32]u8, mp: MerklePath, from: ProofFrom) !ProofOut {
    var v = View.init(a, r, true);
    if (!try held(&v, txid)) return .{ .refused = .{ .status = 404, .code = "ERR_PROOF", .reason = try std.fmt.allocPrint(a, "UnknownTransaction: {s} is not held here", .{&hdr.toHex(txid)}) } };
    const rec = putProof(&v, txid, mp) catch |e| return if (e == error.BadProof) .{ .refused = bad_proof } else e;
    if (from == .check and !rec.best) {
        const e: anyerror = if ((try read.rootAt(v.reader(), a, rec.height)) == null) error.UnknownHeader else error.RootMismatch;
        return .{ .refused = .{ .status = 422, .code = "ERR_PROOF", .reason = try std.fmt.allocPrint(a, "{s}: {s}", .{ @errorName(e), spvWhy(e) }) } };
    }
    return .{ .ok = .{ .part = try v.part(), .height = rec.height } };
}

const bad_proof: Refusal = .{ .status = 422, .code = "ERR_PROOF", .reason = "BadProof: the path is malformed, conflicting, or does not cover the transaction" };

/// `proof` over a path's BRC-74 bytes (the host's).
pub fn proofBytes(a: Allocator, r: Reader, txid: [32]u8, path: []const u8, from: ProofFrom) !ProofOut {
    var cur: usize = 0;
    const mp = MerklePath.parseFromCursor(a, path, &cur) catch |e| return if (e == error.OutOfMemory) e else .{ .refused = bad_proof };
    if (cur != path.len) return .{ .refused = bad_proof };
    return proof(a, r, txid, mp, from);
}

/// `proof` over a BUMP object ({height, levels}: the BUMP type's object, a check's).
pub fn proofObject(a: Allocator, r: Reader, txid: [32]u8, bump_obj: Value, from: ProofFrom) !ProofOut {
    const mp = record.bumpOf(a, bump_obj) catch |e| return if (e == error.OutOfMemory) e else .{ .refused = bad_proof };
    return proof(a, r, txid, mp, from);
}

// ---------------------------------------------------------------- a header

pub const HeaderOut = union(enum) { pass: u32, refused: Refusal };

/// A header's standing: passed with its height when it is our best chain's header there (memory);
/// refused when it is not 80 bytes (400) or not our best chain's (422). Nothing written.
pub fn header(a: Allocator, r: Reader, raw: []const u8) !HeaderOut {
    if (raw.len != hdr.size) return .{ .refused = .{ .status = 400, .code = "ERR_HEADER", .reason = "header: malformed (not 80 bytes)" } };
    const hash = hdr.hash(raw[0..hdr.size]);
    const not_best: HeaderOut = .{ .refused = .{ .status = 422, .code = "ERR_HEADER", .reason = "NotBest: the header is not our best chain's" } };
    const height = (try r.heightOf(a, hash)) orelse return not_best;
    const at = (try r.header(a, height)) orelse return not_best;
    const x = at.header orelse return not_best;
    if (!std.mem.eql(u8, &x.hash, &hash)) return not_best;
    return .{ .pass = height };
}

// ---------------------------------------------------------------- the reads the host's messages take

/// The BUMP (BRC-74 bytes) proving `txid` on our best chain (its `chain/proof/tx/<txid>`), or null:
/// not proven there.
pub fn bump(a: Allocator, r: Reader, txid: [32]u8) !?[]u8 {
    const p = (try read.provenAt(r, a, txid)) orelse return null;
    return try record.bumpWire(a, p.record);
}

/// The Atomic BEEF of the transaction proven on our best chain that spends `txid:vout` (its
/// `chain/spend/<txid>.<vout>`): that transaction with its BUMP (read.beefOf), or null: none.
pub fn spendBeef(a: Allocator, r: Reader, txid: [32]u8, vout: u32) !?[]const u8 {
    const by = (try read.provenSpender(r, a, txid, vout)) orelse return null;
    return read.beefOf(r, a, by);
}
