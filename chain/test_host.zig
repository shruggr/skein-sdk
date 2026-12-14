//! A host for the chain module's tests: the chain area in memory (every version of every fact, the
//! blocks, the validated set), the reads the module takes (`read.Reader`, `header(h)` and `height(hash)`
//! answered from the header facts as the Go host's memory holds them), and a part committed as the Go
//! host commits it
//! (plan-chain-module.md 5.2.7): each write's base version still the latest (holding the record read)
//! and its next version absent or this very record, each reliance still holding; else nothing written
//! (error.Refused). Single-threaded: a part made and committed later is a part made from a snapshot.
const std = @import("std");
const lib = @import("src/lib.zig");

const cbor = lib.cbor;
const hdr = lib.header;
const facts = lib.facts;
const read = lib.read;
const module = lib.module;
const record = lib.record;
const Allocator = std.mem.Allocator;

pub const Host = struct {
    a: Allocator,
    /// name → the value CID of each version (index 0: version 1).
    versions: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .empty,
    blocks: std.StringHashMapUnmanaged([]const u8) = .empty,
    validated: std.AutoHashMapUnmanaged([32]u8, void) = .empty,
    commits: usize = 0,

    pub fn init(a: Allocator) Host {
        return .{ .a = a };
    }

    pub fn reader(h: *Host) read.Reader {
        return .{ .ptr = h, .vt = &vtable };
    }

    fn latestCid(h: *Host, name: []const u8) ?struct { version: u64, cid: []const u8 } {
        const vs = h.versions.get(name) orelse return null;
        if (vs.items.len == 0) return null;
        return .{ .version = vs.items.len, .cid = vs.items[vs.items.len - 1] };
    }

    pub fn latest(h: *Host, a: Allocator, name: []const u8) !?read.Fact {
        const l = h.latestCid(name) orelse return null;
        return .{ .name = try a.dupe(u8, name), .version = l.version, .cid = l.cid };
    }

    /// Every value a fact has named, oldest first.
    pub fn history(h: *Host, name: []const u8) []const []const u8 {
        const vs = h.versions.get(name) orelse return &.{};
        return vs.items;
    }

    /// The BUMP record `chain/proof/tx/<txid>` names now, or null: none, or the zero hash.
    pub fn proofRecord(h: *Host, a: Allocator, txid: [32]u8) !?[]const u8 {
        const f = (try h.latest(a, try facts.proofTxName(a, txid))) orelse return null;
        if (facts.isZero(f.cid)) return null;
        return f.cid;
    }

    /// Whether the transaction is proven on our best chain (read.provenAt).
    pub fn proven(h: *Host, a: Allocator, txid: [32]u8) !bool {
        return (try read.provenAt(h.reader(), a, txid)) != null;
    }

    /// The transaction `chain/spend/<txid>.<vout>` names now: null when none, the zero hash's hash
    /// (all zero) when stale.
    pub fn spentBy(h: *Host, a: Allocator, txid: [32]u8, vout: u32) !?[32]u8 {
        const f = (try h.latest(a, try facts.spendName(a, txid, vout))) orelse return null;
        return lib.store.bitcoinHash(f.cid).?;
    }

    fn header(ptr: *anyopaque, a: Allocator, height: u32) anyerror!?read.HeaderAt {
        const h: *Host = @ptrCast(@alignCast(ptr));
        const f = (try h.latest(a, try facts.headerHeightName(a, height))) orelse return null;
        if (facts.isZero(f.cid)) return .{ .version = f.version, .cid = f.cid, .header = null };
        const raw = h.blocks.get(f.cid).?;
        const x = try hdr.Header.parse(raw);
        return .{ .version = f.version, .cid = f.cid, .header = .{ .hash = hdr.hash(raw[0..80]), .root = x.merkle_root, .time = x.time, .bits = x.bits } };
    }

    /// The height of a header our best chain has (memory's index by hash): its hash fact names it and
    /// the height fact there names it too.
    fn heightOf(ptr: *anyopaque, a: Allocator, hash: [32]u8) anyerror!?u32 {
        const h: *Host = @ptrCast(@alignCast(ptr));
        const f = (try h.latest(a, try facts.headerHashName(a, hash))) orelse return null;
        var it = h.versions.iterator();
        while (it.next()) |e| if (std.mem.startsWith(u8, e.key_ptr.*, facts.header_height_prefix)) {
            const vs = e.value_ptr.items;
            if (vs.len > 0 and std.mem.eql(u8, vs[vs.len - 1], f.cid)) return std.fmt.parseInt(u32, e.key_ptr.*[facts.header_height_prefix.len..], 10) catch null;
        };
        return null;
    }

    fn tipOf(ptr: *anyopaque, a: Allocator) anyerror!?read.Tip {
        const h: *Host = @ptrCast(@alignCast(ptr));
        const f = (try h.latest(a, facts.tip_name)) orelse return null;
        const rec = try cbor.decode(a, h.blocks.get(f.cid).?);
        return .{ .height = @intCast(rec.getUint("height").?), .hash = try hdr.fromHex(rec.getText("hash").?), .version = f.version, .cid = f.cid };
    }

    fn latestFn(ptr: *anyopaque, a: Allocator, name: []const u8) anyerror!?read.Fact {
        const h: *Host = @ptrCast(@alignCast(ptr));
        return h.latest(a, name);
    }

    pub fn under(h: *Host, a: Allocator, prefix: []const u8) ![]const read.Fact {
        var names: std.ArrayList([]const u8) = .empty;
        var it = h.versions.iterator();
        while (it.next()) |e| if (std.mem.startsWith(u8, e.key_ptr.*, prefix) and e.value_ptr.items.len > 0) try names.append(a, e.key_ptr.*);
        std.mem.sort([]const u8, names.items, {}, struct {
            fn lt(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.lt);
        const out = try a.alloc(read.Fact, names.items.len);
        for (names.items, out) |n, *o| o.* = (try h.latest(a, n)).?;
        return out;
    }

    fn underFn(ptr: *anyopaque, a: Allocator, prefix: []const u8) anyerror![]const read.Fact {
        const h: *Host = @ptrCast(@alignCast(ptr));
        return h.under(a, prefix);
    }

    fn getFn(ptr: *anyopaque, _: Allocator, cid: []const u8) anyerror!?[]const u8 {
        const h: *Host = @ptrCast(@alignCast(ptr));
        return h.blocks.get(cid);
    }

    fn validatedFn(ptr: *anyopaque, txid: [32]u8) anyerror!bool {
        const h: *Host = @ptrCast(@alignCast(ptr));
        return h.validated.contains(txid);
    }

    const vtable = read.Reader.VTable{ .header = header, .height = heightOf, .tip = tipOf, .latest = latestFn, .under = underFn, .get = getFn, .validated = validatedFn };

    /// Commit a part as the host does: every condition first, then every write, or nothing.
    pub fn commit(h: *Host, p: module.Part) !void {
        var first = std.StringHashMap(void).init(h.a);
        for (p.writes) |w| {
            const cur = h.latestCid(w.name);
            const cur_v: u64 = if (cur) |c| c.version else 0;
            if ((try first.getOrPut(w.name)).found_existing) {
                if (cur_v > w.base) return error.Refused; // the next version is absent
                continue;
            }
            if (w.base > 0) {
                const vs = h.versions.get(w.name) orelse return error.Refused;
                if (vs.items.len < w.base or !std.mem.eql(u8, vs.items[w.base - 1], w.was.?)) return error.Refused;
            }
            if (cur_v > w.base) {
                // The next version absent, or already this very record (an idempotent restatement).
                const vs = h.versions.get(w.name).?;
                if (!std.mem.eql(u8, vs.items[w.base], w.cid)) return error.Refused;
            }
        }
        for (p.relied) |r| {
            const vs = h.versions.get(r.name);
            const n: u64 = if (vs) |x| x.items.len else 0;
            if (r.version > 0 and (n < r.version or !std.mem.eql(u8, vs.?.items[r.version - 1], r.cid.?))) return error.Refused;
            if (n > r.version) return error.Refused;
        }
        for (p.blocks) |b| {
            if (h.blocks.contains(b.cid)) continue;
            try h.blocks.put(h.a, try h.a.dupe(u8, b.cid), try h.a.dupe(u8, b.bytes));
        }
        for (p.writes) |w| {
            const g = try h.versions.getOrPut(h.a, w.name);
            if (!g.found_existing) {
                g.key_ptr.* = try h.a.dupe(u8, w.name);
                g.value_ptr.* = .empty;
            }
            if (g.value_ptr.items.len > w.base) continue; // the same record already there
            try g.value_ptr.append(h.a, try h.a.dupe(u8, w.cid));
        }
        h.commits += 1;
    }

    // ------------------------------------------------------------ the host's sequences

    /// An empty chain's block 0.
    pub fn start(h: *Host, a: Allocator, net: lib.chain.Network) !void {
        const out = try module.headers(a, h.reader(), .{ .raws = &.{}, .network = net });
        try h.commit(out.ok.part);
    }

    /// A header write, committed.
    pub fn take(h: *Host, a: Allocator, from: u32, raws: []const []const u8) !module.HeadersOut {
        return h.takeRule(a, from, raws, null);
    }

    pub fn takeRule(h: *Host, a: Allocator, from: u32, raws: []const []const u8, rule: ?lib.chain.Rule) !module.HeadersOut {
        const net = (try read.network(h.reader(), a)).?;
        const out = try module.headersRule(a, h.reader(), .{ .from = from, .raws = raws }, net, rule orelse net.rule());
        switch (out) {
            .err => return out,
            .ok => |x| try h.commit(x.part),
        }
        return out;
    }

    /// A proof for a held transaction: the broadcaster's (`.host`), or a follower route's check
    /// (`.check`, its BUMP's bytes as the BUMP type's object), committed when it passes.
    pub fn proof(h: *Host, a: Allocator, txid: [32]u8, path: []const u8) !module.ProofOut {
        return h.proofFrom(a, txid, path, .host);
    }

    pub fn proofFrom(h: *Host, a: Allocator, txid: [32]u8, path: []const u8, from: module.ProofFrom) !module.ProofOut {
        const out = switch (from) {
            .host => try module.proofBytes(a, h.reader(), txid, path, from),
            .check => switch (try record.takeBump(a, path)) {
                .refused => |r| module.ProofOut{ .refused = r },
                .ok => |x| try module.proofObject(a, h.reader(), txid, try record.bumpObject(a, x.stored.record), from),
            },
        };
        if (out == .ok) try h.commit(out.ok.part);
        return out;
    }

    /// What a BEEF's bytes come to where they enter and at the chain's check (`checkBytes`).
    pub fn check(h: *Host, a: Allocator, bytes: []const u8) !module.Pointed {
        return checkBytes(a, h.reader(), bytes);
    }

    /// What an instance's commit of a BEEF comes to: the check (its blocks the instance's), then the
    /// recording from the chain as it stands, committed. → the refusal, if any.
    pub fn submit(h: *Host, a: Allocator, bytes: []const u8) !?module.Refusal {
        const pass = switch (try h.check(a, bytes)) {
            .refused => |r| return r,
            .pass => |p| p,
        };
        for (pass.verified) |t| try h.validated.put(h.a, t, {});
        return h.recordPass(a, pass);
    }

    pub fn recordPass(h: *Host, a: Allocator, pass: module.Pass) !?module.Refusal {
        var inst = Inst{ .blocks = pass.blocks };
        switch (try module.recordBeef(a, h.reader(), pass.pointer, inst.getter())) {
            .refused => |r| return r,
            .ok => |x| try h.commit(x.part),
        }
        return null;
    }
};

/// An instance's blocks (a pass's), as a getter.
pub const Inst = struct {
    blocks: []const module.Block,
    fn get(ptr: *anyopaque, _: Allocator, cid: []const u8) anyerror!?[]const u8 {
        const s: *Inst = @ptrCast(@alignCast(ptr));
        for (s.blocks) |b| if (std.mem.eql(u8, b.cid, cid)) return b.bytes;
        return null;
    }
    pub fn getter(s: *Inst) read.Blocks {
        return .{ .ptr = s, .getFn = get };
    }
};

/// A BEEF's bytes as they enter and reach the chain: the BEEF type's map (record.take: its refusal as
/// a refusal), the object it hands (record.objectOf over the stored form), then the chain's check of
/// that object (module.pointerOf).
pub fn checkBytes(a: Allocator, r: read.Reader, bytes: []const u8) !module.Pointed {
    const t = switch (try record.take(a, bytes)) {
        .refused => |x| return .{ .refused = x },
        .ok => |x| x,
    };
    return module.pointerOf(a, r, try objectOfBytes(a, t.stored));
}

/// The BEEF object a stored form stands for (record.objectOf over its own blocks).
pub fn objectOfBytes(a: Allocator, s: record.Stored) !lib.cbor.Value {
    var bl = record.BlockList{ .blocks = s.blocks };
    return record.objectOf(a, bl.getter(), s.envelope);
}

/// The BEEF object for a BEEF's bytes (record.take, then record.objectOf); error.Refused when the
/// BEEF type refuses them.
pub fn objectOfWire(a: Allocator, bytes: []const u8) !lib.cbor.Value {
    return switch (try record.take(a, bytes)) {
        .refused => error.Refused,
        .ok => |x| objectOfBytes(a, x.stored),
    };
}
