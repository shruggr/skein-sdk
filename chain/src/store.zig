//! The record store as the wallet sees it: get a block's bytes by CID, put
//! dag-cbor bytes and get their CID, put a block under a CID made here
//! (bitcoin-tx / bitcoin-block: the txid / block hash; index nodes). In the
//! VM this is the `skein` get/put/putblock imports (program.zig); in tests,
//! MemStore.
//!
//! The index maps are the kernel's Merkle search trees (kernel-zig/src/mst.zig,
//! issue #30, shared through build.zig): one persistent ordered map per
//! lookup, its root CID named in the wallet's state record. A step's changes
//! write new nodes along one path per change; `flush` puts the ones a root
//! reaches. Keys are bytes, ordered bytewise; values are the kernel codec's
//! IPLD values (links, bytes, numbers, null).
const std = @import("std");
const bsvz = @import("bsvz");
const cbor = @import("cbor.zig");
pub const mst = @import("mst");

pub const MValue = mst.Value;

/// A fact query (the kernel's `events`, program.zig EVENTS_WANT): one name exactly, or every name
/// it prefixes; `latest`: the last row per name.
pub const FactQuery = struct { name: []const u8, prefix: bool = false, latest: bool = false };

/// One row of a fact query: the fact's name and its record (the kernel's record: `{kind: "event",
/// event, app, …fields}`; MemStore's: `{event, …fields}`).
pub const Fact = struct { name: []const u8, record: cbor.Value };

pub const Store = struct {
    ptr: *anyopaque,
    getFn: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, cid: []const u8) anyerror![]const u8,
    putFn: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, bytes: []const u8) anyerror![]const u8,
    putBlockFn: *const fn (ptr: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void,
    /// Keep a block in the step (the kernel's `keep`: the step's update lists it). Null: keeping
    /// is a no-op.
    keepFn: ?*const fn (ptr: *anyopaque, cid: []const u8) anyerror!void = null,
    /// The kernel's facts (its `events` import, plan-facts-index step 4): the rows a query names, in
    /// version order — in a step the step's own facts too, in a call what is committed.
    eventsFn: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, q: FactQuery) anyerror![]const Fact = null,
    /// A fact (the kernel's `emit`): `{event: <name>, …fields}`, under the app's own name.
    emitFn: ?*const fn (ptr: *anyopaque, arena: std.mem.Allocator, fact: cbor.Value) anyerror!void = null,

    /// The rows of a fact query (null `eventsFn`: error.NoFacts).
    pub fn facts(self: Store, arena: std.mem.Allocator, q: FactQuery) ![]const Fact {
        const f = self.eventsFn orelse return error.NoFacts;
        return f(self.ptr, arena, q);
    }
    /// The latest record under `name` exactly, or null.
    pub fn latest(self: Store, arena: std.mem.Allocator, name: []const u8) !?cbor.Value {
        const rows = try self.facts(arena, .{ .name = name, .latest = true });
        return if (rows.len == 0) null else rows[rows.len - 1].record;
    }
    /// Emit a fact `{event: <name>, …fields}` (null `emitFn`: error.NoFacts).
    pub fn emit(self: Store, arena: std.mem.Allocator, fact: cbor.Value) !void {
        const f = self.emitFn orelse return error.NoFacts;
        return f(self.ptr, arena, fact);
    }

    pub fn keep(self: Store, cid: []const u8) !void {
        if (self.keepFn) |f| try f(self.ptr, cid);
    }
    pub fn get(self: Store, arena: std.mem.Allocator, cid: []const u8) ![]const u8 {
        return self.getFn(self.ptr, arena, cid);
    }
    pub fn put(self: Store, arena: std.mem.Allocator, bytes: []const u8) ![]const u8 {
        return self.putFn(self.ptr, arena, bytes);
    }
    pub fn putBlock(self: Store, cid: []const u8, bytes: []const u8) !void {
        return self.putBlockFn(self.ptr, cid, bytes);
    }
    /// A transaction or a merkle node (bitcoin-tx) or an 80-byte header
    /// (bitcoin-block), under its own CID, and kept (the step's update lists it).
    pub fn putBitcoin(self: Store, arena: std.mem.Allocator, codec: Codec, bytes: []const u8) ![]const u8 {
        const c = try arena.dupe(u8, &bitcoinCid(codec, bytes));
        try self.putBlock(c, bytes);
        try self.keep(c);
        return c;
    }
    /// A block's bytes, or null when the store does not hold it (a sparse tree's missing child).
    pub fn tryGet(self: Store, arena: std.mem.Allocator, cid: []const u8) ?[]const u8 {
        return self.getFn(self.ptr, arena, cid) catch null;
    }
    pub fn getValue(self: Store, arena: std.mem.Allocator, cid: []const u8) !cbor.Value {
        return cbor.decode(arena, try self.get(arena, cid));
    }
    pub fn putValue(self: Store, arena: std.mem.Allocator, v: cbor.Value) ![]const u8 {
        return self.put(arena, try cbor.encode(arena, v));
    }
};

/// bitcoin-block (an 80-byte header), bitcoin-tx (a transaction, or a 64-byte
/// merkle node: IPLD's convention, #42).
pub const Codec = enum(u8) { block = 0xb0, tx = 0xb1 };

/// CIDv1, bitcoin-tx (0xb1) or bitcoin-block (0xb0),
/// dbl-sha2-256 (0x56): the digest is the txid / block hash / merkle hash in
/// internal byte order.
pub fn bitcoinCid(codec: Codec, bytes: []const u8) [37]u8 {
    return hashCid(codec, bsvz.crypto.hash.hash256(bytes).bytes);
}

/// The bitcoin CID naming a hash (a txid, a block hash, a merkle node's hash).
pub fn hashCid(codec: Codec, hash: [32]u8) [37]u8 {
    return .{ 0x01, @intFromEnum(codec), 0x01, 0x56, 0x20 } ++ hash;
}

/// The txid / block hash / merkle hash a bitcoin CID names, or null for any other CID.
pub fn bitcoinHash(cid: []const u8) ?[32]u8 {
    if (cid.len != 37 or cid[0] != 1 or (cid[1] != 0xb0 and cid[1] != 0xb1) or cid[2] != 1 or cid[3] != 0x56 or cid[4] != 0x20) return null;
    return cid[5..37].*;
}


/// An in-memory store for tests: CIDv1 dag-cbor sha2-256, as the runtime names records.
pub const MemStore = struct {
    gpa: std.mem.Allocator,
    blocks: std.StringHashMapUnmanaged([]u8) = .empty,
    /// The facts emitted, in order (the kernel's event index as a native test sees it: one ordering,
    /// committed and pending alike): each name and its record's dag-cbor.
    fact_rows: std.ArrayListUnmanaged(MemFact) = .empty,

    const MemFact = struct { name: []u8, record: []u8 };

    pub fn init(gpa: std.mem.Allocator) MemStore {
        return .{ .gpa = gpa };
    }
    pub fn deinit(self: *MemStore) void {
        var it = self.blocks.iterator();
        while (it.next()) |e| {
            self.gpa.free(e.key_ptr.*);
            self.gpa.free(e.value_ptr.*);
        }
        self.blocks.deinit(self.gpa);
        for (self.fact_rows.items) |f| {
            self.gpa.free(f.name);
            self.gpa.free(f.record);
        }
        self.fact_rows.deinit(self.gpa);
    }
    pub fn store(self: *MemStore) Store {
        return .{ .ptr = self, .getFn = getImpl, .putFn = putImpl, .putBlockFn = putBlockImpl, .keepFn = keepImpl, .eventsFn = eventsImpl, .emitFn = emitImpl };
    }
    /// Its blocks, as a block getter (read.zig).
    pub fn getter(self: *MemStore) @import("read.zig").Blocks {
        return .{ .ptr = self, .getFn = struct {
            fn get(ptr: *anyopaque, a: std.mem.Allocator, cid: []const u8) anyerror!?[]const u8 {
                const ms: *MemStore = @ptrCast(@alignCast(ptr));
                const b = ms.blocks.get(cid) orelse return null;
                return try a.dupe(u8, b);
            }
        }.get };
    }
    /// How many facts were emitted (tests: "nothing new").
    pub fn factCount(self: *const MemStore) usize {
        return self.fact_rows.items.len;
    }
    fn emitImpl(ptr: *anyopaque, arena: std.mem.Allocator, fact: cbor.Value) anyerror!void {
        _ = arena;
        const self: *MemStore = @ptrCast(@alignCast(ptr));
        const name = fact.getText("event") orelse return error.BadFact;
        var tmp = std.heap.ArenaAllocator.init(self.gpa);
        defer tmp.deinit();
        const bytes = try cbor.encode(tmp.allocator(), fact);
        const n = try self.gpa.dupe(u8, name);
        errdefer self.gpa.free(n);
        try self.fact_rows.append(self.gpa, .{ .name = n, .record = try self.gpa.dupe(u8, bytes) });
    }
    fn eventsImpl(ptr: *anyopaque, arena: std.mem.Allocator, q: FactQuery) anyerror![]const Fact {
        const self: *MemStore = @ptrCast(@alignCast(ptr));
        var out: std.ArrayList(Fact) = .empty;
        var k = self.fact_rows.items.len;
        // Newest first when only the last per name is wanted; reversed back to version order below.
        var seen = std.StringHashMap(void).init(arena);
        if (q.latest) {
            while (k > 0) {
                k -= 1;
                const f = self.fact_rows.items[k];
                if (!(if (q.prefix) std.mem.startsWith(u8, f.name, q.name) else std.mem.eql(u8, f.name, q.name))) continue;
                if ((try seen.getOrPut(f.name)).found_existing) continue;
                try out.append(arena, .{ .name = try arena.dupe(u8, f.name), .record = try cbor.decode(arena, try arena.dupe(u8, f.record)) });
            }
            std.mem.reverse(Fact, out.items);
            return out.items;
        }
        for (self.fact_rows.items) |f| {
            if (!(if (q.prefix) std.mem.startsWith(u8, f.name, q.name) else std.mem.eql(u8, f.name, q.name))) continue;
            try out.append(arena, .{ .name = try arena.dupe(u8, f.name), .record = try cbor.decode(arena, try arena.dupe(u8, f.record)) });
        }
        return out.items;
    }
    /// The kernel's `keep`: a block not in the store is refused.
    fn keepImpl(ptr: *anyopaque, cid: []const u8) anyerror!void {
        const self: *MemStore = @ptrCast(@alignCast(ptr));
        if (!self.blocks.contains(cid)) return error.NotFound;
    }
    fn getImpl(ptr: *anyopaque, arena: std.mem.Allocator, cid: []const u8) anyerror![]const u8 {
        const self: *MemStore = @ptrCast(@alignCast(ptr));
        const b = self.blocks.get(cid) orelse return error.NotFound;
        return arena.dupe(u8, b);
    }
    fn putImpl(ptr: *anyopaque, arena: std.mem.Allocator, bytes: []const u8) anyerror![]const u8 {
        const self: *MemStore = @ptrCast(@alignCast(ptr));
        // As the runtime does: decode and re-encode canonically, then hash.
        var tmp = std.heap.ArenaAllocator.init(self.gpa);
        defer tmp.deinit();
        const canon = try cbor.encode(tmp.allocator(), try cbor.decode(tmp.allocator(), bytes));
        const cid = cbor.cidOf(canon);
        try self.hold(&cid, canon);
        return arena.dupe(u8, &cid);
    }
    /// As the kernel's putblock: the bytes must hash to the CID (bitcoin-tx,
    /// bitcoin-block, dag-cbor sha2-256 — index nodes — raw sha2-256, or git-raw sha1).
    fn putBlockImpl(ptr: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void {
        const self: *MemStore = @ptrCast(@alignCast(ptr));
        if (bitcoinHash(cid)) |h| {
            if (cid[1] == 0xb0 and bytes.len != 80) return error.HashMismatch;
            if (!std.mem.eql(u8, &h, &bsvz.crypto.hash.hash256(bytes).bytes)) return error.HashMismatch;
        } else if (cid.len == 36 and std.mem.eql(u8, cid[0..4], &.{ 0x01, 0x71, 0x12, 0x20 })) {
            if (!std.mem.eql(u8, cid, &cbor.cidOf(bytes))) return error.HashMismatch;
        } else if (cid.len == 36 and std.mem.eql(u8, cid[0..4], &.{ 0x01, 0x55, 0x12, 0x20 })) {
            // raw, sha2-256: a BUMP's bytes as received (shruggr/skein#121, record.zig).
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(bytes, &d, .{});
            if (!std.mem.eql(u8, cid[4..36], &d)) return error.HashMismatch;
        } else if (cid.len == 24 and std.mem.eql(u8, cid[0..4], &.{ 0x01, 0x78, 0x11, 0x14 })) {
            // git-raw, sha1: an image tree's objects (shruggr/skein#132).
            var d: [20]u8 = undefined;
            std.crypto.hash.Sha1.hash(bytes, &d, .{});
            if (!std.mem.eql(u8, cid[4..24], &d)) return error.HashMismatch;
        } else return error.UnsupportedCid;
        try self.hold(cid, bytes);
    }
    fn hold(self: *MemStore, cid: []const u8, bytes: []const u8) !void {
        if (self.blocks.contains(cid)) return;
        const k = try self.gpa.dupe(u8, cid);
        errdefer self.gpa.free(k);
        try self.blocks.put(self.gpa, k, try self.gpa.dupe(u8, bytes));
    }
    pub fn count(self: *const MemStore) usize {
        return self.blocks.count();
    }
};

// ---------------------------------------------------------------- index maps

/// The node store a wallet's maps share for one step (an MST forest over the
/// Store): nodes are read with `get`; new ones wait until `flush`.
pub const Maps = struct {
    arena: std.mem.Allocator,
    store: Store,
    forest: mst.Forest,

    pub fn create(arena: std.mem.Allocator, s: Store) !*Maps {
        const m = try arena.create(Maps);
        m.* = .{ .arena = arena, .store = s, .forest = undefined };
        m.forest = mst.Forest.init(arena, .{ .ctx = m, .get = blocksGet });
        return m;
    }

    fn blocksGet(ctx: *anyopaque, a: std.mem.Allocator, cid: []const u8) anyerror!?[]u8 {
        const m: *Maps = @ptrCast(@alignCast(ctx));
        return @constCast(try m.store.get(a, cid));
    }
    fn sinkPut(ctx: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void {
        const m: *Maps = @ptrCast(@alignCast(ctx));
        try m.store.putBlock(cid, bytes);
    }

    /// Where a node goes when it is written: the store (`putblock`).
    pub fn sink(self: *Maps) mst.Forest.Sink {
        return .{ .ctx = self, .put = sinkPut };
    }

    pub fn map(self: *Maps, root: ?[]const u8) Map {
        return .{ .maps = self, .root = root };
    }
};

/// One persistent ordered map: its root (null: empty) and the forest it lives in.
pub const Map = struct {
    maps: *Maps,
    root: ?[]const u8,
    dirty: bool = false,

    fn f(self: *Map) *mst.Forest {
        return &self.maps.forest;
    }

    pub fn get(self: *Map, key: []const u8) !?MValue {
        return self.f().get(self.maps.arena, self.root, key);
    }
    /// The link stored under key (a CID), or null.
    pub fn link(self: *Map, key: []const u8) !?[]const u8 {
        const v = (try self.get(key)) orelse return null;
        return if (v == .cid) v.cid else error.BadIndex;
    }
    pub fn has(self: *Map, key: []const u8) !bool {
        return (try self.get(key)) != null;
    }
    pub fn put(self: *Map, key: []const u8, v: MValue) !void {
        const r = try self.f().put(self.root, key, v);
        if (!eqLink(r, self.root)) self.dirty = true;
        self.root = r;
    }
    pub fn putLink(self: *Map, key: []const u8, cid: []const u8) !void {
        return self.put(key, .{ .cid = cid });
    }
    /// A set member: key → null.
    pub fn add(self: *Map, key: []const u8) !void {
        return self.put(key, .null);
    }
    pub fn remove(self: *Map, key: []const u8) !bool {
        const r = try self.f().delete(self.root, key);
        const had = !eqLink(r, self.root);
        self.dirty = self.dirty or had;
        self.root = r;
        return had;
    }
    /// Every entry whose key starts with `prefix` (all of them for ""), in key order.
    pub fn prefixed(self: *Map, prefix: []const u8) ![]mst.KV {
        var out = std.array_list.Managed(mst.KV).init(self.maps.arena);
        if (prefix.len == 0) {
            try self.f().range(self.maps.arena, self.root, null, null, &out);
        } else try self.f().prefixed(self.maps.arena, self.root, prefix, &out);
        return out.items;
    }
    /// Every entry whose key is at least `lo`, in key order.
    pub fn from(self: *Map, lo: []const u8) ![]mst.KV {
        var out = std.array_list.Managed(mst.KV).init(self.maps.arena);
        try self.f().range(self.maps.arena, self.root, lo, null, &out);
        return out.items;
    }
    /// Every entry with lo <= key < hi, in key order.
    pub fn range(self: *Map, lo: []const u8, hi: []const u8) ![]mst.KV {
        var out = std.array_list.Managed(mst.KV).init(self.maps.arena);
        try self.f().range(self.maps.arena, self.root, lo, hi, &out);
        return out.items;
    }
    /// The entries with lo <= key < hi (null: unbounded), greatest first, at most `limit` (0.15.0):
    /// a page stepped backward from the window's end, reading no more of the map than it gives.
    pub fn rangeBack(self: *Map, lo: ?[]const u8, hi: ?[]const u8, limit: usize) ![]mst.KV {
        var out = std.array_list.Managed(mst.KV).init(self.maps.arena);
        try self.f().rangeBack(self.maps.arena, self.root, lo, hi, limit, &out);
        return out.items;
    }
    /// The entry with the greatest key at or below `key`, or null: one descent.
    pub fn floor(self: *Map, key: []const u8) !?mst.KV {
        return self.f().floor(self.maps.arena, self.root, key);
    }
    pub fn count(self: *Map) !usize {
        return self.f().count(self.root);
    }
    /// The greatest key, or null for an empty map: the rightmost path.
    pub fn last(self: *Map) !?[]const u8 {
        var cur = self.root orelse return null;
        while (true) {
            const n = try self.f().load(cur);
            const e = n.entries[n.entries.len - 1];
            cur = e.right orelse return e.key;
        }
    }
    /// Put every new node this map's root reaches.
    pub fn flush(self: *Map) !void {
        try self.f().flush(self.root, .{ .ctx = self.maps, .put = Maps.sinkPut });
    }
};

fn eqLink(x: ?[]const u8, y: ?[]const u8) bool {
    if (x == null or y == null) return x == null and y == null;
    return std.mem.eql(u8, x.?, y.?);
}

// ---------------------------------------------------------------- keys

pub fn be32(n: u32) [4]u8 {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, n, .big);
    return b;
}

/// txid (internal byte order) ‖ vout (4 bytes, big-endian).
pub fn outpointKey(txid: [32]u8, vout: u32) [36]u8 {
    return txid ++ be32(vout);
}

pub fn outpointOf(key: []const u8) !struct { txid: [32]u8, vout: u32 } {
    if (key.len != 36) return error.BadIndex;
    return .{ .txid = key[0..32].*, .vout = std.mem.readInt(u32, key[32..36], .big) };
}

/// A string as a key prefix: its length (one byte, so names up to 255 bytes) and bytes.
pub fn nameKey(arena: std.mem.Allocator, name: []const u8, rest: []const []const u8) ![]u8 {
    if (name.len > 255) return error.NameTooLong;
    var out: std.ArrayList(u8) = .empty;
    try out.append(arena, @intCast(name.len));
    try out.appendSlice(arena, name);
    for (rest) |r| try out.appendSlice(arena, r);
    return out.toOwnedSlice(arena);
}

test "maps: MST over the store, persistent across steps" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const maps = try Maps.create(a, ms.store());
    var m = maps.map(null);
    var i: u32 = 0;
    while (i < 300) : (i += 1) try m.putLink(&be32(i), &cbor.cidOf(&be32(i)));
    try std.testing.expectEqual(@as(usize, 300), try m.count());
    try std.testing.expectEqualSlices(u8, &be32(299), (try m.last()).?);
    try m.flush();
    // A fresh forest (the next step) reads the same map from its root.
    const maps2 = try Maps.create(a, ms.store());
    var m2 = maps2.map(m.root);
    try std.testing.expectEqualSlices(u8, &cbor.cidOf(&be32(7)), (try m2.link(&be32(7))).?);
    try std.testing.expect(try m2.remove(&be32(299)));
    try std.testing.expect(!(try m2.remove(&be32(299))));
    try std.testing.expectEqualSlices(u8, &be32(298), (try m2.last()).?);
    try std.testing.expectEqual(@as(usize, 298 - 256 + 1), (try m2.prefixed(&.{ 0, 0, 1 })).len);
    // range: lo <= key < hi
    const r = try m2.range(&be32(10), &be32(20));
    try std.testing.expectEqual(@as(usize, 10), r.len);
    try std.testing.expectEqualSlices(u8, &be32(10), r[0].key);
    try std.testing.expectEqualSlices(u8, &be32(19), r[9].key);
    try std.testing.expectEqual(@as(usize, 0), (try m2.range(&be32(20), &be32(20))).len);
    // floor: exact, between (299 is gone), below the first, empty
    try std.testing.expectEqualSlices(u8, &be32(7), (try m2.floor(&be32(7))).?.key);
    try std.testing.expectEqualSlices(u8, &be32(298), (try m2.floor(&be32(1000))).?.key);
    try std.testing.expect((try m2.floor(&.{ 0, 0 })) == null);
    // rangeBack: greatest first, the limit, the bounds
    const b = try m2.rangeBack(&be32(10), &be32(20), 3);
    try std.testing.expectEqual(@as(usize, 3), b.len);
    try std.testing.expectEqualSlices(u8, &be32(19), b[0].key);
    try std.testing.expectEqualSlices(u8, &be32(17), b[2].key);
    try std.testing.expectEqualSlices(u8, &be32(298), (try m2.rangeBack(null, null, 1))[0].key);
    try std.testing.expectEqual(@as(usize, 10), (try m2.rangeBack(&be32(10), &be32(20), 100)).len);
    var empty = maps2.map(null);
    try std.testing.expect((try empty.floor(&be32(1))) == null);
    try std.testing.expectEqual(@as(usize, 0), (try empty.range(&be32(0), &be32(9))).len);
}
