// Persistent ordered maps as Merkle search trees (issue #30): dag-cbor blocks
// in the store, updated copy-on-write — each change writes new nodes along one
// path, every other node is shared with the previous version.
//
// Canonical: the tree for a set of (key, value) pairs is one tree whatever
// order they were put in (or deleted), so a map's root CID is a function of
// its contents. A key's level is the number of leading zero 5-bit groups of
// sha2-256(key) (P = 1/32 per level: fan-out ~32). A tree is the node holding
// every key of the highest level present, in key order, and between and
// around them the trees of the keys in each gap (levels below). A node with
// no keys is not written: it is its one subtree. Keys order bytewise
// (memcmp, shorter first on a tie), so a map answers range and prefix scans:
// composite keys (a CID ‖ a big-endian number ‖ a CID …) make one map per
// query shape.
//
// A node is the dag-cbor array [left, [[key, value, right] …]]: left and each
// right are a subtree's CID or null; key is bytes; value any IPLD value.
//
// Nothing here knows SQLite or the kernel: nodes are read through `Blocks`
// (get by CID) and new ones collect in `pending` until the owner flushes the
// ones a root reaches; it needs only cbor.zig and cid.zig. The wallet (#29)
// uses this file as the SDK module `mst` (build.zig) for the
// wallet's index maps: inside the VM its Blocks are the `skein` get import
// and a flush is one `putblock` per pending node.
const std = @import("std");
const cbor = @import("cbor");
const cidm = @import("cid");
/// Exported for users of this file as a library module (the wallet, #29; skein's kernel).
pub const Value = cbor.Value;
pub const codec = cbor;

pub const Blocks = struct {
    ctx: *anyopaque,
    get: *const fn (ctx: *anyopaque, a: std.mem.Allocator, cid: []const u8) anyerror!?[]u8,
};

pub const Entry = struct { key: []const u8, value: Value, right: ?[]const u8 };

pub const Node = struct {
    level: u8,
    left: ?[]const u8,
    entries: []const Entry,

    fn gapBefore(n: *const Node, i: usize) ?[]const u8 {
        return if (i == 0) n.left else n.entries[i - 1].right;
    }
};

pub const KV = struct { key: []u8, value: Value };

/// sha2-256(key)'s leading zero 5-bit groups.
pub fn level(key: []const u8) u8 {
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(key, &d, .{});
    var bit: usize = 0;
    while (bit < 255) : (bit += 1) {
        if ((d[bit / 8] >> @intCast(7 - bit % 8)) & 1 != 0) break;
    }
    return @intCast(bit / 5);
}

fn lt(a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// The node store the maps share: a cache of decoded nodes and the nodes
/// written since the last flush. Roots it returns live until `reset`.
pub const Forest = struct {
    gpa: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    blocks: Blocks,
    cache: std.StringHashMapUnmanaged(*const Node) = .empty,
    /// New nodes: CID → bytes, owned by gpa.
    pending: std.StringHashMapUnmanaged([]u8) = .empty,
    /// Counters: nodes and bytes handed to a sink by flush (and build). 64 bits, not usize: an index
    /// that writes more than 4 GiB over its life in wasm32 must count on, not trap (WP-S2).
    flushed_nodes: u64 = 0,
    flushed_bytes: u64 = 0,

    pub fn init(gpa: std.mem.Allocator, blocks: Blocks) Forest {
        return .{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa), .blocks = blocks };
    }

    pub fn deinit(f: *Forest) void {
        f.dropPending();
        f.pending.deinit(f.gpa);
        f.arena.deinit();
    }

    fn al(f: *Forest) std.mem.Allocator {
        return f.arena.allocator();
    }

    fn dropPending(f: *Forest) void {
        var it = f.pending.iterator();
        while (it.next()) |e| {
            f.gpa.free(e.key_ptr.*);
            f.gpa.free(e.value_ptr.*);
        }
        f.pending.clearRetainingCapacity();
    }

    /// Forget the cache and everything allocated for it (roots included: copy
    /// them first). Pending nodes stay unless `drop_pending`.
    pub fn reset(f: *Forest, drop_pending: bool) void {
        if (drop_pending) f.dropPending();
        f.cache = .empty;
        _ = f.arena.reset(.retain_capacity);
    }

    // ------------------------------------------------------------ nodes

    pub fn load(f: *Forest, cid: []const u8) !*const Node {
        if (f.cache.get(cid)) |n| return n;
        const a = f.al();
        const bytes = f.pending.get(cid) orelse (try f.blocks.get(f.blocks.ctx, a, cid)) orelse return error.MissingNode;
        const v = try cbor.decode(a, bytes);
        if (v != .array or v.array.len != 2 or v.array[1] != .array) return error.BadNode;
        const left = try link(v.array[0]);
        const es = try a.alloc(Entry, v.array[1].array.len);
        for (v.array[1].array, es) |x, *e| {
            if (x != .array or x.array.len != 3 or x.array[0] != .bytes) return error.BadNode;
            e.* = .{ .key = x.array[0].bytes, .value = x.array[1], .right = try link(x.array[2]) };
        }
        if (es.len == 0) return error.BadNode;
        const n = try a.create(Node);
        n.* = .{ .level = level(es[0].key), .left = left, .entries = es };
        try f.cache.put(a, try a.dupe(u8, cid), n);
        return n;
    }

    fn link(v: Value) !?[]const u8 {
        return switch (v) {
            .null => null,
            .cid => |c| c,
            else => error.BadNode,
        };
    }

    /// The node [left, entries] as a tree: its CID, or `left` when it has no entries.
    fn make(f: *Forest, left: ?[]const u8, entries: []const Entry) !?[]const u8 {
        if (entries.len == 0) return left;
        const a = f.al();
        const items = try a.alloc(Value, entries.len);
        for (entries, items) |e, *x| {
            const t = try a.alloc(Value, 3);
            t[0] = .{ .bytes = e.key };
            t[1] = e.value;
            t[2] = if (e.right) |r| .{ .cid = r } else .null;
            x.* = .{ .array = t };
        }
        const pair = try a.alloc(Value, 2);
        pair[0] = if (left) |l| .{ .cid = l } else .null;
        pair[1] = .{ .array = items };
        const blk = try cbor.block(a, .{ .array = pair });
        if (f.cache.contains(blk.cid)) return blk.cid;
        if (!f.pending.contains(blk.cid)) {
            const k = try f.gpa.dupe(u8, blk.cid);
            errdefer f.gpa.free(k);
            const b = try f.gpa.dupe(u8, blk.bytes);
            errdefer f.gpa.free(b);
            try f.pending.put(f.gpa, k, b);
        }
        const n = try a.create(Node);
        n.* = .{ .level = level(entries[0].key), .left = left, .entries = try a.dupe(Entry, entries) };
        try f.cache.put(a, blk.cid, n);
        return blk.cid;
    }

    /// First index whose key is >= key.
    fn search(n: *const Node, key: []const u8) usize {
        var lo: usize = 0;
        var hi: usize = n.entries.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (lt(n.entries[mid].key, key)) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// `n` with the gap before entry i replaced by `g`.
    fn withGap(f: *Forest, n: *const Node, i: usize, g: ?[]const u8) !?[]const u8 {
        if (i == 0) return f.make(g, n.entries);
        const es = try f.al().dupe(Entry, n.entries);
        es[i - 1].right = g;
        return f.make(n.left, es);
    }

    // ------------------------------------------------------------ reads

    /// The value under `key`, copied into `a`; null if absent.
    pub fn get(f: *Forest, a: std.mem.Allocator, root: ?[]const u8, key: []const u8) !?Value {
        var cur = root;
        while (cur) |c| {
            const n = try f.load(c);
            const i = search(n, key);
            if (i < n.entries.len and std.mem.eql(u8, n.entries[i].key, key)) return try clone(a, n.entries[i].value);
            cur = n.gapBefore(i);
        }
        return null;
    }

    /// The entry with the greatest key <= `key`, copied into `a`; null when
    /// every key is above it (or the tree is empty). One descent: in each
    /// node the key just below `key` is the best so far, and the gap before
    /// `key`'s position holds every key between it and `key`.
    pub fn floor(f: *Forest, a: std.mem.Allocator, root: ?[]const u8, key: []const u8) !?KV {
        var best: ?Entry = null;
        var cur = root;
        while (cur) |c| {
            const n = try f.load(c);
            const i = search(n, key);
            if (i < n.entries.len and std.mem.eql(u8, n.entries[i].key, key)) {
                best = n.entries[i];
                break;
            }
            if (i > 0) best = n.entries[i - 1];
            cur = n.gapBefore(i);
        }
        const e = best orelse return null;
        return .{ .key = try a.dupe(u8, e.key), .value = try clone(a, e.value) };
    }

    /// Every entry with lo <= key < hi (null: unbounded), in key order, copied into `a`.
    pub fn range(f: *Forest, a: std.mem.Allocator, root: ?[]const u8, lo: ?[]const u8, hi: ?[]const u8, out: *std.array_list.Managed(KV)) !void {
        const c = root orelse return;
        const n = try f.load(c);
        const len = n.entries.len;
        var j: usize = 0;
        while (j <= len) : (j += 1) {
            // The gap before entry j: keys in (entries[j-1], entries[j]).
            const gap_lo_ok = j == len or lo == null or lt(lo.?, n.entries[j].key);
            const gap_hi_ok = j == 0 or hi == null or lt(n.entries[j - 1].key, hi.?);
            if (gap_lo_ok and gap_hi_ok) try f.range(a, n.gapBefore(j), lo, hi, out);
            if (j == len) break;
            const k = n.entries[j].key;
            if (hi != null and !lt(k, hi.?)) break;
            if (lo == null or !lt(k, lo.?)) try out.append(.{ .key = try a.dupe(u8, k), .value = try clone(a, n.entries[j].value) });
        }
    }

    /// The entries with lo <= key < hi (null: unbounded), GREATEST FIRST, at most `limit` of them,
    /// copied into `a` (appended to `out`; it stops when `out` holds `limit`). A backward step from
    /// the window's end: the walk goes right to left and returns at the `limit`-th entry or the
    /// first key below `lo`, so it reads the nodes on the way to the entries it gives, never the
    /// rest of the window.
    pub fn rangeBack(f: *Forest, a: std.mem.Allocator, root: ?[]const u8, lo: ?[]const u8, hi: ?[]const u8, limit: usize, out: *std.array_list.Managed(KV)) !void {
        if (out.items.len >= limit) return;
        const c = root orelse return;
        const n = try f.load(c);
        var j: usize = n.entries.len;
        while (true) {
            // The gap before entry j: keys in (entries[j-1], entries[j]).
            const gap_lo_ok = j == n.entries.len or lo == null or lt(lo.?, n.entries[j].key);
            const gap_hi_ok = j == 0 or hi == null or lt(n.entries[j - 1].key, hi.?);
            if (gap_lo_ok and gap_hi_ok) try f.rangeBack(a, n.gapBefore(j), lo, hi, limit, out);
            if (out.items.len >= limit or j == 0) return;
            j -= 1;
            const k = n.entries[j].key;
            if (lo != null and lt(k, lo.?)) return;
            if (hi == null or lt(k, hi.?)) {
                try out.append(.{ .key = try a.dupe(u8, k), .value = try clone(a, n.entries[j].value) });
                if (out.items.len >= limit) return;
            }
        }
    }

    /// The entries with lo <= key < hi (null: unbounded), LEAST FIRST, at most `limit` of them,
    /// copied into `a` (appended to `out`; it stops when `out` holds `limit`): rangeBack's twin. A
    /// forward step from the window's start: the walk goes left to right and returns at the
    /// `limit`-th entry or the first key at or above `hi`, so it reads the nodes on the way to the
    /// entries it gives, never the rest of the window (WP-S2).
    pub fn rangeFirst(f: *Forest, a: std.mem.Allocator, root: ?[]const u8, lo: ?[]const u8, hi: ?[]const u8, limit: usize, out: *std.array_list.Managed(KV)) !void {
        if (out.items.len >= limit) return;
        const c = root orelse return;
        const n = try f.load(c);
        const len = n.entries.len;
        var j: usize = 0;
        while (j <= len) : (j += 1) {
            // The gap before entry j: keys in (entries[j-1], entries[j]).
            const gap_lo_ok = j == len or lo == null or lt(lo.?, n.entries[j].key);
            const gap_hi_ok = j == 0 or hi == null or lt(n.entries[j - 1].key, hi.?);
            if (gap_lo_ok and gap_hi_ok) try f.rangeFirst(a, n.gapBefore(j), lo, hi, limit, out);
            if (out.items.len >= limit or j == len) return;
            const k = n.entries[j].key;
            if (hi != null and !lt(k, hi.?)) return;
            if (lo == null or !lt(k, lo.?)) {
                try out.append(.{ .key = try a.dupe(u8, k), .value = try clone(a, n.entries[j].value) });
                if (out.items.len >= limit) return;
            }
        }
    }

    /// Every entry whose key starts with `prefix` (any length: the scan's upper bound is allocated
    /// from `a`, as long as the prefix; 0.21.1 — a fixed 256-byte buffer overran on a longer one).
    pub fn prefixed(f: *Forest, a: std.mem.Allocator, root: ?[]const u8, prefix: []const u8, out: *std.array_list.Managed(KV)) !void {
        const hi_buf = try a.alloc(u8, prefix.len);
        return f.range(a, root, prefix, successor(hi_buf, prefix), out);
    }

    pub fn count(f: *Forest, root: ?[]const u8) !usize {
        const c = root orelse return 0;
        const n = try f.load(c);
        var total: usize = n.entries.len + try f.count(n.left);
        for (n.entries) |e| total += try f.count(e.right);
        return total;
    }

    // ------------------------------------------------------------ writes

    /// The tree with key → value (replacing any value there). The key and value are copied.
    pub fn put(f: *Forest, root: ?[]const u8, key: []const u8, value: Value) !?[]const u8 {
        const a = f.al();
        const k = try a.dupe(u8, key);
        const v = try clone(a, value);
        return f.putAt(root, k, level(k), v);
    }

    /// The tree holding exactly `entries` (keys strictly increasing), built
    /// bottom-up in one pass and handed to `sink` node by node as it is
    /// made: the same root as putting them one by one (a tree is a function
    /// of its contents), without the nodes each put would write and drop on
    /// the way, and without holding the tree in memory (nothing pending,
    /// nothing cached) — a map of a million keys from nothing
    /// (shruggr/skein#132: an image's header chain). The root's CID is in
    /// the forest's arena.
    pub fn build(f: *Forest, entries: []const KV, sink: Sink) !?[]const u8 {
        const levels = try f.gpa.alloc(u8, entries.len);
        defer f.gpa.free(levels);
        for (entries, levels, 0..) |e, *l, i| {
            if (i > 0 and !lt(entries[i - 1].key, e.key)) return error.NotSorted;
            l.* = level(e.key);
        }
        var scratch = std.heap.ArenaAllocator.init(f.gpa);
        defer scratch.deinit();
        return f.buildRange(entries, levels, sink, &scratch);
    }

    /// The tree of a run of sorted entries: the keys of its highest level in
    /// one node, the runs between them its subtrees; the node encoded as
    /// `make` encodes it, put, and only its CID kept.
    fn buildRange(f: *Forest, entries: []const KV, levels: []const u8, sink: Sink, scratch: *std.heap.ArenaAllocator) !?[]const u8 {
        if (entries.len == 0) return null;
        const top = std.mem.max(u8, levels);
        var n: usize = 0;
        for (levels) |l| n += @intFromBool(l == top);
        const rights = try f.gpa.alloc(?[]const u8, n);
        defer f.gpa.free(rights);
        const keys = try f.gpa.alloc(usize, n);
        defer f.gpa.free(keys);
        var left: ?[]const u8 = null;
        var j: usize = 0;
        var start: usize = 0;
        for (levels, 0..) |l, i| {
            if (l != top) continue;
            const gap = try f.buildRange(entries[start..i], levels[start..i], sink, scratch);
            if (j == 0) left = gap else rights[j - 1] = gap;
            keys[j] = i;
            j += 1;
            start = i + 1;
        }
        rights[j - 1] = try f.buildRange(entries[start..], levels[start..], sink, scratch);
        defer _ = scratch.reset(.retain_capacity);
        const a = scratch.allocator();
        const items = try a.alloc(Value, n);
        for (keys, rights, items) |k, r, *x| {
            const t = try a.alloc(Value, 3);
            t[0] = .{ .bytes = entries[k].key };
            t[1] = entries[k].value;
            t[2] = if (r) |c| .{ .cid = c } else .null;
            x.* = .{ .array = t };
        }
        const pair = try a.alloc(Value, 2);
        pair[0] = if (left) |l| .{ .cid = l } else .null;
        pair[1] = .{ .array = items };
        const blk = try cbor.block(a, .{ .array = pair });
        try sink.put(sink.ctx, blk.cid, blk.bytes);
        f.flushed_nodes += 1;
        f.flushed_bytes += blk.bytes.len;
        return try f.al().dupe(u8, blk.cid);
    }

    fn putAt(f: *Forest, root: ?[]const u8, key: []const u8, lvl: u8, value: Value) !?[]const u8 {
        const c = root orelse return f.make(null, &.{.{ .key = key, .value = value, .right = null }});
        const n = try f.load(c);
        if (lvl > n.level) {
            const s = try f.split(c, key);
            return f.make(s[0], &.{.{ .key = key, .value = value, .right = s[1] }});
        }
        const i = search(n, key);
        if (lvl < n.level) return f.withGap(n, i, try f.putAt(n.gapBefore(i), key, lvl, value));
        const a = f.al();
        if (i < n.entries.len and std.mem.eql(u8, n.entries[i].key, key)) {
            if (cbor.eql(n.entries[i].value, value)) return c;
            const es = try a.dupe(Entry, n.entries);
            es[i].value = value;
            return f.make(n.left, es);
        }
        const s = try f.split(n.gapBefore(i), key);
        const es = try a.alloc(Entry, n.entries.len + 1);
        @memcpy(es[0..i], n.entries[0..i]);
        es[i] = .{ .key = key, .value = value, .right = s[1] };
        @memcpy(es[i + 1 ..], n.entries[i..]);
        if (i == 0) return f.make(s[0], es);
        es[i - 1].right = s[0];
        return f.make(n.left, es);
    }

    /// The tree's keys below `key` and above it, as two trees (`key` is not in it).
    fn split(f: *Forest, root: ?[]const u8, key: []const u8) ![2]?[]const u8 {
        const c = root orelse return .{ null, null };
        const n = try f.load(c);
        const i = search(n, key);
        const s = try f.split(n.gapBefore(i), key);
        var left: ?[]const u8 = s[0];
        if (i > 0) {
            const es = try f.al().dupe(Entry, n.entries[0..i]);
            es[i - 1].right = s[0];
            left = try f.make(n.left, es);
        }
        const right = try f.make(s[1], n.entries[i..]);
        return .{ left, right };
    }

    /// The tree without `key` (the same root if it was not there).
    pub fn delete(f: *Forest, root: ?[]const u8, key: []const u8) !?[]const u8 {
        return f.deleteAt(root, key, level(key));
    }

    fn deleteAt(f: *Forest, root: ?[]const u8, key: []const u8, lvl: u8) !?[]const u8 {
        const c = root orelse return null;
        const n = try f.load(c);
        if (lvl > n.level) return c;
        const i = search(n, key);
        if (lvl < n.level) {
            const g = n.gapBefore(i);
            const ng = try f.deleteAt(g, key, lvl);
            if (eqLink(g, ng)) return c;
            return f.withGap(n, i, ng);
        }
        if (i >= n.entries.len or !std.mem.eql(u8, n.entries[i].key, key)) return c;
        const merged = try f.merge(n.gapBefore(i), n.entries[i].right);
        const a = f.al();
        const es = try a.alloc(Entry, n.entries.len - 1);
        @memcpy(es[0..i], n.entries[0..i]);
        @memcpy(es[i..], n.entries[i + 1 ..]);
        if (i == 0) return f.make(merged, es);
        es[i - 1].right = merged;
        return f.make(n.left, es);
    }

    /// One tree of two, every key of `x` below every key of `y`.
    fn merge(f: *Forest, x: ?[]const u8, y: ?[]const u8) !?[]const u8 {
        const xc = x orelse return y;
        const yc = y orelse return x;
        const nx = try f.load(xc);
        const ny = try f.load(yc);
        const a = f.al();
        if (nx.level > ny.level) {
            const last = nx.entries.len - 1;
            const es = try a.dupe(Entry, nx.entries);
            es[last].right = try f.merge(nx.entries[last].right, yc);
            return f.make(nx.left, es);
        }
        if (ny.level > nx.level) return f.make(try f.merge(xc, ny.left), ny.entries);
        const last = nx.entries.len - 1;
        const es = try a.alloc(Entry, nx.entries.len + ny.entries.len);
        @memcpy(es[0..nx.entries.len], nx.entries);
        @memcpy(es[nx.entries.len..], ny.entries);
        es[last].right = try f.merge(nx.entries[last].right, ny.left);
        return f.make(nx.left, es);
    }

    // ------------------------------------------------------------ flush

    pub const Sink = struct {
        ctx: *anyopaque,
        put: *const fn (ctx: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void,
    };

    /// Hand every pending node `root` reaches to `sink` (and forget it as pending).
    pub fn flush(f: *Forest, root: ?[]const u8, sink: Sink) !void {
        const c = root orelse return;
        const kv = f.pending.fetchRemove(c) orelse return; // already stored: so is all below it
        defer {
            f.gpa.free(kv.key);
            f.gpa.free(kv.value);
        }
        try sink.put(sink.ctx, kv.key, kv.value);
        f.flushed_nodes += 1;
        f.flushed_bytes += kv.value.len;
        const n = try f.load(kv.key);
        try f.flush(n.left, sink);
        for (n.entries) |e| try f.flush(e.right, sink);
    }
};

fn eqLink(x: ?[]const u8, y: ?[]const u8) bool {
    if (x == null or y == null) return x == null and y == null;
    return std.mem.eql(u8, x.?, y.?);
}

/// The least byte string above every string with this prefix; null if none (an empty prefix, or
/// one of 0xff bytes only: no string is above them all). `buf` is at least as long as the prefix.
pub fn successor(buf: []u8, prefix: []const u8) ?[]const u8 {
    std.debug.assert(buf.len >= prefix.len);
    var n = prefix.len;
    while (n > 0) {
        if (prefix[n - 1] != 0xff) {
            @memcpy(buf[0..n], prefix[0..n]);
            buf[n - 1] += 1;
            return buf[0..n];
        }
        n -= 1;
    }
    return null;
}

/// A deep copy of a value into `a`.
pub fn clone(a: std.mem.Allocator, v: Value) !Value {
    return switch (v) {
        .null, .bool, .int, .float => v,
        .bytes => |b| .{ .bytes = try a.dupe(u8, b) },
        .string => |s| .{ .string = try a.dupe(u8, s) },
        .cid => |c| .{ .cid = try a.dupe(u8, c) },
        .array => |xs| blk: {
            const out = try a.alloc(Value, xs.len);
            for (xs, out) |x, *o| o.* = try clone(a, x);
            break :blk .{ .array = out };
        },
        .map => |m| blk: {
            const out = try a.alloc(cbor.Entry, m.len);
            for (m, out) |e, *o| o.* = .{ .key = try a.dupe(u8, e.key), .value = try clone(a, e.value) };
            break :blk .{ .map = out };
        },
    };
}

// ================================================================ tests

const Mem = struct {
    map: std.StringHashMap([]u8),
    fn get(ctx: *anyopaque, a: std.mem.Allocator, cid: []const u8) anyerror!?[]u8 {
        const m: *Mem = @ptrCast(@alignCast(ctx));
        const b = m.map.get(cid) orelse return null;
        return try a.dupe(u8, b);
    }
    fn put(ctx: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void {
        const m: *Mem = @ptrCast(@alignCast(ctx));
        if (m.map.contains(cid)) return;
        const a = m.map.allocator;
        try m.map.put(try a.dupe(u8, cid), try a.dupe(u8, bytes));
    }
    fn blocks(m: *Mem) Blocks {
        return .{ .ctx = m, .get = get };
    }
    fn sink(m: *Mem) Forest.Sink {
        return .{ .ctx = m, .put = put };
    }
};

fn testKey(buf: *[8]u8, i: u64) []const u8 {
    std.mem.writeInt(u64, buf, i *% 0x9e3779b97f4a7c15, .big);
    return buf;
}

fn keep(a: std.mem.Allocator, r: ?[]const u8) !?[]const u8 {
    return if (r) |x| try a.dupe(u8, x) else null;
}

test "mst: put, get, replace, delete, ordered range" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    var root: ?[]const u8 = null;
    const N = 2000;
    var kb: [8]u8 = undefined;
    for (0..N) |i| root = try f.put(root, testKey(&kb, i), .{ .int = @intCast(i) });
    try std.testing.expectEqual(@as(usize, N), try f.count(root));
    for (0..N) |i| {
        const v = (try f.get(a, root, testKey(&kb, i))).?;
        try std.testing.expectEqual(@as(i128, @intCast(i)), v.int);
    }
    try std.testing.expect((try f.get(a, root, "nope")) == null);
    // replace
    const before = root;
    root = try f.put(root, testKey(&kb, 7), .{ .int = 7 });
    try std.testing.expectEqualSlices(u8, before.?, root.?);
    root = try f.put(root, testKey(&kb, 7), .{ .string = "seven" });
    try std.testing.expectEqualStrings("seven", (try f.get(a, root, testKey(&kb, 7))).?.string);
    // ordered, complete
    var all = std.array_list.Managed(KV).init(a);
    try f.range(a, root, null, null, &all);
    try std.testing.expectEqual(@as(usize, N), all.items.len);
    for (all.items[1..], 0..) |x, i| try std.testing.expect(lt(all.items[i].key, x.key));
    // a bounded range equals the filtered full list
    const lo = all.items[100].key;
    const hi = all.items[900].key;
    var part = std.array_list.Managed(KV).init(a);
    try f.range(a, root, lo, hi, &part);
    try std.testing.expectEqual(@as(usize, 800), part.items.len);
    try std.testing.expectEqualSlices(u8, lo, part.items[0].key);
    // delete half
    for (0..N) |i| if (i % 2 == 0) {
        root = try f.delete(root, testKey(&kb, i));
    };
    try std.testing.expectEqual(@as(usize, N / 2), try f.count(root));
    for (0..N) |i| try std.testing.expectEqual(i % 2 == 1, (try f.get(a, root, testKey(&kb, i))) != null);
    const same = try f.delete(root, "absent");
    try std.testing.expectEqualSlices(u8, root.?, same.?);
    for (0..N) |i| root = try f.delete(root, testKey(&kb, i));
    try std.testing.expect(root == null);
}

test "mst: canonical — same set, same root, whatever the order; deletes undo puts" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    const N = 1500;
    var kb: [8]u8 = undefined;
    var r1: ?[]const u8 = null;
    for (0..N) |i| r1 = try f.put(r1, testKey(&kb, i), .{ .int = @intCast(i) });
    r1 = try keep(a, r1);
    // shuffled order, with extra keys put and deleted along the way
    var order: [N]u64 = undefined;
    for (&order, 0..) |*o, i| o.* = i;
    var prng = std.Random.DefaultPrng.init(42);
    prng.random().shuffle(u64, &order);
    var r2: ?[]const u8 = null;
    for (order, 0..) |i, j| {
        r2 = try f.put(r2, testKey(&kb, i), .{ .int = @intCast(i) });
        if (j % 3 == 0) r2 = try f.put(r2, testKey(&kb, N + j), .{ .string = "tmp" });
    }
    for (order, 0..) |_, j| if (j % 3 == 0) {
        r2 = try f.delete(r2, testKey(&kb, N + j));
    };
    try std.testing.expectEqualSlices(u8, r1.?, r2.?);
    // descending order too
    var r3: ?[]const u8 = null;
    var i: usize = N;
    while (i > 0) {
        i -= 1;
        r3 = try f.put(r3, testKey(&kb, i), .{ .int = @intCast(i) });
    }
    try std.testing.expectEqualSlices(u8, r1.?, r3.?);
}

test "mst: build — sorted entries in one pass, the same root as putting them" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    for ([_]usize{ 0, 1, 2, 33, 3000 }) |N| {
        var r1: ?[]const u8 = null;
        const kvs = try a.alloc(KV, N);
        for (0..N) |i| {
            var kb: [8]u8 = undefined;
            const k = try a.dupe(u8, testKey(&kb, i));
            r1 = try f.put(r1, k, .{ .int = @intCast(i) });
            kvs[i] = .{ .key = k, .value = .{ .int = @intCast(i) } };
        }
        r1 = try keep(a, r1);
        std.mem.sort(KV, kvs, {}, struct {
            fn less(_: void, x: KV, y: KV) bool {
                return lt(x.key, y.key);
            }
        }.less);
        // Built into a store of its own: every node is there, read by a fresh forest.
        var mem2 = Mem{ .map = std.StringHashMap([]u8).init(a) };
        const r2 = try f.build(kvs, mem2.sink());
        if (N == 0) {
            try std.testing.expect(r1 == null and r2 == null);
        } else try std.testing.expectEqualSlices(u8, r1.?, r2.?);
        var f2 = Forest.init(std.testing.allocator, mem2.blocks());
        defer f2.deinit();
        try std.testing.expectEqual(N, try f2.count(r2));
        for (kvs) |kv| try std.testing.expect(cbor.eql(kv.value, (try f2.get(a, r2, kv.key)).?));
        if (N > 1) {
            std.mem.swap(KV, &kvs[0], &kvs[1]);
            try std.testing.expectError(error.NotSorted, f.build(kvs, mem2.sink()));
        }
    }
}

test "mst: copy-on-write — old roots stay readable, one put writes one path" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    const N = 5000;
    var kb: [8]u8 = undefined;
    var root: ?[]const u8 = null;
    for (0..N) |i| root = try f.put(root, testKey(&kb, i), .{ .int = @intCast(i) });
    try f.flush(root, mem.sink());
    const old = try keep(a, root);
    // what is left pending is what no root reaches: the intermediate versions
    try std.testing.expect(!f.pending.contains(old.?));
    const stored = mem.map.count();
    f.reset(true); // everything now comes from the blocks
    const r2 = try keep(a, try f.put(old, testKey(&kb, 123456), .{ .string = "new" }));
    const flushed0 = f.flushed_nodes;
    try f.flush(r2, mem.sink());
    const written = f.flushed_nodes - flushed0;
    var depth: usize = 0;
    var cur = r2;
    while (cur) |c| : (depth += 1) {
        const n = try f.load(c);
        cur = n.gapBefore(Forest.search(n, testKey(&kb, 123456)));
    }
    try std.testing.expect(written <= depth + 1 and written >= 1);
    try std.testing.expectEqual(stored + written, mem.map.count());
    // the old version is intact
    f.reset(true);
    try std.testing.expect((try f.get(a, old, testKey(&kb, 123456))) == null);
    try std.testing.expectEqual(@as(usize, N), try f.count(old));
    try std.testing.expectEqual(@as(usize, N + 1), try f.count(r2));
}

test "mst: prefix scans over composite keys" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    var root: ?[]const u8 = null;
    for ([_][]const u8{ "a\x00", "a\x01", "a\xff", "a\xff\xff", "b", "ab", "" }) |k| root = try f.put(root, k, .null);
    var out = std.array_list.Managed(KV).init(a);
    try f.prefixed(a, root, "a", &out);
    try std.testing.expectEqual(@as(usize, 5), out.items.len);
    out.clearRetainingCapacity();
    try f.prefixed(a, root, "a\xff", &out);
    try std.testing.expectEqual(@as(usize, 2), out.items.len);
    out.clearRetainingCapacity();
    try f.prefixed(a, root, "", &out);
    try std.testing.expectEqual(@as(usize, 7), out.items.len);
    try std.testing.expectEqualStrings("", out.items[0].key);
}

test "mst: prefix scans of any length (0.21.1) — 255, 256, 257, 9000 bytes, all 0xff, empty: exactly the keys under the prefix" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    var root: ?[]const u8 = null;
    const lens = [_]usize{ 255, 256, 257, 9000 };
    for (lens) |n| {
        for ([_]u8{ 0x61, 0xff }) |fill| {
            const p = try a.alloc(u8, n);
            @memset(p, fill);
            // under the prefix: the prefix itself and two longer keys; beside it: one byte off at the end, a shorter one
            root = try f.put(root, p, .{ .int = 1 });
            root = try f.put(root, try std.mem.concat(a, u8, &.{ p, &.{0x00} }), .{ .int = 2 });
            root = try f.put(root, try std.mem.concat(a, u8, &.{ p, &.{ 0xff, 0x01 } }), .{ .int = 3 });
            const off = try a.dupe(u8, p);
            off[n - 1] = if (fill == 0xff) 0xfe else fill + 1;
            root = try f.put(root, off, .{ .int = 4 });
            root = try f.put(root, p[0 .. n - 1], .{ .int = 5 });
        }
    }
    for (lens) |n| {
        for ([_]u8{ 0x61, 0xff }) |fill| {
            const p = try a.alloc(u8, n);
            @memset(p, fill);
            var out = std.array_list.Managed(KV).init(a);
            try f.prefixed(a, root, p, &out);
            var want: usize = 0;
            var all = std.array_list.Managed(KV).init(a);
            try f.range(a, root, null, null, &all);
            for (all.items) |kv| if (std.mem.startsWith(u8, kv.key, p)) {
                want += 1;
            };
            try std.testing.expectEqual(want, out.items.len);
            for (out.items) |kv| try std.testing.expect(std.mem.startsWith(u8, kv.key, p));
            // the prefix's own keys are there; the shorter one (its prefix) and the one off are not
            try std.testing.expect(out.items.len >= 3);
        }
    }
    // An empty prefix: every key.
    var everything = std.array_list.Managed(KV).init(a);
    try f.prefixed(a, root, "", &everything);
    var all = std.array_list.Managed(KV).init(a);
    try f.range(a, root, null, null, &all);
    try std.testing.expectEqual(all.items.len, everything.items.len);
    // successor's edges.
    var b: [3]u8 = undefined;
    try std.testing.expect(successor(&b, "") == null);
    try std.testing.expect(successor(&b, &.{ 0xff, 0xff, 0xff }) == null);
    try std.testing.expectEqualSlices(u8, &.{0x01}, successor(&b, &.{ 0x00, 0xff, 0xff }).?); // trailing 0xff dropped
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x02 }, successor(&b, &.{ 0x00, 0x01 }).?);
}

test "mst: rangeBack — greatest first, stops at the limit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    var empty = std.array_list.Managed(KV).init(a);
    try f.rangeBack(a, null, null, null, 10, &empty);
    try std.testing.expectEqual(@as(usize, 0), empty.items.len);
    const N = 3000;
    var root: ?[]const u8 = null;
    var kb: [8]u8 = undefined;
    for (0..N) |i| {
        std.mem.writeInt(u64, &kb, 2 * i + 2, .big);
        root = try f.put(root, &kb, .{ .int = @intCast(2 * i + 2) });
    }
    try f.flush(root, mem.sink());
    root = try keep(a, root);
    f.reset(true);
    // against range(lo, hi) reversed and cut to the limit, on random windows and limits
    var prng = std.Random.DefaultPrng.init(11);
    var lo: [8]u8 = undefined;
    var hi: [8]u8 = undefined;
    for (0..300) |r| {
        std.mem.writeInt(u64, &lo, prng.random().uintLessThan(u64, 2 * N + 10), .big);
        std.mem.writeInt(u64, &hi, prng.random().uintLessThan(u64, 2 * N + 10), .big);
        const limit = prng.random().uintLessThan(usize, 50) + 1;
        const lo_o: ?[]const u8 = if (r % 5 == 0) null else &lo;
        const hi_o: ?[]const u8 = if (r % 7 == 0) null else &hi;
        var fwd = std.array_list.Managed(KV).init(a);
        try f.range(a, root, lo_o, hi_o, &fwd);
        var back = std.array_list.Managed(KV).init(a);
        try f.rangeBack(a, root, lo_o, hi_o, limit, &back);
        const want = @min(limit, fwd.items.len);
        try std.testing.expectEqual(want, back.items.len);
        for (back.items, 0..) |kv, i| {
            const w = fwd.items[fwd.items.len - 1 - i];
            try std.testing.expectEqualSlices(u8, w.key, kv.key);
            try std.testing.expectEqual(w.value.int, kv.value.int);
        }
    }
    // the reads it makes: a page of 10 from the end loads a few nodes, not the tree
    f.reset(false);
    var page = std.array_list.Managed(KV).init(a);
    try f.rangeBack(a, root, null, null, 10, &page);
    try std.testing.expectEqual(@as(u64, 2 * N), std.mem.readInt(u64, page.items[0].key[0..8], .big));
    try std.testing.expect(f.cache.count() < 20);
}

test "mst: floor — the greatest key at or below, by descent" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    // empty
    try std.testing.expect((try f.floor(a, null, "x")) == null);
    // even keys 0, 2, … as 8-byte big-endian numbers: many nodes, several levels
    const N = 3000;
    var root: ?[]const u8 = null;
    var kb: [8]u8 = undefined;
    for (0..N) |i| {
        std.mem.writeInt(u64, &kb, 2 * i + 2, .big);
        root = try f.put(root, &kb, .{ .int = @intCast(2 * i + 2) });
    }
    // the tree really has more than one node
    try std.testing.expect((try f.load(root.?)).entries.len < N);
    try f.flush(root, mem.sink());
    root = try keep(a, root);
    f.reset(true); // every node now comes from the blocks
    var q: [8]u8 = undefined;
    for (0..2 * N + 4) |x| {
        std.mem.writeInt(u64, &q, x, .big);
        const got = try f.floor(a, root, &q);
        if (x < 2) {
            // below the first key
            try std.testing.expect(got == null);
            continue;
        }
        // an exact hit on even x, the key just below on odd x, the last key past the end
        const want: u64 = @min(x - x % 2, 2 * N);
        try std.testing.expectEqual(want, std.mem.readInt(u64, got.?.key[0..8], .big));
        try std.testing.expectEqual(@as(i128, want), got.?.value.int);
    }
    // a key shorter than the stored ones: below each with that prefix
    try std.testing.expect((try f.floor(a, root, &.{0})) == null);
    try std.testing.expectEqual(@as(u64, 2 * N), std.mem.readInt(u64, (try f.floor(a, root, &.{0xff})).?.key[0..8], .big));
    // floor agrees with the last entry of range(null, key ++ 0) on random keys
    var prng = std.Random.DefaultPrng.init(7);
    for (0..200) |_| {
        std.mem.writeInt(u64, &q, prng.random().uintLessThan(u64, 2 * N + 10), .big);
        var hi: [9]u8 = undefined;
        @memcpy(hi[0..8], &q);
        hi[8] = 0;
        var out = std.array_list.Managed(KV).init(a);
        try f.range(a, root, null, &hi, &out);
        const got = try f.floor(a, root, &q);
        if (out.items.len == 0) try std.testing.expect(got == null) else try std.testing.expectEqualSlices(u8, out.items[out.items.len - 1].key, got.?.key);
    }
}

test "mst: rangeFirst — least first, stops at the limit (WP-S2)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    var empty = std.array_list.Managed(KV).init(a);
    try f.rangeFirst(a, null, null, null, 10, &empty);
    try std.testing.expectEqual(@as(usize, 0), empty.items.len);
    var root: ?[]const u8 = null;
    const N = 3000;
    var kb: [8]u8 = undefined;
    for (0..N) |i| {
        std.mem.writeInt(u64, &kb, 2 * i + 2, .big);
        root = try f.put(root, &kb, .{ .int = @intCast(2 * i + 2) });
    }
    try f.flush(root, mem.sink());
    root = try keep(a, root);
    f.reset(true);
    // against range(lo, hi) cut to the limit, on random windows and limits
    var prng = std.Random.DefaultPrng.init(12);
    var lo: [8]u8 = undefined;
    var hi: [8]u8 = undefined;
    for (0..300) |r| {
        std.mem.writeInt(u64, &lo, prng.random().uintLessThan(u64, 2 * N + 10), .big);
        std.mem.writeInt(u64, &hi, prng.random().uintLessThan(u64, 2 * N + 10), .big);
        const limit = prng.random().uintLessThan(usize, 50) + 1;
        const lo_o: ?[]const u8 = if (r % 5 == 0) null else &lo;
        const hi_o: ?[]const u8 = if (r % 7 == 0) null else &hi;
        var all = std.array_list.Managed(KV).init(a);
        try f.range(a, root, lo_o, hi_o, &all);
        var first = std.array_list.Managed(KV).init(a);
        try f.rangeFirst(a, root, lo_o, hi_o, limit, &first);
        try std.testing.expectEqual(@min(limit, all.items.len), first.items.len);
        for (first.items, 0..) |kv, i| {
            try std.testing.expectEqualSlices(u8, all.items[i].key, kv.key);
            try std.testing.expectEqual(all.items[i].value.int, kv.value.int);
        }
    }
    // the reads it makes: a page of 10 from the start loads a few nodes, not the tree
    f.reset(false);
    var page = std.array_list.Managed(KV).init(a);
    try f.rangeFirst(a, root, null, null, 10, &page);
    try std.testing.expectEqual(@as(u64, 2), std.mem.readInt(u64, page.items[0].key[0..8], .big));
    try std.testing.expect(f.cache.count() < 20);
}

test "mst: the flush counters are 64 bits and count past 4 GiB (WP-S2; under test-wasm, wasm32's usize is 32 bits)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var mem = Mem{ .map = std.StringHashMap([]u8).init(a) };
    var f = Forest.init(std.testing.allocator, mem.blocks());
    defer f.deinit();
    try std.testing.expect(@TypeOf(f.flushed_bytes) == u64 and @TypeOf(f.flushed_nodes) == u64);
    f.flushed_bytes = std.math.maxInt(u32) - 1;
    const root = try f.put(null, "k", .{ .int = 1 });
    try f.flush(root, mem.sink());
    try std.testing.expect(f.flushed_bytes > std.math.maxInt(u32));
    try std.testing.expectEqual(@as(u64, 1), f.flushed_nodes);
}
