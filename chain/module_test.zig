//! The chain module's tests (plan-chain-module.md 5.6), over the test host (test_host.zig): the
//! built-in check `chain.beef` (the door's six tests, on the inline BUMP), the headers method (block
//! 0, attach by height, heavier wins, "no header" above a shorter branch, the pow limit, the DAA), the
//! old engine's edge cases rebuilt (b73f01e^:chain/test.zig), and one test per guarantee (G1-G10).
const std = @import("std");
const bsvz = @import("bsvz");
const lib = @import("src/lib.zig");
const Host = @import("test_host.zig").Host;
const test_host = @import("test_host.zig");

const cbor = lib.cbor;
const hdr = lib.header;
const beef = lib.beef;
const facts = lib.facts;
const module = lib.module;
const read = lib.read;
const store = lib.store;
const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const MerklePath = bsvz.spv.MerklePath;
const PE = std.meta.Elem(std.meta.Elem(@FieldType(MerklePath, "path")));

fn unhex(a: Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

fn contains(hay: []const u8, needle: []const u8) bool {
    return std.mem.indexOf(u8, hay, needle) != null;
}

// ---------------------------------------------------------------- transactions, blocks, BEEFs

const Tx = struct { raw: []const u8, txid: [32]u8 };
const Out = struct { txid: [32]u8, vout: u32 };

/// A transaction: inputs with empty unlocking scripts, outputs of `sats` each locked by `<tag>
/// OP_DROP OP_TRUE` (an empty unlocking script verifies), locktime 0.
fn mk(a: Allocator, ins: []const Out, sats: []const u64, tag: u8) !Tx {
    var o: std.ArrayList(u8) = .empty;
    try o.appendSlice(a, &.{ 1, 0, 0, 0, @intCast(ins.len) });
    for (ins) |in| {
        try o.appendSlice(a, &in.txid);
        try o.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u32, in.vout)));
        try o.appendSlice(a, &.{ 0, 0xff, 0xff, 0xff, 0xff });
    }
    try o.append(a, @intCast(sats.len));
    for (sats) |s| {
        try o.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u64, s)));
        try o.appendSlice(a, &.{ 4, 1, tag, 0x75, 0x51 });
    }
    try o.appendSlice(a, &.{ 0, 0, 0, 0 });
    return .{ .raw = o.items, .txid = beef.txidOf(o.items) };
}

/// A funding transaction (its input from nowhere: proven by a BUMP, never script-checked).
fn fund(a: Allocator, tag: u8, n: usize) !Tx {
    const sats = try a.alloc(u64, n);
    @memset(sats, 10_000);
    return mk(a, &.{.{ .txid = @splat(tag), .vout = 0 }}, sats, tag);
}

/// A spend of `src`'s outputs `vouts` to one output.
fn spend(a: Allocator, src: Tx, vouts: []const u32, tag: u8) !Tx {
    const ins = try a.alloc(Out, vouts.len);
    for (ins, vouts) |*i, v| i.* = .{ .txid = src.txid, .vout = v };
    return mk(a, ins, &.{1_000}, tag);
}

fn treeOf(a: Allocator, leaves: []const [32]u8) ![]const []const [32]u8 {
    var levels: std.ArrayList([]const [32]u8) = .empty;
    try levels.append(a, leaves);
    while (levels.items[levels.items.len - 1].len > 1) {
        const cur = levels.items[levels.items.len - 1];
        const up = try a.alloc([32]u8, (cur.len + 1) / 2);
        for (up, 0..) |*u, i| {
            const l = cur[2 * i];
            const r = if (2 * i + 1 < cur.len) cur[2 * i + 1] else l;
            u.* = bsvz.crypto.hash.hash256(&(l ++ r)).bytes;
        }
        try levels.append(a, up);
    }
    return levels.items;
}

fn rootOf(a: Allocator, txids: []const [32]u8) ![32]u8 {
    const t = try treeOf(a, txids);
    return t[t.len - 1][0];
}

/// A BUMP (BRC-74) of the block at `height` holding `txids`: level 0 every leaf (those at `flag`
/// flagged as client txids), each odd level's duplicate marked; nothing else (computable).
fn bumpOf(a: Allocator, height: u32, txids: []const [32]u8, flag: []const usize) ![]const u8 {
    if (txids.len == 1) {
        const lv = try a.dupe(PE, &.{.{ .offset = 0, .hash = .{ .bytes = txids[0] }, .txid = if (flag.len > 0) true else null }});
        const mp = MerklePath{ .block_height = height, .path = try a.dupe([]PE, &.{lv}) };
        return mp.bytes(a);
    }
    var depth: usize = 0;
    while ((@as(usize, 1) << @intCast(depth)) < txids.len) depth += 1;
    const levels = try a.alloc([]PE, depth);
    var width = txids.len;
    for (levels, 0..) |*lv, l| {
        var es: std.ArrayList(PE) = .empty;
        if (l == 0) for (txids, 0..) |t, i| {
            var flagged = false;
            for (flag) |f| flagged = flagged or f == i;
            try es.append(a, .{ .offset = i, .hash = .{ .bytes = t }, .txid = if (flagged) true else null });
        };
        if (width % 2 == 1 and width > 1) try es.append(a, .{ .offset = width, .duplicate = true });
        lv.* = es.items;
        width = (width + 1) / 2;
    }
    const mp = MerklePath{ .block_height = height, .path = levels };
    return mp.bytes(a);
}

/// A minimal BUMP for leaf `i` of the block holding `txids` (its siblings up the tree).
fn pathOf(a: Allocator, height: u32, txids: []const [32]u8, i: u64) ![]const u8 {
    if (txids.len == 1) return bumpOf(a, height, txids, &.{0});
    const tree = try treeOf(a, txids);
    const h = tree.len - 1;
    const levels = try a.alloc([]PE, h);
    for (levels, 0..) |*lv, k| {
        const so = (i >> @intCast(k)) ^ 1;
        const sib: PE = if (so < tree[k].len) .{ .offset = so, .hash = .{ .bytes = tree[k][@intCast(so)] } } else .{ .offset = so, .duplicate = true };
        if (k == 0) {
            const leaf: PE = .{ .offset = i, .hash = .{ .bytes = tree[0][@intCast(i)] }, .txid = true };
            lv.* = try a.dupe(PE, if (i & 1 == 0) &.{ leaf, sib } else &.{ sib, leaf });
        } else lv.* = try a.dupe(PE, &.{sib});
    }
    const mp = MerklePath{ .block_height = height, .path = levels };
    return mp.bytes(a);
}

/// A BEEF entry: a transaction raw (with the index of the BUMP proving it, or none), or by txid alone.
const E = struct { tx: Tx, bump: ?usize = null, txid_only: bool = false };

/// A BEEF V2 of `bumps` and `entries` in that order; Atomic for `atomic`.
fn beefV2(a: Allocator, atomic: ?[32]u8, bumps: []const []const u8, entries: []const E) ![]const u8 {
    var o: std.ArrayList(u8) = .empty;
    if (atomic) |t| {
        try o.appendSlice(a, &.{ 1, 1, 1, 1 });
        try o.appendSlice(a, &t);
    }
    try o.appendSlice(a, &.{ 2, 0, 0xbe, 0xef, @intCast(bumps.len) });
    for (bumps) |b| try o.appendSlice(a, b);
    try o.append(a, @intCast(entries.len));
    for (entries) |e| {
        if (e.txid_only) {
            try o.append(a, 2);
            try o.appendSlice(a, &e.tx.txid);
        } else if (e.bump) |i| {
            try o.appendSlice(a, &.{ 1, @intCast(i) });
            try o.appendSlice(a, e.tx.raw);
        } else {
            try o.append(a, 0);
            try o.appendSlice(a, e.tx.raw);
        }
    }
    return o.items;
}

// ---------------------------------------------------------------- a regtest chain of headers

const regtest_bits: u32 = 0x207fffff;

/// Headers on top of regtest's genesis, mined for the module to take.
const Hs = struct {
    raws: std.ArrayList([80]u8) = .empty,
    time: u32 = 1_700_000_000,
    a: Allocator,

    fn init(a: Allocator) !Hs {
        var h = Hs{ .a = a };
        try h.raws.append(a, lib.chain.Network.regtest.genesis());
        return h;
    }
    fn height(h: *const Hs) u32 {
        return @intCast(h.raws.items.len - 1);
    }
    /// The next header, with `root`, on top of the last.
    fn next(h: *Hs, root: [32]u8) ![]const u8 {
        return h.nextBits(root, regtest_bits);
    }
    fn nextBits(h: *Hs, root: [32]u8, bits: u32) ![]const u8 {
        h.time += 600;
        var x = hdr.Header{ .version = 1, .prev_hash = hdr.hash(&h.raws.items[h.raws.items.len - 1]), .merkle_root = root, .time = h.time, .bits = bits, .nonce = 0 };
        while (hdr.hashValue(hdr.hash(&x.serialize())) > hdr.target(bits).?) x.nonce += 1;
        try h.raws.append(h.a, x.serialize());
        return &h.raws.items[h.raws.items.len - 1];
    }
    /// An empty block's header (its root a hash of its own).
    fn empty(h: *Hs) ![]const u8 {
        var r: [32]u8 = @splat(0xee);
        std.mem.writeInt(u32, r[0..4], h.time +% 17, .little);
        return h.next(r);
    }
    /// Back to `at`: the next header is a competing one at `at + 1`.
    fn fork(h: *Hs, at: u32) void {
        h.raws.shrinkRetainingCapacity(at + 1);
        h.time += 7;
    }
};

/// The test world: a regtest chain with block 0 taken.
const World = struct {
    a: Allocator,
    h: Host,
    hs: Hs,

    fn init(a: Allocator) !World {
        var w = World{ .a = a, .h = Host.init(a), .hs = try Hs.init(a) };
        try w.h.start(a, .regtest);
        return w;
    }
    /// A block holding `txids` mined and taken at the next height. → its height.
    fn block(w: *World, txids: []const [32]u8) !u32 {
        const raw = try w.hs.next(try rootOf(w.a, txids));
        const out = try w.h.take(w.a, 0, &.{raw});
        try std.testing.expectEqual(@as(u32, 1), out.ok.result.added);
        return w.hs.height();
    }
    fn empties(w: *World, n: usize) !void {
        for (0..n) |_| _ = try w.h.take(w.a, 0, &.{try w.hs.empty()});
    }
    /// The next block's height (a BUMP for a block not taken yet).
    fn nextHeight(w: *const World) u32 {
        return w.hs.height() + 1;
    }
    fn submit(w: *World, bytes: []const u8) !void {
        if (try w.h.submit(w.a, bytes)) |r| {
            std.debug.print("refused: {d} {s} {s}\n", .{ r.status, r.code, r.reason });
            return error.TestUnexpectedResult;
        }
    }
    fn word(w: *World, t: Tx) !?[]const u8 {
        return w.h.word(w.a, t.txid);
    }
    fn expectWord(w: *World, want: ?[]const u8, t: Tx) !void {
        const got = try w.word(t);
        if (want == null) return std.testing.expect(got == null);
        try std.testing.expectEqualStrings(want.?, got orelse "(not held)");
    }
    fn status(w: *World, t: Tx) !read.Status {
        return w.h.status(w.a, t.txid);
    }
    fn fact(w: *World, t: Tx) !Value {
        return (try w.h.latest(w.a, try facts.txName(w.a, t.txid))).?.record;
    }
    fn handed(w: *World, t: Tx) usize {
        var n: usize = 0;
        for (w.h.handed.items) |x| n += @intFromBool(std.mem.eql(u8, &x.txid, &t.txid));
        return n;
    }
};

// ---------------------------------------------------------------- the check `chain.beef` (the door's tests)

/// Chain state with mainnet's block 0 and one header at `height` (the facts as the header method
/// states them, written straight into the host).
fn mainState(a: Allocator, h: *Host, height: u32, header: []const u8) !void {
    const g = lib.chain.Network.main.genesis();
    try putHeaderFact(a, h, 0, &g);
    try putHeaderFact(a, h, height, header);
    try putFact(a, h, facts.tip_name, &.{
        .{ .key = "height", .value = .{ .uint = height } },
        .{ .key = "hash", .value = .{ .text = try a.dupe(u8, &hdr.toHex(hdr.hash(header[0..80]))) } },
    });
}

fn putFact(a: Allocator, h: *Host, name: []const u8, fields: []const cbor.Entry) !void {
    const rec = try facts.record(a, try a.dupe(u8, name), try a.dupe(cbor.Entry, fields));
    const bytes = try cbor.encode(a, rec);
    const cid = try a.dupe(u8, &cbor.cidOf(bytes));
    const base: u64 = if (h.versions.get(name)) |vs| vs.items.len else 0;
    const was: ?[]const u8 = if (base > 0) h.versions.get(name).?.items[base - 1] else null;
    try h.commit(.{ .writes = &.{.{ .name = name, .base = base, .was = was, .cid = cid }}, .blocks = &.{.{ .cid = cid, .bytes = bytes }} });
}

fn putHeaderFact(a: Allocator, h: *Host, height: u32, raw: []const u8) !void {
    const hash = hdr.hash(raw[0..80]);
    const hc = try a.dupe(u8, &store.hashCid(.block, hash));
    try h.commit(.{ .blocks = &.{.{ .cid = hc, .bytes = raw }} });
    try putFact(a, h, try facts.headerName(a, height), &.{
        .{ .key = "height", .value = .{ .uint = height } },
        .{ .key = "hash", .value = .{ .text = try a.dupe(u8, &hdr.toHex(hash)) } },
        .{ .key = "header", .value = .{ .cid = hc } },
        .{ .key = "root", .value = .{ .cid = try a.dupe(u8, &lib.merkle.nodeCid(raw[36..68].*)) } },
    });
}

/// A held transaction (its block and a status fact), straight into the host.
fn putHeld(a: Allocator, h: *Host, raw: []const u8, word: []const u8) !void {
    const txid = beef.txidOf(raw);
    try h.commit(.{ .blocks = &.{.{ .cid = try a.dupe(u8, &store.hashCid(.tx, txid)), .bytes = raw }} });
    if (std.mem.eql(u8, word, "rejected")) {
        const st = try test_host.statement(a, txid, "test");
        try putFact(a, h, try facts.txName(a, txid), &.{ .{ .key = "status", .value = .{ .text = word } }, .{ .key = "reason", .value = .{ .text = "test" } }, .{ .key = "statement", .value = .{ .cid = st.cid } } });
    } else try putFact(a, h, try facts.txName(a, txid), &.{.{ .key = "status", .value = .{ .text = word } }});
}

/// A request record whose body is `body`.
fn request(a: Allocator, body: []const u8) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "request" } },
        .{ .key = "payload", .value = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "method", .value = .{ .text = "POST" } },
            .{ .key = "path", .value = .{ .text = "/overlay/submit" } },
            .{ .key = "query", .value = .{ .text = "" } },
            .{ .key = "headers", .value = .{ .map = &.{} } },
            .{ .key = "body", .value = .{ .bytes = body } },
        }) } },
    }) };
}

fn bodyOf(v: Value) Value {
    return v.get("payload").?.get("body").?;
}

/// The host's blocks and a pass's, as one getter (the instance's store after its commit).
const Both = struct {
    h: *Host,
    extra: []const module.Block,
    fn get(ptr: *anyopaque, _: Allocator, cid: []const u8) anyerror!?[]const u8 {
        const s: *Both = @ptrCast(@alignCast(ptr));
        for (s.extra) |b| if (std.mem.eql(u8, b.cid, cid)) return b.bytes;
        return s.h.blocks.get(cid);
    }
    fn getter(s: *Both) read.Blocks {
        return .{ .ptr = s, .getFn = get };
    }
};

fn v1Of(a: Allocator, bump: []const u8, tx: []const u8) ![]u8 {
    return std.mem.concat(a, u8, &.{ &.{ 1, 0, 0xbe, 0xef, 1 }, bump, &.{1}, tx, &.{ 1, 0 } });
}

const header170 = "0100000055bd840a78798ad0da853f68974f3d183e2bd1db6a842c1feecf222a00000000ff104ccb05421ab93e63f8c3ce5c2c2e9dbb37de2764b3a3175c8166562cac7d51b96a49ffff001d283e9e70";
const tx170 = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
const coinbase170 = "82501c1178fa0b222c1f3d474ec726b832013f0a532b44bb620cce8624a5feb1";

fn bump170(a: Allocator, txid: [32]u8) ![]u8 {
    return std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 2, 0, 0 }, try unhex(a, coinbase170), &.{ 1, 2 }, &txid });
}

fn expectRefused(r: ?module.Refusal, prefix: []const u8) !void {
    const x = r orelse return error.TestExpectedRefusal;
    if (!std.mem.startsWith(u8, x.reason, prefix)) {
        std.debug.print("refused: {s}, expected {s}\n", .{ x.reason, prefix });
        return error.TestUnexpectedResult;
    }
}

fn refusalOf(p: module.Pointed) ?module.Refusal {
    return switch (p) {
        .refused => |r| r,
        .pass => null,
    };
}

test "chain.beef: every BUMP checked against our chain, each block named once, the pointer record linked, the BUMP inline (no raw block); the bytes back" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    const header = try unhex(a, header170);
    const tx = try unhex(a, tx170);
    const txid = beef.txidOf(tx);
    const wire = try v1Of(a, try bump170(a, txid), tx);
    const v = try request(a, wire);

    // No chain state: refused, saying so.
    const none = try module.check(a, h.reader(), v);
    try std.testing.expect(contains(none.refused.?.reason, "chain state"));

    try mainState(a, &h, 170, header);
    const got = try module.check(a, h.reader(), v);
    try std.testing.expect(got.refused == null);
    const pass = got.pass.?;
    try std.testing.expectEqualSlices(u8, &txid, &pass.txid);
    // The package holds the envelope where the bytes were, linking the pointer record, not the bytes.
    const body = bodyOf(got.package);
    try std.testing.expectEqualStrings("beef", body.getText("form").?);
    try std.testing.expect(body.get("subject") == null);
    try std.testing.expectEqualSlices(u8, pass.pointer, body.getCid("beef").?);
    try std.testing.expect(!contains(try cbor.encode(a, got.package), wire));
    // Nothing stored by the check itself: its blocks are named.
    try std.testing.expect(!h.blocks.contains(pass.pointer));
    var both = Both{ .h = &h, .extra = pass.blocks };
    const rec = try cbor.decode(a, (try both.getter().get(a, pass.pointer)).?);
    try std.testing.expect(lib.record.isRecord(rec));
    // The transaction is its bitcoin-tx block (CID = txid); the BUMP's node is named; the header
    // checked is linked; the BUMP is inline, every hash a link; no raw block anywhere.
    try std.testing.expectEqualSlices(u8, tx, (try both.getter().get(a, &store.hashCid(.tx, txid))).?);
    const b0 = rec.getArray("bumps").?[0];
    try std.testing.expectEqualSlices(u8, &store.bitcoinCid(.block, header), b0.getCid("block").?);
    try std.testing.expect((try both.getter().get(a, &store.hashCid(.tx, header[36..68].*))) != null);
    try std.testing.expectEqualSlices(u8, &lib.merkle.nodeCid(header[36..68].*), b0.getCid("root").?);
    const level0 = b0.getArray("levels").?[0].array;
    try std.testing.expectEqual(@as(usize, 2), level0.len);
    try std.testing.expectEqual(@as(u64, 2), level0[1].getUint("flags").?);
    try std.testing.expectEqualSlices(u8, &store.hashCid(.tx, txid), level0[1].getCid("hash").?);
    try std.testing.expect(b0.get("path") == null);
    for (pass.blocks) |b| try std.testing.expect(b.cid[1] != 0x55);
    // The bytes come back exactly.
    const back = try lib.record.restore(a, both.getter(), got.package, &.{pass.pointer});
    try std.testing.expectEqualSlices(u8, wire, bodyOf(back).bytes);
    // Each block once in what it names.
    var seen = std.StringHashMap(void).init(a);
    for (pass.blocks) |b| try std.testing.expect(!(try seen.getOrPut(b.cid)).found_existing);

    // A BUMP whose sibling is changed: its root is not the header's — RootMismatch, nothing named.
    const bad_wire = try a.dupe(u8, wire);
    bad_wire[5 + 5] ^= 0xff;
    const r = try module.check(a, h.reader(), try request(a, bad_wire));
    try expectRefused(r.refused, "RootMismatch");
    try std.testing.expect(r.pass == null);
    try std.testing.expectEqualSlices(u8, bad_wire, bodyOf(r.package).bytes);
    // A BUMP at a height our chain has no header for: refused.
    const hi = try a.dupe(u8, wire);
    hi[5] = 0xab;
    try expectRefused((try module.check(a, h.reader(), try request(a, hi))).refused, "UnknownHeader");
    // A body that is not a BEEF: refused; a BEEF anywhere inside a body is not looked for.
    try std.testing.expectEqualStrings(module.NOT_A_BEEF_BODY, (try module.check(a, h.reader(), try request(a, "{\"not\": \"beef\"}"))).refused.?.reason);
    const deep = try cbor.encode(a, .{ .map = try a.dupe(cbor.Entry, &.{.{ .key = "args", .value = .{ .array = try a.dupe(Value, &.{.{ .bytes = wire }}) } }}) });
    try std.testing.expectEqualStrings(module.NOT_A_BEEF_BODY, (try module.check(a, h.reader(), try request(a, deep))).refused.?.reason);
}

/// The transaction at height 170 as two BEEFs over one V2 BEEF: Atomic BEEF and BRC-233 Subject.
const Forms = struct { atomic: []const u8, subject: []const u8, txid: [32]u8 };

fn forms(a: Allocator) !Forms {
    const tx = try unhex(a, tx170);
    const txid = beef.txidOf(tx);
    const v2 = try std.mem.concat(a, u8, &.{ &.{ 2, 0, 0xbe, 0xef, 1 }, try bump170(a, txid), &.{ 1, 1, 0 }, tx });
    return .{
        .atomic = try std.mem.concat(a, u8, &.{ &.{ 1, 1, 1, 1 }, &txid, v2 }),
        .subject = try std.mem.concat(a, u8, &.{ &.{ 0x57, 0x09, 0xbe, 0xef }, &txid, v2 }),
        .txid = txid,
    };
}

test "chain.beef: a dag-cbor body holding BEEFs in its top-level fields is refused — the body is not a BEEF; nothing named; an event record is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    try mainState(a, &h, 170, try unhex(a, header170));
    const f = try forms(a);
    const body = try cbor.encode(a, .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "atomic", .value = .{ .bytes = f.atomic } },
        .{ .key = "subject", .value = .{ .bytes = f.subject } },
        .{ .key = "note", .value = .{ .text = "kept" } },
    }) });
    const v = try request(a, body);
    const got = try module.check(a, h.reader(), v);
    try std.testing.expectEqualStrings(module.NOT_A_BEEF_BODY, got.refused.?.reason);
    try std.testing.expect(got.pass == null);
    try std.testing.expectEqualSlices(u8, try cbor.encode(a, v), try cbor.encode(a, got.package));

    // An event record, also one carrying a BEEF in a field.
    const ev: Value = .{ .map = try a.dupe(cbor.Entry, &.{ .{ .key = "kind", .value = .{ .text = "deploy" } }, .{ .key = "beef", .value = .{ .bytes = f.atomic } } }) };
    const e = try module.check(a, h.reader(), ev);
    try std.testing.expectEqualStrings(module.NOT_A_REQUEST, e.refused.?.reason);
    try std.testing.expect(e.pass == null);
}

test "chain.beef: pointerOf over a BEEF's bytes is the check over a body of those bytes — the same envelope, blocks and pointer record; the bytes back; not a BEEF refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    try mainState(a, &h, 170, try unhex(a, header170));
    const f = try forms(a);
    for ([_][]const u8{ f.atomic, f.subject }, [_][]const u8{ "atomic", "subject" }) |bytes, form| {
        const p = (try module.pointerOf(a, h.reader(), bytes)).pass;
        const c = try module.check(a, h.reader(), try request(a, bytes));
        try std.testing.expect(c.refused == null);
        try std.testing.expectEqualSlices(u8, try cbor.encode(a, bodyOf(c.package)), try cbor.encode(a, p.envelope));
        try std.testing.expectEqualSlices(u8, c.pass.?.pointer, p.pointer);
        try std.testing.expectEqual(c.pass.?.blocks.len, p.blocks.len);
        for (c.pass.?.blocks, p.blocks) |x, y| {
            try std.testing.expectEqualSlices(u8, x.cid, y.cid);
            try std.testing.expectEqualSlices(u8, x.bytes, y.bytes);
        }
        try std.testing.expectEqualStrings(form, p.envelope.getText("form").?);
        try std.testing.expectEqualSlices(u8, &store.hashCid(.tx, f.txid), p.envelope.getCid("subject").?);
        try std.testing.expect(!h.blocks.contains(p.pointer));
        var both = Both{ .h = &h, .extra = p.blocks };
        try std.testing.expectEqualSlices(u8, bytes, (try lib.record.restore(a, both.getter(), p.envelope, &.{p.pointer})).bytes);
    }
    // Atomic and Subject over one BEEF: one pointer record.
    try std.testing.expectEqualSlices(u8, (try module.pointerOf(a, h.reader(), f.atomic)).pass.pointer, (try module.pointerOf(a, h.reader(), f.subject)).pass.pointer);
    // Bytes that are not a BEEF; and no chain state: refused.
    try std.testing.expectEqualStrings(module.NOT_A_BEEF, refusalOf(try module.pointerOf(a, h.reader(), "not a beef")).?.reason);
    var empty = Host.init(a);
    try std.testing.expect(contains(refusalOf(try module.pointerOf(a, empty.reader(), f.atomic)).?.reason, "chain state"));
}

/// A transaction: one input (`prev`:`vout`, an empty unlocking script), outputs of 1000 sat each with
/// the locking scripts given, locktime 0.
fn txOf(a: Allocator, prev: [32]u8, vout: u8, locks: []const []const u8) ![]u8 {
    var o: std.ArrayList(u8) = .empty;
    try o.appendSlice(a, &.{ 1, 0, 0, 0, 1 });
    try o.appendSlice(a, &prev);
    try o.appendSlice(a, &.{ vout, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, @intCast(locks.len) });
    for (locks) |l| {
        try o.appendSlice(a, &.{ 0xe8, 3, 0, 0, 0, 0, 0, 0, @intCast(l.len) });
        try o.appendSlice(a, l);
    }
    try o.appendSlice(a, &.{ 0, 0, 0, 0 });
    return o.items;
}

test "chain.beef: the BEEF proven, always (#121) — an unproven child of a proven parent passes; no parent, a txid-only parent, a failing script are refused, nothing named" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    // A parent mined at height 200 (beside a sibling in a two-transaction block): output 0 OP_TRUE,
    // output 1 OP_FALSE. Its BUMP, and a header at 200 whose merkle root it gives.
    const parent = try txOf(a, [_]u8{0x11} ** 32, 0, &.{ &.{0x51}, &.{0x00} });
    const ptxid = beef.txidOf(parent);
    const sib = [_]u8{0x22} ** 32;
    const bump = try std.mem.concat(a, u8, &.{ &.{ 0xc8, 1, 2, 0, 0 }, &sib, &.{ 1, 2 }, &ptxid });
    const header = try a.alloc(u8, 80);
    @memset(header, 0);
    header[0] = 1;
    header[36..68].* = bsvz.crypto.hash.hash256(&(sib ++ ptxid)).bytes;
    try mainState(a, &h, 200, header);

    // The child spends output 0; unmined.
    const child = try txOf(a, ptxid, 0, &.{&.{0x51}});
    const v1 = try std.mem.concat(a, u8, &.{ &.{ 1, 0, 0xbe, 0xef, 1 }, bump, &.{2}, parent, &.{ 1, 0 }, child, &.{0} });
    const got = try module.check(a, h.reader(), try request(a, v1));
    try std.testing.expect(got.refused == null);
    const pass = got.pass.?;
    var both = Both{ .h = &h, .extra = pass.blocks };
    const rec = try cbor.decode(a, (try both.getter().get(a, pass.pointer)).?);
    // marks [0, null]; the BUMP proves the parent only.
    const marks = rec.getArray("marks").?;
    try std.testing.expectEqual(@as(u64, 0), marks[0].uint);
    try std.testing.expect(marks[1] == .null);
    const b0 = rec.getArray("bumps").?[0];
    const proves = b0.getArray("proves").?;
    try std.testing.expectEqual(@as(usize, 1), proves.len);
    try std.testing.expectEqual(@as(u64, 0), proves[0].uint);
    try std.testing.expectEqualSlices(u8, &store.bitcoinCid(.block, header), b0.getCid("block").?);
    try std.testing.expect((try both.getter().get(a, &store.hashCid(.tx, beef.txidOf(child)))) != null);
    try std.testing.expectEqualSlices(u8, v1, bodyOf(try lib.record.restore(a, both.getter(), got.package, &.{pass.pointer})).bytes);
    // Its scripts were run here: the child.
    try std.testing.expectEqual(@as(usize, 1), pass.verified.len);
    try std.testing.expectEqualSlices(u8, &beef.txidOf(child), &pass.verified[0]);

    // Another child, alone: no BUMP, its parent not in the BEEF — MissingInput.
    const lone = try txOf(a, ptxid, 0, &.{&.{ 0x51, 0x51 }});
    const ltxid = beef.txidOf(lone);
    try expectRefused(refusalOf(try module.pointerOf(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 1, 1, 1, 1 }, &ltxid, &.{ 1, 0, 0xbe, 0xef, 0, 1 }, lone, &.{0} }))), "MissingInput");
    // The parent as a txid-only entry (V2): UnknownTxidOnly.
    try expectRefused(refusalOf(try module.pointerOf(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 2, 0, 0xbe, 0xef, 0, 2, 2 }, &ptxid, &.{0}, lone }))), "UnknownTxidOnly");
    // A child spending output 1 (OP_FALSE): ScriptFailed.
    const fails = try txOf(a, ptxid, 1, &.{&.{0x51}});
    try expectRefused(refusalOf(try module.pointerOf(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 1, 0, 0xbe, 0xef, 1 }, bump, &.{2}, parent, &.{ 1, 0 }, fails, &.{0} }))), "ScriptFailed");
}

test "chain.beef: a BEEF may name a transaction held here by txid alone (2026-11-07) — held passes; unknown or dead is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    const mined = try txOf(a, [_]u8{0x31} ** 32, 0, &.{&.{0x51}});
    const pending = try txOf(a, beef.txidOf(mined), 0, &.{&.{0x51}});
    const dropped = try txOf(a, [_]u8{0x32} ** 32, 0, &.{&.{0x51}});
    const stranger = try txOf(a, [_]u8{0x33} ** 32, 0, &.{&.{0x51}});
    const header = try a.alloc(u8, 80);
    @memset(header, 0);
    header[0] = 1;
    try mainState(a, &h, 200, header);
    try putHeld(a, &h, mined, "pending");
    try putHeld(a, &h, pending, "pending");
    try putHeld(a, &h, dropped, "rejected");

    const v2With = struct {
        fn f(al: Allocator, parent: []const u8, child: []const u8) ![]u8 {
            return std.mem.concat(al, u8, &.{ &.{ 2, 0, 0xbe, 0xef, 0, 2, 2 }, &beef.txidOf(parent), &.{0}, child });
        }
    }.f;
    const passes = struct {
        fn f(al: Allocator, hh: *Host, bytes: []const u8) !module.Pass {
            const p = switch (try module.pointerOf(al, hh.reader(), bytes)) {
                .pass => |x| x,
                .refused => |r| {
                    std.debug.print("refused: {s}\n", .{r.reason});
                    return error.TestUnexpectedResult;
                },
            };
            // Lossless: the txid-only entry goes back on the wire as it came.
            var both = Both{ .h = hh, .extra = p.blocks };
            try std.testing.expectEqualSlices(u8, bytes, (try lib.record.restore(al, both.getter(), p.envelope, &.{p.pointer})).bytes);
            return p;
        }
    }.f;
    // A child of the held, unproven transaction, the parent by txid: admitted; its record marks it "txid".
    const c1 = try txOf(a, beef.txidOf(pending), 0, &.{&.{ 0x51, 0x51 }});
    const p1 = try passes(a, &h, try v2With(a, pending, c1));
    var both = Both{ .h = &h, .extra = p1.blocks };
    const rec = try cbor.decode(a, (try both.getter().get(a, p1.pointer)).?);
    try std.testing.expectEqualStrings("txid", rec.getArray("marks").?[0].text);
    try std.testing.expect(rec.getArray("marks").?[1] == .null);
    // A child of the other held one, the parent by txid: admitted.
    _ = try passes(a, &h, try v2With(a, mined, try txOf(a, beef.txidOf(mined), 0, &.{&.{ 0x51, 0x52 }})));
    // A held parent not named at all (an Atomic BEEF of the child alone): admitted.
    const c3 = try txOf(a, beef.txidOf(pending), 0, &.{&.{ 0x51, 0x53 }});
    const c3id = beef.txidOf(c3);
    _ = try passes(a, &h, try std.mem.concat(a, u8, &.{ &.{ 1, 1, 1, 1 }, &c3id, &.{ 1, 0, 0xbe, 0xef, 0, 1 }, c3, &.{0} }));

    // A txid-only entry for a transaction not held: UnknownTxidOnly; for a held, dead one too.
    const c4 = try txOf(a, beef.txidOf(stranger), 0, &.{&.{ 0x51, 0x54 }});
    try expectRefused(refusalOf(try module.pointerOf(a, h.reader(), try v2With(a, stranger, c4))), "UnknownTxidOnly");
    try expectRefused(refusalOf(try module.pointerOf(a, h.reader(), try v2With(a, dropped, try txOf(a, beef.txidOf(dropped), 0, &.{&.{ 0x51, 0x55 }})))), "UnknownTxidOnly");
    // A txid-only entry nothing spends, for a stranger, beside a child of a held one: UnknownTxidOnly.
    try expectRefused(refusalOf(try module.pointerOf(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 2, 0, 0xbe, 0xef, 0, 2, 2 }, &beef.txidOf(stranger), &.{0}, c3 }))), "UnknownTxidOnly");
    // A raw child of a stranger with no parent: MissingInput, a 409 (not held here).
    const c4id = beef.txidOf(c4);
    const r = refusalOf(try module.pointerOf(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 1, 1, 1, 1 }, &c4id, &.{ 1, 0, 0xbe, 0xef, 0, 1 }, c4, &.{0} })));
    try expectRefused(r, "MissingInput");
    try std.testing.expectEqual(@as(u16, 409), r.?.status);
    try std.testing.expectEqualStrings("ERR_HELD", r.?.code);
}

test "chain.beef: a BEEF not in its canonical encoding (a BUMP's leaves out of offset order) is refused — its record could not give the bytes back" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    try mainState(a, &h, 170, try unhex(a, header170));
    const tx = try unhex(a, tx170);
    const txid = beef.txidOf(tx);
    // The BUMP's two leaves written offset 1 first.
    const swapped = try std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 2, 1, 2 }, &txid, &.{ 0, 0 }, try unhex(a, coinbase170) });
    try expectRefused(refusalOf(try module.pointerOf(a, h.reader(), try v1Of(a, swapped, tx))), "NotCanonical");
}


// ---------------------------------------------------------------- flows over a regtest chain

/// A filler leaf of a block (a transaction not held here).
fn filler(n: u8) [32]u8 {
    return @splat(0xf0 ^ n);
}

/// A funding transaction mined at the next height beside a filler, and its BUMP.
const Mined = struct { tx: Tx, height: u32, bump: []const u8 };

fn minedFund(w: *World, tag: u8, n: usize) !Mined {
    const f = try fund(w.a, tag, n);
    const leaves = [_][32]u8{ f.txid, filler(tag) };
    const h = try w.block(&leaves);
    return .{ .tx = f, .height = h, .bump = try pathOf(w.a, h, &leaves, 0) };
}

/// `n` empty headers, copied (the chain's list grows under them).
fn run(w: *World, n: usize) ![]const []const u8 {
    const out = try w.a.alloc([]const u8, n);
    for (out) |*o| o.* = try w.a.dupe(u8, try w.hs.empty());
    return out;
}

fn passOf(p: module.Pointed) !module.Pass {
    return switch (p) {
        .pass => |x| x,
        .refused => |r| {
            std.debug.print("refused: {d} {s} {s}\n", .{ r.status, r.code, r.reason });
            return error.TestUnexpectedResult;
        },
    };
}

/// The recording of a pass, from the chain as it stands (not committed).
fn recordOf(w: *World, p: module.Pass) !module.Part {
    var inst = test_host.Inst{ .blocks = p.blocks };
    return switch (try module.recordBeef(w.a, w.h.reader(), p.pointer, inst.getter())) {
        .ok => |x| x.part,
        .refused => |r| {
            std.debug.print("refused: {s}\n", .{r.reason});
            return error.TestUnexpectedResult;
        },
    };
}

fn reliesOn(p: module.Part, name: []const u8) bool {
    for (p.relied) |r| if (std.mem.eql(u8, r.name, name)) return true;
    return false;
}

/// G7: no raw block anywhere in the chain area (every CID bitcoin-tx, bitcoin-block or dag-cbor).
fn expectNoRaw(h: *Host) !void {
    var it = h.blocks.keyIterator();
    while (it.next()) |k| try std.testing.expect(k.*[1] != 0x55);
}

/// G10: two parts byte for byte the same.
fn expectSamePart(x: module.Part, y: module.Part) !void {
    try std.testing.expectEqual(x.writes.len, y.writes.len);
    for (x.writes, y.writes) |p, q| {
        try std.testing.expectEqualStrings(p.name, q.name);
        try std.testing.expectEqual(p.base, q.base);
        try std.testing.expectEqualSlices(u8, p.cid, q.cid);
    }
    try std.testing.expectEqual(x.relied.len, y.relied.len);
    for (x.relied, y.relied) |p, q| {
        try std.testing.expectEqualStrings(p.name, q.name);
        try std.testing.expectEqual(p.version, q.version);
    }
    try std.testing.expectEqual(x.blocks.len, y.blocks.len);
    for (x.blocks, y.blocks) |p, q| try std.testing.expectEqualSlices(u8, p.bytes, q.bytes);
    try std.testing.expectEqual(x.broadcast.len, y.broadcast.len);
}

test "headers: block 0 from the network named; extend, attach by height, known skipped; an equal branch ignored, a heavier one replaces; a shorter heavier branch says no header above its tip; refusals" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const t0 = (try w.h.reader().tip(a)).?;
    try std.testing.expectEqual(@as(u32, 0), t0.height);
    try std.testing.expectEqualSlices(u8, &hdr.hash(&lib.chain.Network.regtest.genesis()), &t0.hash);
    try std.testing.expectEqual(lib.chain.Network.regtest, (try read.network(w.h.reader(), a)).?);
    try std.testing.expectEqualStrings("ERR_NETWORK", (try module.headers(a, w.h.reader(), .{ .raws = &.{}, .network = .main })).err.code);
    var empty = Host.init(a);
    try std.testing.expectEqualStrings("ERR_NO_CHAIN", (try module.headers(a, empty.reader(), .{ .raws = &.{} })).err.code);

    // Three on the tip in one call; the follow-on owes their roots.
    const r3 = try run(&w, 3);
    const out = (try w.h.take(a, 0, r3)).ok;
    try std.testing.expectEqual(@as(u32, 3), out.result.added);
    try std.testing.expectEqual(@as(u32, 3), out.result.tip);
    try std.testing.expectEqual(@as(usize, 3), out.owed.taken.len);
    try std.testing.expectEqual(@as(usize, 3), out.headers.len);
    // The same again by height: known, nothing written.
    const k = (try w.h.take(a, 1, r3)).ok;
    try std.testing.expectEqual(@as(u32, 3), k.result.known);
    try std.testing.expectEqual(@as(usize, 0), k.part.writes.len);
    // Attach by height: 2 and 3 known, a new one on top.
    const nx = try run(&w, 1);
    const at = (try w.h.take(a, 2, &.{ r3[1], r3[2], nx[0] })).ok;
    try std.testing.expectEqual(@as(u32, 1), at.result.added);
    try std.testing.expectEqual(@as(u32, 2), at.result.known);
    try std.testing.expectEqual(@as(u32, 4), at.result.tip);
    // Refusals: not 80 bytes, a run that does not link, a run that does not connect.
    try std.testing.expectEqualStrings("ERR_HEADER", (try w.h.take(a, 1, &.{r3[0][0..79]})).err.code);
    try std.testing.expectEqualStrings("ERR_HEADER", (try w.h.take(a, 1, &.{ r3[0], r3[2] })).err.code);
    try std.testing.expectEqualStrings("ERR_UNCONNECTED", (try w.h.take(a, 9, nx)).err.code);
    // A target above regtest's pow limit.
    const big = try a.dupe(u8, try w.hs.nextBits(@splat(0x12), 0x2100ffff));
    const bt = (try w.h.take(a, 5, &.{big})).err;
    try std.testing.expectEqualStrings("ERR_HEADER", bt.code);
    try std.testing.expect(contains(bt.reason, "BadTarget"));
    w.hs.fork(4);

    // A branch from 2 as heavy as ours: ignored.
    w.hs.fork(2);
    const eq = (try w.h.take(a, 3, try run(&w, 2))).ok;
    try std.testing.expectEqual(@as(u32, 2), eq.result.ignored);
    try std.testing.expectEqual(@as(u32, 4), (try w.h.reader().tip(a)).?.height);
    // Heavier: replaces 3 and 4, owes their roots.
    w.hs.fork(2);
    const hv = (try w.h.take(a, 3, try run(&w, 3))).ok;
    try std.testing.expectEqual(@as(u32, 2), hv.result.replaced);
    try std.testing.expectEqual(@as(u32, 5), hv.result.tip);
    try std.testing.expectEqual(@as(usize, 2), hv.owed.replaced.len);
    try std.testing.expectEqual(@as(u32, 3), hv.owed.replaced[0].height);
    // A shorter branch, heavier (one header at a harder target): no header above its tip.
    w.hs.fork(3);
    const hard = try a.dupe(u8, try w.hs.nextBits(@splat(0x13), 0x2000ffff));
    const sh = (try w.h.take(a, 4, &.{hard})).ok;
    try std.testing.expectEqual(@as(u32, 4), sh.result.tip);
    try std.testing.expectEqual(@as(u32, 2), sh.result.replaced);
    try std.testing.expect((try w.h.reader().header(a, 5)).?.header == null);
    try std.testing.expectEqual(@as(usize, 2), (try w.h.history(a, try facts.headerName(a, 5))).len);
    try std.testing.expectEqual(@as(u32, 4), (try w.h.reader().tip(a)).?.height);
    try expectNoRaw(&w.h);
}

test "headers: the DAA enforced from a height (a test rule over regtest) — a wrong target refused; a competing branch judged on its own ancestry" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const rule = lib.chain.Rule{ .pow_limit = lib.chain.Network.regtest.rule().pow_limit, .daa_from = 150 };
    try std.testing.expectEqual(@as(u32, 160), (try w.h.takeRule(a, 1, try run(&w, 160), rule)).ok.result.added);
    for ([_]u32{ 0x207ffffe, 0x1f7fffff }) |bits| {
        w.hs.fork(160);
        const raw = try a.dupe(u8, try w.hs.nextBits(@splat(0x44), bits));
        try std.testing.expectEqualStrings("ERR_HEADER", (try w.h.takeRule(a, 161, &.{raw}, rule)).err.code);
        try std.testing.expectEqual(@as(u32, 160), (try w.h.reader().tip(a)).?.height);
    }
    w.hs.fork(160);
    const one = (try w.h.takeRule(a, 161, try run(&w, 1), rule)).ok;
    try std.testing.expectEqual(@as(u32, 161), one.result.tip);
    _ = (try w.h.takeRule(a, 162, try run(&w, 9), rule)).ok;
    // A heavier branch with a wrong target in it: refused.
    w.hs.fork(160);
    const e1 = try a.dupe(u8, try w.hs.empty());
    const wrong = try a.dupe(u8, try w.hs.nextBits(@splat(0x45), 0x1f7fffff));
    try std.testing.expectEqualStrings("ERR_HEADER", (try w.h.takeRule(a, 161, &.{ e1, wrong }, rule)).err.code);
    // A heavier valid one: taken by work.
    w.hs.fork(160);
    const br = (try w.h.takeRule(a, 161, try run(&w, 11), rule)).ok;
    try std.testing.expectEqual(@as(u32, 10), br.result.replaced);
    try std.testing.expectEqual(@as(u32, 171), br.result.tip);
}

test "a BEEF recorded: its proven parent mined, the child pending and handed on once, spends and outputs; again: nothing new; a proof before its header recorded under its root, mined by the header's follow-on; G10" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 1, 2);
    const c = try spend(a, m.tx, &.{0}, 0x21);
    const bytes = try beefV2(a, c.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = c } });
    // G10: the same reads give the same part.
    const p = try passOf(try w.h.check(a, bytes));
    try expectSamePart(try recordOf(&w, p), try recordOf(&w, p));
    try expectNoRaw(&w.h);
    try w.submit(bytes);
    try w.expectWord("mined", m.tx);
    try w.expectWord("pending", c);
    try std.testing.expectEqual(@as(usize, 1), w.handed(c));
    try std.testing.expectEqual(@as(usize, 0), w.handed(m.tx));
    const mf = try w.fact(m.tx);
    try std.testing.expectEqual(@as(u64, m.height), mf.getUint("height").?);
    try std.testing.expectEqualSlices(u8, (try w.h.reader().header(a, m.height)).?.cid, mf.getCid("header").?);
    try std.testing.expect(w.h.blocks.contains(mf.getCid("proof").?));
    try std.testing.expect((try w.h.latest(a, try facts.spendName(a, m.tx.txid, 0, c.txid))) != null);
    const o = (try w.h.latest(a, try facts.outputName(a, m.tx.txid, 0))).?.record;
    try std.testing.expectEqualStrings("spent", o.getText("state").?);
    try std.testing.expectEqualSlices(u8, &c.txid, &facts.txOfLink(o.get("spentBy")).?);
    // The same BEEF again: nothing new written.
    try w.submit(bytes);
    try std.testing.expectEqual(@as(usize, 1), (try w.h.history(a, try facts.txName(a, c.txid))).len);
    try std.testing.expectEqual(@as(usize, 1), w.handed(c));

    // Its proof before its header: recorded under its root; still pending.
    const leaves = [_][32]u8{ filler(0x21), c.txid, filler(0x22) };
    const root = try rootOf(a, &leaves);
    try std.testing.expect((try w.h.proof(a, c.txid, try pathOf(a, w.nextHeight(), &leaves, 1))) == .ok);
    try w.expectWord("pending", c);
    const pf = (try w.h.latest(a, try facts.proofName(a, root, c.txid))).?.record;
    try std.testing.expectEqual(@as(u64, 1), pf.getUint("offset").?);
    try std.testing.expectEqual(@as(u64, 2), pf.getUint("depth").?);
    // Its header: the follow-on mines it.
    const h = try w.block(&leaves);
    try w.expectWord("mined", c);
    try std.testing.expectEqual(@as(u64, h), (try w.fact(c)).getUint("height").?);
    // Its BEEF out: Atomic, the transaction with its BUMP; it passes the check here.
    const out = (try read.beefOf(w.h.reader(), a, c.txid)).?;
    const b = try beef.parse(a, out);
    try std.testing.expectEqual(@as(usize, 1), b.bumps.len);
    try std.testing.expectEqual(@as(usize, 1), b.entries.len);
    _ = try passOf(try w.h.check(a, out));
    try expectNoRaw(&w.h);
}

test "beefOf: one BUMP per block — a child of two transactions of one block, each proven by its own BUMP in, one BUMP out; Subject and out-of-order BEEFs recorded; held ancestors not run again" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const f1 = try fund(a, 3, 1);
    const f2 = try fund(a, 4, 2);
    const leaves = [_][32]u8{ f1.txid, filler(3), f2.txid, filler(4) };
    const h = try w.block(&leaves);
    const c = try mk(a, &.{ .{ .txid = f1.txid, .vout = 0 }, .{ .txid = f2.txid, .vout = 0 } }, &.{500}, 0x31);
    try w.submit(try beefV2(a, c.txid, &.{ try pathOf(a, h, &leaves, 0), try pathOf(a, h, &leaves, 2) }, &.{ .{ .tx = f1, .bump = 0 }, .{ .tx = f2, .bump = 1 }, .{ .tx = c } }));
    try w.expectWord("mined", f1);
    try w.expectWord("mined", f2);
    try w.expectWord("pending", c);
    const out = (try read.beefOf(w.h.reader(), a, c.txid)).?;
    const b = try beef.parse(a, out);
    try std.testing.expectEqual(@as(usize, 1), b.bumps.len);
    try std.testing.expectEqual(@as(usize, 3), b.entries.len);
    for (b.entries[0..2]) |e| try std.testing.expectEqual(@as(?usize, 0), e.bump);
    _ = try passOf(try w.h.check(a, out));

    // A BRC-233 Subject BEEF of a child of c: recorded.
    const d = try spend(a, c, &.{0}, 0x32);
    const v2 = try beefV2(a, null, &.{}, &.{.{ .tx = d }});
    try w.submit(try std.mem.concat(a, u8, &.{ &.{ 0x57, 0x09, 0xbe, 0xef }, &d.txid, v2 }));
    try w.expectWord("pending", d);
    // Out of order: the child before its parent, the parent proven by its BUMP after it.
    const g = try spend(a, f2, &.{1}, 0x33);
    const ooo = try beefV2(a, g.txid, &.{try pathOf(a, h, &leaves, 2)}, &.{ .{ .tx = g }, .{ .tx = f2, .bump = 0 } });
    const po = try passOf(try w.h.check(a, ooo));
    try std.testing.expectEqualSlices(u8, &g.txid, &po.txid);
    try w.submit(ooo);
    try w.expectWord("pending", g);
    // Held ancestors are not run again: only the new child's scripts were.
    const e = try spend(a, d, &.{0}, 0x34);
    const pe = try passOf(try w.h.check(a, try beefV2(a, e.txid, &.{try pathOf(a, h, &leaves, 0)}, &.{ .{ .tx = f1, .bump = 0 }, .{ .tx = c }, .{ .tx = d }, .{ .tx = e } })));
    try std.testing.expectEqual(@as(usize, 1), pe.verified.len);
    try std.testing.expectEqualSlices(u8, &e.txid, &pe.verified[0]);
    try expectNoRaw(&w.h);
}

test "G4: two spends of one output race — the first lands, the second's part is refused and its rerun says ERR_SPENT (its spend fact never written); one transaction from two instances lands as one record; ERR_CONFLICT inside one BEEF" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 5, 1);
    const x = try spend(a, m.tx, &.{0}, 0x51);
    const y = try spend(a, m.tx, &.{0}, 0x52);
    const bx = try beefV2(a, x.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = x } });
    const by = try beefV2(a, y.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = y } });
    const rx = try recordOf(&w, try passOf(try w.h.check(a, bx)));
    const ry = try recordOf(&w, try passOf(try w.h.check(a, by)));
    try w.h.commit(rx);
    try std.testing.expectError(error.Refused, w.h.commit(ry));
    const again = (try w.h.submit(a, by)).?;
    try std.testing.expectEqualStrings("ERR_SPENT", again.code);
    try std.testing.expect(contains(again.reason, &hdr.toHex(x.txid)));
    try std.testing.expect((try w.h.latest(a, try facts.spendName(a, m.tx.txid, 0, y.txid))) == null);
    try w.expectWord(null, y);

    // One transaction from two instances, both parts from one snapshot: both land, one record.
    const z = try spend(a, x, &.{0}, 0x53);
    const bz = try beefV2(a, z.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = x }, .{ .tx = z } });
    const z1 = try recordOf(&w, try passOf(try w.h.check(a, bz)));
    const z2 = try recordOf(&w, try passOf(try w.h.check(a, bz)));
    try w.h.commit(z1);
    try w.h.commit(z2);
    try std.testing.expectEqual(@as(usize, 1), (try w.h.history(a, try facts.txName(a, z.txid))).len);
    try std.testing.expectEqual(@as(usize, 1), (try w.h.history(a, try facts.outputName(a, x.txid, 0))).len);
    // Two of one BEEF spend one output.
    const q1 = try spend(a, z, &.{0}, 0x54);
    const q2 = try spend(a, z, &.{0}, 0x55);
    const cf = (try w.h.submit(a, try beefV2(a, null, &.{}, &.{ .{ .tx = q1 }, .{ .tx = q2 } }))).?;
    try std.testing.expectEqualStrings("ERR_CONFLICT", cf.code);
    try expectNoRaw(&w.h);
}

test "a rejection: the input cascade to held spenders (root, cause), the statement linked; a later proof overrides it and revives the spenders; refused when unknown, proven, or under a proven descendant; a held rejected transaction arriving with its BUMP is mined" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 7, 3);
    const t = try spend(a, m.tx, &.{0}, 0x71);
    const u = try spend(a, t, &.{0}, 0x72);
    const v = try spend(a, u, &.{0}, 0x75);
    try w.submit(try beefV2(a, v.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = t }, .{ .tx = u }, .{ .tx = v } }));
    const unknown = (try w.h.reject(a, @splat(0x99), "no")).?;
    try std.testing.expectEqual(@as(u16, 404), unknown.status);
    try std.testing.expectEqualStrings("ERR_UNKNOWN", unknown.code);

    try std.testing.expect((try w.h.reject(a, t.txid, "double spent elsewhere")) == null);
    try w.expectWord("rejected", t);
    try w.expectWord("rejected", u);
    try w.expectWord("rejected", v);
    const tf = try w.h.latest(a, try facts.txName(a, t.txid));
    try std.testing.expect(w.h.blocks.contains(tf.?.record.getCid("statement").?));
    const uf = try w.fact(u);
    try std.testing.expectEqualStrings("input", uf.getText("reason").?);
    try std.testing.expectEqualSlices(u8, &t.txid, &facts.txOfLink(uf.get("root")).?);
    try std.testing.expectEqualSlices(u8, tf.?.cid, uf.getCid("cause").?);
    // v's root is t too (its parent's root), its cause u's record.
    const vf = try w.fact(v);
    try std.testing.expectEqualSlices(u8, &t.txid, &facts.txOfLink(vf.get("root")).?);
    try std.testing.expectEqualStrings("rolledBack", (try w.h.latest(a, try facts.outputName(a, t.txid, 0))).?.record.getText("state").?);

    // A proof of t overrides: mined; u and v revived to pending, handed on again.
    const leaves = [_][32]u8{ t.txid, filler(0x71) };
    const h = try w.block(&leaves);
    try std.testing.expect((try w.h.proof(a, t.txid, try pathOf(a, h, &leaves, 0))) == .ok);
    try w.expectWord("mined", t);
    try w.expectWord("pending", u);
    try w.expectWord("pending", v);
    try std.testing.expectEqual(@as(usize, 2), w.handed(u));
    try std.testing.expectEqualStrings("spent", (try w.h.latest(a, try facts.outputName(a, t.txid, 0))).?.record.getText("state").?);
    const proven = (try w.h.reject(a, t.txid, "no")).?;
    try std.testing.expectEqual(@as(u16, 409), proven.status);

    // Under a proven descendant: refused.
    const p = try spend(a, m.tx, &.{1}, 0x73);
    const g = try spend(a, p, &.{0}, 0x74);
    try w.submit(try beefV2(a, g.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = p }, .{ .tx = g } }));
    const gl = [_][32]u8{ g.txid, filler(0x74) };
    const gh = try w.block(&gl);
    try std.testing.expect((try w.h.proof(a, g.txid, try pathOf(a, gh, &gl, 0))) == .ok);
    const under = (try w.h.reject(a, p.txid, "no")).?;
    try std.testing.expectEqual(@as(u16, 409), under.status);
    try std.testing.expect(contains(under.reason, "descendant"));
    try w.expectWord("pending", p);

    // A held rejected transaction arriving with its BUMP beside a new child: mined; the child pending.
    const r = try spend(a, m.tx, &.{2}, 0x76);
    try w.submit(try beefV2(a, r.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = r } }));
    try std.testing.expect((try w.h.reject(a, r.txid, "no")) == null);
    const rl = [_][32]u8{ r.txid, filler(0x76) };
    const rh = try w.block(&rl);
    const s = try spend(a, r, &.{0}, 0x77);
    try w.submit(try beefV2(a, s.txid, &.{try pathOf(a, rh, &rl, 0)}, &.{ .{ .tx = r, .bump = 0 }, .{ .tx = s } }));
    try w.expectWord("mined", r);
    try w.expectWord("pending", s);
    try expectNoRaw(&w.h);
}

test "G5: a rejection races a proof — (i) the proof lands first: the rejection's part refused, its rerun refused proven; (ii) the rejection first: the proof overrides; (iii) the proof's root not ours yet: rejected until the header's follow-on mines it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 8, 3);
    var ts: [3]Tx = undefined;
    for (&ts, 0..) |*t, i| {
        t.* = try spend(a, m.tx, &.{@intCast(i)}, 0x81 + @as(u8, @intCast(i)));
        try w.submit(try beefV2(a, t.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = t.* } }));
    }
    // (i)
    const l0 = [_][32]u8{ ts[0].txid, filler(0x81) };
    const h0 = try w.block(&l0);
    const st = try test_host.statement(a, ts[0].txid, "r");
    const rej = (try module.rejectRecord(a, w.h.reader(), ts[0].txid, "r", st.cid, st.bytes)).ok;
    try std.testing.expect(reliesOn(rej, try facts.txName(a, ts[0].txid)) or rej.writes.len > 0);
    try std.testing.expect((try w.h.proof(a, ts[0].txid, try pathOf(a, h0, &l0, 0))) == .ok);
    try std.testing.expectError(error.Refused, w.h.commit(rej));
    try std.testing.expectEqual(@as(u16, 409), (try module.rejectCheck(a, w.h.reader(), ts[0].txid)).?.status);
    try w.expectWord("mined", ts[0]);
    // (ii)
    try std.testing.expect((try w.h.reject(a, ts[1].txid, "r")) == null);
    try w.expectWord("rejected", ts[1]);
    const l1 = [_][32]u8{ ts[1].txid, filler(0x82) };
    const h1 = try w.block(&l1);
    try std.testing.expect((try w.h.proof(a, ts[1].txid, try pathOf(a, h1, &l1, 0))) == .ok);
    try w.expectWord("mined", ts[1]);
    try std.testing.expectEqual(read.Status.proven, try w.status(ts[1]));
    // (iii)
    try std.testing.expect((try w.h.reject(a, ts[2].txid, "r")) == null);
    const l2 = [_][32]u8{ ts[2].txid, filler(0x83) };
    try std.testing.expect((try w.h.proof(a, ts[2].txid, try pathOf(a, w.nextHeight(), &l2, 0))) == .ok);
    try w.expectWord("rejected", ts[2]);
    try std.testing.expectEqual(read.Status.dead, try w.status(ts[2]));
    _ = try w.block(&l2);
    try w.expectWord("mined", ts[2]);
}

test "a reorg: mined goes back to pending (reorged, linking the header now there), handed on again; a leaf linked before it is held arrives pending; back again, both mined" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 9, 2);
    const t = try spend(a, m.tx, &.{0}, 0x91);
    const x = try spend(a, m.tx, &.{1}, 0x92);
    try w.submit(try beefV2(a, t.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = t } }));
    const ha = w.hs.height();
    const leaves = [_][32]u8{ t.txid, x.txid };
    const root = try rootOf(a, &leaves);
    const h = try w.block(&leaves);
    const raw_a = w.hs.raws.items[h];
    // t's path covers x (its sibling): x linked, not held.
    try std.testing.expect((try w.h.proof(a, t.txid, try pathOf(a, h, &leaves, 0))) == .ok);
    try w.expectWord("mined", t);
    try std.testing.expect((try w.h.latest(a, try facts.provenName(a, x.txid, root))) != null);
    try w.expectWord(null, x);

    // Out: two other headers from ha.
    w.hs.fork(ha);
    const out = (try w.h.take(a, ha + 1, try run(&w, 2))).ok;
    try std.testing.expectEqual(@as(u32, 1), out.result.replaced);
    try w.expectWord("pending", t);
    const tf = try w.fact(t);
    try std.testing.expectEqualStrings("reorged", tf.getText("reason").?);
    try std.testing.expectEqualSlices(u8, (try w.h.reader().header(a, h)).?.cid, tf.getCid("header").?);
    try std.testing.expectEqual(@as(usize, 2), w.handed(t));
    // x arrives: not proven on our chain now.
    try w.submit(try beefV2(a, x.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = x } }));
    try w.expectWord("pending", x);
    // Back: the first branch, heavier now.
    w.hs.fork(ha);
    try w.hs.raws.append(a, raw_a);
    const more = try run(&w, 2);
    const back = (try w.h.take(a, ha + 1, &.{ &raw_a, more[0], more[1] })).ok;
    try std.testing.expectEqual(@as(u32, 2), back.result.replaced);
    try w.expectWord("mined", t);
    try w.expectWord("mined", x);
    try std.testing.expectEqual(@as(u64, h), (try w.fact(x)).getUint("height").?);
    try expectNoRaw(&w.h);
}

test "a proof: refused when not held (404) or malformed, trailing, conflicting or not covering it (422); a path covering a held sibling mines both" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 0xb, 2);
    const t = try spend(a, m.tx, &.{0}, 0xb1);
    const u = try spend(a, m.tx, &.{1}, 0xb2);
    try w.submit(try beefV2(a, u.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = t }, .{ .tx = u } }));
    const leaves = [_][32]u8{ filler(0xb1), t.txid, u.txid, filler(0xb2) };
    const h = try w.block(&leaves);
    const path = try pathOf(a, h, &leaves, 1);
    const code = struct {
        fn f(o: module.PartOut) u16 {
            return switch (o) {
                .ok => 0,
                .refused => |r| r.status,
            };
        }
    }.f;
    try std.testing.expectEqual(@as(u16, 404), code(try module.proof(a, w.h.reader(), @splat(0x77), path)));
    try std.testing.expectEqual(@as(u16, 422), code(try module.proof(a, w.h.reader(), t.txid, path[0 .. path.len - 3])));
    try std.testing.expectEqual(@as(u16, 422), code(try module.proof(a, w.h.reader(), t.txid, try std.mem.concat(a, u8, &.{ path, &.{0} }))));
    try std.testing.expectEqual(@as(u16, 422), code(try module.proof(a, w.h.reader(), u.txid, path)));
    // A node given at level 1 that its children do not make.
    var mp = try MerklePath.parse(a, try pathOf(a, h, &leaves, 2));
    mp.path[1] = try a.dupe(PE, &.{ .{ .offset = 0, .hash = .{ .bytes = @splat(9) } }, .{ .offset = 1, .hash = .{ .bytes = (try treeOf(a, &leaves))[1][1] } } });
    mp.path[0] = try a.dupe(PE, &.{ .{ .offset = 0, .hash = .{ .bytes = leaves[0] } }, .{ .offset = 1, .hash = .{ .bytes = leaves[1] } }, mp.path[0][0], mp.path[0][1] });
    try std.testing.expectEqual(@as(u16, 422), code(try module.proof(a, w.h.reader(), u.txid, try mp.bytes(a))));
    try w.expectWord("pending", t);
    // A path for u whose level 0 gives t too: both mined.
    var both = try MerklePath.parse(a, try pathOf(a, h, &leaves, 2));
    both.path[0] = try a.dupe(PE, &.{ .{ .offset = 0, .hash = .{ .bytes = leaves[0] } }, .{ .offset = 1, .hash = .{ .bytes = leaves[1] } }, both.path[0][0], both.path[0][1] });
    both.path[1] = &.{};
    try std.testing.expect((try w.h.proof(a, u.txid, try both.bytes(a))) == .ok);
    try w.expectWord("mined", t);
    try w.expectWord("mined", u);
}

test "G1/G2: a part relying on a fact that moved is refused — a proof part once its header is replaced, a follow-on part once a header write moved its header, a recording once its parent's status moved; rerun, each decides afresh" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 0xa, 2);
    const t = try spend(a, m.tx, &.{0}, 0xa1);
    try w.submit(try beefV2(a, t.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = t } }));
    const ha = w.hs.height();
    const leaves = [_][32]u8{ t.txid, filler(0xa1) };
    const h = try w.block(&leaves);
    const path = try pathOf(a, h, &leaves, 0);
    // The proof part relies on its header fact (never the tip).
    const pp = (try module.proof(a, w.h.reader(), t.txid, path)).ok;
    try std.testing.expect(reliesOn(pp, try facts.headerName(a, h)));
    try std.testing.expect(!reliesOn(pp, facts.tip_name));
    w.hs.fork(ha);
    _ = (try w.h.take(a, ha + 1, try run(&w, 2))).ok;
    try std.testing.expectError(error.Refused, w.h.commit(pp));
    try std.testing.expect((try w.h.proof(a, t.txid, path)) == .ok);
    try w.expectWord("pending", t);

    // A follow-on part made, then a header write lands before it.
    w.hs.fork(ha);
    const same_root = try a.dupe(u8, try w.hs.next(try rootOf(a, &leaves)));
    const more = try run(&w, 2);
    const ho = (try module.headers(a, w.h.reader(), .{ .from = ha + 1, .raws = &.{ same_root, more[0], more[1] } })).ok;
    try w.h.commit(ho.part);
    const fp = try module.follow(a, w.h.reader(), ho.owed);
    try std.testing.expect(reliesOn(fp, try facts.headerName(a, ha + 1)));
    w.hs.fork(ha);
    _ = (try w.h.take(a, ha + 1, try run(&w, 4))).ok;
    try std.testing.expectError(error.Refused, w.h.commit(fp));
    try w.expectWord("pending", t);

    // A recording relying on its held parent's status; the parent rejected in between.
    const u = try spend(a, t, &.{0}, 0xa2);
    const bu = try beefV2(a, u.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = t }, .{ .tx = u } });
    const ru = try recordOf(&w, try passOf(try w.h.check(a, bu)));
    try std.testing.expect(reliesOn(ru, try facts.txName(a, t.txid)));
    try std.testing.expect((try w.h.reject(a, t.txid, "r")) == null);
    try std.testing.expectError(error.Refused, w.h.commit(ru));
    try std.testing.expectEqualStrings("ERR_HELD", (try w.h.submit(a, bu)).?.code);
    try w.expectWord(null, u);
    try expectNoRaw(&w.h);
}

test "a proven double spend: the held unproven spender of the same output lost to it (by, proof), its spender lost by the input cascade; the output spent by the proven one" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 0xc, 1);
    const x = try spend(a, m.tx, &.{0}, 0xc1);
    const c = try spend(a, x, &.{0}, 0xc2);
    try w.submit(try beefV2(a, c.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = x }, .{ .tx = c } }));
    const y = try spend(a, m.tx, &.{0}, 0xc3);
    const leaves = [_][32]u8{ y.txid, filler(0xc3) };
    const h = try w.block(&leaves);
    try w.submit(try beefV2(a, y.txid, &.{try pathOf(a, h, &leaves, 0)}, &.{.{ .tx = y, .bump = 0 }}));
    try w.expectWord("mined", y);
    try w.expectWord("lost", x);
    const xf = try w.fact(x);
    try std.testing.expectEqualSlices(u8, &y.txid, &facts.txOfLink(xf.get("by")).?);
    try std.testing.expectEqualSlices(u8, (try w.fact(y)).getCid("proof").?, xf.getCid("proof").?);
    try w.expectWord("lost", c);
    try std.testing.expectEqualStrings("input", (try w.fact(c)).getText("reason").?);
    const o = (try w.h.latest(a, try facts.outputName(a, m.tx.txid, 0))).?.record;
    try std.testing.expectEqualSlices(u8, &y.txid, &facts.txOfLink(o.get("spentBy")).?);
    try expectNoRaw(&w.h);
}

test "Q-K: a rejection's part relies on the rejected transaction's output facts and its descendants' status facts — a spender added, or a descendant proven, in between refuses it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 0xd, 2);
    const t = try spend(a, m.tx, &.{0}, 0xd1);
    try w.submit(try beefV2(a, t.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = t } }));
    const st = try test_host.statement(a, t.txid, "r");
    const rej = (try module.rejectRecord(a, w.h.reader(), t.txid, "r", st.cid, st.bytes)).ok;
    try std.testing.expect(reliesOn(rej, try facts.outputName(a, t.txid, 0)));
    const u = try spend(a, t, &.{0}, 0xd2);
    try w.submit(try beefV2(a, u.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = t }, .{ .tx = u } }));
    try std.testing.expectError(error.Refused, w.h.commit(rej));

    // A held descendant proven in between.
    const rej2 = (try module.rejectRecord(a, w.h.reader(), t.txid, "r", st.cid, st.bytes)).ok;
    try std.testing.expect(reliesOn(rej2, try facts.txName(a, u.txid)) or blk: {
        for (rej2.writes) |x| if (std.mem.eql(u8, x.name, try facts.txName(a, u.txid))) break :blk true;
        break :blk false;
    });
    const ul = [_][32]u8{ u.txid, filler(0xd2) };
    const uh = try w.block(&ul);
    try std.testing.expect((try w.h.proof(a, u.txid, try pathOf(a, uh, &ul, 0))) == .ok);
    try std.testing.expectError(error.Refused, w.h.commit(rej2));
    try std.testing.expectEqual(@as(u16, 409), (try w.h.reject(a, t.txid, "r")).?.status);
    try w.expectWord("pending", t);
}
