//! The chain module's tests (plan-chain-module.md 5.6), over the test host (test_host.zig): the
//! transaction check `pointerOf` (the door's six tests, on the inline BUMP), the headers method (block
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
    const outs = try a.alloc(TxOut, sats.len);
    for (outs, sats) |*o, v| o.* = .{ .sats = v, .script = try a.dupe(u8, &.{ 1, tag, 0x75, 0x51 }) };
    return mkFull(a, ins, outs, 0xffff_ffff, 0);
}

const TxOut = struct { sats: u64, script: []const u8 };

/// A transaction with every input's sequence and the lock time given.
fn mkFull(a: Allocator, ins: []const Out, outs: []const TxOut, sequence: u32, locktime: u32) !Tx {
    var o: std.ArrayList(u8) = .empty;
    try o.appendSlice(a, &.{ 1, 0, 0, 0, @intCast(ins.len) });
    for (ins) |in| {
        try o.appendSlice(a, &in.txid);
        try o.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u32, in.vout)));
        try o.append(a, 0);
        try o.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u32, sequence)));
    }
    try o.append(a, @intCast(outs.len));
    for (outs) |x| {
        try o.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u64, x.sats)));
        try o.append(a, @intCast(x.script.len));
        try o.appendSlice(a, x.script);
    }
    try o.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u32, locktime)));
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
    /// The versions of the transaction's status fact saying pending: each is what asks the
    /// broadcaster for it (it reads the status fact; a part lists no hand-off).
    fn handed(w: *World, t: Tx) !usize {
        var n: usize = 0;
        for (try w.h.said(w.a, t.txid)) |s| n += @intFromBool(std.mem.eql(u8, s, "pending"));
        return n;
    }
};

// ---------------------------------------------------------------- the transaction check `pointerOf` (the door's tests)

/// Chain state with mainnet's block 0, one header at `height`, and a tip past Chronicle (`main_tip`)
/// with the 11 headers ending at it (the facts as the header method states them, written straight
/// into the host).
fn mainState(a: Allocator, h: *Host, height: u32, header: []const u8) !void {
    const g = lib.chain.Network.main.genesis();
    try putHeaderFact(a, h, 0, &g);
    try putHeaderFact(a, h, height, header);
    try tipAt(a, h, main_tip);
}

const main_tip: u32 = 950_000;
const tip_time: u32 = 1_760_000_000;

/// The tip at `top`, with a header at each of the 11 heights ending at it that has none (times 600 s
/// apart, ending at `tip_time`).
fn tipAt(a: Allocator, h: *Host, top: u32) !void {
    var k: u32 = 0;
    while (k <= 10) : (k += 1) {
        const at = top - k;
        if ((try h.reader().header(a, at)) != null) continue;
        const raw = try a.alloc(u8, 80);
        @memset(raw, 0);
        raw[0] = 1;
        std.mem.writeInt(u32, raw[36..40], at, .little);
        std.mem.writeInt(u32, raw[68..72], tip_time - 600 * k, .little);
        try putHeaderFact(a, h, at, raw);
    }
    const t = (try h.reader().header(a, top)).?.header.?;
    try putFact(a, h, facts.tip_name, &.{
        .{ .key = "height", .value = .{ .uint = top } },
        .{ .key = "hash", .value = .{ .text = try a.dupe(u8, &hdr.toHex(t.hash)) } },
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

test "pointerOf: every BUMP checked against our chain, each block named once, the pointer record linked, the BUMP inline (no raw block); the bytes back" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    const header = try unhex(a, header170);
    const tx = try unhex(a, tx170);
    const txid = beef.txidOf(tx);
    const wire = try v1Of(a, try bump170(a, txid), tx);

    // No chain state: refused, saying so.
    try std.testing.expect(contains(refusalOf(try test_host.checkBytes(a, h.reader(), wire)).?.reason, "chain state"));

    try mainState(a, &h, 170, header);
    const pass = (try test_host.checkBytes(a, h.reader(), wire)).pass;
    try std.testing.expectEqualSlices(u8, &txid, &pass.txid);
    // The envelope goes where the bytes were, linking the pointer record, not the bytes.
    const body = pass.envelope;
    try std.testing.expectEqualStrings("beef", body.getText("form").?);
    try std.testing.expect(body.get("subject") == null);
    try std.testing.expectEqualSlices(u8, pass.pointer, body.getCid("beef").?);
    try std.testing.expect(!contains(try cbor.encode(a, body), wire));
    // Nothing stored by the check itself: its blocks are named.
    try std.testing.expect(!h.blocks.contains(pass.pointer));
    var both = Both{ .h = &h, .extra = pass.blocks };
    const rec = try cbor.decode(a, (try both.getter().get(a, pass.pointer)).?);
    try std.testing.expect(lib.record.isRecord(rec));
    // The transaction is its bitcoin-tx block (CID = txid); the BUMP's node is named; the BUMP is
    // inline, every hash a link; no raw block anywhere. The record is the bytes' alone: no header, no
    // proving set (what the chain finds is its facts).
    try std.testing.expectEqualSlices(u8, tx, (try both.getter().get(a, &store.hashCid(.tx, txid))).?);
    const b0 = rec.getArray("bumps").?[0];
    try std.testing.expect(b0.get("block") == null and b0.get("proves") == null);
    try std.testing.expect((try both.getter().get(a, &store.hashCid(.tx, header[36..68].*))) != null);
    try std.testing.expectEqualSlices(u8, &lib.merkle.nodeCid(header[36..68].*), b0.getCid("root").?);
    const level0 = b0.getArray("levels").?[0].array;
    try std.testing.expectEqual(@as(usize, 2), level0.len);
    try std.testing.expectEqual(@as(u64, 2), level0[1].getUint("flags").?);
    try std.testing.expectEqualSlices(u8, &store.hashCid(.tx, txid), level0[1].getCid("hash").?);
    try std.testing.expect(b0.get("path") == null);
    for (pass.blocks) |b| try std.testing.expect(b.cid[1] != 0x55);
    // The bytes come back exactly.
    const back = try lib.record.restore(a, both.getter(), pass.envelope, &.{pass.pointer});
    try std.testing.expectEqualSlices(u8, wire, back.bytes);
    // Each block once in what it names.
    var seen = std.StringHashMap(void).init(a);
    for (pass.blocks) |b| try std.testing.expect(!(try seen.getOrPut(b.cid)).found_existing);

    // A BUMP whose sibling is changed: its root is not the header's — RootMismatch, nothing named.
    const bad_wire = try a.dupe(u8, wire);
    bad_wire[5 + 5] ^= 0xff;
    try expectRefused(refusalOf(try test_host.checkBytes(a, h.reader(), bad_wire)), "RootMismatch");
    // A BUMP at a height our chain has no header for: refused.
    const hi = try a.dupe(u8, wire);
    hi[5] = 0xab;
    try expectRefused(refusalOf(try test_host.checkBytes(a, h.reader(), hi)), "UnknownHeader");
    // Bytes that are not a BEEF: refused; a BEEF anywhere inside them is not looked for.
    try std.testing.expectEqualStrings(lib.record.NOT_A_BEEF_BODY, refusalOf(try test_host.checkBytes(a, h.reader(), "{\"not\": \"beef\"}")).?.reason);
    const deep = try cbor.encode(a, .{ .map = try a.dupe(cbor.Entry, &.{.{ .key = "args", .value = .{ .array = try a.dupe(Value, &.{.{ .bytes = wire }}) } }}) });
    try std.testing.expectEqualStrings(lib.record.NOT_A_BEEF_BODY, refusalOf(try test_host.checkBytes(a, h.reader(), deep)).?.reason);
}

test "pointerOf: on the BEEF object — the chain arrives at the same stored form as the BEEF type's map (one envelope, one pointer record, the same blocks); a value that is not a BEEF object refused ERR_BEEF" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    try mainState(a, &h, 170, try unhex(a, header170));
    const tx = try unhex(a, tx170);
    const wire = try v1Of(a, try bump170(a, beef.txidOf(tx)), tx);
    const taken = (try lib.record.take(a, wire)).ok.stored;
    const obj = try test_host.objectOfBytes(a, taken);
    const pass = (try module.pointerOf(a, h.reader(), obj)).pass;
    try std.testing.expectEqualSlices(u8, taken.pointer, pass.pointer);
    try std.testing.expectEqualSlices(u8, try cbor.encode(a, taken.envelope), try cbor.encode(a, pass.envelope));
    try std.testing.expectEqual(taken.blocks.len, pass.blocks.len);
    for (taken.blocks, pass.blocks) |x, y| {
        try std.testing.expectEqualSlices(u8, x.cid, y.cid);
        try std.testing.expectEqualSlices(u8, x.bytes, y.bytes);
    }
    // The envelope's txid is the pass's (display order).
    try std.testing.expectEqualStrings(&hdr.toHex(pass.txid), pass.envelope.getText("txid").?);
    // Not a BEEF object: bytes, a map that is not one, an object whose txid is not its subject's.
    for ([_]Value{ .{ .bytes = wire }, .{ .map = &.{} }, .{ .text = "beef" } }) |v| {
        const r = refusalOf(try module.pointerOf(a, h.reader(), v)).?;
        try std.testing.expectEqual(@as(u16, 400), r.status);
        try std.testing.expectEqualStrings("ERR_BEEF", r.code);
        try std.testing.expectEqualStrings(module.NOT_A_BEEF_OBJECT, r.reason);
    }
    const wrong = try a.dupe(cbor.Entry, obj.map);
    for (wrong) |*e| if (std.mem.eql(u8, e.key, "txid")) {
        e.value = .{ .text = "00" ** 32 };
    };
    try std.testing.expectEqualStrings(module.NOT_A_BEEF_OBJECT, refusalOf(try module.pointerOf(a, h.reader(), .{ .map = wrong })).?.reason);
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

test "pointerOf: dag-cbor bytes holding BEEFs in their top-level fields are refused — not a BEEF; nothing named" {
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
    try std.testing.expectEqualStrings(lib.record.NOT_A_BEEF_BODY, refusalOf(try test_host.checkBytes(a, h.reader(), body)).?.reason);
}

test "pointerOf: Atomic BEEF and BRC-233 Subject — the envelope names its form and subject, the blocks and pointer record; the bytes back; not a BEEF refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    try mainState(a, &h, 170, try unhex(a, header170));
    const f = try forms(a);
    for ([_][]const u8{ f.atomic, f.subject }, [_][]const u8{ "atomic", "subject" }) |bytes, form| {
        const p = (try test_host.checkBytes(a, h.reader(), bytes)).pass;
        try std.testing.expectEqualStrings(form, p.envelope.getText("form").?);
        try std.testing.expectEqualSlices(u8, &store.hashCid(.tx, f.txid), p.envelope.getCid("subject").?);
        try std.testing.expect(!h.blocks.contains(p.pointer));
        var both = Both{ .h = &h, .extra = p.blocks };
        try std.testing.expectEqualSlices(u8, bytes, (try lib.record.restore(a, both.getter(), p.envelope, &.{p.pointer})).bytes);
    }
    // Atomic and Subject over one BEEF: one pointer record.
    try std.testing.expectEqualSlices(u8, (try test_host.checkBytes(a, h.reader(), f.atomic)).pass.pointer, (try test_host.checkBytes(a, h.reader(), f.subject)).pass.pointer);
    // Bytes that are not a BEEF; and no chain state: refused.
    try std.testing.expectEqualStrings(lib.record.NOT_A_BEEF_BODY, refusalOf(try test_host.checkBytes(a, h.reader(), "not a beef")).?.reason);
    var empty = Host.init(a);
    try std.testing.expect(contains(refusalOf(try test_host.checkBytes(a, empty.reader(), f.atomic)).?.reason, "chain state"));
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

test "pointerOf: the BEEF proven, always (#121) — an unproven child of a proven parent passes; no parent, a txid-only parent, a failing script are refused, nothing named" {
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
    const pass = (try test_host.checkBytes(a, h.reader(), v1)).pass;
    var both = Both{ .h = &h, .extra = pass.blocks };
    const rec = try cbor.decode(a, (try both.getter().get(a, pass.pointer)).?);
    // marks [0, null]; the BUMP proves the parent only.
    const marks = rec.getArray("marks").?;
    try std.testing.expectEqual(@as(u64, 0), marks[0].uint);
    try std.testing.expect(marks[1] == .null);
    const b0 = rec.getArray("bumps").?[0];
    try std.testing.expect(b0.get("block") == null and b0.get("proves") == null);
    // The chain's facts state what the record no longer does: the recording proves the parent under
    // our header's root (its proof fact), and not the child.
    const part = switch (try module.recordBeef(a, h.reader(), pass.pointer, both.getter())) {
        .ok => |x| x.part,
        .refused => return error.TestUnexpectedResult,
    };
    const root = header[36..68].*;
    var parent_proof = false;
    var child_proof = false;
    for (part.writes) |wr| {
        if (std.mem.eql(u8, wr.name, try facts.proofName(a, root, ptxid))) parent_proof = true;
        if (std.mem.eql(u8, wr.name, try facts.proofName(a, root, beef.txidOf(child)))) child_proof = true;
    }
    try std.testing.expect(parent_proof and !child_proof);
    try std.testing.expect((try both.getter().get(a, &store.hashCid(.tx, beef.txidOf(child)))) != null);
    try std.testing.expectEqualSlices(u8, v1, (try lib.record.restore(a, both.getter(), pass.envelope, &.{pass.pointer})).bytes);
    // Its scripts were run here: the child.
    try std.testing.expectEqual(@as(usize, 1), pass.verified.len);
    try std.testing.expectEqualSlices(u8, &beef.txidOf(child), &pass.verified[0]);

    // Another child, alone: no BUMP, its parent not in the BEEF — MissingInput.
    const lone = try txOf(a, ptxid, 0, &.{&.{ 0x51, 0x51 }});
    const ltxid = beef.txidOf(lone);
    try expectRefused(refusalOf(try test_host.checkBytes(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 1, 1, 1, 1 }, &ltxid, &.{ 1, 0, 0xbe, 0xef, 0, 1 }, lone, &.{0} }))), "MissingInput");
    // The parent as a txid-only entry (V2): UnknownTxidOnly.
    try expectRefused(refusalOf(try test_host.checkBytes(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 2, 0, 0xbe, 0xef, 0, 2, 2 }, &ptxid, &.{0}, lone }))), "UnknownTxidOnly");
    // A child spending output 1 (OP_FALSE): ScriptFailed.
    const fails = try txOf(a, ptxid, 1, &.{&.{0x51}});
    try expectRefused(refusalOf(try test_host.checkBytes(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 1, 0, 0xbe, 0xef, 1 }, bump, &.{2}, parent, &.{ 1, 0 }, fails, &.{0} }))), "ScriptFailed");
}

test "pointerOf: a BEEF may name a transaction held here by txid alone (2026-11-07) — held passes; unknown or dead is refused" {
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
            const p = switch (try test_host.checkBytes(al, hh.reader(), bytes)) {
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
    try expectRefused(refusalOf(try test_host.checkBytes(a, h.reader(), try v2With(a, stranger, c4))), "UnknownTxidOnly");
    try expectRefused(refusalOf(try test_host.checkBytes(a, h.reader(), try v2With(a, dropped, try txOf(a, beef.txidOf(dropped), 0, &.{&.{ 0x51, 0x55 }})))), "UnknownTxidOnly");
    // A txid-only entry nothing spends, for a stranger, beside a child of a held one: UnknownTxidOnly.
    try expectRefused(refusalOf(try test_host.checkBytes(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 2, 0, 0xbe, 0xef, 0, 2, 2 }, &beef.txidOf(stranger), &.{0}, c3 }))), "UnknownTxidOnly");
    // A raw child of a stranger with no parent: MissingInput, a 409 (not held here).
    const c4id = beef.txidOf(c4);
    const r = refusalOf(try test_host.checkBytes(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 1, 1, 1, 1 }, &c4id, &.{ 1, 0, 0xbe, 0xef, 0, 1 }, c4, &.{0} })));
    try expectRefused(r, "MissingInput");
    try std.testing.expectEqual(@as(u16, 409), r.?.status);
    try std.testing.expectEqualStrings("ERR_HELD", r.?.code);
}

test "pointerOf: a BUMP level written out of offset order passes and comes back byte for byte; a non-minimal varint at every place one is written, and BUMP flags beyond two bits, are refused NotCanonical" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var h = Host.init(a);
    try mainState(a, &h, 170, try unhex(a, header170));
    const tx = try unhex(a, tx170);
    const txid = beef.txidOf(tx);
    const cb = try unhex(a, coinbase170);
    // The BUMP's two leaves written offset 1 first: passes, restored exactly.
    const swapped = try std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 2, 1, 2 }, &txid, &.{ 0, 0 }, cb });
    const wire = try v1Of(a, swapped, tx);
    const p = try passOf(try test_host.checkBytes(a, h.reader(), wire));
    var both = Both{ .h = &h, .extra = p.blocks };
    try std.testing.expectEqualSlices(u8, wire, (try lib.record.restore(a, both.getter(), p.envelope, &.{p.pointer})).bytes);

    const notCanonical = struct {
        fn f(al: Allocator, hh: *Host, bytes: []const u8) !void {
            const r = refusalOf(try test_host.checkBytes(al, hh.reader(), bytes)) orelse return error.TestExpectedRefusal;
            try std.testing.expectEqual(@as(u16, 400), r.status);
            try std.testing.expectEqualStrings("ERR_BEEF", r.code);
            try expectRefused(r, "NotCanonical");
        }
    }.f;
    // Inside a BUMP: the block height, a level's leaf count, an offset.
    try notCanonical(a, &h, try v1Of(a, try std.mem.concat(a, u8, &.{ &.{ 0xfd, 0xaa, 0, 1, 2, 0, 0 }, cb, &.{ 1, 2 }, &txid }), tx));
    try notCanonical(a, &h, try v1Of(a, try std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 0xfd, 2, 0, 0, 0 }, cb, &.{ 1, 2 }, &txid }), tx));
    try notCanonical(a, &h, try v1Of(a, try std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 2, 0xfd, 0, 0, 0 }, cb, &.{ 1, 2 }, &txid }), tx));
    // The BEEF's BUMP count, its transaction count, a V1 and a V2 bump index.
    const bump = try bump170(a, txid);
    try notCanonical(a, &h, try std.mem.concat(a, u8, &.{ &.{ 1, 0, 0xbe, 0xef, 0xfd, 1, 0 }, bump, &.{1}, tx, &.{ 1, 0 } }));
    try notCanonical(a, &h, try std.mem.concat(a, u8, &.{ &.{ 1, 0, 0xbe, 0xef, 1 }, bump, &.{ 0xfd, 1, 0 }, tx, &.{ 1, 0 } }));
    try notCanonical(a, &h, try std.mem.concat(a, u8, &.{ &.{ 1, 0, 0xbe, 0xef, 1 }, bump, &.{1}, tx, &.{ 1, 0xfd, 0, 0 } }));
    try notCanonical(a, &h, try std.mem.concat(a, u8, &.{ &.{ 2, 0, 0xbe, 0xef, 1 }, bump, &.{ 1, 1, 0xfd, 0, 0 }, tx }));
    // A flags byte with a bit beyond BRC-74's two.
    try notCanonical(a, &h, try v1Of(a, try std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 2, 0, 4 }, cb, &.{ 1, 2 }, &txid }), tx));
    // Each canonical form of the same passes.
    _ = try passOf(try test_host.checkBytes(a, h.reader(), try v1Of(a, bump, tx)));
    _ = try passOf(try test_host.checkBytes(a, h.reader(), try std.mem.concat(a, u8, &.{ &.{ 2, 0, 0xbe, 0xef, 1 }, bump, &.{ 1, 1, 0 }, tx })));
}

/// go-sdk transaction/beef_test.go TestBeefVerify (:1401-1409): BEEFs from mainnet and testnet whose
/// BUMPs write a level leaf first, sibling second.
const go_verify = [_][]const u8{
    "0100beef02fe22d10d000a04fd4c02021f0ade7298c9ee505c4ce728eff01b8ee5afebfd6bf78fc055de007adc1b9045fd4d020090bc5a08cf51172b344a5ffbe3ff7be0257a7ac1ffe635d2a2e4b3c609580594fd5602024d985cfd5e069fabc0af08d61d29dc7bb73e4ce2d7fe5f67078e224330b7eb04fd570200c73c2513231ea9f077fc213f38b69ce6ddc6a547ee7f5a8fef05433036add1ac02fd27010029634f4fdbad28cbb98b69df1526b0a6fb8003d301eee886ce7b50721af06185fd2a0100524ca2123d76c175e7775c63558f8c9559e75c12be22192ba3f01ad69251d39102920001752ececf0498cd217680ffa35036213ec65192e547a82fd87dda64745bc57c9400ed1c963033420dd37b50a52b0106fce7f3b17797328ad06197ba14b3c02406510248000773709f08fb89f4dd3f6c1ecdc533e57956d684d123f55d0a1c2fa81d497e5c4b00e6fa5029ff33b5039dcf1ad29d48ec31a3f1280e05228a09a45fff89773117c30224008d830b0871e68181c11fa55bcfc7b4ba4cfe7c141c83e5572c241e16b5501c4925002de377765a914b52423169c000e6f01e022a6d82c624eec484d7de37bf98cea8011300032584497fb4c4d774f0e5b9f60cfe71020dfa4d62be03004c43c27b93c4b1e5010800b738e56ae3afbd6b9ea3a5f2ee28105197a5b047ea90c09af8388a743faef7e50105006c9ab3fde287ab528744668c0d472bb20b8408af403cc17155d8d5770b1a758e0103009bfb3e063448a27874885f3914a52f4793c38cfc754856008b47a5ba944de7d0010000b2ed8e6765ee98e38dd452855c7e36b2be0a077e476d717cd7166b15acc87f5efecab20d000a02fd2b02022412eba9148402370dcd9bdebc2335684fa843452f9c903a1926056c2ded9e9dfd2a0200912b4cfa67a29ad0566906d45438f7595e891675a05f196510a70bd7a78978b501fd1401002444c9b082f3b799b43deb4759df3222edb0d318ee658059183bb0ebf7f94a76018b004bcccd23218a409e11f721b2fed87c2da39291b56187e19ab8c588433a4f7364014400c183687dac2384ab0c1578fb458b9c00329614c8bd75a330045375cab2b014a10123009ea881f36d2698031183fc7ddba5577060fac586d9938166b7a2a7886e2521fa011000e35f0f6da83643cdd837d6f4aed1975a1dd0f8f79a4879c56c189645f7dd003a010900ae7f1a9ef7f64782d6a0f09beefc74f03627730992491f2529cc3e03adea221b01050054a684e36d6da791b60ef667425b94656e61c97db48fe6319686e59fb17e3ff40103008e5cfeadb07f2471590fea982cf7b8c6e113cc4cda99e330e517be3bde55db8d010000a022a5a0fbd1be17f9690056818d7308002b62d2b60d1ecd99014ddda5af6bdf050100000002a3513ec0e99df0307459aeabb3ec2447f680543375be279f981d9ab74ff0564e000000006b48304502210093d7862f1b8adefa47cd53c383721beebcd0691c889069d70435a7eef3f5f8e002205d5cd9323670b2e97b5d6b9d7506c7e8e518b35401c432cc00727ba0ece27eca4121020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fffffffff6cf9e14113fe68992d84a2beba57307dc6db17cd5f6c6776ac3d28abdb60054f010000006a47304402205c58c456d527074320ad7d1ee383e3fc2f8423c39e5125161bb9e7ee8b330b7d02206e161f172b8d6ddfde08a9f0607cc224adc1919d510d52daf42868ccc3e808b04121020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fffffffff020c000000000000001976a9147072e2ef390050bc43726d487c117f96da9c534b88ac7a6f0100000000001976a9147072e2ef390050bc43726d487c117f96da9c534b88ac0000000001000100000002ecdbe1d3168f8ac58c0c9a723700de27671132dd532bda051b2b67f53815fa4d000000006b483045022100d9a8278ed88a26b73b2e7a32267572c2c3a5f1692fa3aa2874b4b420f3c6aadf02205ec100c4870a0c8920898554b3f17727b7a60c68ec5bfdc3b17f29a2e449b6854121020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fffffffffa3513ec0e99df0307459aeabb3ec2447f680543375be279f981d9ab74ff0564e010000006b483045022100c4833dc2da31901e50394d493d6f4c2863eb81c2e671c3e17cfa815fc3255199022043029192ed27a3527d8bb60c9c927ac88c8bfa9f8d2f1cd8d789e554ec8e36bf4121020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fffffffff020d000000000000001976a9147072e2ef390050bc43726d487c117f96da9c534b88ac27690100000000001976a9147072e2ef390050bc43726d487c117f96da9c534b88ac00000000010001000000021f0ade7298c9ee505c4ce728eff01b8ee5afebfd6bf78fc055de007adc1b9045000000006b483045022100a44a9236494e95be20a9e7bc96e14bb7bef03e2ce33f338f0081ca99484d929a0220787494efdf7ebd7790599f06ffbb21fb906c6b47c89f180ec8ca62f145e71f484121020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fffffffff4d985cfd5e069fabc0af08d61d29dc7bb73e4ce2d7fe5f67078e224330b7eb04010000006a47304402203efba1a8cf538998a0975949898e42d2c69df36561969c5a29b38cf33511e9580220614f98ddaa9d5bb05fad38010764332964ec1b41f967861679e390236a4efe814121020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fffffffff020d000000000000001976a9147072e2ef390050bc43726d487c117f96da9c534b88ac706f0100000000001976a9147072e2ef390050bc43726d487c117f96da9c534b88ac00000000000100000007720e0554f291086056263b0e0b43d482bd28cb62a63d61d9729d15795cccebd600000000b24730440220197cd052433a71be1b6c31d9ae7807b65e7e90118b789ec30226f0c703e4327d02201ca938d1c3c3831552ed2b0df55deb1eac0bbeb0ef856c2cd5d52a7058ec69854147304402206abca1efc5513bc7e7bea68f033378db2d7399fc2bee0caac97104ba2cad4f950220339053f1aca658ceb45ca43abb941041013af13fc89051aae47a4e59c61bd20dc12102bd45e58523dfc46c2ef3ee325802d324e30a193cd83271e4e2142989626ccefaffffffff8a35b1e15447fcaa5cce7c85431705f009c726b9e7ca90c0a054b8c884cb1b3c00000000b2473044022036590d5105abfcf19e7f19f78e40a844bf3cb8c68588450a4af80ab18502663602202a8e2193a44a37ff66853b8fa499e55098f3c08e36d0cd68e3ab4224c5d778f14147304402204edc61ce6ebbe3426f36fb02e3c6ca9f34ab355a26751d5180b10140b49d925b02206b438187b6d1a539699c66259f74815c2535b646e659960d28fc1f498b10a022c12102bd45e58523dfc46c2ef3ee325802d324e30a193cd83271e4e2142989626ccefaffffffff319787bdc7b90a3a607f86f44c452944e778abbe8ee6761a82b3ae4024e6795702000000b4483045022100e3598caa01b47ea6ca5e8b186f3fc647eeda32ea97ff77719be76cda9504143a02200c996409d852460dd6c371f53603327e8a4ccb39bcf9c34da41ac02116d4e84c41483045022100e7c6e466b5eb1f79eae6d896de2b0ddbda189387e35ccbc9969f43cee416e6730220071dc62f847857973dea94eaaa4226ba39b07e09422cb9f2ce81e3d21572f0f7c12102bd45e58523dfc46c2ef3ee325802d324e30a193cd83271e4e2142989626ccefaffffffff3def520b9880fc97a032e84ce3381da111588e97d6f536a72a6b9aeb3375297302000000b2473044022017700a6811f0db93143a8d9cd92ec320affa762a29d75270a6fcffd1b29183de0220595092b981da29b66e823899010dfe07a4eb53e8eb4ec1b8ee4139ece56b7e6441473044022015b6355e7640d54fb72d3ad93a0d76691fe96cbd589ff6a9196e327d9c41aa4702204ef00e1ad3d133e73ee53d2dc2208f931eabcee519c30419ffdd603f8a56d289c12102bd45e58523dfc46c2ef3ee325802d324e30a193cd83271e4e2142989626ccefaffffffff4df52d1c36b5794a82cd01046fad0ba9e34456b50267bb0e4372c753e8cf08ea00000000b3473044022055cc1b09e7dcdb76344cf2120c60792578f3518e62ecef5fe9ea8fb117338781022058d0ec4741cb9a5380b0478df068333ed45e4f3cb25bc16d9162b683020eb04041483045022100bf49323c19f8d2283a31f8047b07cac04237096d15df014f85661460dbf4c01802205863c8f6935b202e2647a1e6ec45f367cd298bd61ce4c7c3c1c6be738eb6b038c12102bd45e58523dfc46c2ef3ee325802d324e30a193cd83271e4e2142989626ccefaffffffff801c15e3596aeb2859953b4b412a2737944d7d3177ed3d34e2546dac4d50201302000000b2473044022006210e58b3e206f14f2a4dd9536d837b00271b695210f1a1e8a2047d71b4b85402202a6ad9f4ee00dcc99c421e257e46500a19110e319601566403241798e507954b4147304402204e5e10917378c0b4225ba7f5a317bc670359d40afdb1e7e8dd8247928770524202207b77f8e3eb534cba7413c465f9e7d83922478b44e8bf9e62ea726ac807b08647c12102bd45e58523dfc46c2ef3ee325802d324e30a193cd83271e4e2142989626ccefaffffffff912b4cfa67a29ad0566906d45438f7595e891675a05f196510a70bd7a78978b5000000006b483045022100f950eef70d59afd91e988dbb2fa9e620c508a2a71ecc4044ea73981e27dc055302200b30bb9705be23f8bc2fba08c201caf77609abc0e9bb4e42e0826e1809de05504121020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fffffffff030100000000000000d20063036f726451126170706c69636174696f6e2f6273762d3230004c787b2270223a226273762d3230222c226f70223a227472616e73666572222c226964223a22616535396633623839386563363161636264623663633761323435666162656465643063303934626630343666333532303661336165633630656638383132375f30222c22616d74223a2232383730383133227d6876a914b5ff6c546a60342e88e5ebe7dad51a24143383f588ad21020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fac0100000000000000cf0063036f726451126170706c69636174696f6e2f6273762d3230004c757b2270223a226273762d3230222c226f70223a227472616e73666572222c226964223a22616535396633623839386563363161636264623663633761323435666162656465643063303934626630343666333532303661336165633630656638383132375f30222c22616d74223a2231303030227d6876a9145d34be178f0bc32c3d85671427f1e70694ca8a3b88ad21020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fac0100000000000000d30063036f726451126170706c69636174696f6e2f6273762d3230004c797b2270223a226273762d3230222c226f70223a227472616e73666572222c226964223a22616535396633623839386563363161636264623663633761323435666162656465643063303934626630343666333532303661336165633630656638383132375f30222c22616d74223a223137373431363233227d6876a914a5854b1a82f5c71b664a19b64c358f54d6acb18c88ad21020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fac00000000010101000000022412eba9148402370dcd9bdebc2335684fa843452f9c903a1926056c2ded9e9d00000000b3473044022017c67b7d2ec56df57643b97855cbde504772b45b5aa3d3f2f70543d0c7f640e10220102b8fce1bc9e0fa7b633119baae429522ffc08de063770c78a007cb7ab1d2d241483045022100a85692c4ba3828b0f12b6d5c36ff5fffb3e6a0f8a0684ebc59d925c75a64d91c0220776ad270f133ce0f5fc28b8d7ac8dcc6236304346d909ccbb8db3dddb910571bc121036823f82f6c9c279b17c6e5edb0de192a9757778ef978112a62c9a1d17efa4ebaffffffffb05957c4cf6e745f2e147610575f4ba632a84032c86862dec0c656db0ba37911000000006a47304402203bb4c3d0fcae2c72fa6d88f4045447fd8fa2e33afb5867d4092923fa872af67802204faece6a38513d97440c31169a6fc6d69fb4766b4ad9e905218996179c7441f44121020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fffffffff030100000000000000d20063036f726451126170706c69636174696f6e2f6273762d3230004c787b2270223a226273762d3230222c226f70223a227472616e73666572222c226964223a22616535396633623839386563363161636264623663633761323435666162656465643063303934626630343666333532303661336165633630656638383132375f30222c22616d74223a2231303030303030227d6876a914a5854b1a82f5c71b664a19b64c358f54d6acb18c88ad21020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fac0100000000000000ce0063036f726451126170706c69636174696f6e2f6273762d3230004c747b2270223a226273762d3230222c226f70223a227472616e73666572222c226964223a22616535396633623839386563363161636264623663633761323435666162656465643063303934626630343666333532303661336165633630656638383132375f30222c22616d74223a22313030227d6876a9145d34be178f0bc32c3d85671427f1e70694ca8a3b88ad21020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fac0100000000000000d20063036f726451126170706c69636174696f6e2f6273762d3230004c787b2270223a226273762d3230222c226f70223a227472616e73666572222c226964223a22616535396633623839386563363161636264623663633761323435666162656465643063303934626630343666333532303661336165633630656638383132375f30222c22616d74223a2231383730373133227d6876a914b5ff6c546a60342e88e5ebe7dad51a24143383f588ad21020a177d6a5e6f3a8689acd2e313bd1cf0dcf5a243d1cc67b7218602aee9e04b2fac0000000000",
    "0100beef01fe849e19000c02fdcf0a02c8c06c5fac63510b2b02ccab974a6ef0b0a4910dd8e881c06964f2b52d7ff415fdce0a00ac05565e579d8c4257313d90ce7bea754aa41add817a0616a9199c84a89d273301fd66050072958bee9c51d1a7511759ef6c73aa03a0533749e887c06514504c466a185fc201fdb202004d106b759b760b423b05be8e53b7ccd44db1cf8c39fd609ee70c316b0a2964df01fd5801003521b209685ae64f5a7f41fcfc5d487fe1b0162ee5a311620c252f6f48714ad101ad000af15dea439d12d3330dc65b5fac8a8e786d80c9f4e8c10dec91807c2fa085380157000e5a9d088abcc6bfb57f6aeb7f12a4fbe63fa07477bef78fa87f967466c374d4012a0083c8207772fb8586071053e855af973a2cce232d45d6a90e3ad403015a003ad1011400074cd69e726d1f7b9f7f1f301f701eef3dd36cbec654ddf7ee897d2567fbc2d4010b00620e7f9bd848d9123aad73e7b28b05e830eaf7d7188f3322d79b2256934026f9010400bbb0cac6a484ac94f774b0c795fa9f116f8251e7cdfe7b374938b8806563f383010300a7074e5aa1e7ffc5754fb762c7853adc20a80c25fad6ad60ddbf80b6d8ad02e40100009c956d581a811c8d45a81b716fbb9c4349c4be011f24c44d236a493b24ca5f4201010000000122ffae11e662c209b8cc5ecce312af425b06f44668d667bb8b09fc04f1e25653010000006b483045022100bac3cea0816c2c8863b6a5207bef9c2236716c58140448d980241f851705872f02201a912284e254e76f33fab9b82eb577921950e9091edf4e79d9a6d00453a23a4e41210231c72ef229534d40d08af5b9a586b619d0b2ee2ace2874339c9cbcc4a79281c0ffffffff0201000000000000001976a914d430654b50459aa04e308c07daf4871185efdc3088ac0d000000000000001976a914cd5ea7065a42329a574b1eb7af9fbbca8a94e44b88ac000000000100",
    "0100beef01feb2d20d000402070275108dbcbc9b210d852d90e79f17feebb5ac99640b23055a33daf6aa1860fa670600aaccf30ae2fc73c7ed85601ce3aff36361b8a197e1a4860da4288b452d903a4a010200d1e94851f84a3aa5c2d893c386607471b67f2eec27f8f116c1e05197e84d0c6b010000d87dca62e921e12ed2bc69fc988a922065fa38ae6ad62b07417bfd3e9f74697101010051bb5ce45a8c5e4101246e1f48ae969ef6fc337000fd9dfa4db39e2e114c85af010100000001dc3a61bb7feca472a600ac66b1cbea3e119500853b6aa4f6839cae84e0c3c862010000006b48304502210085bd20643d927b9c505b2bd27c84f447c7407bcdca8d727510d9181a39d71a6f02204210132e103a4460c4fea60d5a915b73861d00876a8f1fa50936100ae8f72ad4412102ae912ff4cf65d91f8174fc8620ea4c627fb9ae282a915ff2fa3dd31044971177ffffffff0200000000000000004c006a4953454e534f52415f50524f4f4601012a0104f81c1b83c30000000000000001000000006878cec70001727e4a61a0971fdebe760d73e8a9de80e507062482806701eced6c7ee3df20bd87020000000000001976a9146c6ec50d57d4ac54ff23ff6482fb6695070c2d7a88ac000000000100",
};

/// The BEEF with every BUMP level sorted by offset (as the references keep a parsed one).
fn sortedForm(a: Allocator, bytes: []const u8) ![]const u8 {
    const b = try beef.parse(a, bytes);
    for (b.bumps) |*p| for (p.path) |lv| std.mem.sort(PE, lv, {}, struct {
        fn lt(_: void, x: PE, y: PE) bool {
            return x.offset < y.offset;
        }
    }.lt);
    const inner = try beef.serialize(a, .{ .version = b.version, .bumps = b.bumps, .entries = b.entries });
    return inner;
}

fn nodeSet(a: Allocator, p: module.Pass) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (p.blocks) |x| if (x.bytes.len == 64) try out.append(a, x.cid);
    std.mem.sort([]const u8, out.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.lt);
    return out.items;
}

test "pointerOf: go-sdk's real BEEFs with a BUMP level out of offset order pass, come back byte for byte, and name the merkle nodes the sorted form names" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for (go_verify) |hex| {
        const bytes = try unhex(a, hex);
        const b = try beef.parse(a, bytes);
        // A chain whose headers at the BUMPs' heights give their roots (mainnet's block 0 first).
        var h = Host.init(a);
        const g = lib.chain.Network.main.genesis();
        try putHeaderFact(a, &h, 0, &g);
        var top: u32 = 0;
        var unsorted = false;
        for (b.bumps) |p| {
            const raw = try a.alloc(u8, 80);
            @memset(raw, 0);
            raw[0] = 1;
            raw[36..68].* = (try lib.merkle.reveal(a, p)).root;
            raw[68] = @truncate(p.block_height);
            try putHeaderFact(a, &h, p.block_height, raw);
            top = @max(top, p.block_height);
            for (p.path) |lv| for (lv[1..], 0..) |x, i| {
                unsorted = unsorted or x.offset < lv[i].offset;
            };
        }
        try std.testing.expect(unsorted);
        try tipAt(a, &h, top);
        const p = try passOf(try test_host.checkBytes(a, h.reader(), bytes));
        var both = Both{ .h = &h, .extra = p.blocks };
        try std.testing.expectEqualSlices(u8, bytes, (try lib.record.restore(a, both.getter(), p.envelope, &.{p.pointer})).bytes);
        const s = try passOf(try test_host.checkBytes(a, h.reader(), try sortedForm(a, bytes)));
        const x = try nodeSet(a, p);
        const y = try nodeSet(a, s);
        try std.testing.expect(x.len > 0);
        try std.testing.expectEqual(x.len, y.len);
        for (x, y) |m, n| try std.testing.expectEqualSlices(u8, m, n);
    }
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
    try std.testing.expectEqual(@as(usize, 1), try w.handed(c));
    try std.testing.expectEqual(@as(usize, 0), try w.handed(m.tx));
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
    try std.testing.expectEqual(@as(usize, 1), try w.handed(c));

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
    const c = try mk(a, &.{ .{ .txid = f1.txid, .vout = 0 }, .{ .txid = f2.txid, .vout = 0 } }, &.{5_000}, 0x31);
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
    try std.testing.expectEqual(@as(usize, 2), try w.handed(u));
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
    try std.testing.expectEqual(@as(u16, 409), (try module.rejectRecord(a, w.h.reader(), ts[0].txid, "r", st.cid, st.bytes)).refused.status);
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
    try std.testing.expectEqual(@as(usize, 2), try w.handed(t));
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

test "checkBeef: the check and its recording in one call — the same part as the recording of the check's pass, the subject's status and version after it; a refusal as the check's; run again over the chain it wrote, the same status and no write" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 0xd, 1);
    const x = try spend(a, m.tx, &.{0}, 0xd1);
    const bytes = try beefV2(a, x.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = x } });
    const got = (try module.checkBeef(a, w.h.reader(), try test_host.objectOfWire(a, bytes))).pass;
    try std.testing.expectEqualSlices(u8, &x.txid, &got.pass.txid);
    try expectSamePart(try recordOf(&w, try passOf(try w.h.check(a, bytes))), got.part);
    try std.testing.expectEqualStrings("pending", got.status);
    try std.testing.expectEqual(@as(u64, 1), got.version);
    try w.h.commit(got.part);
    try w.expectWord("pending", x);
    const again = (try module.checkBeef(a, w.h.reader(), try test_host.objectOfWire(a, bytes))).pass;
    try std.testing.expectEqual(@as(usize, 0), again.part.writes.len);
    try std.testing.expectEqualStrings("pending", again.status);
    try std.testing.expectEqual(@as(u64, 1), again.version);
    // A second spend of the same output: the check's refusal, as it is.
    const y = try spend(a, m.tx, &.{0}, 0xd2);
    const r = (try module.checkBeef(a, w.h.reader(), try test_host.objectOfWire(a, try beefV2(a, y.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = y } })))).refused;
    try std.testing.expectEqualStrings("ERR_SPENT", r.code);
}

test "statusOf: a followed transaction's status as held — pending with no proof; mined with its BUMP and header (the BUMP covers it under the header's root, the header meets its target); lost with the proven spender's bytes, BUMP and header; an output spent with its spender's bytes; not held: null" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 0xe, 1);
    const x = try spend(a, m.tx, &.{0}, 0xe1);
    try w.submit(try beefV2(a, x.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = x } }));
    try std.testing.expect((try module.statusOf(a, w.h.reader(), filler(0xe0), null)) == null);
    const px = (try module.statusOf(a, w.h.reader(), x.txid, null)).?;
    try std.testing.expectEqualStrings("pending", px.get("record").?.getText("status").?);
    try std.testing.expect(px.get("proof") == null);
    try std.testing.expectEqualSlices(u8, x.raw, px.getBytes("tx").?);
    // Mined: the BUMP and the header.
    const pm = (try module.statusOf(a, w.h.reader(), m.tx.txid, null)).?;
    try std.testing.expectEqualStrings("mined", pm.get("record").?.getText("status").?);
    const pr = pm.get("proof").?;
    var cur: usize = 0;
    const mp = try MerklePath.parseFromCursor(a, pr.getBytes("bump").?, &cur);
    const head = try hdr.Header.parse(pr.getBytes("header").?);
    try std.testing.expectEqualSlices(u8, &head.merkle_root, &beef.rootFor(a, mp, m.tx.txid).?);
    try std.testing.expect(hdr.powOk(pr.getBytes("header").?[0..80]));
    // The output m.0, spent by x.
    const po = (try module.statusOf(a, w.h.reader(), m.tx.txid, 0)).?;
    try std.testing.expectEqualStrings("spent", po.get("record").?.getText("state").?);
    try std.testing.expectEqualSlices(u8, x.raw, po.getBytes("spender").?);
    // A proven double spend: x lost to y, with y's bytes, BUMP and header.
    const y = try spend(a, m.tx, &.{0}, 0xe2);
    const leaves = [_][32]u8{ y.txid, filler(0xe2) };
    const h = try w.block(&leaves);
    try w.submit(try beefV2(a, y.txid, &.{try pathOf(a, h, &leaves, 0)}, &.{.{ .tx = y, .bump = 0 }}));
    const pl = (try module.statusOf(a, w.h.reader(), x.txid, null)).?;
    try std.testing.expectEqualStrings("lost", pl.get("record").?.getText("status").?);
    try std.testing.expectEqualSlices(u8, y.raw, pl.getBytes("spender").?);
    var c2: usize = 0;
    const yp = try MerklePath.parseFromCursor(a, pl.get("proof").?.getBytes("bump").?, &c2);
    try std.testing.expect(beef.rootFor(a, yp, y.txid) != null);
    try std.testing.expect(pl.getUint("version").? > px.getUint("version").?);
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

// ---------------------------------------------------------------- the node's transaction rules (bsvz)

/// The check over an Atomic BEEF of a proven parent (its BUMP) and `child`: the refusal, if any.
fn checkChild(w: *World, m: Mined, child: Tx) !?module.Refusal {
    return refusalOf(try w.h.check(w.a, try beefV2(w.a, child.txid, &.{m.bump}, &.{ .{ .tx = m.tx, .bump = 0 }, .{ .tx = child } })));
}

fn expectRule(r: ?module.Refusal, rule: []const u8) !void {
    const x = r orelse return error.TestExpectedRefusal;
    try std.testing.expectEqual(@as(u16, 400), x.status);
    try std.testing.expectEqualStrings("ERR_BEEF", x.code);
    try expectRefused(x, rule);
}

const keep = [_]u8{ 1, 0x99, 0x75, 0x51 };

test "rules: finality — a lock time by height at the next block's height is not final, one below is; by time at the tip's median time past is not final, one below is; all-final sequences are final whatever the lock time" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const m = try minedFund(&w, 0xe1, 1);
    try w.empties(12);
    const next = w.hs.height() + 1;
    var times: [11]u32 = undefined;
    for (&times, 0..) |*t, k| t.* = std.mem.readInt(u32, w.hs.raws.items[w.hs.height() - k][68..72], .little);
    std.mem.sort(u32, &times, {}, std.sort.asc(u32));
    const mtp = times[5];
    const ins = [_]Out{.{ .txid = m.tx.txid, .vout = 0 }};
    const outs = [_]TxOut{.{ .sats = 1_000, .script = &keep }};
    try expectRule(try checkChild(&w, m, try mkFull(a, &ins, &outs, 0, next)), "NonFinal");
    try std.testing.expect((try checkChild(&w, m, try mkFull(a, &ins, &outs, 0, next - 1))) == null);
    try expectRule(try checkChild(&w, m, try mkFull(a, &ins, &outs, 0, mtp)), "NonFinal");
    try std.testing.expect((try checkChild(&w, m, try mkFull(a, &ins, &outs, 0, mtp - 1))) == null);
    try std.testing.expect((try checkChild(&w, m, try mkFull(a, &ins, &outs, 0xffff_ffff, next + 1000))) == null);
}

test "rules: a coinbase output spent at 99 confirmations is premature, at 100 it passes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const cb = try mk(a, &.{.{ .txid = @splat(0), .vout = 0xffff_ffff }}, &.{5_000_000_000}, 0xe2);
    const leaves = [_][32]u8{ cb.txid, filler(0xe2) };
    const h = try w.block(&leaves);
    const m = Mined{ .tx = cb, .height = h, .bump = try pathOf(a, h, &leaves, 0) };
    const child = try spend(a, cb, &.{0}, 0xe3);
    try w.empties(98); // the next block is h + 99
    try std.testing.expectEqual(h + 99, w.hs.height() + 1);
    try expectRule(try checkChild(&w, m, child), "PrematureCoinbaseSpend");
    try w.empties(1);
    try std.testing.expect((try checkChild(&w, m, child)) == null);
}

test "rules: amounts — an output of MAX_MONEY passes, one over is refused; an input above MAX_MONEY refused; inputs below outputs refused; a P2SH output refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var w = try World.init(a);
    const max: u64 = @intCast(bsvz.transaction.rules.max_money);
    const f = try mk(a, &.{.{ .txid = @splat(0xe4), .vout = 0 }}, &.{ max, max + 1, 10_000 }, 0xe4);
    const leaves = [_][32]u8{ f.txid, filler(0xe4) };
    const h = try w.block(&leaves);
    const m = Mined{ .tx = f, .height = h, .bump = try pathOf(a, h, &leaves, 0) };
    const in0 = [_]Out{.{ .txid = f.txid, .vout = 0 }};
    try std.testing.expect((try checkChild(&w, m, try mkFull(a, &in0, &.{.{ .sats = max, .script = &keep }}, 0xffff_ffff, 0))) == null);
    try expectRule(try checkChild(&w, m, try mkFull(a, &in0, &.{.{ .sats = max + 1, .script = &keep }}, 0xffff_ffff, 0)), "OutputTooLarge");
    try expectRule(try checkChild(&w, m, try mkFull(a, &.{.{ .txid = f.txid, .vout = 1 }}, &.{.{ .sats = 1, .script = &keep }}, 0xffff_ffff, 0)), "InputValueOutOfRange");
    const in2 = [_]Out{.{ .txid = f.txid, .vout = 2 }};
    try std.testing.expect((try checkChild(&w, m, try mkFull(a, &in2, &.{.{ .sats = 10_000, .script = &keep }}, 0xffff_ffff, 0))) == null);
    try expectRule(try checkChild(&w, m, try mkFull(a, &in2, &.{.{ .sats = 10_001, .script = &keep }}, 0xffff_ffff, 0)), "InputsBelowOutputs");
    const p2sh = [_]u8{ 0xa9, 0x14 } ++ [_]u8{0x55} ** 20 ++ [_]u8{0x87};
    try expectRule(try checkChild(&w, m, try mkFull(a, &in2, &.{.{ .sats = 1_000, .script = &p2sh }}, 0xffff_ffff, 0)), "P2SHOutput");
}
