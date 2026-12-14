//! The BEEF type's tests (types/beef/beef.zig), natively: map → the stored envelope and its blocks,
//! hydrate → the wire bytes back exactly, the object, the pointer record's ID and each transaction's;
//! refusals with the
//! existing codes and texts; the object's conversions.
const std = @import("std");
const cbor = @import("cbor");
const types = @import("types");
const chain = @import("chain");
const beef = @import("beef");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const record = chain.record;
const testing = std.testing;

const tx170 = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
const coinbase170 = "82501c1178fa0b222c1f3d474ec726b832013f0a532b44bb620cce8624a5feb1";

fn unhex(a: Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

/// The transaction at height 170 as a V1 BEEF (its BUMP beside the coinbase) and as an Atomic BEEF.
const Wires = struct { v1: []const u8, atomic: []const u8, txid: [32]u8, cb: []const u8, tx: []const u8 };

fn wires(a: Allocator) !Wires {
    const tx = try unhex(a, tx170);
    const txid = chain.beef.txidOf(tx);
    const cb = try unhex(a, coinbase170);
    const bump = try std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 2, 0, 0 }, cb, &.{ 1, 2 }, &txid });
    const v2 = try std.mem.concat(a, u8, &.{ &.{ 2, 0, 0xbe, 0xef, 1 }, bump, &.{ 1, 1, 0 }, tx });
    return .{
        .v1 = try std.mem.concat(a, u8, &.{ &.{ 1, 0, 0xbe, 0xef, 1 }, bump, &.{1}, tx, &.{ 1, 0 } }),
        .atomic = try std.mem.concat(a, u8, &.{ &.{ 1, 1, 1, 1 }, &txid, v2 }),
        .txid = txid,
        .cb = cb,
        .tx = tx,
    };
}

fn mapIn(a: Allocator, body: []const u8) !Value {
    var in = cbor.MapBuilder.init(a);
    try in.put("op", cbor.string("map"));
    try in.put("body", .{ .bytes = body });
    return in.value();
}

fn hydrateIn(a: Allocator, m: Value) !Value {
    var h = cbor.MapBuilder.init(a);
    try h.put("op", cbor.string("hydrate"));
    try h.put("stored", m.get("stored").?);
    try h.put("blocks", m.get("blocks").?);
    return h.value();
}

const spec = .{ .map = beef.map, .hydrate = beef.hydrate };

test "beef type: map gives the stored envelope (form, beef, txid; subject for an enveloped form) and the blocks — the pointer record (no block, no proves), each transaction, each merkle node; hydrate gives the bytes back exactly, the object, the pointer record's ID and each transaction's" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const w = try wires(a);
    var display = w.txid;
    std.mem.reverse(u8, &display);
    for ([_][]const u8{ w.v1, w.atomic }, [_][]const u8{ "beef", "atomic" }) |wire, form| {
        const m = try types.answer(spec, a, try mapIn(a, wire));
        const env = m.get("stored").?;
        try testing.expectEqualStrings(form, Value.str(env.get("form")).?);
        try testing.expectEqualStrings(&std.fmt.bytesToHex(display, .lower), Value.str(env.get("txid")).?);
        try testing.expectEqual(std.mem.eql(u8, form, "beef"), env.get("subject") == null);
        const pointer = Value.cidOf(env.get("beef")).?;
        const bs = try types.blocksOf(a, m.get("blocks"));
        // The transaction, the merkle root's node (the one level-1 node), the pointer record.
        try testing.expectEqual(@as(usize, 3), bs.len);
        try testing.expectEqualSlices(u8, w.tx, types.blockIn(bs, &chain.store.hashCid(.tx, w.txid)).?);
        const rec = try cbor.decode(a, types.blockIn(bs, pointer).?);
        const b0 = rec.get("bumps").?.array[0];
        try testing.expect(b0.get("block") == null and b0.get("proves") == null);
        try testing.expect(b0.get("root") != null and b0.get("levels") != null);
        const node = types.blockIn(bs, Value.cidOf(b0.get("root")).?).?;
        try testing.expectEqualSlices(u8, w.cb, node[0..32]);
        // hydrate: the bytes exactly, the object, the pointer record.
        const h = try types.answer(spec, a, try hydrateIn(a, m));
        try testing.expectEqualSlices(u8, wire, Value.bytesOf(h.get("bytes")).?);
        // The ids: the pointer record, then each transaction the object resolved (here the one).
        const ids = h.get("ids").?.array;
        try testing.expectEqual(@as(usize, 2), ids.len);
        try testing.expectEqualSlices(u8, pointer, Value.cidOf(ids[0]).?);
        try testing.expectEqualSlices(u8, &chain.store.hashCid(.tx, w.txid), Value.cidOf(ids[1]).?);
        const obj = h.get("object").?;
        try testing.expectEqualStrings(form, Value.str(obj.get("form")).?);
        try testing.expectEqualSlices(u8, w.tx, Value.bytesOf(obj.get("txs").?.array[0]).?);
        try testing.expect(obj.get("beef") == null and obj.get("kind") == null);
        // The object back to the wire, and the same object from the bytes (record.Object).
        const o = try record.Object.decode(a, try cbor.encode(a, obj));
        try testing.expectEqualSlices(u8, wire, try o.wire(a));
        try testing.expectEqualSlices(u8, &w.txid, &try o.txid(a));
        const from = (try record.Object.fromWire(a, wire)).ok;
        try testing.expectEqualSlices(u8, try o.encode(a), try from.encode(a));
    }
}

test "beef type: not a BEEF, and a BEEF not in its canonical encoding, refused 400 ERR_BEEF with the existing texts; a value that is not a BEEF object is not one" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const w = try wires(a);
    const refusedWith = struct {
        fn f(al: Allocator, body: []const u8, prefix: []const u8) !void {
            const r = (try types.answer(spec, al, try mapIn(al, body))).get("refuse") orelse return error.TestExpectedRefusal;
            try testing.expectEqual(@as(i128, 400), Value.intOf(r.get("status")).?);
            try testing.expectEqualStrings("ERR_BEEF", Value.str(r.get("code")).?);
            try testing.expect(std.mem.startsWith(u8, Value.str(r.get("description")).?, prefix));
        }
    }.f;
    try refusedWith(a, "{\"not\": \"beef\"}", record.NOT_A_BEEF_BODY);
    try refusedWith(a, "", record.NOT_A_BEEF_BODY);
    // A non-minimal varint (the transaction count): NotCanonical.
    const bump = try std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 2, 0, 0 }, w.cb, &.{ 1, 2 }, &w.txid });
    try refusedWith(a, try std.mem.concat(a, u8, &.{ &.{ 1, 0, 0xbe, 0xef, 1 }, bump, &.{ 0xfd, 1, 0 }, w.tx, &.{ 1, 0 } }), record.NOT_CANONICAL);
    // A BEEF pattern that does not decode.
    try refusedWith(a, &.{ 1, 0, 0xbe, 0xef, 7 }, "InvalidBeef");
    try testing.expectError(error.NotAnObject, record.Object.decode(a, try cbor.encode(a, cbor.string("x"))));
    // An object whose txid is not its subject's.
    const obj = (try record.Object.fromWire(a, w.v1)).ok.value;
    for (@constCast(obj.map)) |*e| if (std.mem.eql(u8, e.key, "txid")) {
        e.value = .{ .text = "00" ** 32 };
    };
    try testing.expectError(error.NotAnObject, record.parseObject(a, obj));
}
