//! The header type's tests (types/header/header.zig), natively: map → the 80 bytes as the stored
//! form, no blocks; hydrate → the bytes back exactly (the type's own lossless test), the header
//! object, no ids; a body that is not 80 bytes refused.
const std = @import("std");
const cbor = @import("cbor");
const types = @import("types");
const header = @import("header");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const testing = std.testing;

/// Block 0's header.
const genesis = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";

fn mapIn(a: Allocator, body: []const u8) !Value {
    var in = cbor.MapBuilder.init(a);
    try in.put("op", cbor.string("map"));
    try in.put("body", .{ .bytes = body });
    return in.value();
}

const spec = .{ .map = header.map, .hydrate = header.hydrate };

test "header type: map keeps the 80 bytes, no blocks; hydrate gives them back exactly, the object {hash, prev, root, time, bits, nonce, version}, no ids" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var raw: [80]u8 = undefined;
    _ = try std.fmt.hexToBytes(&raw, genesis);
    const m = try types.answer(spec, a, try mapIn(a, &raw));
    try testing.expectEqualSlices(u8, &raw, Value.bytesOf(m.get("stored")).?);
    try testing.expectEqual(@as(usize, 0), (try types.blocksOf(a, m.get("blocks"))).len);
    var h = cbor.MapBuilder.init(a);
    try h.put("op", cbor.string("hydrate"));
    try h.put("stored", m.get("stored").?);
    try h.put("blocks", m.get("blocks").?);
    const out = try types.answer(spec, a, h.value());
    try testing.expectEqualSlices(u8, &raw, Value.bytesOf(out.get("bytes")).?);
    try testing.expectEqual(@as(usize, 0), out.get("ids").?.array.len);
    const o = out.get("object").?;
    try testing.expectEqualStrings("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", Value.str(o.get("hash")).?);
    try testing.expectEqualStrings("0" ** 64, Value.str(o.get("prev")).?);
    try testing.expectEqualStrings("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b", Value.str(o.get("root")).?);
    try testing.expectEqual(@as(i128, 1231006505), Value.intOf(o.get("time")).?);
    try testing.expectEqual(@as(i128, 486604799), Value.intOf(o.get("bits")).?);
    try testing.expectEqual(@as(i128, 2083236893), Value.intOf(o.get("nonce")).?);
    try testing.expectEqual(@as(i128, 1), Value.intOf(o.get("version")).?);
}

test "header type: a body that is not 80 bytes refused 400 ERR_HEADER" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "", "x" ** 79, "x" ** 81 }) |body| {
        const r = (try types.answer(spec, a, try mapIn(a, body))).get("refuse").?;
        try testing.expectEqual(@as(i128, 400), Value.intOf(r.get("status")).?);
        try testing.expectEqualStrings("ERR_HEADER", Value.str(r.get("code")).?);
        try testing.expectEqualStrings(header.NOT_A_HEADER, Value.str(r.get("description")).?);
    }
}
