//! The BUMP type's tests (types/bump/bump.zig), natively: map → the BUMP record and its blocks,
//! hydrate → the wire bytes back exactly (the type's own lossless test), the object, the record's ID;
//! refusals with their codes and texts.
const std = @import("std");
const cbor = @import("cbor");
const types = @import("types");
const chain = @import("chain");
const bump = @import("bump");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const record = chain.record;
const testing = std.testing;

const tx170 = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
const coinbase170 = "82501c1178fa0b222c1f3d474ec726b832013f0a532b44bb620cce8624a5feb1";
/// Block 170's merkle root, display order.
const root170 = "7dac2c5666815c17a3b36427de37bb9d2e2c5ccec3f8633eb91a4205cb4c10ff";

fn unhex(a: Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

/// Block 170's BUMP for its second transaction: height 170, one level, the coinbase and the txid.
fn bump170(a: Allocator) !struct { wire: []const u8, txid: [32]u8, cb: []const u8 } {
    const txid = chain.beef.txidOf(try unhex(a, tx170));
    const cb = try unhex(a, coinbase170);
    return .{ .wire = try std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 2, 0, 0 }, cb, &.{ 1, 2 }, &txid }), .txid = txid, .cb = cb };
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

const spec = .{ .map = bump.map, .hydrate = bump.hydrate };

test "bump type: map gives the BUMP record {height, root, levels} and the blocks — the record's own, the root node; hydrate gives the bytes back exactly, the object {height, levels}, the record's ID" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const w = try bump170(a);
    const m = try types.answer(spec, a, try mapIn(a, w.wire));
    const rec = m.get("stored").?;
    try testing.expectEqual(@as(i128, 170), Value.intOf(rec.get("height")).?);
    const root = Value.cidOf(rec.get("root")).?;
    var want_root: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want_root, root170);
    std.mem.reverse(u8, &want_root);
    try testing.expectEqualSlices(u8, &chain.merkle.nodeCid(want_root), root);
    const leaves = rec.get("levels").?.array[0].array;
    try testing.expectEqual(@as(usize, 2), leaves.len);
    try testing.expectEqualSlices(u8, &chain.store.hashCid(.tx, w.txid), Value.cidOf(leaves[1].get("hash")).?);
    // The blocks: the record (its CID that of the stored value), the root node (coinbase ‖ txid).
    const bs = try types.blocksOf(a, m.get("blocks"));
    try testing.expectEqual(@as(usize, 2), bs.len);
    const rec_cid = try cbor.cidOfValue(a, rec);
    try testing.expectEqualSlices(u8, try cbor.encode(a, rec), types.blockIn(bs, rec_cid).?);
    const node = types.blockIn(bs, root).?;
    try testing.expectEqualSlices(u8, w.cb, node[0..32]);
    try testing.expectEqualSlices(u8, &w.txid, node[32..64]);
    // hydrate: the bytes exactly, the object, the record's ID.
    const h = try types.answer(spec, a, try hydrateIn(a, m));
    try testing.expectEqualSlices(u8, w.wire, Value.bytesOf(h.get("bytes")).?);
    try testing.expectEqualSlices(u8, rec_cid, Value.cidOf(h.get("ids").?.array[0]).?);
    const obj = h.get("object").?;
    try testing.expectEqual(@as(i128, 170), Value.intOf(obj.get("height")).?);
    try testing.expect(obj.get("root") == null);
    // The object back to the wire (record.bumpWire over {height, levels}).
    const back = try record.bumpWire(a, try chain.cbor.decode(a, try cbor.encode(a, obj)));
    try testing.expectEqualSlices(u8, w.wire, back);
}

test "bump type: not a BUMP, trailing bytes, conflicting nodes and a non-minimal varint refused 400 ERR_PROOF with their texts" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const w = try bump170(a);
    const refusedWith = struct {
        fn f(al: Allocator, body: []const u8, text: []const u8) !void {
            const r = (try types.answer(spec, al, try mapIn(al, body))).get("refuse") orelse return error.TestExpectedRefusal;
            try testing.expectEqual(@as(i128, 400), Value.intOf(r.get("status")).?);
            try testing.expectEqualStrings("ERR_PROOF", Value.str(r.get("code")).?);
            try testing.expectEqualStrings(text, Value.str(r.get("description")).?);
        }
    }.f;
    try refusedWith(a, "", record.BAD_BUMP);
    try refusedWith(a, "not a bump", record.BAD_BUMP);
    try refusedWith(a, try std.mem.concat(a, u8, &.{ w.wire, &.{0} }), record.BAD_BUMP);
    // Two leaves at one offset with different hashes.
    try refusedWith(a, try std.mem.concat(a, u8, &.{ &.{ 0xaa, 1, 2, 0, 0 }, w.cb, &.{ 0, 2 }, &w.txid }), record.BAD_BUMP);
    // The height as a non-minimal varint.
    try refusedWith(a, try std.mem.concat(a, u8, &.{ &.{ 0xfd, 0xaa, 0, 1, 2, 0, 0 }, w.cb, &.{ 1, 2 }, &w.txid }), record.NOT_CANONICAL_BUMP);
}
