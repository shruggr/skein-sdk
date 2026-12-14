//! The header type (request types by hash): a type module's `map` and `hydrate` (lib/types.zig) for a
//! body that is one block header (the 80 bytes).
//!
//!   map      the 80 bytes → the stored form: the bytes themselves (a byte string), no blocks.
//!            Refused (400 ERR_HEADER, the chain's text): a body that is not 80 bytes.
//!   hydrate  the bytes → the bytes, the header object {hash, prev, root, time, bits, nonce,
//!            version} (hash, prev and root hex in display order), no ids.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const types = @import("types");
const chain = @import("chain");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const hdr = chain.header;

/// `map`'s refusal of a body that is not one header.
pub const NOT_A_HEADER = "header: malformed (not 80 bytes)";

/// `map`: the 80 bytes as they are, or the refusal.
pub fn map(a: Allocator, body: []const u8, _: []const sk.Header) !types.Mapped {
    if (body.len != hdr.size) return .{ .refuse = .{ .status = 400, .code = "ERR_HEADER", .description = NOT_A_HEADER } };
    return .{ .stored = .{ .stored = .{ .bytes = try a.dupe(u8, body) }, .blocks = &.{} } };
}

/// `hydrate`: the bytes and the header object.
pub fn hydrate(a: Allocator, stored: Value, _: []const types.Block) !types.Hydrated {
    const raw = Value.bytesOf(stored) orelse return sk.report("header: the stored form is not bytes");
    if (raw.len != hdr.size) return sk.report("header: the stored form is not 80 bytes");
    return .{ .bytes = raw, .object = try objectOf(a, raw[0..hdr.size]), .ids = &.{} };
}

/// The header object of 80 bytes.
pub fn objectOf(a: Allocator, raw: *const [hdr.size]u8) !Value {
    const h = hdr.Header.parse(raw) catch unreachable;
    var m = cbor.MapBuilder.init(a);
    try m.put("hash", cbor.string(try a.dupe(u8, &hdr.toHex(hdr.hash(raw)))));
    try m.put("prev", cbor.string(try a.dupe(u8, &hdr.toHex(h.prev_hash))));
    try m.put("root", cbor.string(try a.dupe(u8, &hdr.toHex(h.merkle_root))));
    try m.put("time", cbor.int(h.time));
    try m.put("bits", cbor.int(h.bits));
    try m.put("nonce", cbor.int(h.nonce));
    try m.put("version", cbor.int(h.version));
    return m.value();
}
