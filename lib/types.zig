//! A TYPE MODULE (request types by hash): a wasm module that maps a body into the store and back. A
//! type is named by the hash of its module (the raw CID of its bytes): a request row names it
//! (`type: "<CID text>"`) and a step names it when it states a typed fact (`stateTyped`). The kernel
//! runs it the way it runs an app's check — a WASI command whose only skein import is `input`,
//! answering on stdout — with two operations, dag-cbor in and out:
//!
//!   {op: "map", body: bytes, headers?: {name: text}}
//!       → {stored: <value>, blocks: [{cid, bytes}]}   the body taken apart: the form the store
//!                                                     keeps, and the blocks it links
//!       | {refuse: {status, code, description}}       a body the type cannot map
//!   {op: "hydrate", stored: <value>, blocks: [{cid, bytes}]}
//!       → {bytes, object, ids: [<CID>]}               the body's bytes back, the body resolved
//!                                                     (links replaced by what they hold), and the
//!                                                     IDs it resolved, in the type's order
//!
//! A typed fact's `map` gets the bytes the program gave, no headers. The kernel checks each block's
//! hash against its CID; that `hydrate` of what `map` answered gives the bytes back (lossless) is the
//! type module's own test, not the kernel's.
//!
//!   pub fn main() u8 {
//!       return types.module(.{ .map = map, .hydrate = hydrate });
//!   }
//!
//!   map:     fn (Allocator, body: []const u8, headers: []const sk.Header) anyerror!types.Mapped
//!   hydrate: fn (Allocator, stored: Value, blocks: []const types.Block) anyerror!types.Hydrated
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;

pub const Header = sk.Header;

/// A block: its CID and its bytes.
pub const Block = struct { cid: []const u8, bytes: []const u8 };

/// A type's refusal of a body it cannot map: answered to the request's client as given.
pub const Refuse = struct { status: u16, code: []const u8, description: []const u8 };

/// What `map` answers: the stored form and its blocks, or a refusal.
pub const Mapped = union(enum) {
    stored: struct { stored: Value, blocks: []const Block },
    refuse: Refuse,
};

/// What `hydrate` answers: the body's bytes, the body resolved, the IDs it resolved.
pub const Hydrated = struct { bytes: []const u8, object: Value, ids: []const []const u8 };

/// The module's entry: reads the input, runs the operation it names, writes the answer (dag-cbor)
/// on stdout; an error writes its message on stderr and exits 1.
pub fn module(comptime spec: anytype) u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.wasm_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    run(spec, a) catch |e| {
        const err = std.Io.File.stderr();
        err.writeStreamingAll(sk.io(), sk.errorText(e)) catch {};
        err.writeStreamingAll(sk.io(), "\n") catch {};
        return 1;
    };
    return 0;
}

fn run(comptime spec: anytype, a: Allocator) !void {
    const in = cbor.decode(a, try sk.result(a, sk.raw.input, .{})) catch return sk.report("the input is not dag-cbor");
    try std.Io.File.stdout().writeStreamingAll(sk.io(), try cbor.encode(a, try answer(spec, a, in)));
}

/// The answer to `in`, by `spec` (module's): {op: "map", body, headers?} or {op: "hydrate", stored,
/// blocks}.
pub fn answer(comptime spec: anytype, a: Allocator, in: Value) !Value {
    const op = Value.str(in.get("op")) orelse return sk.report("the input names no op");
    if (std.mem.eql(u8, op, "map")) {
        const body = Value.bytesOf(in.get("body")) orelse return sk.report("map: the body is not bytes");
        return mappedValue(a, try spec.map(a, body, try headersOf(a, in.get("headers"))));
    }
    if (std.mem.eql(u8, op, "hydrate")) {
        const stored = in.get("stored") orelse return sk.report("hydrate: no stored form");
        return hydratedValue(a, try spec.hydrate(a, stored, try blocksOf(a, in.get("blocks"))));
    }
    return sk.report(try std.fmt.allocPrint(a, "no op {s} (map, hydrate)", .{op}));
}

/// {stored, blocks: [{cid, bytes}]} | {refuse: {status, code, description}}.
pub fn mappedValue(a: Allocator, m: Mapped) !Value {
    var out = cbor.MapBuilder.init(a);
    switch (m) {
        .stored => |s| {
            try out.put("stored", s.stored);
            try out.put("blocks", try blocksValue(a, s.blocks));
        },
        .refuse => |r| {
            var x = cbor.MapBuilder.init(a);
            try x.put("status", cbor.int(r.status));
            try x.put("code", cbor.string(r.code));
            try x.put("description", cbor.string(r.description));
            try out.put("refuse", x.value());
        },
    }
    return out.value();
}

/// {bytes, object, ids: [<CID>]}.
pub fn hydratedValue(a: Allocator, h: Hydrated) !Value {
    const ids = try a.alloc(Value, h.ids.len);
    for (h.ids, ids) |c, *o| o.* = cbor.cidv(c);
    var out = cbor.MapBuilder.init(a);
    try out.put("bytes", .{ .bytes = h.bytes });
    try out.put("object", h.object);
    try out.put("ids", .{ .array = ids });
    return out.value();
}

/// [{cid, bytes}].
pub fn blocksValue(a: Allocator, bs: []const Block) !Value {
    const out = try a.alloc(Value, bs.len);
    for (bs, out) |b, *o| {
        var m = cbor.MapBuilder.init(a);
        try m.put("cid", cbor.cidv(b.cid));
        try m.put("bytes", .{ .bytes = b.bytes });
        o.* = m.value();
    }
    return .{ .array = out };
}

/// [{cid, bytes}] as blocks: absent is none; anything else fails the run.
pub fn blocksOf(a: Allocator, v: ?Value) ![]const Block {
    const x = v orelse return &.{};
    if (x == .null) return &.{};
    if (x != .array) return sk.report("the blocks are not a list");
    const out = try a.alloc(Block, x.array.len);
    for (x.array, out) |b, *o| o.* = .{
        .cid = Value.cidOf(b.get("cid")) orelse return sk.report("a block names no cid"),
        .bytes = Value.bytesOf(b.get("bytes")) orelse return sk.report("a block has no bytes"),
    };
    return out;
}

/// A block's bytes by its CID, or null: not among `blocks`.
pub fn blockIn(blocks: []const Block, c: []const u8) ?[]const u8 {
    for (blocks) |b| if (std.mem.eql(u8, b.cid, c)) return b.bytes;
    return null;
}

fn headersOf(a: Allocator, v: ?Value) ![]const Header {
    const x = v orelse return &.{};
    if (x == .null) return &.{};
    if (x != .map) return sk.report("the headers are not a map");
    const out = try a.alloc(Header, x.map.len);
    for (x.map, out) |e, *o| o.* = .{ .name = e.key, .value = Value.str(e.value) orelse return sk.report("a header is not text") };
    return out;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

fn tMap(a: Allocator, body: []const u8, hs: []const Header) anyerror!Mapped {
    if (body.len == 0) return .{ .refuse = .{ .status = 400, .code = "ERR_EMPTY", .description = "empty" } };
    const b = try cbor.block(a, .{ .bytes = body });
    var s = cbor.MapBuilder.init(a);
    try s.put("b", cbor.cidv(b.cid));
    try s.put("h", cbor.int(hs.len));
    return .{ .stored = .{ .stored = s.value(), .blocks = try a.dupe(Block, &.{.{ .cid = b.cid, .bytes = b.bytes }}) } };
}

fn tHydrate(a: Allocator, stored: Value, blocks: []const Block) anyerror!Hydrated {
    const c = Value.cidOf(stored.get("b")).?;
    const v = try cbor.decode(a, blockIn(blocks, c) orelse return sk.report("not held"));
    return .{ .bytes = v.bytes, .object = v, .ids = try a.dupe([]const u8, &.{c}) };
}

test "a type module's answer: map's stored form and blocks, its refusal, hydrate's bytes, object and ids; an unknown op fails" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const spec = .{ .map = tMap, .hydrate = tHydrate };
    var hs = cbor.MapBuilder.init(a);
    try hs.put("content-type", cbor.string("x"));
    var in = cbor.MapBuilder.init(a);
    try in.put("op", cbor.string("map"));
    try in.put("body", .{ .bytes = "hello" });
    try in.put("headers", hs.value());
    const m = try answer(spec, a, in.value());
    try testing.expectEqual(@as(i128, 1), Value.intOf(m.get("stored").?.get("h")).?);
    const bs = try blocksOf(a, m.get("blocks"));
    try testing.expectEqual(@as(usize, 1), bs.len);
    var h = cbor.MapBuilder.init(a);
    try h.put("op", cbor.string("hydrate"));
    try h.put("stored", m.get("stored").?);
    try h.put("blocks", m.get("blocks").?);
    const hv = try answer(spec, a, h.value());
    try testing.expectEqualStrings("hello", Value.bytesOf(hv.get("bytes")).?);
    try testing.expectEqualSlices(u8, bs[0].cid, Value.cidOf(hv.get("ids").?.array[0]).?);
    var e = cbor.MapBuilder.init(a);
    try e.put("op", cbor.string("map"));
    try e.put("body", .{ .bytes = "" });
    const r = (try answer(spec, a, e.value())).get("refuse").?;
    try testing.expectEqual(@as(i128, 400), Value.intOf(r.get("status")).?);
    try testing.expectEqualStrings("ERR_EMPTY", Value.str(r.get("code")).?);
    var x = cbor.MapBuilder.init(a);
    try x.put("op", cbor.string("other"));
    try testing.expectError(error.Reported, answer(spec, a, x.value()));
}
