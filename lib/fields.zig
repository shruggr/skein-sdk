//! A thread's fields (skein next, the step model): a Zig struct carried between a class's methods,
//! held by the kernel as dag-cbor bytes on the thread's tip. The same codec writes a check's pass
//! data and a step's done value. (cbor.zig has no struct codec.)
//!
//!   Zig type                 dag-cbor
//!   bool                     bool
//!   integers                 int
//!   []const u8, [N]u8        bytes ([N]u8 checks the length)
//!   []const T, [N]T          array
//!   ?T                       null or T
//!   struct                   map by field name (decls ignored; a field absent on decode takes its
//!                            default, or null when optional)
//!   enum                     its tag name as text
//!   tagged union             {tag: payload} (a void payload is null)
//!   sk.ThreadId              CID
//!   cbor.Value               as is
//!   anything else            a compile error
const std = @import("std");
const cbor = @import("cbor");
const thread = @import("thread.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;

pub const Error = error{ OutOfMemory, Fields };

/// `v` as dag-cbor bytes.
pub fn encode(a: Allocator, v: anytype) ![]u8 {
    return cbor.encode(a, try toValue(a, v));
}

/// dag-cbor bytes as a `T`.
pub fn decode(comptime T: type, a: Allocator, bytes: []const u8) !T {
    const v = cbor.decode(a, bytes) catch |e| return if (e == error.OutOfMemory) e else error.Fields;
    return fromValue(T, a, v);
}

/// `v` as a dag-cbor value.
pub fn toValue(a: Allocator, v: anytype) Error!Value {
    const T = @TypeOf(v);
    if (T == Value) return v;
    if (T == thread.ThreadId) return .{ .cid = try a.dupe(u8, &v.bytes) };
    switch (@typeInfo(T)) {
        .bool => return .{ .bool = v },
        .int, .comptime_int => return .{ .int = @intCast(v) },
        .optional => return if (v) |x| toValue(a, x) else .null,
        .pointer => |p| switch (p.size) {
            .slice => {
                if (p.child == u8) return .{ .bytes = v };
                const out = try a.alloc(Value, v.len);
                for (v, out) |x, *o| o.* = try toValue(a, x);
                return .{ .array = out };
            },
            .one => switch (@typeInfo(p.child)) {
                .array => return toValue(a, @as([]const std.meta.Elem(p.child), v)),
                else => @compileError("fields: a pointer to " ++ @typeName(p.child) ++ " is not a field type"),
            },
            else => @compileError("fields: " ++ @typeName(T) ++ " is not a field type"),
        },
        .array => |r| {
            if (r.child == u8) return .{ .bytes = try a.dupe(u8, &v) };
            const out = try a.alloc(Value, r.len);
            for (v, out) |x, *o| o.* = try toValue(a, x);
            return .{ .array = out };
        },
        .@"struct" => |s| {
            var m = cbor.MapBuilder.init(a);
            inline for (s.fields) |f| {
                if (f.is_comptime) continue;
                try m.list.append(.{ .key = f.name, .value = try toValue(a, @field(v, f.name)) });
            }
            return m.value();
        },
        .@"enum" => return .{ .string = @tagName(v) },
        .@"union" => |u| {
            if (u.tag_type == null) @compileError("fields: an untagged union " ++ @typeName(T) ++ " is not a field type");
            switch (v) {
                inline else => |x, tag| {
                    const pv: Value = if (@TypeOf(x) == void) .null else try toValue(a, x);
                    const e = try a.dupe(cbor.Entry, &.{.{ .key = @tagName(tag), .value = pv }});
                    return .{ .map = e };
                },
            }
        },
        else => @compileError("fields: " ++ @typeName(T) ++ " is not a field type"),
    }
}

/// A dag-cbor value as a `T`; error.Fields when it is not one.
pub fn fromValue(comptime T: type, a: Allocator, v: Value) Error!T {
    if (T == Value) return v;
    if (T == thread.ThreadId) return thread.ThreadId.fromCid(Value.cidOf(v) orelse return error.Fields) orelse error.Fields;
    switch (@typeInfo(T)) {
        .bool => return if (v == .bool) v.bool else error.Fields,
        .int => return if (v == .int) std.math.cast(T, v.int) orelse error.Fields else error.Fields,
        .optional => |o| return if (v == .null) null else try fromValue(o.child, a, v),
        .pointer => |p| {
            if (p.size != .slice) @compileError("fields: " ++ @typeName(T) ++ " is not a field type");
            if (p.child == u8) return if (v == .bytes) v.bytes else error.Fields;
            if (v != .array) return error.Fields;
            const out = try a.alloc(p.child, v.array.len);
            for (v.array, out) |x, *o| o.* = try fromValue(p.child, a, x);
            return out;
        },
        .array => |r| {
            var out: T = undefined;
            if (r.child == u8) {
                if (v != .bytes or v.bytes.len != r.len) return error.Fields;
                @memcpy(&out, v.bytes);
                return out;
            }
            if (v != .array or v.array.len != r.len) return error.Fields;
            for (v.array, &out) |x, *o| o.* = try fromValue(r.child, a, x);
            return out;
        },
        .@"struct" => |s| {
            if (v != .map) return error.Fields;
            var out: T = undefined;
            inline for (s.fields) |f| {
                if (f.is_comptime) continue;
                if (v.get(f.name)) |x| {
                    @field(out, f.name) = try fromValue(f.type, a, x);
                } else if (comptime f.defaultValue()) |d| {
                    @field(out, f.name) = d;
                } else if (@typeInfo(f.type) == .optional) {
                    @field(out, f.name) = null;
                } else return error.Fields;
            }
            return out;
        },
        .@"enum" => return std.meta.stringToEnum(T, Value.str(v) orelse return error.Fields) orelse error.Fields,
        .@"union" => |u| {
            if (u.tag_type == null) @compileError("fields: an untagged union " ++ @typeName(T) ++ " is not a field type");
            if (v != .map or v.map.len != 1) return error.Fields;
            const e = v.map[0];
            inline for (u.fields) |f| if (std.mem.eql(u8, e.key, f.name)) {
                if (f.type == void) return @unionInit(T, f.name, {});
                return @unionInit(T, f.name, try fromValue(f.type, a, e.value));
            };
            return error.Fields;
        },
        else => @compileError("fields: " ++ @typeName(T) ++ " is not a field type"),
    }
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "fields: a struct round-trips through dag-cbor; absent fields take their default or null" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Mode = enum { one, two };
    const Pick = union(enum) { none, n: u32, name: []const u8 };
    const Inner = struct { k: [3]u8, flags: [2]bool };
    const F = struct {
        n: u32,
        neg: i64,
        note: []const u8,
        ok: bool,
        maybe: ?u8,
        list: []const u16,
        inner: Inner,
        mode: Mode,
        pick: Pick,
        none: Pick,
        t: thread.ThreadId,
        raw: Value,
        later: u8 = 9,
    };
    var t: thread.ThreadId = .{ .bytes = undefined };
    @memcpy(&t.bytes, try cbor.cidOfValue(a, cbor.string("a thread")));
    const f: F = .{ .n = 7, .neg = -3, .note = "hi", .ok = true, .maybe = null, .list = &.{ 1, 2 }, .inner = .{ .k = "abc".*, .flags = .{ true, false } }, .mode = .two, .pick = .{ .n = 5 }, .none = .none, .t = t, .raw = cbor.string("as is") };
    const g = try decode(F, a, try encode(a, f));
    try testing.expectEqual(@as(u32, 7), g.n);
    try testing.expectEqual(@as(i64, -3), g.neg);
    try testing.expectEqualStrings("hi", g.note);
    try testing.expect(g.ok and g.maybe == null);
    try testing.expectEqualSlices(u16, &.{ 1, 2 }, g.list);
    try testing.expectEqualStrings("abc", &g.inner.k);
    try testing.expect(g.inner.flags[0] and !g.inner.flags[1]);
    try testing.expectEqual(Mode.two, g.mode);
    try testing.expectEqual(@as(u32, 5), g.pick.n);
    try testing.expect(g.none == .none);
    try testing.expectEqualSlices(u8, &t.bytes, &g.t.bytes);
    try testing.expectEqualStrings("as is", g.raw.string);
    // The wire: a map by field name, text for the enum, {tag: payload} for the union, a CID.
    const v = try toValue(a, f);
    try testing.expectEqualStrings("two", v.get("mode").?.string);
    try testing.expectEqual(@as(i128, 5), v.get("pick").?.get("n").?.int);
    try testing.expectEqualSlices(u8, &t.bytes, v.get("t").?.cid);
    try testing.expectEqualSlices(u8, "hi", v.get("note").?.bytes);
    // A field absent on the wire: its default, or null.
    var m = cbor.MapBuilder.init(a);
    try m.put("a", cbor.int(1));
    const H = struct { a: u8, b: ?u8, c: u8 = 4 };
    const h = try fromValue(H, a, m.value());
    try testing.expect(h.a == 1 and h.b == null and h.c == 4);
}

test "fields: a value of the wrong shape is refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectError(error.Fields, fromValue(u8, a, cbor.int(300)));
    try testing.expectError(error.Fields, fromValue([2]u8, a, .{ .bytes = "abc" }));
    try testing.expectError(error.Fields, fromValue([]const u8, a, cbor.string("text is not bytes")));
    try testing.expectError(error.Fields, fromValue(struct { a: u8 }, a, .{ .map = &.{} }));
    try testing.expectError(error.Fields, fromValue(enum { x }, a, cbor.string("y")));
    try testing.expectError(error.Fields, fromValue(thread.ThreadId, a, .{ .cid = "short" }));
    try testing.expectError(error.Fields, decode(u8, a, "\xff"));
    // Zeroed fields (a class's first step) encode and decode.
    const Z = struct { n: u32, s: []const u8, o: ?u8, l: []const u32 };
    const z = try decode(Z, a, try encode(a, std.mem.zeroes(Z)));
    try testing.expect(z.n == 0 and z.s.len == 0 and z.o == null and z.l.len == 0);
}
