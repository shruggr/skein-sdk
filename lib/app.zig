//! An app's installed manifest (skein next): the file `<app>/app/etc/app.json` of its install, read by
//! path (runtime stage B, E6). (The `{fn, args}` dispatch this module held went with the step model:
//! a program's entry is `sk.program`, its threads `sk.Class`es.)
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const dagjson = @import("dagjson");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

/// The path of an app's installed manifest: `<app>/app/etc/app.json` (the install head `<app>/app`,
/// its tree's `etc/app.json`).
pub fn manifestPath(a: Allocator, app: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}/app/etc/app.json", .{app});
}

/// The installed manifest of `app`, read through the context `c` (a `*sk.Step`, `*sk.Check`,
/// `*sk.Read` or `*sk.Call`): the file the kernel checked the install from, as dag-json; its `kind`
/// is "app".
pub fn manifestOf(c: anytype, app: []const u8) !Value {
    const path = try manifestPath(c.a, app);
    const bytes = (try c.read(path)) orelse return sk.report(try std.fmt.allocPrint(c.a, "no {s}: the app {s} is not installed", .{ path, app }));
    return manifestFrom(c.a, path, bytes);
}

/// A manifest file's bytes as its record: dag-json, `kind` "app".
pub fn manifestFrom(a: Allocator, path: []const u8, bytes: []const u8) !Value {
    const m = dagjson.decode(a, bytes) catch |e| return if (e == error.OutOfMemory) e else sk.report(try std.fmt.allocPrint(a, "{s}: not JSON", .{path}));
    if (!eql(u8, Value.str(m.get("kind")) orelse "", "app")) return sk.report(try std.fmt.allocPrint(a, "{s}: not an app manifest (kind \"app\")", .{path}));
    return m;
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

/// A context whose `read` answers one file.
const Stub = struct {
    a: Allocator,
    path: []const u8,
    bytes: []const u8,
    pub fn read(s: *Stub, path: []const u8) !?[]u8 {
        if (!eql(u8, path, s.path)) return null;
        return try s.a.dupe(u8, s.bytes);
    }
};

test "manifestOf: the install's etc/app.json read by path, kind app; absent, not JSON and not an app refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("onboard/app/etc/app.json", try manifestPath(a, "onboard"));
    var s = Stub{ .a = a, .path = "onboard/app/etc/app.json", .bytes = "{\"kind\": \"app\", \"name\": \"onboard\", \"config\": {\"onboard\": {\"domain\": \"x.test\"}}}" };
    const m = try manifestOf(&s, "onboard");
    try testing.expectEqualStrings("onboard", Value.str(m.get("name")).?);
    try testing.expectEqualStrings("x.test", Value.str(m.get("config").?.get("onboard").?.get("domain")).?);
    try testing.expectError(error.Reported, manifestOf(&s, "messagebox"));
    try testing.expectEqualStrings("no messagebox/app/etc/app.json: the app messagebox is not installed", sk.errorText(error.Reported));
    s.bytes = "{\"kind\": \"program\"}";
    try testing.expectError(error.Reported, manifestOf(&s, "onboard"));
    try testing.expectEqualStrings("onboard/app/etc/app.json: not an app manifest (kind \"app\")", sk.errorText(error.Reported));
    s.bytes = "not json";
    try testing.expectError(error.Reported, manifestOf(&s, "onboard"));
}
