//! An app's own record (skein next): its root head `<app>/app` and the installed manifest there.
//! (The `{fn, args}` dispatch this module held went with the step model: a program's entry is
//! `sk.program`, its threads `sk.Class`es.)
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

/// The app's root head, `<app>/app` (shruggr/skein#77: an app's heads are `<app>/…`).
pub fn headOf(a: Allocator, app: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "{s}/app", .{app});
}

/// The installed manifest: the root record of the head `<app>/app`.
pub fn manifestOf(a: Allocator, app: []const u8) !Value {
    const name = try headOf(a, app);
    const root = (try sk.head(a, name)) orelse return sk.report(try std.fmt.allocPrint(a, "no head {s}: the app is not installed (its manifest is the head's root record)", .{name}));
    const m = try sk.get(a, root);
    if (!eql(u8, Value.str(m.get("kind")) orelse "", "app")) return sk.report(try std.fmt.allocPrint(a, "head {s}: its root is not an app record", .{name}));
    return m;
}
