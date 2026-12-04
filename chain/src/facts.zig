//! The chain app's facts (plan-facts-index step 4: the chain app keeps only facts). Every name is
//! under the app's own name (`<app>`, "chain" when installed as the node); numbers in names are
//! fixed width; hashes are hex in display order (header.zig `toHex`). A later fact of a name
//! replaces the earlier one; nothing is taken away.
//!
//!   <app>/header/<height, 10 digits>           {height, hash, header: <bitcoin-block CID>, root}
//!   <app>/tip                                  {height, hash}
//!   <app>/tx/<txid>                            {status: pending | seen | mined | rejected,
//!                                               height? (mined), reason? (seen: reorged; rejected),
//!                                               by? (rejected)}
//!   <app>/output/<txid>.<vout>                 {state: spent | rolledBack, spentBy}
//!   <app>/proof/<merkle root>/<txid>           {offset, depth}: the leaf of `txid` under that root
//!   <app>/proven/<txid>/<merkle root>          {height}: the path's own claim of its block's height
//!   <app>/watcher/tx/<txid>/<handle>/<callback> {}: that watcher watches `txid` (held or not yet)
//!   <app>/watcher/output/<txid>.<vout>/<handle>/<callback>
//!                                              {}: that watcher watches the output being spent
//!                                              (step 5: a watched name is a fact's name less `<app>/`)
//!
//! A fact is emitted as `{event: <name>, …fields}`; the kernel records it as `{kind: "event",
//! event, app, …fields}`.
const std = @import("std");
const cbor = @import("cbor.zig");
const hdr = @import("header.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;

pub fn txName(a: Allocator, app: []const u8, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/tx/{s}", .{ app, &hdr.toHex(txid) });
}

pub fn outputName(a: Allocator, app: []const u8, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/output/{s}.{d}", .{ app, &hdr.toHex(txid), vout });
}

pub fn headerName(a: Allocator, app: []const u8, height: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/header/{d:0>10}", .{ app, height });
}

pub fn tipName(a: Allocator, app: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/tip", .{app});
}

/// `<app>/proof/<root>/` — every leaf proven under one merkle root.
pub fn proofPrefix(a: Allocator, app: []const u8, root: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/proof/{s}/", .{ app, &hdr.toHex(root) });
}

pub fn proofName(a: Allocator, app: []const u8, root: [32]u8, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/proof/{s}/{s}", .{ app, &hdr.toHex(root), &hdr.toHex(txid) });
}

/// `<app>/proven/<txid>/` — every merkle root a transaction is proven under.
pub fn provenPrefix(a: Allocator, app: []const u8, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/proven/{s}/", .{ app, &hdr.toHex(txid) });
}

pub fn provenName(a: Allocator, app: []const u8, txid: [32]u8, root: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/proven/{s}/{s}", .{ app, &hdr.toHex(txid), &hdr.toHex(root) });
}

/// A watched name (plan-facts-index step 5): the name of a fact of the app less `<app>/` —
/// `tx/<txid>` (a transaction, held or not yet) or `output/<txid>.<vout>` (an output being spent).
pub fn watchedTx(a: Allocator, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "tx/{s}", .{&hdr.toHex(txid)});
}

pub fn watchedOutput(a: Allocator, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "output/{s}.{d}", .{ &hdr.toHex(txid), vout });
}

/// What a watched name names: a transaction, or an output.
pub const Watched = union(enum) {
    tx: [32]u8,
    output: struct { txid: [32]u8, vout: u32 },
};

fn isLowerHex(s: []const u8) bool {
    if (s.len != 64) return false;
    for (s) |ch| if (!((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'))) return false;
    return true;
}

/// A watched name parsed, or null when it is not exactly one of the two forms, written as the
/// fact names write them (`txName`, `outputName`): 64 lower-case hex digits; a vout in decimal, no
/// leading zero, at most a u32.
pub fn parseWatched(name: []const u8) ?Watched {
    if (std.mem.startsWith(u8, name, "tx/")) {
        const h = name[3..];
        if (!isLowerHex(h)) return null;
        return .{ .tx = hdr.fromHex(h) catch return null };
    }
    if (std.mem.startsWith(u8, name, "output/")) {
        const rest = name[7..];
        if (rest.len < 66 or rest[64] != '.') return null;
        if (!isLowerHex(rest[0..64])) return null;
        const d = rest[65..];
        if (d.len == 0 or (d.len > 1 and d[0] == '0')) return null;
        for (d) |ch| if (ch < '0' or ch > '9') return null;
        const vout = std.fmt.parseInt(u32, d, 10) catch return null;
        return .{ .output = .{ .txid = hdr.fromHex(rest[0..64]) catch return null, .vout = vout } };
    }
    return null;
}

/// The watched name of one of the app's facts (`<app>/tx/<txid>`, `<app>/output/<txid>.<vout>`),
/// or null for any other fact.
pub fn watchedOf(app: []const u8, name: []const u8) ?[]const u8 {
    if (name.len <= app.len + 1 or !std.mem.startsWith(u8, name, app) or name[app.len] != '/') return null;
    const w = name[app.len + 1 ..];
    _ = parseWatched(w) orelse return null;
    return w;
}

/// `<app>/watcher/<watched>/` — every watcher of a watched name.
pub fn watcherPrefix(a: Allocator, app: []const u8, watched: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/watcher/{s}/", .{ app, watched });
}

/// `<app>/watcher/<watched>/<handle>/<callback>`.
pub fn watcherName(a: Allocator, app: []const u8, watched: []const u8, id: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/watcher/{s}/{s}", .{ app, watched, id });
}

/// The hash a name ends with (`…/<64 hex>`), or null.
pub fn tailHash(name: []const u8) ?[32]u8 {
    const i = std.mem.lastIndexOfScalar(u8, name, '/') orelse return null;
    return hdr.fromHex(name[i + 1 ..]) catch null;
}

fn hexText(a: Allocator, h: [32]u8) !Value {
    return .{ .text = try a.dupe(u8, &hdr.toHex(h)) };
}

/// A transaction's status fact: `{event: <app>/tx/<txid>, status, height?, reason?, by?}`.
pub fn txFact(a: Allocator, app: []const u8, txid: [32]u8, status: []const u8, height: ?u64, reason: ?[]const u8, by: ?[32]u8) !Value {
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "event", .value = .{ .text = try txName(a, app, txid) } },
        .{ .key = "status", .value = .{ .text = status } },
    });
    if (height) |h| try es.append(a, .{ .key = "height", .value = .{ .uint = h } });
    if (reason) |r| try es.append(a, .{ .key = "reason", .value = .{ .text = r } });
    if (by) |b| try es.append(a, .{ .key = "by", .value = try hexText(a, b) });
    return .{ .map = es.items };
}

/// Whether two facts of one name say the same (every field but the kernel's own: kind, event, app).
pub fn same(x: Value, y: Value) bool {
    if (x != .map or y != .map) return false;
    return covers(x, y) and covers(y, x);
}

fn covers(x: Value, y: Value) bool {
    for (x.map) |e| {
        if (isOwn(e.key)) continue;
        const o = y.get(e.key) orelse return false;
        if (!eqValue(e.value, o)) return false;
    }
    return true;
}

fn isOwn(k: []const u8) bool {
    return std.mem.eql(u8, k, "kind") or std.mem.eql(u8, k, "event") or std.mem.eql(u8, k, "app");
}

fn eqValue(x: Value, y: Value) bool {
    if (std.meta.activeTag(x) != std.meta.activeTag(y)) return false;
    return switch (x) {
        .uint => |n| n == y.uint,
        .nint => |n| n == y.nint,
        .text => |t| std.mem.eql(u8, t, y.text),
        .bytes => |b| std.mem.eql(u8, b, y.bytes),
        .cid => |c| std.mem.eql(u8, c, y.cid),
        .boolean => |b| b == y.boolean,
        .null => true,
        else => false,
    };
}
