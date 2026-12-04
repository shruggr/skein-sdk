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
//!   <app>/watcher/tx/<txid>/<handle>/<callback> {}: that watcher watches `txid`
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

/// `<app>/watcher/tx/<txid>/` — every watcher of a transaction.
pub fn watcherPrefix(a: Allocator, app: []const u8, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/watcher/tx/{s}/", .{ app, &hdr.toHex(txid) });
}

pub fn watcherName(a: Allocator, app: []const u8, txid: [32]u8, id: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}/watcher/tx/{s}/{s}", .{ app, &hdr.toHex(txid), id });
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
