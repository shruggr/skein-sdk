//! The chain's facts: the ONE place their names and records are made (the module writes them; the
//! host only commits keys). Every fact is under `chain/`; numbers in names are fixed width; hashes in
//! names are hex in display order (header.zig `toHex`). Every version of a fact is kept, counted 1, 2,
//! 3 …; the latest is the fact's present. A record is dag-cbor `{kind: "event", event: <name>, app:
//! "chain", …fields}`; a transaction is referred to by its `bitcoin-tx` CID, a header by its
//! `bitcoin-block` CID, another fact by its record's CID.
//!
//!   chain/header/<height, 10 digits>   {height, hash, header: <bitcoin-block CID>, root: <bitcoin-tx
//!                                       CID of the root node>}; or {height}: our best chain has no
//!                                       header there (above the tip of a heavier, shorter branch taken)
//!   chain/tip                          {height, hash}
//!   chain/tx/<txid>                    one per transaction held, its versions the status history:
//!                                       {status: "pending"}                       new or revived
//!                                       {status: "pending", reason: "reorged", header: <record CID of
//!                                        the header fact now at the height it was mined at>}
//!                                       {status: "mined", height, header: <record CID of the header
//!                                        fact relied on>, proof: <record CID of its proof fact>}
//!                                       {status: "lost", by: <the winner's bitcoin-tx CID>, proof:
//!                                        <the winner's proof record CID>}        another spend proven
//!                                       {status: "rejected", reason, statement: <the signed request
//!                                        record's CID>}
//!                                       {status: "rejected" | "lost", reason: "input", root: <the
//!                                        root's bitcoin-tx CID>, cause: <the parent's status record
//!                                        CID>}                                    a cascade: its root's word
//!   chain/output/<txid>.<vout>         {state: "spent" | "rolledBack", spentBy: <bitcoin-tx CID>}
//!   chain/spend/<txid>.<vout>/<spender> {}: a held transaction spends that output (written once)
//!   chain/proof/<root>/<txid>          {offset, depth, root: <the root node's bitcoin-tx CID>}: the
//!                                       leaf of `txid` under that merkle root (its nodes are blocks)
//!   chain/proven/<txid>/<root>         {height}: the path's own claim of its block's height
const std = @import("std");
const cbor = @import("cbor.zig");
const hdr = @import("header.zig");
const store = @import("store.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;

/// The name every chain fact is under (the records' `app`).
pub const app = "chain";

pub const tip_name = "chain/tip";
/// Every transaction's status fact.
pub const tx_prefix = "chain/tx/";

pub fn txName(a: Allocator, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/tx/{s}", .{&hdr.toHex(txid)});
}

pub fn outputName(a: Allocator, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/output/{s}.{d}", .{ &hdr.toHex(txid), vout });
}

pub fn headerName(a: Allocator, height: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/header/{d:0>10}", .{height});
}

/// `chain/spend/<txid>.<vout>/<spender>`.
pub fn spendName(a: Allocator, txid: [32]u8, vout: u32, spender: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/spend/{s}.{d}/{s}", .{ &hdr.toHex(txid), vout, &hdr.toHex(spender) });
}

/// `chain/spend/<txid>.<vout>/`: every held spender of one output.
pub fn spendOutputPrefix(a: Allocator, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/spend/{s}.{d}/", .{ &hdr.toHex(txid), vout });
}

/// `chain/spend/<txid>.`: every held spender of any output of a transaction.
pub fn spendTxPrefix(a: Allocator, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/spend/{s}.", .{&hdr.toHex(txid)});
}

/// `chain/proof/<root>/`: every leaf proven under one merkle root.
pub fn proofPrefix(a: Allocator, root: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/proof/{s}/", .{&hdr.toHex(root)});
}

pub fn proofName(a: Allocator, root: [32]u8, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/proof/{s}/{s}", .{ &hdr.toHex(root), &hdr.toHex(txid) });
}

/// `chain/proven/<txid>/`: every merkle root a transaction is proven under.
pub fn provenPrefix(a: Allocator, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/proven/{s}/", .{&hdr.toHex(txid)});
}

pub fn provenName(a: Allocator, txid: [32]u8, root: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/proven/{s}/{s}", .{ &hdr.toHex(txid), &hdr.toHex(root) });
}

/// The hash a name ends with (`…/<64 hex>`), or null.
pub fn tailHash(name: []const u8) ?[32]u8 {
    const i = std.mem.lastIndexOfScalar(u8, name, '/') orelse return null;
    return hdr.fromHex(name[i + 1 ..]) catch null;
}

/// A transaction's `bitcoin-tx` CID (its txid), as a link.
pub fn txLink(a: Allocator, txid: [32]u8) !Value {
    return .{ .cid = try a.dupe(u8, &store.hashCid(.tx, txid)) };
}

/// The txid a `bitcoin-tx` link names, or null.
pub fn txOfLink(v: ?Value) ?[32]u8 {
    const x = v orelse return null;
    if (x != .cid) return null;
    return store.bitcoinHash(x.cid);
}

/// A fact's record: `{kind: "event", event: <name>, app: "chain", …fields}`.
pub fn record(a: Allocator, name: []const u8, fields: []const cbor.Entry) !Value {
    const es = try a.alloc(cbor.Entry, fields.len + 3);
    es[0] = .{ .key = "kind", .value = .{ .text = "event" } };
    es[1] = .{ .key = "event", .value = .{ .text = name } };
    es[2] = .{ .key = "app", .value = .{ .text = app } };
    @memcpy(es[3..], fields);
    return .{ .map = es };
}

/// Whether two records of one name say the same (every field but the kernel's own: kind, event, app).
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
