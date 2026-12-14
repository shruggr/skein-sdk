//! The chain's facts: the ONE place their names and values are made (the module writes them; the
//! host only commits keys). Every fact is under `chain/`; numbers in names are fixed width; hashes in
//! names are hex in display order (header.zig `toHex`). Every version of a fact is kept, counted 1, 2,
//! 3 …; the latest is the fact's present. A fact's value is a CID — of a block the chain holds, or
//! the ZERO HASH of the codec that would be there (`zero`: the digest all zero; nothing is there):
//!
//!   chain/header/hash/<hash>             the header's `bitcoin-block` CID: a header our best chain
//!                                        took (its 80 bytes the block)
//!   chain/header/root/<root>             the same, by the header's merkle root
//!   chain/header/height/<height, 10 digits>
//!                                        the header our best chain has at that height; the
//!                                        `bitcoin-block` zero hash: none there now (above the tip
//!                                        of a heavier, shorter branch taken)
//!   chain/tip                            the dag-cbor record {kind: "event", event, app: "chain",
//!                                        height, hash} (a subscription's source decodes it)
//!   chain/proof/root/<root>/<txid>       the BUMP record (record.zig) that proves `txid` under that
//!                                        merkle root, whatever our headers say (a path is true under
//!                                        its own root)
//!   chain/proof/tx/<txid>                the BUMP record proving `txid` on our best chain; the
//!                                        dag-cbor zero hash: that proof's root is no longer our
//!                                        best chain's at its height
//!   chain/spend/<txid>.<vout>            the `bitcoin-tx` CID of the transaction proven on our best
//!                                        chain that spends the output; its zero hash: that spender's
//!                                        proof went stale
const std = @import("std");
const cbor = @import("cbor.zig");
const hdr = @import("header.zig");
const store = @import("store.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;

/// The name every chain fact is under (the tip record's `app`).
pub const app = "chain";

pub const tip_name = "chain/tip";
/// Every proof on our best chain.
pub const proof_tx_prefix = "chain/proof/tx/";
/// Every proven spend.
pub const spend_prefix = "chain/spend/";
/// Our best chain's header by height.
pub const header_height_prefix = "chain/header/height/";

pub fn headerHashName(a: Allocator, hash: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/header/hash/{s}", .{&hdr.toHex(hash)});
}

pub fn headerRootName(a: Allocator, root: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/header/root/{s}", .{&hdr.toHex(root)});
}

pub fn headerHeightName(a: Allocator, height: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/header/height/{d:0>10}", .{height});
}

/// `chain/proof/tx/<txid>`.
pub fn proofTxName(a: Allocator, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/proof/tx/{s}", .{&hdr.toHex(txid)});
}

/// `chain/proof/root/<root>/`: every transaction proven under one merkle root.
pub fn proofRootPrefix(a: Allocator, root: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/proof/root/{s}/", .{&hdr.toHex(root)});
}

pub fn proofRootName(a: Allocator, root: [32]u8, txid: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/proof/root/{s}/{s}", .{ &hdr.toHex(root), &hdr.toHex(txid) });
}

/// `chain/spend/<txid>.<vout>`.
pub fn spendName(a: Allocator, txid: [32]u8, vout: u32) ![]const u8 {
    return std.fmt.allocPrint(a, "chain/spend/{s}.{d}", .{ &hdr.toHex(txid), vout });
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

/// The codecs a chain fact's value is in: `bitcoin-block`, `bitcoin-tx` (dbl-sha256), dag-cbor
/// (sha2-256).
pub const ZeroOf = enum { block, tx, dag_cbor };

/// THE ZERO HASH of a codec: the CID whose digest is all zero — "nothing is there" (no header at a
/// height, a proof or a spend gone stale).
pub fn zero(of: ZeroOf) []const u8 {
    return switch (of) {
        .block => &zero_block,
        .tx => &zero_tx,
        .dag_cbor => &zero_dag_cbor,
    };
}

const zero_block = store.hashCid(.block, [_]u8{0} ** 32);
const zero_tx = store.hashCid(.tx, [_]u8{0} ** 32);
const zero_dag_cbor = [4]u8{ 0x01, 0x71, 0x12, 0x20 } ++ [_]u8{0} ** 32;

/// Whether a CID is a zero hash (its digest, the last 32 bytes, all zero).
pub fn isZero(cid: []const u8) bool {
    if (cid.len < 32) return false;
    for (cid[cid.len - 32 ..]) |b| if (b != 0) return false;
    return true;
}

/// The tip's record: `{kind: "event", event: "chain/tip", app: "chain", height, hash}`.
pub fn tipRecord(a: Allocator, height: u32, hash: [32]u8) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "event" } },
        .{ .key = "event", .value = .{ .text = tip_name } },
        .{ .key = "app", .value = .{ .text = app } },
        .{ .key = "height", .value = .{ .uint = height } },
        .{ .key = "hash", .value = .{ .text = try a.dupe(u8, &hdr.toHex(hash)) } },
    }) };
}
