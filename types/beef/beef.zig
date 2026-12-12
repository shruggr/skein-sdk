//! The BEEF type (request types by hash): a type module's `map` and `hydrate` (lib/types.zig) for a
//! body that is a BEEF, over the chain package's one shape (chain/src/record.zig).
//!
//!   map      the BEEF's wire bytes → its stored form (record.take): the envelope (the stored value)
//!            and the blocks — the pointer record, every transaction's `bitcoin-tx` block, the merkle
//!            nodes every BUMP reveals. Refused (400 ERR_BEEF, record.take's texts): bytes that are
//!            not a BEEF, a BEEF that does not decode or that its stored form cannot give back
//!            exactly.
//!   hydrate  the envelope and its blocks → the wire bytes (record.wireOf), the BEEF object
//!            (record.objectOf) and its ids: [the pointer record].
//!
//! The values cross between the SDK's dag-cbor (lib) and the chain package's by their bytes.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const types = @import("types");
const chain = @import("chain");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const record = chain.record;

fn toLib(a: Allocator, v: chain.cbor.Value) !Value {
    return cbor.decode(a, try chain.cbor.encode(a, v));
}

fn toChain(a: Allocator, v: Value) !chain.cbor.Value {
    return chain.cbor.decode(a, try cbor.encode(a, v));
}

/// `map`: the BEEF taken apart (record.take), or its refusal.
pub fn map(a: Allocator, body: []const u8, _: []const sk.Header) !types.Mapped {
    const s = switch (try record.take(a, body)) {
        .refused => |r| return .{ .refuse = .{ .status = r.status, .code = r.code, .description = r.reason } },
        .ok => |x| x.stored,
    };
    const blocks = try a.alloc(types.Block, s.blocks.len);
    for (s.blocks, blocks) |b, *o| o.* = .{ .cid = b.cid, .bytes = b.bytes };
    return .{ .stored = .{ .stored = try toLib(a, s.envelope), .blocks = blocks } };
}

/// `hydrate`: the wire bytes, the BEEF object, the pointer record's ID.
pub fn hydrate(a: Allocator, stored: Value, blocks: []const types.Block) !types.Hydrated {
    const env = toChain(a, stored) catch return sk.report("beef: the stored form is not dag-cbor");
    const e = record.envelopeOf(env) orelse return sk.report("beef: the stored form is not a BEEF envelope");
    const bs = try a.alloc(record.Block, blocks.len);
    for (blocks, bs) |b, *o| o.* = .{ .cid = b.cid, .bytes = b.bytes };
    var bl = record.BlockList{ .blocks = bs };
    const bytes = record.wireOf(a, bl.getter(), env) catch |x| return sk.report(try std.fmt.allocPrint(a, "beef: the BEEF does not come back ({s})", .{@errorName(x)}));
    const object = record.objectOf(a, bl.getter(), env) catch |x| return sk.report(try std.fmt.allocPrint(a, "beef: no object ({s})", .{@errorName(x)}));
    return .{ .bytes = bytes, .object = try toLib(a, object), .ids = try a.dupe([]const u8, &.{e.beef}) };
}
