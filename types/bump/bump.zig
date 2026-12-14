//! The BUMP type (request types by hash): a type module's `map` and `hydrate` (lib/types.zig) for a
//! body that is one BUMP (BRC-74), over the chain package's BUMP record (chain/src/record.zig).
//!
//!   map      the BUMP's wire bytes → its stored form (record.takeBump): the BUMP record {height,
//!            root, levels} (the stored value) and the blocks — the record's own block, the merkle
//!            nodes it reveals. Refused (400 ERR_PROOF, takeBump's texts): bytes that are not one
//!            BUMP, a BUMP whose nodes conflict, or one its record cannot give back exactly.
//!   hydrate  the record and its blocks → the wire bytes (record.bumpWire), the BUMP object
//!            {height, levels} (record.bumpObject) and its ids: [the BUMP record].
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

/// `map`: the BUMP taken apart (record.takeBump), or its refusal.
pub fn map(a: Allocator, body: []const u8, _: []const sk.Header) !types.Mapped {
    const s = switch (try record.takeBump(a, body)) {
        .refused => |r| return .{ .refuse = .{ .status = r.status, .code = r.code, .description = r.reason } },
        .ok => |x| x.stored,
    };
    const blocks = try a.alloc(types.Block, s.blocks.len);
    for (s.blocks, blocks) |b, *o| o.* = .{ .cid = b.cid, .bytes = b.bytes };
    return .{ .stored = .{ .stored = try toLib(a, s.record), .blocks = blocks } };
}

/// `hydrate`: the wire bytes, the BUMP object, the BUMP record's ID.
pub fn hydrate(a: Allocator, stored: Value, _: []const types.Block) !types.Hydrated {
    const rec = toChain(a, stored) catch return sk.report("bump: the stored form is not dag-cbor");
    const bytes = record.bumpWire(a, rec) catch |x| return sk.report(try std.fmt.allocPrint(a, "bump: the BUMP does not come back ({s})", .{@errorName(x)}));
    const object = record.bumpObject(a, rec) catch return sk.report("bump: the stored form is not a BUMP record");
    const id = try a.dupe(u8, &chain.cbor.cidOf(try chain.cbor.encode(a, rec)));
    return .{ .bytes = bytes, .object = try toLib(a, object), .ids = try a.dupe([]const u8, &.{id}) };
}
