//! Our own chain tracker over records: headers are `bitcoin-block` blocks
//! (the CID is the block hash); the `headers` map names the best chain
//! (height → header), anchored at the network's genesis header — a constant
//! here, never an input: every header from any sender must chain back to it.
//! A run of headers attaches BY HEIGHT (plan-facts-index step 3): the run
//! names the height of its first header (`from`), or else follows the tip,
//! and its first header's parent hash must be our header's at the height
//! below. A header is accepted when its target is usable, its hash meets it,
//! and it links so; a competing branch replaces ours when its work from the
//! fork point is greater. "Is this block ours" is asked as "is our header at
//! its height that hash" (`isAt`): no map by hash.
//!
//! Not checked, by decision (#29 Q3, permanent): the difficulty adjustment
//! rule (that `bits` is the one the chain requires), timestamps and
//! versions. A peer can feed a low-difficulty branch; it only wins against
//! ours if it carries more work.
const std = @import("std");
const hdr = @import("header.zig");
const store_mod = @import("store.zig");

const Store = store_mod.Store;
const Map = store_mod.Map;

pub const Error = error{ Unconnected, BadLink, BadTarget, BadPow, InvalidHeader, BadRecord };

/// The networks, by their genesis headers (the chain's anchor).
pub const Network = enum {
    main,
    @"test",
    regtest,

    pub fn parse(text: []const u8) ?Network {
        return std.meta.stringToEnum(Network, text);
    }

    pub fn genesis(n: Network) [hdr.size]u8 {
        const h = switch (n) {
            .main => "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
            .@"test" => "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff001d1aa4ae18",
            .regtest => "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f2002000000",
        };
        var out: [hdr.size]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, h) catch unreachable;
        return out;
    }
};

pub const Loaded = struct { height: u32, raw: [hdr.size]u8, hash: [32]u8 };

pub const Chain = struct {
    arena: std.mem.Allocator,
    store: Store,
    /// height (4 bytes, big-endian) → header (bitcoin-block link)
    headers: *Map,
    network: Network,

    pub fn at(self: Chain, height: u32) !?Loaded {
        const c = (try self.headers.link(&store_mod.be32(height))) orelse return null;
        const raw = try self.store.get(self.arena, c);
        if (raw.len != hdr.size) return error.BadRecord;
        const r: [hdr.size]u8 = raw[0..hdr.size].*;
        return .{ .height = height, .raw = r, .hash = hdr.hash(&r) };
    }

    /// The best chain's tip height, or null before the anchor is in.
    pub fn tip(self: Chain) !?u32 {
        const k = (try self.headers.last()) orelse return null;
        if (k.len != 4) return error.BadRecord;
        return std.mem.readInt(u32, k[0..4], .big);
    }

    /// Whether our best chain's header at `height` is the block `hash`.
    pub fn isAt(self: Chain, height: u32, hash: [32]u8) !bool {
        const h = (try self.at(height)) orelse return false;
        return std.mem.eql(u8, &h.hash, &hash);
    }

    /// The merkle root of the best-chain header at a height: the chain
    /// tracker's one question (go-sdk ChainTracker.IsValidRootForHeight).
    pub fn rootAt(self: Chain, height: u32) !?[32]u8 {
        const h = (try self.at(height)) orelse return null;
        return (try hdr.Header.parse(&h.raw)).merkle_root;
    }

    fn putHeader(self: Chain, height: u32, raw: *const [hdr.size]u8) !void {
        const cid = try self.store.putBitcoin(self.arena, .block, raw);
        try self.headers.putLink(&store_mod.be32(height), cid);
    }

    /// The anchor: the network's genesis header at height 0, put when the chain is empty.
    fn anchor(self: Chain) !u32 {
        if (try self.tip()) |t| return t;
        const g = self.network.genesis();
        try self.putHeader(0, &g);
        return 0;
    }

    pub const AddResult = struct { added: u32 = 0, replaced: u32 = 0, known: u32 = 0, ignored: u32 = 0, tip: u32 = 0 };

    /// A run of consecutive headers, parents first. `from`: the first header's height (null: the
    /// run follows our tip). The first header's parent must be our best chain's header at the
    /// height below it (error.Unconnected otherwise), or the run starts with the genesis header
    /// itself (height 0). Checked whole first (`check`, which writes nothing), then taken: the
    /// anchor put if the chain is empty, our headers from the fork up removed, the run's put.
    pub fn add(self: Chain, raws: []const []const u8, from: ?u32) !AddResult {
        const plan = try self.check(raws, from);
        _ = try self.anchor();
        var res = plan.res;
        if (plan.take == 0) return res;
        var h = plan.start;
        while (h <= plan.old_tip) : (h += 1) {
            if (try self.headers.remove(&store_mod.be32(h))) res.replaced += 1;
        }
        for (plan.run[plan.run.len - plan.take ..], 0..) |*b, j| try self.putHeader(plan.start + @as(u32, @intCast(j)), b);
        res.added = plan.take;
        res.tip = plan.start + res.added - 1;
        return res;
    }

    /// What `add` does with a run, nothing written: `res` (known, ignored: not heavier than ours),
    /// and when something is taken, the height it is taken from (`start`) and how many (`take`, the
    /// last `take` of `run`). `old_tip`: our tip (0 with nothing held: no header is removed).
    pub const Plan = struct { res: AddResult, start: u32 = 0, take: u32 = 0, old_tip: u32 = 0, run: []const [hdr.size]u8 = &.{} };

    pub fn check(self: Chain, raws: []const []const u8, from: ?u32) !Plan {
        var res = AddResult{};
        const held = try self.tip();
        const old_tip = held orelse 0;
        res.tip = old_tip;
        if (raws.len == 0) return .{ .res = res, .old_tip = old_tip };
        const batch = try self.arena.alloc([hdr.size]u8, raws.len);
        for (raws, batch) |r, *b| {
            if (r.len != hdr.size) return error.InvalidHeader;
            b.* = r[0..hdr.size].*;
            try checkHeader(b);
        }
        for (batch[1..], 0..) |*b, i| {
            const h = try hdr.Header.parse(b);
            if (!std.mem.eql(u8, &h.prev_hash, &hdr.hash(&batch[i]))) return error.BadLink;
        }
        // A batch may start at genesis itself (height 0): that one is known.
        var first_height: ?u32 = from;
        var b0: usize = 0;
        const g = self.network.genesis();
        if (std.mem.eql(u8, &batch[0], &g)) {
            if (from != null and from.? != 0) return error.Unconnected;
            res.known += 1;
            b0 = 1;
            first_height = 1;
            if (batch.len == 1) return .{ .res = res, .old_tip = old_tip };
        }
        const run = batch[b0..];
        // Where it attaches: the height below its first header, which must be ours and its parent.
        const at0: u32 = first_height orelse old_tip + 1;
        if (at0 == 0 or at0 > old_tip + 1) return error.Unconnected;
        const parent = (try self.hashAt(at0 - 1)) orelse return error.Unconnected;
        if (!std.mem.eql(u8, &(try hdr.Header.parse(&run[0])).prev_hash, &parent)) return error.Unconnected;
        // Skip the headers we already hold.
        var i: usize = 0;
        while (i < run.len) : (i += 1) {
            const have = (try self.at(at0 + @as(u32, @intCast(i)))) orelse break;
            if (!std.mem.eql(u8, &have.hash, &hdr.hash(&run[i]))) break;
            res.known += 1;
        }
        if (i == run.len) return .{ .res = res, .old_tip = old_tip };
        const start = at0 + @as(u32, @intCast(i));
        var new_work: u256 = 0;
        for (run[i..]) |*b| new_work +|= hdr.work(hdr.target((try hdr.Header.parse(b)).bits).?);
        var old_work: u256 = 0;
        if (held != null) {
            var h: u32 = start;
            while (h <= old_tip) : (h += 1) {
                const have = (try self.at(h)) orelse break;
                old_work +|= hdr.work(hdr.target((try hdr.Header.parse(&have.raw)).bits) orelse 0);
            }
        }
        if (new_work <= old_work) {
            res.ignored = @intCast(run.len - i);
            return .{ .res = res, .old_tip = old_tip };
        }
        return .{ .res = res, .start = start, .take = @intCast(run.len - i), .old_tip = if (held != null) old_tip else 0, .run = run };
    }

    /// Our header's hash at a height; with nothing held, the network's genesis at 0.
    fn hashAt(self: Chain, height: u32) !?[32]u8 {
        if (try self.at(height)) |h| return h.hash;
        if (height == 0 and (try self.tip()) == null) return hdr.hash(&self.network.genesis());
        return null;
    }
};

/// A header on its own: usable target, proof of work.
pub fn checkHeader(raw: *const [hdr.size]u8) Error!void {
    const h = hdr.Header.parse(raw) catch return error.InvalidHeader;
    _ = hdr.target(h.bits) orelse return error.BadTarget;
    if (!hdr.powOk(raw)) return error.BadPow;
}
