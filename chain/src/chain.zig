//! Our own chain tracker over facts (plan-facts-index step 4): headers are
//! `bitcoin-block` blocks (the CID is the block hash); the best chain is the
//! header facts `<app>/header/<height>` at or below the latest `<app>/tip`
//! (facts.zig), anchored at the network's genesis header — a constant here,
//! never an input: every header from any sender must chain back to it.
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
const facts = @import("facts.zig");

const Store = store_mod.Store;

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

/// The fact a header was stated as (plan-facts-index step 4): `<app>/header/<height>` {height, hash,
/// header, root}.
pub const HeaderFact = struct { height: u32, hash: [32]u8, header: []const u8, root: [32]u8 };

pub const Chain = struct {
    arena: std.mem.Allocator,
    store: Store,
    network: Network,
    /// The chain app's name: its facts are under it.
    app: []const u8 = "chain",

    /// The latest `<app>/tip` {height, hash}, or null before any header run was taken.
    pub fn tipFact(self: Chain) !?struct { height: u32, hash: [32]u8 } {
        const v = (try self.store.latest(self.arena, try facts.tipName(self.arena, self.app))) orelse return null;
        const h = std.math.cast(u32, v.getUint("height") orelse return error.BadRecord) orelse return error.BadRecord;
        return .{ .height = h, .hash = hdr.fromHex(v.getText("hash") orelse return error.BadRecord) catch return error.BadRecord };
    }

    /// The best chain's tip height, or null before any header run was taken.
    pub fn tip(self: Chain) !?u32 {
        return if (try self.tipFact()) |t| t.height else null;
    }

    /// The latest header fact at `height` when that height is on our best chain (at or below the
    /// tip: a fact above the tip, left by a heavier shorter branch, is not ours); null otherwise.
    /// Height 0 has no fact (the genesis is the network's).
    pub fn headerFact(self: Chain, height: u32) !?HeaderFact {
        const t = (try self.tip()) orelse return null;
        if (height > t) return null;
        return self.headerFactAny(height);
    }

    /// The latest header fact at `height`, whatever the tip.
    pub fn headerFactAny(self: Chain, height: u32) !?HeaderFact {
        const v = (try self.store.latest(self.arena, try facts.headerName(self.arena, self.app, height))) orelse return null;
        return .{
            .height = height,
            .hash = hdr.fromHex(v.getText("hash") orelse return error.BadRecord) catch return error.BadRecord,
            .header = v.getCid("header") orelse return error.BadRecord,
            .root = hdr.fromHex(v.getText("root") orelse return error.BadRecord) catch return error.BadRecord,
        };
    }

    pub fn at(self: Chain, height: u32) !?Loaded {
        if (height == 0) {
            const g = self.network.genesis();
            return .{ .height = 0, .raw = g, .hash = hdr.hash(&g) };
        }
        const f = (try self.headerFact(height)) orelse return null;
        const raw = try self.store.get(self.arena, f.header);
        if (raw.len != hdr.size) return error.BadRecord;
        const r: [hdr.size]u8 = raw[0..hdr.size].*;
        return .{ .height = height, .raw = r, .hash = hdr.hash(&r) };
    }

    /// Whether our best chain's header at `height` is the block `hash`.
    pub fn isAt(self: Chain, height: u32, hash: [32]u8) !bool {
        if (height == 0) return std.mem.eql(u8, &hdr.hash(&self.network.genesis()), &hash);
        const f = (try self.headerFact(height)) orelse return false;
        return std.mem.eql(u8, &f.hash, &hash);
    }

    /// The merkle root of the best-chain header at a height: the chain
    /// tracker's one question (go-sdk ChainTracker.IsValidRootForHeight).
    pub fn rootAt(self: Chain, height: u32) !?[32]u8 {
        if (height == 0) return (try hdr.Header.parse(&self.network.genesis())).merkle_root;
        const f = (try self.headerFact(height)) orelse return null;
        return f.root;
    }

    pub const AddResult = struct { added: u32 = 0, replaced: u32 = 0, known: u32 = 0, ignored: u32 = 0, tip: u32 = 0 };

    /// What a run comes to, nothing written (the chain app states what is taken as facts, state.zig
    /// `addHeaders`): `res` (known, ignored: not heavier than ours),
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
        if (height == 0) return hdr.hash(&self.network.genesis());
        const f = (try self.headerFact(height)) orelse return null;
        return f.hash;
    }
};

/// A header on its own: usable target, proof of work.
pub fn checkHeader(raw: *const [hdr.size]u8) Error!void {
    const h = hdr.Header.parse(raw) catch return error.InvalidHeader;
    _ = hdr.target(h.bits) orelse return error.BadTarget;
    if (!hdr.powOk(raw)) return error.BadPow;
}
