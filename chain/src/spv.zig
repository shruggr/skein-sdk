//! SPV over a BEEF against our own chain tracker: every BUMP's root must be
//! the merkle root of our best-chain header at its height; every transaction
//! must be in a BUMP (proven), or be a transaction we already hold, or have all
//! its inputs' sources proven or valid before it, with every input's script
//! verified (bsvz's interpreter) under the node's flag word for that input
//! (bsvz `ActivationHeights.blockValidationWord`: the era of the block the
//! spend would be mined in, the tip's next, and of the coin it spends, its
//! source's proven height). A txid-only entry is accepted only for a
//! transaction we already hold (and is not dead); a raw copy of one we hold is
//! treated the same (its scripts are not run again: it was checked when it
//! entered), as is one whose scripts this host's module passed lately
//! (`validated`: a skip, never a fact). Before its scripts, every transaction no BUMP proves and not
//! held passes the node's transaction rules (bsvz `transaction.rules.check`: structure, amounts,
//! finality against the spend height and the median time past, coinbase and confiscation maturity
//! from each coin's height), always — `validated` skips scripts only.
const std = @import("std");
const bsvz = @import("bsvz");
const beef_mod = @import("beef.zig");

const rules = bsvz.transaction.rules;

pub const Error = error{ UnknownHeader, RootMismatch, NotInBump, MissingInput, UnknownTxidOnly, ScriptFailed, NotParentsFirst, OutOfMemory } || rules.Error;

/// What SPV asks of the chain: a header's merkle root, a transaction we hold (one that entered
/// through this verifier and is not dead — never merely bytes the store has for the hash), where a held
/// transaction is proven (the coin height of its outputs), whether its scripts passed lately; and the
/// network's activation heights and the height a spend would be mined at (the tip's next).
pub const Context = struct {
    ptr: *anyopaque,
    rootAtFn: *const fn (ptr: *anyopaque, height: u32) anyerror!?[32]u8,
    knownRawFn: *const fn (ptr: *anyopaque, arena: std.mem.Allocator, txid: [32]u8) anyerror!?[]const u8,
    /// A held transaction's proven height on our best chain; null: not proven (its outputs unmined).
    coinHeightFn: *const fn (ptr: *anyopaque, txid: [32]u8) anyerror!?u32,
    /// Whether this host's module passed the transaction's scripts lately (null: never).
    validatedFn: ?*const fn (ptr: *anyopaque, txid: [32]u8) anyerror!bool = null,
    heights: ActivationHeights,
    spend_height: u32,
    /// The median time past of the tip (the 11 headers ending at it): the lock-time cutoff for a spend
    /// at `spend_height`.
    median_time_past: u32,
};

pub const ActivationHeights = bsvz.script.context.ActivationHeights;

pub const Result = struct {
    /// Per entry (the order of the BEEF given): proven by a BUMP checked against our header.
    proven: []bool,
    /// The transactions whose scripts were run here and passed.
    verified: []const [32]u8,
};

/// The verifier's calls in this process, counted (skein next: a test confirms a BEEF the chain app's
/// check proved is not proved again when it is recorded). Read only by tests.
pub var calls: usize = 0;

/// SPV over `given`, in its parents-first order (`beef_mod.order`: a writer that put a child before
/// its parent is sorted, not refused, as ts-sdk and go-sdk read; the checks are the same).
/// error.NotParentsFirst: a cycle, which no order resolves.
pub fn verify(arena: std.mem.Allocator, given: beef_mod.Beef, ctx: Context) !Result {
    calls += 1;
    const ord = beef_mod.order(arena, given.entries) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBeef => return error.NotParentsFirst,
    };
    var b = given;
    b.entries = try arena.alloc(beef_mod.Entry, given.entries.len);
    for (b.entries, ord) |*e, j| e.* = given.entries[j];
    std.debug.assert(beef_mod.parentsFirst(b));

    // BUMPs: every leaf a root can be computed for gives the same root, and
    // that root is our header's at the BUMP's height.
    for (b.bumps) |p| {
        if (p.path.len == 0) return error.RootMismatch;
        var root: ?[32]u8 = null;
        for (p.path[0]) |leaf| {
            const h = leaf.hash orelse continue;
            const is_ours = b.find(h.bytes) != null;
            if (!(leaf.txid orelse false) and !is_ours) continue;
            const r = beef_mod.rootFor(arena, p, h.bytes) orelse return error.RootMismatch;
            if (root) |x| {
                if (!std.mem.eql(u8, &x, &r)) return error.RootMismatch;
            } else root = r;
        }
        const r = root orelse continue; // a BUMP proving nothing here is harmless
        const want = (try ctx.rootAtFn(ctx.ptr, p.block_height)) orelse return error.UnknownHeader;
        if (!std.mem.eql(u8, &want, &r)) return error.RootMismatch;
    }

    const proven = try arena.alloc(bool, b.entries.len);
    @memset(proven, false);
    var verified: std.ArrayList([32]u8) = .empty;
    for (b.entries, ord) |e, i| {
        switch (e.format) {
            .txid_only => {
                if ((try ctx.knownRawFn(ctx.ptr, arena, e.txid)) == null) return error.UnknownTxidOnly;
                continue;
            },
            .raw_with_bump => {
                if (!beef_mod.bumpHas(b.bumps[e.bump.?], e.txid)) return error.NotInBump;
                proven[i] = true;
                continue;
            },
            .raw => {
                for (b.bumps) |p| if (beef_mod.bumpHas(p, e.txid) and pathFlags(p, e.txid)) {
                    proven[i] = true;
                };
                if (proven[i]) continue;
                // A transaction we hold: as its txid-only entry, its scripts not run again.
                if ((try ctx.knownRawFn(ctx.ptr, arena, e.txid)) != null) continue;
            },
        }
        // Unproven and not held: every input's source is earlier in the BEEF or ours, and its script
        // verifies (unless this host's module passed them lately).
        const tx = e.tx.?;
        const srcs = try arena.alloc(bsvz.transaction.Output, tx.inputs.len);
        const coins = try arena.alloc(u32, tx.inputs.len);
        const rcoins = try arena.alloc(rules.Coin, tx.inputs.len);
        for (tx.inputs, srcs, coins, rcoins) |in, *src_out, *coin, *rc| {
            const src_txid = in.previous_outpoint.txid.bytes;
            const at = b.indexOf(src_txid);
            const src_raw = if (at) |j| (b.entries[j].raw orelse (try ctx.knownRawFn(ctx.ptr, arena, src_txid)) orelse return error.MissingInput) else (try ctx.knownRawFn(ctx.ptr, arena, src_txid)) orelse return error.MissingInput;
            const src = bsvz.transaction.Transaction.parse(arena, src_raw) catch return error.MissingInput;
            if (in.previous_outpoint.index >= src.outputs.len) return error.MissingInput;
            src_out.* = src.outputs[in.previous_outpoint.index];
            // The coin's height: its BUMP's in the BEEF, else where we hold it proven, else unmined.
            coin.* = ActivationHeights.unmined;
            if (at) |j| if (proven[ord[j]]) {
                coin.* = provenHeight(b, b.entries[j]) orelse ActivationHeights.unmined;
            };
            if (coin.* == ActivationHeights.unmined) coin.* = (try ctx.coinHeightFn(ctx.ptr, src_txid)) orelse ActivationHeights.unmined;
            // The node's coin: an output not yet mined is taken as mined at the spend height.
            rc.* = .{
                .satoshis = src_out.satoshis,
                .height = if (coin.* == ActivationHeights.unmined) ctx.spend_height else coin.*,
                .coinbase = src.isCoinbase(),
                .confiscation = rules.isConfiscation(&src),
            };
        }
        try rules.check(arena, &tx, .{
            .network = ctx.heights,
            .spend = .{ .height = ctx.spend_height, .median_time_past = ctx.median_time_past },
            .coins = rcoins,
        });
        if (ctx.validatedFn) |f| if (try f(ctx.ptr, e.txid)) continue;
        for (tx.inputs, srcs, coins, 0..) |in, src_out, coin, k| {
            const ok = bsvz.script.interpreter.verifyPrevout(.{
                .allocator = arena,
                .tx = &tx,
                .input_index = k,
                .previous_output = src_out,
                .unlocking_script = in.unlocking_script,
                .flags = ctx.heights.blockValidationFlags(coin, ctx.spend_height),
            }) catch false;
            if (!ok) return error.ScriptFailed;
        }
        try verified.append(arena, e.txid);
    }
    return .{ .proven = proven, .verified = verified.items };
}

/// The height of the BUMP proving an entry the BEEF proves (its marked BUMP, else the first that flags
/// it).
fn provenHeight(b: beef_mod.Beef, e: beef_mod.Entry) ?u32 {
    if (e.bump) |i| return b.bumps[i].block_height;
    for (b.bumps) |p| if (beef_mod.bumpHas(p, e.txid) and pathFlags(p, e.txid)) return p.block_height;
    return null;
}

/// Whether the BUMP flags this txid as a transaction (not just a sibling hash).
fn pathFlags(p: bsvz.spv.MerklePath, txid: [32]u8) bool {
    for (p.path[0]) |leaf| if (leaf.hash) |h| if (std.mem.eql(u8, &h.bytes, &txid)) return leaf.txid orelse false;
    return false;
}
