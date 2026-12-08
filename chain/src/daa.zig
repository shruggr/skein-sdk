//! The difficulty rule of the current era (plan-chain-headers.md stage B): bitcoin-sv v1.2.3 src/pow.cpp
//! GetNextCashWorkRequired, GetSuitableBlock and ComputeTarget, in u256 (moved from the Go host's
//! pow.go, which had it from Teranode v0.16.1 Difficulty.go): the span is the signed difference of the
//! two suitable blocks' times, clamped to [72, 288] spacings; the suitable block is the middle of three
//! by time (a sorting network that swaps only on a strict >, so equal times keep their order); the
//! target is capped at the pow limit; `compact` is GetCompact. Testnet's 20-minute rule is not here: no
//! network enforced here has it (chain.zig).
const std = @import("std");
const hdr = @import("header.zig");
const chain = @import("chain.zig");

/// The target spacing (seconds) and the window of 144 blocks between the two suitable blocks.
pub const spacing = 600;
pub const window = 144;

/// The target the work done between the two suitable blocks asks for (ComputeTarget): the work
/// projected to one spacing over the clamped span, turned back into a target, at most the pow limit.
pub fn cashTarget(work: u256, first_time: u32, last_time: u32, pow_limit: u256) u256 {
    var duration: i64 = @as(i64, last_time) - @as(i64, first_time);
    if (duration > 288 * spacing) duration = 288 * spacing else if (duration < 72 * spacing) duration = 72 * spacing;
    const pw = work * spacing / @as(u256, @intCast(duration));
    // (2^256 - pw) / pw, without 257 bits: floor(2^256 / pw) - 1 = ~(pw - 1) / pw.
    const t = ~(pw - 1) / pw;
    return @min(t, pow_limit);
}

/// A target in compact form (GetCompact): the exponent its byte length, a 23-bit mantissa (shifted
/// down a byte when its top bit would read as the sign).
pub fn compact(n: u256) u32 {
    if (n == 0) return 0;
    var exponent: u32 = @intCast((256 - @clz(n) + 7) / 8);
    var mantissa: u32 = if (exponent <= 3)
        @as(u32, @intCast(n)) << @intCast(8 * (3 - exponent))
    else
        @intCast(n >> @intCast(8 * (exponent - 3)));
    if (mantissa & 0x00800000 != 0) {
        mantissa >>= 8;
        exponent += 1;
    }
    return exponent << 24 | mantissa;
}

/// The times and bits of consecutive heights from `lo`, and the work up to each (`cum[i]`: the work
/// of heights lo .. lo+i-1).
pub const Window = struct {
    lo: u32,
    times: std.ArrayList(u32) = .empty,
    bits: std.ArrayList(u32) = .empty,
    cum: std.ArrayList(u256) = .empty,
    a: std.mem.Allocator,

    pub fn init(a: std.mem.Allocator, lo: u32) !Window {
        var w = Window{ .lo = lo, .a = a };
        try w.cum.append(a, 0);
        return w;
    }

    /// The next height's time and bits.
    pub fn add(w: *Window, time: u32, bits: u32) !void {
        try w.times.append(w.a, time);
        try w.bits.append(w.a, bits);
        try w.cum.append(w.a, w.cum.items[w.cum.items.len - 1] + hdr.work(hdr.target(bits) orelse 0));
    }

    /// Of the heights at indexes i-2, i-1, i, the middle by time (GetSuitableBlock).
    pub fn suitable(w: *const Window, i: usize) usize {
        const t = w.times.items;
        var b = [3]usize{ i - 2, i - 1, i };
        if (t[b[0]] > t[b[2]]) std.mem.swap(usize, &b[0], &b[2]);
        if (t[b[0]] > t[b[1]]) std.mem.swap(usize, &b[0], &b[1]);
        if (t[b[1]] > t[b[2]]) std.mem.swap(usize, &b[1], &b[2]);
        return b[1];
    }

    /// The bits the DAA asks of the header at height `h`, whose 147 parents h-147 .. h-1 the window
    /// holds (GetNextCashWorkRequired).
    pub fn required(w: *const Window, h: u32, pow_limit: u256) u32 {
        const prev: usize = h - w.lo - 1;
        const last = w.suitable(prev);
        const first = w.suitable(prev - window);
        const work = w.cum.items[last + 1] - w.cum.items[first + 1];
        return compact(cashTarget(work, w.times.items[first], w.times.items[last], pow_limit));
    }
};

/// A header's time and bits.
pub const At = struct { time: u32, bits: u32 };

/// The headers below a run: our best chain's, from memory.
pub const Below = struct {
    ptr: *anyopaque,
    atFn: *const fn (ptr: *anyopaque, height: u32) anyerror!?At,
};

/// A run's header as the rule reads it.
pub const RunHeader = struct { time: u32, bits: u32 };

/// The first header of a run (taken at height `start` on) that does not carry the bits the DAA asks of
/// it, judged on its own ancestry: the run below it, then our best chain below `start` (`below`); null
/// when every one does. Only heights from the rule's `daa_from` are judged.
pub fn checkTargets(a: std.mem.Allocator, r: chain.Rule, below: Below, start: u32, run: []const RunHeader) !?struct { index: usize, want: u32 } {
    if (run.len == 0) return null;
    const end = start + @as(u32, @intCast(run.len)) - 1;
    if (r.daa_from == 0 or end < r.daa_from) return null;
    const first = @max(start, r.daa_from);
    var w = try Window.init(a, first - window - 3);
    var h = w.lo;
    while (h < start) : (h += 1) {
        const e = (try below.atFn(below.ptr, h)) orelse return error.NoAncestry;
        try w.add(e.time, e.bits);
    }
    for (run, 0..) |x, j| {
        const height = start + @as(u32, @intCast(j));
        if (height >= first) {
            const want = w.required(height, r.pow_limit);
            if (x.bits != want) return .{ .index = j, .want = want };
        }
        try w.add(x.time, x.bits);
    }
    return null;
}

// ---------------------------------------------------------------- tests (moved from gohost/chain/difficulty_test.go)

const Fixture = struct { file: []const u8, lo: u32, first: []const u8, last: []const u8, judgments: usize };

const fixtures = [_]Fixture{
    .{ .file = "mainnet_503885_506101.bin", .lo = 503885, .first = "000000000000000004384022a14090241319ed8999767e1371c339a4149becda", .last = "000000000000000000cc59cbfe019a503dc05a785f41bd9adacb052896465fa4", .judgments = 2070 },
    .{ .file = "mainnet_950477_952644.bin", .lo = 950477, .first = "00000000000000000c615d8b67933db849a417059b0728f3019d72d558e93ccb", .last = "00000000000000000e9fb6da708d2ca2fdcff035f3ae7f339c23fa49170c52c4", .judgments = 2021 },
};

const fixture_bytes = [_][]const u8{
    @embedFile("../testdata/mainnet_503885_506101.bin"),
    @embedFile("../testdata/mainnet_950477_952644.bin"),
};

/// The headers of a file of raw headers: each linked to the one before and meeting its own target
/// within the pow limit.
fn readHeaders(a: std.mem.Allocator, b: []const u8, pow_limit: u256) ![]const [hdr.size]u8 {
    try std.testing.expect(b.len % hdr.size == 0);
    const out = try a.alloc([hdr.size]u8, b.len / hdr.size);
    for (out, 0..) |*h, i| {
        h.* = b[i * hdr.size ..][0..hdr.size].*;
        try chain.checkHeaderWith(pow_limit, h);
        if (i > 0) try std.testing.expectEqualSlices(u8, &hdr.hash(&out[i - 1]), &(try hdr.Header.parse(h)).prev_hash);
    }
    return out;
}

/// Our best chain as a test holds it: headers at heights lo on (times and bits, alterable).
const Mem = struct {
    lo: u32,
    times: []u32,
    bits: []u32,

    fn of(a: std.mem.Allocator, lo: u32, hs: []const [hdr.size]u8) !Mem {
        const m = Mem{ .lo = lo, .times = try a.alloc(u32, hs.len), .bits = try a.alloc(u32, hs.len) };
        for (hs, 0..) |*h, i| {
            const p = try hdr.Header.parse(h);
            m.times[i] = p.time;
            m.bits[i] = p.bits;
        }
        return m;
    }
    fn at(ptr: *anyopaque, height: u32) anyerror!?At {
        const m: *Mem = @ptrCast(@alignCast(ptr));
        if (height < m.lo or height - m.lo >= m.times.len) return null;
        return .{ .time = m.times[height - m.lo], .bits = m.bits[height - m.lo] };
    }
    fn below(m: *Mem) Below {
        return .{ .ptr = m, .atFn = at };
    }
};

fn runOf(a: std.mem.Allocator, hs: []const [hdr.size]u8) ![]RunHeader {
    const out = try a.alloc(RunHeader, hs.len);
    for (hs, out) |*h, *o| {
        const p = try hdr.Header.parse(h);
        o.* = .{ .time = p.time, .bits = p.bits };
    }
    return out;
}

test "daa: the rule asks of every real mainnet header in the fixtures (the first 2,070 judgments from 504,032, and 2,021 recent ones) exactly the bits it carries; the same through checkTargets" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = chain.Network.main.rule();
    for (fixtures, fixture_bytes) |f, bytes| {
        const hs = try readHeaders(a, bytes, r.pow_limit);
        try std.testing.expectEqualStrings(f.first, &hdr.toHex(hdr.hash(&hs[0])));
        try std.testing.expectEqualStrings(f.last, &hdr.toHex(hdr.hash(&hs[hs.len - 1])));
        var w = try Window.init(a, f.lo);
        var n: usize = 0;
        for (hs, 0..) |*h, i| {
            const p = try hdr.Header.parse(h);
            const height = f.lo + @as(u32, @intCast(i));
            if (height >= r.daa_from and i >= window + 3) {
                try std.testing.expectEqual(p.bits, w.required(height, r.pow_limit));
                n += 1;
            }
            try w.add(p.time, p.bits);
        }
        try std.testing.expectEqual(f.judgments, n);
        // The same through the header check, the run judged from memory below it.
        const at = window + 3 + 10;
        var m = try Mem.of(a, f.lo, hs[0..at]);
        try std.testing.expect((try checkTargets(a, r, m.below(), f.lo + at, try runOf(a, hs[at..]))) == null);
    }
}

test "daa: bitcoin-sv v1.2.3 pow_tests.cpp cash_difficulty_test — a chain at chosen intervals, the bits asked of the next block after each" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pow_limit = chain.Network.main.rule().pow_limit;
    const pow_limit_bits = compact(pow_limit);
    const initial_bits = compact(pow_limit >> 4);
    var w = try Window.init(a, 0);
    var time: u32 = 1269211443;
    try w.add(time, initial_bits); // genesis
    const T = struct {
        w: *Window,
        time: *u32,
        limit: u256,
        fn next(t: @This()) u32 {
            return t.w.required(t.w.lo + @as(u32, @intCast(t.w.times.items.len)), t.limit);
        }
        fn block(t: @This(), interval: i64, bits: u32) !void {
            t.time.* = @intCast(@as(i64, t.time.*) + interval);
            try t.w.add(t.time.*, bits);
        }
        fn step(t: @This(), bits: *u32, n: usize, interval: i64, harder: bool, shift: u8) !void {
            for (0..n) |_| {
                try t.block(interval, bits.*);
                const next_bits = t.next();
                const cur = hdr.target(bits.*).?;
                const nxt = hdr.target(next_bits).?;
                var diff: u256 = undefined;
                if (harder) {
                    try std.testing.expect(nxt < cur);
                    diff = cur - nxt;
                } else {
                    try std.testing.expect(nxt > cur and nxt <= t.limit);
                    diff = nxt - cur;
                }
                try std.testing.expect(diff < cur >> shift);
                bits.* = next_bits;
            }
        }
    };
    const t = T{ .w = &w, .time = &time, .limit = pow_limit };
    for (1..2050) |_| try t.block(600, initial_bits);
    var bits = t.next();
    const want = bits;
    for (0..10) |_| {
        try t.block(600, bits);
        try std.testing.expectEqual(want, t.next()); // a block every 10 minutes
    }
    try t.block(6000, bits);
    try std.testing.expectEqual(want, t.next()); // a block far in the future
    try t.block(2 * 600 - 6000, bits); // a negative interval: the signed span
    try std.testing.expectEqual(want, t.next()); // then a block at the expected time
    for (0..20) |_| {
        try t.block(600, bits);
        try std.testing.expectEqual(want, t.next()); // unaffected by the bogus timestamp
    }
    try t.block(550, bits);
    try std.testing.expectEqual(want, t.next()); // the first faster block has no impact
    try t.step(&bits, 10, 550, true, 10);
    try std.testing.expectEqual(@as(u32, 0x1c0fe7b1), bits);
    try t.step(&bits, 20, 10, true, 4);
    try std.testing.expectEqual(@as(u32, 0x1c0db19f), bits);
    try t.block(6000, bits);
    bits = t.next();
    try std.testing.expectEqual(@as(u32, 0x1c0d9222), bits);
    try t.step(&bits, 93, 6000, false, 3);
    try std.testing.expectEqual(@as(u32, 0x1c2f13b9), bits);
    try t.block(6000, bits);
    bits = t.next();
    try std.testing.expectEqual(@as(u32, 0x1c2ee9bf), bits);
    try t.step(&bits, 192, 6000, false, 3);
    try std.testing.expectEqual(@as(u32, 0x1d00ffff), bits);
    for (0..5) |_| {
        try t.block(6000, bits);
        bits = t.next();
        try std.testing.expectEqual(pow_limit_bits, bits); // never below the pow limit
    }
}

test "daa: the arithmetic — compact round trips, the span's clamps both ways, a negative span, the median of three keeping equal times in order, the cap at the pow limit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_]u32{ 0x1d00ffff, 0x1c0fe7b1, 0x18034ac2, 0x207fffff, 0x03123456, 0x01120000, 0x02008000 }) |c| {
        try std.testing.expectEqual(c, compact(hdr.target(c).?));
    }
    const pow_limit = chain.Network.main.rule().pow_limit;
    const work = hdr.work(hdr.target(0x1c0fe7b1).?) * window;
    const at = struct {
        fn f(wk: u256, span: i64, l: u256) u256 {
            return cashTarget(wk, 1_000_000_000, @intCast(1_000_000_000 + span), l);
        }
    }.f;
    try std.testing.expectEqual(at(work, 72 * spacing, pow_limit), at(work, 72 * spacing - 1, pow_limit));
    // A negative span: pow.cpp's signed difference (a u32 difference would wrap to the easiest clamp).
    try std.testing.expectEqual(at(work, 72 * spacing, pow_limit), cashTarget(work, 1_000_005_000, 1_000_000_000, pow_limit));
    try std.testing.expectEqual(at(work, 288 * spacing, pow_limit), at(work, 288 * spacing + 1, pow_limit));
    try std.testing.expect(at(work, 72 * spacing, pow_limit) < at(work, 144 * spacing, pow_limit));
    try std.testing.expect(at(work, 144 * spacing, pow_limit) < at(work, 288 * spacing, pow_limit));
    const easy = hdr.work(hdr.target(0x1d00ffff).?) * window; // at the limit, slower than 10 minutes
    try std.testing.expectEqual(pow_limit, cashTarget(easy, 0, 288 * spacing, pow_limit));
    var w = try Window.init(a, 0);
    for ([_]u32{ 100, 50, 100 }) |tm| try w.add(tm, 0x1d00ffff);
    try std.testing.expectEqual(@as(usize, 0), w.suitable(2)); // median of (100, 50, 100): equal times in position order
    w = try Window.init(a, 0);
    for ([_]u32{ 300, 100, 200 }) |tm| try w.add(tm, 0x1d00ffff);
    try std.testing.expectEqual(@as(usize, 2), w.suitable(2));
}

test "daa: every header's target is bounded by its network's pow limit — one above it refused even when its hash meets it" {
    const main = chain.Network.main.rule().pow_limit;
    const reg = chain.Network.regtest.rule().pow_limit;
    try std.testing.expect(hdr.target(0x1d010000).? > main);
    try std.testing.expect(hdr.target(0x1d00ffff).? <= main);
    try std.testing.expect(hdr.target(0x2100ffff).? > reg);
    try std.testing.expect(hdr.target(0x207fffff).? <= reg);
    // A header whose bits are above regtest's limit, its hash meeting them: BadTarget.
    var h = hdr.Header{ .version = 1, .prev_hash = .{0} ** 32, .merkle_root = .{0} ** 32, .time = 0, .bits = 0x2100ffff, .nonce = 0 };
    while (hdr.hashValue(hdr.hash(&h.serialize())) > hdr.target(h.bits).?) h.nonce += 1;
    try std.testing.expectError(error.BadTarget, chain.Network.regtest.checkHeader(&h.serialize()));
}

test "daa: an easy header on mainnet's real tip is refused, asking the bits the real one carries; a real branch is judged on its own ancestry, not on ours above the fork" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = chain.Network.main.rule();
    const f = fixtures[1];
    const hs = try readHeaders(a, fixture_bytes[1], r.pow_limit);
    var m = try Mem.of(a, f.lo, hs[0 .. hs.len - 1]);
    const real = (try runOf(a, hs[hs.len - 1 ..]))[0];
    const got = (try checkTargets(a, r, m.below(), f.lo + @as(u32, @intCast(hs.len - 1)), &.{.{ .time = real.time, .bits = 0x1d00ffff }})).?;
    try std.testing.expectEqual(@as(usize, 0), got.index);
    try std.testing.expectEqual(real.bits, got.want);

    // Real mainnet headers as a branch over a chain of ours whose headers above the fork differ.
    const fork = window + 3 + 100;
    var ours = try Mem.of(a, f.lo, hs);
    for (fork..hs.len) |i| {
        ours.times[i] += 7200;
        ours.bits[i] = 0x1c00ffff;
    }
    try std.testing.expect((try checkTargets(a, r, ours.below(), f.lo + fork, try runOf(a, hs[fork..]))) == null);
    const at = fork + window + 10; // the same real header judged on ours above the fork instead
    try std.testing.expect((try checkTargets(a, r, ours.below(), f.lo + at, try runOf(a, hs[at .. at + 1]))) != null);
}

test "daa: the whole mainnet chain from a file of raw headers from block 0 (CHAIN_HEADERS_MAINNET; testdata/README.md)" {
    const path = std.testing.environ.getPosix("CHAIN_HEADERS_MAINNET") orelse return error.SkipZigTest;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = chain.Network.main.rule();
    const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, a, .limited(1 << 30));
    const hs = try readHeaders(a, bytes, r.pow_limit);
    const g = chain.Network.main.genesis();
    try std.testing.expectEqualSlices(u8, &g, &hs[0]);
    try std.testing.expect(hs.len > r.daa_from);
    var m = try Mem.of(a, 0, hs[0..r.daa_from]);
    try std.testing.expect((try checkTargets(a, r, m.below(), r.daa_from, try runOf(a, hs[r.daa_from..]))) == null);
}
