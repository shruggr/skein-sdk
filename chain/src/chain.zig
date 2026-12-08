//! The networks (bitcoin-sv v1.2.3 src/chainparams.cpp): each one's genesis header (the chain's
//! anchor: block 0 is a fact like every header, written from this constant when a chain starts), its
//! header rule (the pow limit, which bounds every header's target, CheckProofOfWork; the height the
//! DAA is enforced from, daa.zig) and the heights its script rules activate at (bsvz
//! `ActivationHeights`: the per-input flag word spv.zig verifies with).
//!
//! The DAA is enforced on mainnet only (the owner: "for mainnet"). Testnet's 20-minute rule (pow.cpp
//! GetNextCashWorkRequired) makes a minimum-difficulty header valid whenever its own time is 20
//! minutes past its parent's, and header times are not checked, so enforcing would not stop an easy
//! header on our tip. Regtest does not retarget (fPowNoRetargeting). Below `daa_from` a header is taken
//! only in a branch heavier than ours from the fork: the rule of the earlier eras (the 2016-block
//! retarget, the EDA) is not built (plan-chain-headers.md B1).
const std = @import("std");
const bsvz = @import("bsvz");
const hdr = @import("header.zig");

pub const Error = error{ BadTarget, BadPow, InvalidHeader };

pub const ActivationHeights = bsvz.script.context.ActivationHeights;

/// A network's header rule: its pow limit, and the first height the DAA alone judges (0: not
/// enforced).
pub const Rule = struct { pow_limit: u256, daa_from: u32 };

/// The networks, by their genesis headers.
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

    /// The network whose genesis header hashes to `hash`, or null: none of the three.
    pub fn ofGenesis(hash: [32]u8) ?Network {
        for ([_]Network{ .main, .@"test", .regtest }) |n| {
            const g = n.genesis();
            if (std.mem.eql(u8, &hdr.hash(&g), &hash)) return n;
        }
        return null;
    }

    /// The header rule: pow limits chainparams.cpp:1047-1048 (main), 1343-1344 (test), 1471-1472
    /// (regtest); mainnet's daaHeight 504031 (:1068): the DAA alone from the next height.
    pub fn rule(n: Network) Rule {
        return switch (n) {
            .main => .{ .pow_limit = limit("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), .daa_from = 504_032 },
            .@"test" => .{ .pow_limit = limit("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), .daa_from = 0 },
            .regtest => .{ .pow_limit = limit("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), .daa_from = 0 },
        };
    }

    /// The script rules' activation heights (bsvz, as go-sdk's scriptflag): regtest has every rule
    /// from the first block (the zero heights, as go-sdk's spv.WithActivationHeights with the zero value).
    pub fn heights(n: Network) ActivationHeights {
        return switch (n) {
            .main => ActivationHeights.mainnet,
            .@"test" => ActivationHeights.testnet,
            .regtest => std.mem.zeroes(ActivationHeights),
        };
    }

    /// A header on its own: a usable target within the network's pow limit, and proof of work.
    pub fn checkHeader(n: Network, raw: *const [hdr.size]u8) Error!void {
        return checkHeaderWith(n.rule().pow_limit, raw);
    }
};

fn limit(comptime hex: []const u8) u256 {
    return std.fmt.parseInt(u256, hex, 16) catch unreachable;
}

/// A header on its own against a pow limit: its target usable and at most the limit, its hash at
/// most the target.
pub fn checkHeaderWith(pow_limit: u256, raw: *const [hdr.size]u8) Error!void {
    const h = hdr.Header.parse(raw) catch return error.InvalidHeader;
    const t = hdr.target(h.bits) orelse return error.BadTarget;
    if (t > pow_limit) return error.BadTarget;
    if (hdr.hashValue(hdr.hash(raw)) > t) return error.BadPow;
}
