//! BRC-100 wire frames for the ProtoWallet's key operations (8 getPublicKey, 11 encrypt, 12
//! decrypt, 13 createHmac, 14 verifyHmac, 15 createSignature, 16 verifySignature), decoded and
//! encoded exactly as ts-sdk's WalletWireProcessor / WalletWireTransceiver and go-sdk's
//! serializer lay them out, and their result frames; and the frame of each key operation bsvz's
//! ProtoWallet asks of its key operations (`identity_key`, `derivePublicKey`, `signDigest`,
//! `withData`), their answers read into bsvz's types. The kernel (its signing check and its own
//! asks), the SDK's signer client and the signer app build and read the same frames with this one
//! module.
//!
//! A frame: [call][originator length u8][originator] then, for every call but
//! an identity-key getPublicKey, the key parameters
//!   level u8, varint ‖ protocol, varint ‖ key ID,
//!   counterparty (0 absent | 11 self | 12 anyone | the 33-byte key),
//!   privileged int8 (-1 none, 0, 1), privileged reason int8 length (-1 none) ‖ bytes
//! and per call: 8 identityKey u8, then (identity) the privileged pair or
//! (else) the key parameters and forSelf int8; 11/12/13 varint ‖ bytes; 14 the
//! 32-byte HMAC, varint ‖ data; 15 1 ‖ varint ‖ data or 2 ‖ 32-byte hash; 16
//! forSelf, varint ‖ signature, then 1 ‖ data or 2 ‖ hash; every call ends
//! with seekPermission int8. Decoding is strict: every byte read, minimal
//! varints, nothing after.
//!
//! A result frame (go-sdk serializer.WriteResultFrame): 0 ‖ the result (getPublicKey the 33-byte
//! key, createSignature the DER signature, encrypt/decrypt the bytes, createHmac the 32-byte HMAC,
//! verifyHmac/verifySignature nothing: a valid one is the 0 alone, an invalid one an error frame, as
//! go-sdk's SerializeVerifyHMACResult / SerializeVerifySignatureResult and ts-sdk's
//! WalletWireProcessor answer), or an error code ≠ 0 ‖ varint ‖ message ‖ varint ‖ stack.
const std = @import("std");
const bsvz = @import("bsvz");
const ec = bsvz.primitives.ec;
const kd = bsvz.primitives.key_deriver;
const brc43 = bsvz.primitives.brc43;
pub const DerSignature = bsvz.crypto.DerSignature;
pub const ProtoWalletWith = bsvz.wallet.proto_wallet.ProtoWalletWith;
pub const ProtoWallet = bsvz.wallet.proto_wallet.ProtoWallet;

const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const Op = enum(u8) {
    get_public_key = 8,
    encrypt = 11,
    decrypt = 12,
    create_hmac = 13,
    verify_hmac = 14,
    create_signature = 15,
    verify_signature = 16,
};

/// A counterparty as the frame carries it.
pub const Counterparty = union(enum) { none, self, anyone, key: [33]u8 };

/// A counterparty normalized (see `party`).
pub const Party = union(enum) { self, anyone, key: [33]u8 };

/// 1·G compressed: BRC-42's `anyone`.
pub const ANYONE: [33]u8 = .{ 0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98 };

pub const Request = struct {
    op: Op,
    originator: []const u8 = "",
    /// getPublicKey for the identity key itself (no key parameters).
    identity: bool = false,
    level: u8 = 0,
    protocol: []const u8 = "",
    key_id: []const u8 = "",
    counterparty: Counterparty = .none,
    privileged: ?bool = null,
    privileged_reason: ?[]const u8 = null,
    /// getPublicKey and verifySignature.
    for_self: ?bool = null,
    /// encrypt's plaintext, decrypt's ciphertext, the HMAC calls' data, the signature calls' data.
    data: ?[]const u8 = null,
    /// The signature calls' 32-byte hash (signed or verified as is).
    hash: ?[32]u8 = null,
    /// verifyHmac's HMAC.
    hmac: ?[32]u8 = null,
    /// verifySignature's DER signature.
    signature: ?[]const u8 = null,
    seek_permission: ?bool = null,
};

pub const FrameError = error{ BadFrame, UnknownCall };

// ---------------------------------------------------------------- decoding

const Reader = struct {
    b: []const u8,
    i: usize = 0,

    fn u8_(r: *Reader) FrameError!u8 {
        if (r.i >= r.b.len) return error.BadFrame;
        r.i += 1;
        return r.b[r.i - 1];
    }
    fn take(r: *Reader, n: usize) FrameError![]const u8 {
        if (n > r.b.len - r.i) return error.BadFrame;
        r.i += n;
        return r.b[r.i - n .. r.i];
    }
    fn fixed(r: *Reader, comptime n: usize) FrameError![n]u8 {
        return (try r.take(n))[0..n].*;
    }
    /// A Bitcoin varint, minimally encoded.
    fn varint(r: *Reader) FrameError!usize {
        const f = try r.u8_();
        const v: u64 = switch (f) {
            0xfd => std.mem.readInt(u16, &(try r.fixed(2)), .little),
            0xfe => std.mem.readInt(u32, &(try r.fixed(4)), .little),
            0xff => std.mem.readInt(u64, &(try r.fixed(8)), .little),
            else => return f,
        };
        const min: u64 = switch (f) {
            0xfd => 0xfd,
            0xfe => 0x1_0000,
            else => 0x1_0000_0000,
        };
        if (v < min) return error.BadFrame;
        if (v > r.b.len) return error.BadFrame;
        return @intCast(v);
    }
    fn bytes(r: *Reader) FrameError![]const u8 {
        return r.take(try r.varint());
    }
    /// int8 -1 / 0 / 1.
    fn optBool(r: *Reader) FrameError!?bool {
        return switch (try r.u8_()) {
            0xff => null,
            0 => false,
            1 => true,
            else => error.BadFrame,
        };
    }
};

fn keyParams(r: *Reader, q: *Request) FrameError!void {
    q.level = try r.u8_();
    if (q.level > 2) return error.BadFrame;
    q.protocol = try r.bytes();
    q.key_id = try r.bytes();
    const c = try r.u8_();
    q.counterparty = switch (c) {
        0 => .none,
        11 => .self,
        12 => .anyone,
        2, 3 => blk: {
            var k: [33]u8 = undefined;
            k[0] = c;
            @memcpy(k[1..], try r.take(32));
            break :blk .{ .key = k };
        },
        else => return error.BadFrame,
    };
    try privilegedParams(r, q);
}

fn privilegedParams(r: *Reader, q: *Request) FrameError!void {
    q.privileged = try r.optBool();
    const n = try r.u8_();
    if (n == 0xff) {
        q.privileged_reason = null;
    } else if (n > 127) {
        return error.BadFrame;
    } else {
        q.privileged_reason = try r.take(n);
    }
}

fn dataOrHash(r: *Reader, q: *Request) FrameError!void {
    switch (try r.u8_()) {
        1 => q.data = try r.bytes(),
        2 => q.hash = try r.fixed(32),
        else => return error.BadFrame,
    }
}

/// A request frame. Slices point into `frame`.
pub fn decode(frame: []const u8) FrameError!Request {
    var r: Reader = .{ .b = frame };
    const code = try r.u8_();
    const op = std.enums.fromInt(Op, code) orelse return error.UnknownCall;
    var q: Request = .{ .op = op };
    q.originator = try r.take(try r.u8_());
    switch (op) {
        .get_public_key => {
            q.identity = switch (try r.u8_()) {
                0 => false,
                1 => true,
                else => return error.BadFrame,
            };
            if (q.identity) {
                try privilegedParams(&r, &q);
            } else {
                try keyParams(&r, &q);
                q.for_self = try r.optBool();
            }
        },
        .encrypt, .decrypt, .create_hmac => {
            try keyParams(&r, &q);
            q.data = try r.bytes();
        },
        .verify_hmac => {
            try keyParams(&r, &q);
            q.hmac = try r.fixed(32);
            q.data = try r.bytes();
        },
        .create_signature => {
            try keyParams(&r, &q);
            try dataOrHash(&r, &q);
        },
        .verify_signature => {
            try keyParams(&r, &q);
            q.for_self = try r.optBool();
            q.signature = try r.bytes();
            try dataOrHash(&r, &q);
        },
    }
    q.seek_permission = try r.optBool();
    if (r.i != frame.len) return error.BadFrame;
    return q;
}

// ---------------------------------------------------------------- encoding

const Writer = struct {
    a: Allocator,
    out: std.ArrayList(u8) = .empty,

    fn byte(w: *Writer, b: u8) !void {
        try w.out.append(w.a, b);
    }
    fn raw(w: *Writer, b: []const u8) !void {
        try w.out.appendSlice(w.a, b);
    }
    fn varint(w: *Writer, v: usize) !void {
        var b: [9]u8 = undefined;
        const n = bsvz.primitives.varint.VarInt.encodeInto(&b, v) catch unreachable;
        return w.raw(b[0..n]);
    }
    fn bytes(w: *Writer, b: []const u8) !void {
        try w.varint(b.len);
        try w.raw(b);
    }
    fn optBool(w: *Writer, v: ?bool) !void {
        try w.byte(if (v) |b| @intFromBool(b) else 0xff);
    }
};

fn writePrivileged(w: *Writer, q: Request) !void {
    try w.optBool(q.privileged);
    if (q.privileged_reason) |s| {
        if (s.len > 127) return error.BadFrame;
        try w.byte(@intCast(s.len));
        try w.raw(s);
    } else try w.byte(0xff);
}

fn writeKeyParams(w: *Writer, q: Request) !void {
    try w.byte(q.level);
    try w.bytes(q.protocol);
    try w.bytes(q.key_id);
    switch (q.counterparty) {
        .none => try w.byte(0),
        .self => try w.byte(11),
        .anyone => try w.byte(12),
        .key => |k| try w.raw(&k),
    }
    try writePrivileged(w, q);
}

fn writeDataOrHash(w: *Writer, q: Request) !void {
    if (q.hash) |h| {
        try w.byte(2);
        try w.raw(&h);
    } else {
        try w.byte(1);
        try w.bytes(q.data orelse "");
    }
}

/// The frame for a request, written as the decoder reads it.
pub fn encode(a: Allocator, q: Request) ![]u8 {
    var w: Writer = .{ .a = a };
    try w.byte(@intFromEnum(q.op));
    if (q.originator.len > 255) return error.BadFrame;
    try w.byte(@intCast(q.originator.len));
    try w.raw(q.originator);
    switch (q.op) {
        .get_public_key => {
            try w.byte(@intFromBool(q.identity));
            if (q.identity) {
                try writePrivileged(&w, q);
            } else {
                try writeKeyParams(&w, q);
                try w.optBool(q.for_self);
            }
        },
        .encrypt, .decrypt, .create_hmac => {
            try writeKeyParams(&w, q);
            try w.bytes(q.data orelse "");
        },
        .verify_hmac => {
            try writeKeyParams(&w, q);
            try w.raw(&(q.hmac orelse return error.BadFrame));
            try w.bytes(q.data orelse "");
        },
        .create_signature => {
            try writeKeyParams(&w, q);
            try writeDataOrHash(&w, q);
        },
        .verify_signature => {
            try writeKeyParams(&w, q);
            try w.optBool(q.for_self);
            try w.bytes(q.signature orelse "");
            try writeDataOrHash(&w, q);
        },
    }
    try w.optBool(q.seek_permission);
    return w.out.toOwnedSlice(a);
}

// ---------------------------------------------------------------- the key operations as frames

/// A protocol name as the derivation reads it (bsvz brc43: trimmed, lower case, and BRC-43's
/// rules), allocated; an error for a name BRC-43 refuses.
pub fn protocolName(a: Allocator, p: []const u8) ![]u8 {
    var buf: [brc43.protocol_name_max_linkage]u8 = undefined;
    const n = try brc43.normalizeProtocolId(p, &buf);
    return a.dupe(u8, buf[0..n]);
}

/// The counterparty as the frame carries it.
pub fn counterpartyOf(c: kd.Counterparty) Counterparty {
    return switch (c.type_) {
        .self => .self,
        .anyone => .anyone,
        .other => .{ .key = c.public_key.?.toCompressedSec1() },
    };
}

/// The request for each key operation bsvz's ProtoWalletWith asks of its KeyOps (BRC-100 calls 8,
/// 15, 11, 12, 13).
pub const identity_key: Request = .{ .op = .get_public_key, .identity = true, .privileged = false, .seek_permission = false };
pub fn derivePublicKey(protocol: kd.Protocol, key_id: []const u8, cp: kd.Counterparty, for_self: bool) Request {
    return .{ .op = .get_public_key, .level = protocol.security_level, .protocol = protocol.name, .key_id = key_id, .counterparty = counterpartyOf(cp), .privileged = false, .for_self = for_self, .seek_permission = false };
}
pub fn signDigest(protocol: kd.Protocol, key_id: []const u8, cp: kd.Counterparty, digest: [32]u8) Request {
    return .{ .op = .create_signature, .level = protocol.security_level, .protocol = protocol.name, .key_id = key_id, .counterparty = counterpartyOf(cp), .privileged = false, .hash = digest, .seek_permission = false };
}
pub fn withData(op: Op, protocol: kd.Protocol, key_id: []const u8, cp: kd.Counterparty, data: []const u8) Request {
    return .{ .op = op, .level = protocol.security_level, .protocol = protocol.name, .key_id = key_id, .counterparty = counterpartyOf(cp), .privileged = false, .data = data, .seek_permission = false };
}

/// The answers, read into bsvz's types.
pub fn publicKeyOf(body: []const u8) !ec.PublicKey {
    if (!resultShape(.get_public_key, body)) return error.BadAnswer;
    return ec.PublicKey.fromSec1(body);
}
pub fn signatureOf(body: []const u8) !DerSignature {
    if (!resultShape(.create_signature, body)) return error.BadAnswer;
    return DerSignature.fromDer(body);
}
pub fn hmacOf(body: []const u8) ![32]u8 {
    if (!resultShape(.create_hmac, body)) return error.BadAnswer;
    return body[0..32].*;
}

/// The counterparty normalized: the call's default when absent
/// (createSignature: anyone; every other call: self), 1·G = anyone, the
/// instance's identity key = self (when it is given).
pub fn party(op: Op, c: Counterparty, identity: ?[33]u8) Party {
    return switch (c) {
        .none => if (op == .create_signature) .anyone else .self,
        .self => .self,
        .anyone => .anyone,
        .key => |k| if (eql(u8, &k, &ANYONE))
            .anyone
        else if (identity != null and eql(u8, &k, &identity.?))
            .self
        else
            .{ .key = k },
    };
}

// ---------------------------------------------------------------- result frames

/// A result frame read: the result's bytes (after the 0), or the wallet's error message.
pub const Result = union(enum) { ok: []const u8, failed: []const u8 };

/// A result frame (go-sdk serializer.WriteResultFrame); an empty frame or an error frame with no
/// readable message is `failed` with what can be said.
pub fn result(frame: []const u8) Result {
    if (frame.len == 0) return .{ .failed = "an empty answer" };
    if (frame[0] == 0) return .{ .ok = frame[1..] };
    var r: Reader = .{ .b = frame, .i = 1 };
    const msg = r.bytes() catch return .{ .failed = "a wallet error with no message" };
    return .{ .failed = msg };
}

/// Whether `body` (a result frame's bytes after the 0) is the shape `op` answers with:
/// getPublicKey a compressed key, createSignature a DER sequence, createHmac 32 bytes,
/// verifyHmac/verifySignature nothing (valid; an invalid one is an error frame — go-sdk and ts-sdk
/// both), encrypt/decrypt any bytes.
pub fn resultShape(op: Op, body: []const u8) bool {
    return switch (op) {
        .get_public_key => body.len == 33 and (body[0] == 2 or body[0] == 3),
        .create_signature => body.len >= 8 and body[0] == 0x30,
        .create_hmac => body.len == 32,
        .verify_hmac, .verify_signature => body.len == 0,
        .encrypt, .decrypt => true,
    };
}

/// A result frame for `body` (0 ‖ body).
pub fn okFrame(a: Allocator, body: []const u8) ![]u8 {
    const out = try a.alloc(u8, body.len + 1);
    out[0] = 0;
    @memcpy(out[1..], body);
    return out;
}

/// An error result frame: code ‖ varint ‖ message ‖ varint 0 (no stack).
pub fn errorFrame(a: Allocator, code: u8, message: []const u8) ![]u8 {
    var w: Writer = .{ .a = a };
    try w.byte(if (code == 0) 1 else code);
    try w.bytes(message);
    try w.byte(0);
    return w.out.toOwnedSlice(a);
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

fn unhexT(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "decode: go-sdk getPublicKey vectors (skein-sdk wallet/vectors/wire.json) and back" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = unhexT("080000020c3332343136343531363164381163484a6c5a6d6c34206333566d5a6d6c34025e941cf6293fc6ef61a841166a3dc3f402e4728cf7e9aace1a530a954dbdce9e00ff0100");
    const q = try decode(&f);
    try testing.expectEqual(Op.get_public_key, q.op);
    try testing.expect(!q.identity);
    try testing.expectEqual(@as(u8, 2), q.level);
    try testing.expectEqualStrings("3241645161d8", q.protocol);
    try testing.expectEqualStrings("cHJlZml4 c3VmZml4", q.key_id);
    try testing.expectEqual(@as(?bool, false), q.privileged);
    try testing.expectEqual(@as(?bool, true), q.for_self);
    try testing.expectEqual(@as(?bool, false), q.seek_permission);
    try testing.expectEqualSlices(u8, &f, try encode(a, q));
    const g = unhexT("080000020c333234313634353136316438016b03efe24af16da45a3e3ce3503b7b7172d64b16b28922011f8df970dd5bf6cc6be700ffff00");
    const r = try decode(&g);
    try testing.expectEqual(@as(?bool, null), r.for_self);
    try testing.expectEqualSlices(u8, &g, try encode(a, r));
}

test "decode: the identity key frame" {
    const q = try decode(&.{ 8, 0, 1, 0, 0xff, 0 });
    try testing.expect(q.identity);
}

test "decode/encode: every call round-trips" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const key = unhexT("025e941cf6293fc6ef61a841166a3dc3f402e4728cf7e9aace1a530a954dbdce9e");
    const reqs = [_]Request{
        .{ .op = .encrypt, .level = 1, .protocol = "amm pool", .key_id = "k", .counterparty = .self, .privileged = false, .data = "hi", .seek_permission = false },
        .{ .op = .decrypt, .level = 2, .protocol = "x proto", .key_id = "k", .counterparty = .{ .key = key }, .data = "ct", .privileged_reason = "why" },
        .{ .op = .create_hmac, .level = 2, .protocol = "server hmac", .key_id = "n", .counterparty = .self, .data = "d" },
        .{ .op = .verify_hmac, .level = 2, .protocol = "server hmac", .key_id = "n", .counterparty = .none, .hmac = [_]u8{7} ** 32, .data = "d" },
        .{ .op = .create_signature, .level = 1, .protocol = "amm pool", .key_id = "a_0", .counterparty = .anyone, .hash = [_]u8{9} ** 32 },
        .{ .op = .create_signature, .level = 2, .protocol = "auth message signature", .key_id = "a b", .counterparty = .{ .key = key }, .data = "body" },
        .{ .op = .verify_signature, .level = 2, .protocol = "auth message signature", .key_id = "a b", .counterparty = .{ .key = key }, .for_self = true, .signature = "\x30\x06abcd", .data = "body" },
        .{ .op = .get_public_key, .level = 0, .protocol = "open things", .key_id = "1", .counterparty = .anyone, .for_self = false },
    };
    for (reqs) |q| {
        const f = try encode(a, q);
        const d = try decode(f);
        try testing.expectEqualSlices(u8, f, try encode(a, d));
        try testing.expectEqual(q.op, d.op);
        try testing.expectEqualStrings(q.protocol, d.protocol);
    }
}

test "the key operations' frames: one builder; go-sdk's bytes; privileged and seekPermission false" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // derivePublicKey is go-sdk's getPublicKey frame (the vector above).
    const other = try ec.PublicKey.fromSec1(&unhexT("025e941cf6293fc6ef61a841166a3dc3f402e4728cf7e9aace1a530a954dbdce9e"));
    const f = unhexT("080000020c3332343136343531363164381163484a6c5a6d6c34206333566d5a6d6c34025e941cf6293fc6ef61a841166a3dc3f402e4728cf7e9aace1a530a954dbdce9e00ff0100");
    try testing.expectEqualSlices(u8, &f, try encode(a, derivePublicKey(.{ .security_level = 2, .name = "3241645161d8" }, "cHJlZml4 c3VmZml4", .{ .type_ = .other, .public_key = other }, true)));
    try testing.expectEqualSlices(u8, &.{ 8, 0, 1, 0, 0xff, 0 }, try encode(a, identity_key));
    // 15, empty originator, level 2, "abcde", "k", self, privileged false, no reason, hash, seekPermission false.
    const d = [_]u8{9} ** 32;
    try testing.expectEqualSlices(u8, &[_]u8{ 15, 0, 2, 5, 'a', 'b', 'c', 'd', 'e', 1, 'k', 11, 0, 0xff, 2 } ++ d ++ [_]u8{0}, try encode(a, signDigest(.{ .security_level = 2, .name = "abcde" }, "k", .{}, d)));
    // 11/12/13: anyone, data.
    for ([_]Op{ .encrypt, .decrypt, .create_hmac }) |op| {
        const e = try encode(a, withData(op, .{ .security_level = 1, .name = "swap order" }, "1", .{ .type_ = .anyone }, "xy"));
        const q = try decode(e);
        try testing.expectEqual(op, q.op);
        try testing.expectEqual(Counterparty.anyone, q.counterparty);
        try testing.expectEqualStrings("xy", q.data.?);
        try testing.expectEqual(@as(?bool, false), q.privileged);
        try testing.expectEqual(@as(?bool, false), q.seek_permission);
    }
    // The answers read into bsvz's types; a wrong shape refused.
    try testing.expectEqualSlices(u8, &other.toCompressedSec1(), &(try publicKeyOf(&other.toCompressedSec1())).toCompressedSec1());
    try testing.expectError(error.BadAnswer, publicKeyOf("short"));
    try testing.expectEqualSlices(u8, "\x30\x06abcdef", (try signatureOf("\x30\x06abcdef")).asSlice());
    try testing.expectEqual([_]u8{7} ** 32, try hmacOf(&([_]u8{7} ** 32)));
    try testing.expectError(error.BadAnswer, hmacOf("x"));
}

test "decode: refusals" {
    try testing.expectError(error.UnknownCall, decode(&.{ 9, 0 }));
    try testing.expectError(error.UnknownCall, decode(&.{ 1, 0 }));
    try testing.expectError(error.BadFrame, decode(&.{}));
    try testing.expectError(error.BadFrame, decode(&.{ 8, 0, 1, 0, 0xff, 0, 0 })); // a byte after
    try testing.expectError(error.BadFrame, decode(&.{ 8, 0, 1, 0, 0xff })); // short
    try testing.expectError(error.BadFrame, decode(&.{ 8, 0, 2 })); // identityKey 2
    try testing.expectError(error.BadFrame, decode(&.{ 15, 0, 3, 0, 0, 11, 0, 0xff, 2 })); // level 3
    try testing.expectError(error.BadFrame, decode(&.{ 15, 0, 1, 0xfd, 1, 0 })); // non-minimal varint
    try testing.expectError(error.BadFrame, decode(&.{ 15, 0, 1, 1, 'a', 0, 5, 0, 0xff, 1, 0, 0 })); // counterparty 5
    try testing.expectError(error.BadFrame, decode(&.{ 15, 0, 1, 1, 'a', 0, 11, 2, 0xff, 1, 0, 0 })); // privileged 2
    try testing.expectError(error.BadFrame, decode(&.{ 15, 0, 1, 1, 'a', 0, 11, 0, 0xff, 3, 0 })); // data flag 3
}

test "party and the protocol name: the derivation's reading (BRC-43)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const id = unhexT("03efe24af16da45a3e3ce3503b7b7172d64b16b28922011f8df970dd5bf6cc6be7");
    try testing.expectEqual(Party.anyone, party(.create_signature, .none, null));
    try testing.expectEqual(Party.self, party(.encrypt, .none, null));
    try testing.expectEqual(Party.anyone, party(.encrypt, .{ .key = ANYONE }, null));
    try testing.expectEqual(Party.self, party(.encrypt, .{ .key = id }, id));
    try testing.expectEqualStrings("certificate signature", try protocolName(a, " Certificate Signature "));
    try testing.expectError(error.ProtocolIdTooShort, protocolName(a, "abc"));
    try testing.expectError(error.InvalidProtocolCharacter, protocolName(a, "a/b/c d"));
}

test "result frames: ok, the wallet's error, the shapes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualSlices(u8, "abc", result(try okFrame(a, "abc")).ok);
    try testing.expectEqualStrings("no key", result(try errorFrame(a, 1, "no key")).failed);
    try testing.expectEqualStrings("an empty answer", result("").failed);
    try testing.expect(resultShape(.get_public_key, &unhexT("025e941cf6293fc6ef61a841166a3dc3f402e4728cf7e9aace1a530a954dbdce9e")));
    try testing.expect(!resultShape(.get_public_key, "short"));
    try testing.expect(resultShape(.create_hmac, &([_]u8{1} ** 32)));
    try testing.expect(!resultShape(.create_signature, "\x31\x06abcdef"));
    try testing.expect(resultShape(.encrypt, ""));
    // A valid verify is the 0 alone (go-sdk SerializeVerifyHMACResult / SerializeVerifySignatureResult
    // return nothing; ts-sdk's WalletWireProcessor writes only the 0); a byte after it is no answer.
    for ([_]Op{ .verify_hmac, .verify_signature }) |op| {
        try testing.expect(resultShape(op, result(&.{0}).ok));
        try testing.expect(!resultShape(op, &.{1}));
        try testing.expect(!resultShape(op, &.{0}));
    }
}
