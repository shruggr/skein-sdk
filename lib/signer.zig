//! Key work for a program (skein next, design sections 6 and 2f): each key operation is a LAUNCHED
//! signing thread. A step asks the signer app to launch it (`launch`: a BRC-100 request frame, the
//! frames `brc100`'s) and waits on the thread; the method the wait names gets the thread's outcome
//! in its continuation, read with `outcome`:
//!
//!   fn start(f: *F, arr: sk.Arrival, s: *sk.Step) !sk.Next {
//!       const t = try signer.launch(s.a, frame);
//!       return s.wait(&.{t}, "signed");
//!   }
//!   fn signed(f: *F, arr: sk.Arrival, s: *sk.Step) !sk.Next {
//!       switch (signer.outcome(arr.kind.continuation.outcomes[0])) {
//!           .ok => |x| … x.body (the DER signature, the key, …), x.check …,
//!           .failed => |m| … the wallet's message …,
//!       }
//!   }
//!
//! The key operations the host answers are BRC-100 8 getPublicKey, 11 encrypt, 12 decrypt,
//! 13 createHmac, 15 createSignature (over a digest); every verdict (verifySignature, verifyHmac) is
//! the program's own, with bsvz. What needs no private key needs no thread: the identity is the
//! step's `self.identity`.
//!
//! The one signer is the signer app (shruggr/skein-signer, the module the kernel runs, kept outside
//! genesis): it holds the kernel service `signer` (the `sign` import) and serves every other
//! program's NAMED in-VM call, the kernel checking the name against the names root approved for
//! the caller and handing the checked name to the signer app as `as`. A name is the PURPOSE:
//!   (no name)          level 0, and the identity key
//!   1/<protocol>       level 1
//!   2/<protocol>       level 2, with any other party (the other party is not part of a name)
//!   *                  any purpose (admin)
//! The protocol is written as the derivation reads it (BRC-43, bsvz `brc43`: lower case, trimmed);
//! a protocol BRC-43 refuses is no name.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
pub const wire = @import("brc100");

pub const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const Op = wire.Op;
pub const Counterparty = wire.Counterparty;
pub const Request = wire.Request;
pub const ANYONE = wire.ANYONE;
pub const decode = wire.decode;
pub const encode = wire.encode;
pub const protocolName = wire.protocolName;

// ---------------------------------------------------------------- names

/// Whether a request needs no name: the identity key, and level 0.
pub fn open(q: Request) bool {
    return (q.op == .get_public_key and q.identity) or q.level == 0;
}

/// The name a request is called under (its purpose), or null when it needs none (`open`).
pub fn nameFor(a: Allocator, q: Request) !?[]u8 {
    if (open(q)) return null;
    return try std.fmt.allocPrint(a, "{d}/{s}", .{ q.level, try protocolName(a, q.protocol) });
}

/// The admin name: any purpose.
pub const ANY = "*";

/// A level-1 name for `protocol`.
pub fn level1(a: Allocator, protocol: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "1/{s}", .{try protocolName(a, protocol)});
}

/// A level-2 name for `protocol` (any other party).
pub fn level2(a: Allocator, protocol: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "2/{s}", .{try protocolName(a, protocol)});
}

/// A name in its normal form (the protocol as the derivation reads it), `*` as is; null when it is
/// no signer name: a protocol BRC-43 refuses (so a name naming another party, `2/<protocol>/<party>`,
/// the form before skein next, is none: a protocol has no `/`).
pub fn normalName(a: Allocator, name: []const u8) !?[]u8 {
    if (eql(u8, name, ANY)) return try a.dupe(u8, ANY);
    if (name.len < 3 or name[1] != '/' or (name[0] != '1' and name[0] != '2')) return null;
    const p = protocolName(a, name[2..]) catch |e| return if (e == error.OutOfMemory) e else null;
    return try std.fmt.allocPrint(a, "{c}/{s}", .{ name[0], p });
}

// ---------------------------------------------------------------- the client

/// The signer app's name and its app record's head.
pub const APP = "signer";
pub const APP_HEAD = APP ++ "/app";
/// The signer app's one function: `{frame: bytes}` → `{thread: cid}` | `{error: text}`.
pub const FN = "sign";

/// The signer app's program (its app record's `programs.signer`).
pub fn program(a: Allocator) ![]const u8 {
    const h = (try sk.head(a, APP_HEAD)) orelse return sk.report("signer: no signer app is installed (no head signer/app)");
    const rec = try sk.get(a, h);
    const ps: Value = rec.get("programs") orelse .null;
    return Value.cidOf(ps.get(APP)) orelse sk.report("signer: the signer app's record names no program `signer`");
}

/// The call's argument: `{frame}`.
pub fn callArg(a: Allocator, frame: []const u8) ![]u8 {
    var m = cbor.MapBuilder.init(a);
    try m.put("frame", .{ .bytes = frame });
    return cbor.encode(a, m.value());
}

pub const Answer = union(enum) { thread: []const u8, refused: []const u8 };

/// The signer app's answer: the launched thread, or its refusal.
pub fn answerOf(a: Allocator, out: []const u8) !Answer {
    const v = cbor.decode(a, out) catch return error.BadAnswer;
    if (Value.cidOf(v.get("thread"))) |t| return .{ .thread = t };
    if (Value.str(v.get("error"))) |e| return .{ .refused = e };
    return error.BadAnswer;
}

/// Launch the key operation `frame` (a BRC-100 request frame) through the signer app under `name`
/// (null: an unnamed call, level 0 and the identity key) → the signing thread's identity. The step
/// goes on; `Step.wait` on the thread to have its outcome. A refusal fails with the signer app's
/// message.
pub fn launchAs(a: Allocator, name: ?[]const u8, frame: []const u8) !sk.ThreadId {
    const prog = try program(a);
    const arg = try callArg(a, frame);
    const out = if (name) |n| try sk.callAs(a, prog, FN, n, arg) else try sk.call(a, prog, FN, arg);
    return switch (try answerOf(a, out)) {
        .thread => |t| sk.ThreadId.fromCid(t) orelse sk.report("signer: the signer app answered no thread id"),
        .refused => |e| sk.report(try a.dupe(u8, e)),
    };
}

/// Launch `frame` under the name its purpose needs (`nameFor`; none for level 0 and the identity
/// key) → the signing thread.
pub fn launch(a: Allocator, frame: []const u8) !sk.ThreadId {
    const q = decode(frame) catch return sk.report("signer: the request frame does not decode");
    return launchAs(a, try nameFor(a, q), frame);
}

/// The same as an admin: called under `*` (the caller is approved for any purpose).
pub fn launchAny(a: Allocator, frame: []const u8) !sk.ThreadId {
    return launchAs(a, ANY, frame);
}

// ---------------------------------------------------------------- the result

/// What a signing thread ended with: `ok` its result's bytes (`body`: the DER signature, the
/// 33-byte key, the ciphertext, the plaintext, the HMAC) and `check` — "verified" (the kernel
/// verified the signature or the key against the instance's key) or "host" (an answer the kernel
/// cannot check, recorded as the host's); or `failed` with why (the wallet's error, or a returned
/// signature that did not verify).
pub const Outcome = union(enum) {
    ok: struct { body: []const u8, check: []const u8 },
    failed: []const u8,
};

/// The outcome of a signing thread as a continuation hands it on: its done value {frame, check}
/// (the frame a BRC-100 result frame: the wallet's result, or its error), or its failure.
pub fn outcome(o: sk.Outcome) Outcome {
    switch (o) {
        .failed => |f| return .{ .failed = if (f.message.len > 0) f.message else "the signing thread failed" },
        .value => |v| {
            const frame = Value.bytesOf(v.get("frame")) orelse return .{ .failed = "the signing thread finished with no frame" };
            return switch (wire.result(frame)) {
                .ok => |b| .{ .ok = .{ .body = b, .check = Value.str(v.get("check")) orelse "" } },
                .failed => |m| .{ .failed = m },
            };
        },
    }
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

fn unhexT(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "names: a name is the purpose (level and protocol); the other party is not part of it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const other = unhexT("025e941cf6293fc6ef61a841166a3dc3f402e4728cf7e9aace1a530a954dbdce9e");
    try testing.expect((try nameFor(a, .{ .op = .create_signature, .level = 0, .protocol = "zzzzz" })) == null);
    try testing.expect((try nameFor(a, .{ .op = .get_public_key, .identity = true })) == null);
    try testing.expectEqualStrings("1/amm pool", (try nameFor(a, .{ .op = .create_signature, .level = 1, .protocol = " AMM Pool ", .counterparty = .anyone })).?);
    // The same purpose, any other party: one name.
    for ([_]Counterparty{ .self, .anyone, .none, .{ .key = other }, .{ .key = ANYONE } }) |cp|
        try testing.expectEqualStrings("2/certificate field encryption", (try nameFor(a, .{ .op = .encrypt, .level = 2, .protocol = "certificate field encryption", .counterparty = cp })).?);
    try testing.expectEqualStrings("2/skein instance", (try normalName(a, "2/Skein Instance")).?);
    try testing.expectEqualStrings("1/amm pool", (try normalName(a, "1/ amm pool")).?);
    try testing.expectEqualStrings("*", (try normalName(a, "*")).?);
    // The form that named another party is no name.
    try testing.expect((try normalName(a, "2/skein instance/self")) == null);
    try testing.expect((try normalName(a, "2/x/025e941cf6293fc6ef61a841166a3dc3f402e4728cf7e9aace1a530a954dbdce9e")) == null);
    try testing.expect((try normalName(a, "0/x")) == null);
    try testing.expect((try normalName(a, "1/")) == null);
    try testing.expect((try normalName(a, "")) == null);
    try testing.expectEqualStrings("2/swap order", try level2(a, " Swap Order "));
    try testing.expectEqualStrings("1/swap order", try level1(a, "Swap Order"));
    // A protocol BRC-43 refuses is no name: too short, a character outside [a-z0-9 ], a double
    // space, the " protocol" suffix.
    for ([_][]const u8{ "2/x", "1/abcd", "2/amm_pool", "2/amm  pool", "1/amm pool protocol" }) |n|
        try testing.expect((try normalName(a, n)) == null);
    try testing.expectError(error.ProtocolIdTooShort, level2(a, " X "));
    try testing.expectError(error.InvalidProtocolCharacter, level1(a, "a/b/c"));
    try testing.expectError(error.InvalidProtocolCharacter, nameFor(a, .{ .op = .encrypt, .level = 2, .protocol = "amm_pool" }));
}

test "client: the argument and the answers" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const arg = try cbor.decode(a, try callArg(a, &.{ 1, 2 }));
    try testing.expectEqualSlices(u8, &.{ 1, 2 }, Value.bytesOf(arg.get("frame")).?);
    var m = cbor.MapBuilder.init(a);
    try m.put("error", cbor.string("no"));
    try testing.expectEqualStrings("no", (try answerOf(a, try cbor.encode(a, m.value()))).refused);
    const t = try cbor.cidOfValue(a, cbor.string("a thread"));
    var n = cbor.MapBuilder.init(a);
    try n.put("thread", cbor.cidv(t));
    try testing.expectEqualSlices(u8, t, (try answerOf(a, try cbor.encode(a, n.value()))).thread);
}

test "outcome: a signing thread's ok frame and check; its error frame; a failed thread's message" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var res = cbor.MapBuilder.init(a);
    try res.put("frame", .{ .bytes = try wire.okFrame(a, "\x30\x06sig") });
    try res.put("check", cbor.string("verified"));
    const o = outcome(.{ .value = res.value() });
    try testing.expectEqualStrings("\x30\x06sig", o.ok.body);
    try testing.expectEqualStrings("verified", o.ok.check);
    var w = cbor.MapBuilder.init(a);
    try w.put("frame", .{ .bytes = try wire.errorFrame(a, 1, "no such key") });
    try w.put("check", cbor.string("host"));
    try testing.expectEqualStrings("no such key", outcome(.{ .value = w.value() }).failed);
    try testing.expectEqualStrings("the returned signature does not verify against the instance's key", outcome(.{ .failed = .{ .kind = "cant-do", .message = "the returned signature does not verify against the instance's key" } }).failed);
    try testing.expectEqualStrings("the signing thread finished with no frame", outcome(.{ .value = .null }).failed);
}
