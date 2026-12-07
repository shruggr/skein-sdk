//! Key work for a program (skein next, design sections 6 and 2f): signing is a LAUNCHED THREAD.
//! A handler step asks for a key operation, gets the thread that will do it, awaits it, and reads
//! the result when it is resumed:
//!
//!   const t = try signer.createSignature(a, 2, "certificate signature", key_id, .anyone, data);
//!   try sk.awaitThread(t); // the step ends here
//!   … the next step, resumed with `resolved`:
//!   switch (signer.outcomeOf(in, t).?) { .ok => |o| o.body (the DER signature), .failed => |why| … }
//!
//! The operations are the ProtoWallet's key operations the host answers (BRC-100 8 getPublicKey,
//! 11 encrypt, 12 decrypt, 13 createHmac, 15 createSignature); the frames are `brc100`'s. Nothing
//! here asks the host for a verdict (no verifyHmac, no verifySignature): a program verifies with
//! `secp` and compares an HMAC itself. What needs no private key is computed here: the identity is
//! the input's `self.identity` (`identityOf`); a key derived with counterparty anyone is
//! `anyonePublicKey`.
//!
//! The one signer is the signer app (shruggr/skein-signer, the module the kernel runs, kept outside
//! genesis): it holds the kernel service `signer` (the `sign` import) and serves every other
//! program's NAMED in-VM call, the kernel checking the name against the names root approved for
//! the caller and handing the checked name to the signer app as `as`. A name is the PURPOSE:
//!   (no name)          level 0, and the identity key
//!   1/<protocol>       level 1
//!   2/<protocol>       level 2, with any other party (the other party is not part of a name)
//!   *                  any purpose (admin)
//! The protocol is written as the derivation reads it (BRC-43: lower case, trimmed).
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const secp = @import("secp");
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
/// no signer name. A name naming another party (`2/<protocol>/<party>`, the form before skein
/// next) is none: the protocol has no `/`.
pub fn normalName(a: Allocator, name: []const u8) !?[]u8 {
    if (eql(u8, name, ANY)) return try a.dupe(u8, ANY);
    if (name.len < 3 or name[1] != '/' or (name[0] != '1' and name[0] != '2')) return null;
    const p = try protocolName(a, name[2..]);
    if (p.len == 0 or std.mem.indexOfScalar(u8, p, '/') != null) return null;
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

/// The instance's identity key from a program's input (`self.identity`), if given: the key work
/// that needs no host.
pub fn identityOf(a: Allocator, in: Value) !?[33]u8 {
    const s: Value = in.get("self") orelse return null;
    const k = (try sk.keyOf(a, s.get("identity"))) orelse return null;
    if (!sk.isKey(k)) return null;
    return k[0..33].*;
}

/// The public key `identity` derives with counterparty anyone (BRC-42; anyone's private key is 1,
/// so anyone can compute it): `for_self` the identity's own child (what its signatures under
/// counterparty anyone verify against), else anyone's child for it. No host: what getPublicKey
/// with counterparty anyone would answer.
pub fn anyonePublicKey(a: Allocator, identity: [33]u8, level: u8, protocol: []const u8, key_id: []const u8, for_self: bool) ![33]u8 {
    const inv = try wire.invoice(a, .{ .op = .get_public_key, .level = level, .protocol = protocol, .key_id = key_id });
    const p = if (for_self) try secp.anyoneKey(&identity, inv) else try secp.anyoneOtherKey(&identity, inv);
    return p.toCompressedSec1();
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
/// goes on; `sk.awaitThread` the thread to have its result. A refusal fails with the signer app's
/// message.
pub fn launchAs(a: Allocator, name: ?[]const u8, frame: []const u8) ![]u8 {
    const prog = try program(a);
    const arg = try callArg(a, frame);
    const out = if (name) |n| try sk.callAs(a, prog, FN, n, arg) else try sk.call(a, prog, FN, arg);
    return switch (try answerOf(a, out)) {
        .thread => |t| try a.dupe(u8, t),
        .refused => |e| sk.report(try a.dupe(u8, e)),
    };
}

/// Launch `frame` under the name its purpose needs (`nameFor`; none for level 0 and the identity
/// key) → the signing thread.
pub fn launch(a: Allocator, frame: []const u8) ![]u8 {
    const q = decode(frame) catch return sk.report("signer: the request frame does not decode");
    return launchAs(a, try nameFor(a, q), frame);
}

/// The same as an admin: called under `*` (the caller is approved for any purpose).
pub fn launchAny(a: Allocator, frame: []const u8) ![]u8 {
    return launchAs(a, ANY, frame);
}

fn launchRequest(a: Allocator, q: Request) ![]u8 {
    return launch(a, try encode(a, q));
}

/// createSignature over `data` (the host's wallet hashes it with sha256) → the signing thread. Its
/// result is the DER signature; the kernel verified it before the thread ended when the
/// counterparty is anyone.
pub fn createSignature(a: Allocator, level: u8, protocol: []const u8, key_id: []const u8, cp: Counterparty, data: []const u8) ![]u8 {
    return launchRequest(a, .{ .op = .create_signature, .level = level, .protocol = protocol, .key_id = key_id, .counterparty = cp, .data = data });
}

/// createSignature over a 32-byte digest as given → the signing thread.
pub fn createSignatureOfHash(a: Allocator, level: u8, protocol: []const u8, key_id: []const u8, cp: Counterparty, hash: [32]u8) ![]u8 {
    return launchRequest(a, .{ .op = .create_signature, .level = level, .protocol = protocol, .key_id = key_id, .counterparty = cp, .hash = hash });
}

/// encrypt `plaintext` → the signing thread; its result the ciphertext (the host's answer).
pub fn encrypt(a: Allocator, level: u8, protocol: []const u8, key_id: []const u8, cp: Counterparty, plaintext: []const u8) ![]u8 {
    return launchRequest(a, .{ .op = .encrypt, .level = level, .protocol = protocol, .key_id = key_id, .counterparty = cp, .data = plaintext });
}

/// decrypt `ciphertext` → the signing thread; its result the plaintext (the host's answer).
pub fn decrypt(a: Allocator, level: u8, protocol: []const u8, key_id: []const u8, cp: Counterparty, ciphertext: []const u8) ![]u8 {
    return launchRequest(a, .{ .op = .decrypt, .level = level, .protocol = protocol, .key_id = key_id, .counterparty = cp, .data = ciphertext });
}

/// createHmac over `data` → the signing thread; its result the 32-byte HMAC (the host's answer).
pub fn createHmac(a: Allocator, level: u8, protocol: []const u8, key_id: []const u8, cp: Counterparty, data: []const u8) ![]u8 {
    return launchRequest(a, .{ .op = .create_hmac, .level = level, .protocol = protocol, .key_id = key_id, .counterparty = cp, .data = data });
}

/// getPublicKey for a derived key → the signing thread; its result the 33-byte key. For
/// counterparty anyone use `anyonePublicKey` (no host).
pub fn getPublicKey(a: Allocator, level: u8, protocol: []const u8, key_id: []const u8, cp: Counterparty, for_self: bool) ![]u8 {
    return launchRequest(a, .{ .op = .get_public_key, .level = level, .protocol = protocol, .key_id = key_id, .counterparty = cp, .for_self = for_self });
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

/// The outcome of the signing thread `thread` from a resumed step's input (`resolved` [{thread,
/// state, result, error}]); null when the input resolves no such thread (not resumed by it).
pub fn outcomeOf(in: Value, thread: []const u8) ?Outcome {
    const rs = in.get("resolved") orelse return null;
    if (rs != .array) return null;
    for (rs.array) |r| {
        const t = Value.cidOf(r.get("thread")) orelse continue;
        if (!eql(u8, t, thread)) continue;
        return outcome(r);
    }
    return null;
}

/// The outcome of one `resolved` entry {thread, state, result, error}.
pub fn outcome(r: Value) Outcome {
    const state = Value.str(r.get("state")) orelse "";
    if (eql(u8, state, "finished")) {
        const res: Value = r.get("result") orelse .null;
        const frame = Value.bytesOf(res.get("frame")) orelse return .{ .failed = "the signing thread finished with no frame" };
        return switch (wire.result(frame)) {
            .ok => |b| .{ .ok = .{ .body = b, .check = Value.str(res.get("check")) orelse "" } },
            .failed => |m| .{ .failed = m },
        };
    }
    const e: Value = r.get("error") orelse .null;
    return .{ .failed = Value.str(e.get("message")) orelse "the signing thread errored" };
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
    try testing.expectEqualStrings("2/x", try level2(a, " X "));
    try testing.expectEqualStrings("1/x", try level1(a, "X"));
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

test "outcome: a finished signing thread's frame and check; an errored one's message; another thread's: none" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = try cbor.cidOfValue(a, cbor.string("S"));
    const u = try cbor.cidOfValue(a, cbor.string("U"));
    var res = cbor.MapBuilder.init(a);
    try res.put("frame", .{ .bytes = try wire.okFrame(a, "\x30\x06sig") });
    try res.put("check", cbor.string("verified"));
    var r = cbor.MapBuilder.init(a);
    try r.put("thread", cbor.cidv(t));
    try r.put("state", cbor.string("finished"));
    try r.put("result", res.value());
    var in = cbor.MapBuilder.init(a);
    try in.put("resolved", .{ .array = try a.dupe(Value, &.{r.value()}) });
    const o = outcomeOf(in.value(), t).?;
    try testing.expectEqualStrings("\x30\x06sig", o.ok.body);
    try testing.expectEqualStrings("verified", o.ok.check);
    try testing.expect(outcomeOf(in.value(), u) == null);
    var em = cbor.MapBuilder.init(a);
    try em.put("message", cbor.string("the returned signature does not verify against the instance's key"));
    var e = cbor.MapBuilder.init(a);
    try e.put("thread", cbor.cidv(t));
    try e.put("state", cbor.string("errored"));
    try e.put("error", em.value());
    try testing.expectEqualStrings("the returned signature does not verify against the instance's key", outcome(e.value()).failed);
    var w = cbor.MapBuilder.init(a);
    try w.put("frame", .{ .bytes = try wire.errorFrame(a, 1, "no such key") });
    var f = cbor.MapBuilder.init(a);
    try f.put("state", cbor.string("finished"));
    try f.put("result", w.value());
    try testing.expectEqualStrings("no such key", outcome(f.value()).failed);
}

test "anyonePublicKey: the key a signature under counterparty anyone verifies against (secp.verifyAnyoneKey's)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const E = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
    const kp = try E.KeyPair.generateDeterministic([_]u8{3} ** E.KeyPair.seed_length);
    const id = kp.public_key.toCompressedSec1();
    const mine = try anyonePublicKey(a, id, 2, " Certificate Signature ", "k", true);
    try testing.expectEqualSlices(u8, &(try secp.anyoneKey(&id, "2-certificate signature-k")).toCompressedSec1(), &mine);
    const theirs = try anyonePublicKey(a, id, 2, "certificate signature", "k", false);
    try testing.expect(!eql(u8, &mine, &theirs));
}
