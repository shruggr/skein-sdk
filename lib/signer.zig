//! Key work for a program (skein next, design sections 6 and 2f): bsvz's BRC-100 ProtoWallet, its
//! key operations each a LAUNCHED signing thread. A handler step calls the ProtoWallet's method;
//! when the operation's answer is not there yet, the method launches its signing thread and fails
//! with `error.NotYet`; the step awaits the thread and, resumed, calls the same method again with
//! the same arguments:
//!
//!   var pending: ?[]const u8 = null;
//!   var failure: ?[]const u8 = null;
//!   const pw: signer.ProtoWallet = .{ .key_ops = .{ .a = a, .in = in, .pending = &pending, .failure = &failure } };
//!   const sig = pw.createSignature(a, .{ .protocol = .{ .security_level = 2, .name = "certificate signature" }, .key_id = key_id, .data = data }) catch |e| switch (e) {
//!       error.NotYet => return sk.awaitThread(pending.?), // the step ends here
//!       error.KeyOperationFailed => … failure.? (the wallet's message) …,
//!       else => return e,
//!   };
//!
//! The key operations the host answers are BRC-100 8 getPublicKey, 11 encrypt, 12 decrypt,
//! 13 createHmac, 15 createSignature (over the digest bsvz computes); the frames are `brc100`'s.
//! Every verdict (verifySignature, verifyHmac) is bsvz's, here. What needs no private key needs no
//! thread: the identity is the input's `self.identity`; a key derived with counterparty anyone is
//! the anyone wallet's.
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
const bsvz = @import("bsvz");
const cidm = @import("cid");
const ec = bsvz.primitives.ec;
const kd = bsvz.primitives.key_deriver;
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

/// The instance's identity key from a program's input (`self.identity`), if given: the key work
/// that needs no host.
fn identityOf(a: Allocator, in: Value) !?[33]u8 {
    const s: Value = in.get("self") orelse return null;
    const k = (try sk.keyOf(a, s.get("identity"))) orelse return null;
    if (!sk.isKey(k)) return null;
    return k[0..33].*;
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

// ---------------------------------------------------------------- the result

/// What a signing thread ended with: `ok` its result's bytes (`body`: the DER signature, the
/// 33-byte key, the ciphertext, the plaintext, the HMAC) and `check` — "verified" (the kernel
/// verified the signature or the key against the instance's key) or "host" (an answer the kernel
/// cannot check, recorded as the host's); or `failed` with why (the wallet's error, or a returned
/// signature that did not verify).
const Outcome = union(enum) {
    ok: struct { body: []const u8, check: []const u8 },
    failed: []const u8,
};

/// The outcome of the signing thread `thread` from a resumed step's input (`resolved` [{thread,
/// state, result, error}]); null when the input resolves no such thread (not resumed by it).
fn outcomeOf(in: Value, thread: []const u8) ?Outcome {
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
fn outcome(r: Value) Outcome {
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

// ---------------------------------------------------------------- the ProtoWallet (bsvz) over signing threads

/// bsvz's ProtoWallet with the instance's key operations: every method as bsvz writes it; each key
/// operation a signing thread. A method answers when its operation's answer is there; when it is
/// not, the operation's signing thread is launched (once) and the method fails with NotYet: the
/// step awaits `pending` and, resumed, calls the same method again with the same arguments.
pub const ProtoWallet = wire.ProtoWalletWith(KeyOps);
pub const KeyOps = KeyOpsOn(Step);

/// What the key operations read and do in a step: a record (`sk.get`), the latest record of a
/// fact (`sk.events`), a launch through the signer app. Only records that already exist are read.
pub const Step = struct {
    pub fn get(a: Allocator, c: []const u8) !Value {
        return sk.get(a, c);
    }
    pub fn fact(a: Allocator, name: []const u8) !?Value {
        var q = cbor.MapBuilder.init(a);
        try q.put("name", cbor.string(name));
        try q.put("latest", .{ .bool = true });
        const rows = try sk.events(a, q.value());
        if (rows != .array or rows.array.len == 0) return null;
        return rows.array[rows.array.len - 1].get("record");
    }
    pub fn launch(a: Allocator, frame: []const u8) ![]u8 {
        return launchFrame(a, frame);
    }
};

const launchFrame = launch;

/// The key operations over `Env` (`Step` in a program; a test gives its own).
pub fn KeyOpsOn(comptime Env: type) type {
    return struct {
        const Self = @This();
        a: Allocator,
        /// The step's input: `self.identity`, `tip`, `resolved`.
        in: Value,
        /// The signing thread the last NotYet waits on.
        pending: *?[]const u8,
        /// The wallet's message when an operation failed (`error.KeyOperationFailed`).
        failure: *?[]const u8,

        pub fn identityKey(self: Self) !ec.PublicKey {
            const k = (try identityOf(self.a, self.in)) orelse return error.NoIdentity;
            return ec.PublicKey.fromSec1(&k);
        }

        pub fn derivePublicKey(self: Self, a: Allocator, protocol: kd.Protocol, key_id: []const u8, cp: kd.Counterparty, for_self: bool) !ec.PublicKey {
            // Counterparty anyone: anyone's own wallet answers it (its key is 1), no thread.
            if (cp.type_ == .anyone) return wire.ProtoWallet.anyone().getPublicKey(a, .{ .protocol = protocol, .key_id = key_id, .counterparty = .{ .type_ = .other, .public_key = try self.identityKey() }, .for_self = !for_self });
            return wire.publicKeyOf(try self.answer(wire.derivePublicKey(protocol, key_id, cp, for_self)));
        }
        pub fn signDigest(self: Self, a: Allocator, protocol: kd.Protocol, key_id: []const u8, cp: kd.Counterparty, digest: [32]u8) !wire.DerSignature {
            _ = a;
            return wire.signatureOf(try self.answer(wire.signDigest(protocol, key_id, cp, digest)));
        }
        pub fn encrypt(self: Self, a: Allocator, protocol: kd.Protocol, key_id: []const u8, cp: kd.Counterparty, plaintext: []const u8) ![]u8 {
            return a.dupe(u8, try self.answer(wire.withData(.encrypt, protocol, key_id, cp, plaintext)));
        }
        pub fn decrypt(self: Self, a: Allocator, protocol: kd.Protocol, key_id: []const u8, cp: kd.Counterparty, ciphertext: []const u8) ![]u8 {
            return a.dupe(u8, try self.answer(wire.withData(.decrypt, protocol, key_id, cp, ciphertext)));
        }
        pub fn hmac(self: Self, a: Allocator, protocol: kd.Protocol, key_id: []const u8, cp: kd.Counterparty, data: []const u8) ![32]u8 {
            _ = a;
            return wire.hmacOf(try self.answer(wire.withData(.create_hmac, protocol, key_id, cp, data)));
        }

        /// The answer to `q`: from the signing thread this thread launched for it (this step's
        /// `resolved`, or its `kernel/thread/<it>` fact); else NotYet, after launching it when
        /// none was. The frame is the one the signer app launches (the protocol as the derivation
        /// reads it), so a launched thread's `sign` equals it.
        fn answer(self: Self, q0: Request) ![]const u8 {
            var q = q0;
            q.protocol = try protocolName(self.a, q.protocol);
            const frame = try encode(self.a, q);
            if (try self.launched(frame)) |t| {
                const o = outcomeOf(self.in, t) orelse (try self.ended(t)) orelse {
                    self.pending.* = t;
                    return error.NotYet;
                };
                return switch (o) {
                    .ok => |x| x.body,
                    .failed => |m| {
                        self.failure.* = m;
                        return error.KeyOperationFailed;
                    },
                };
            }
            self.pending.* = try Env.launch(self.a, frame);
            return error.NotYet;
        }

        /// The signing thread this thread launched for `frame`: its updates' `launched` (from the
        /// input's `tip` back), each origin's `sign`.
        fn launched(self: Self, frame: []const u8) !?[]const u8 {
            var c: []const u8 = Value.cidOf(self.in.get("tip")) orelse return null;
            while (c.len > 0) {
                const u = try Env.get(self.a, c);
                if ((Value.intOf(u.get("seq")) orelse 0) < 1) break;
                if (u.get("launched")) |l| if (l == .array) for (l.array) |x| {
                    const t = Value.cidOf(x) orelse continue;
                    const o = try Env.get(self.a, t);
                    if (Value.bytesOf(o.get("sign"))) |f| if (eql(u8, f, frame)) return t;
                };
                c = Value.cidOf(u.get("prev")) orelse "";
            }
            return null;
        }

        /// A signing thread's end from its fact `kernel/thread/<it>`, or null when it has none yet.
        fn ended(self: Self, t: []const u8) !?Outcome {
            const a = self.a;
            const rec = (try Env.fact(a, try std.mem.concat(a, u8, &.{ "kernel/thread/", try cidm.format(a, t) }))) orelse return null;
            const u = try Env.get(a, Value.cidOf(rec.get("update")) orelse return null);
            var r = cbor.MapBuilder.init(a);
            try r.put("state", u.get("state") orelse .null);
            try r.put("result", u.get("result") orelse .null);
            try r.put("error", u.get("error") orelse .null);
            return outcome(r.value());
        }
    };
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

// A step's records, facts and launches, for the KeyOps tests.
const Fake = struct {
    var a: Allocator = undefined;
    var records: std.ArrayList(struct { cid: []const u8, v: Value }) = .empty;
    var facts: std.ArrayList(struct { name: []const u8, rec: Value }) = .empty;
    var launches: std.ArrayList([]const u8) = .empty;

    fn reset(arena: Allocator) void {
        a = arena;
        records = .empty;
        facts = .empty;
        launches = .empty;
    }
    fn put(v: Value) ![]const u8 {
        const c = try cbor.cidOfValue(a, v);
        try records.append(a, .{ .cid = c, .v = v });
        return c;
    }
    pub fn get(_: Allocator, c: []const u8) !Value {
        for (records.items) |r| if (eql(u8, r.cid, c)) return r.v;
        return error.NotFound;
    }
    pub fn fact(_: Allocator, name: []const u8) !?Value {
        var last: ?Value = null;
        for (facts.items) |f| if (eql(u8, f.name, name)) {
            last = f.rec;
        };
        return last;
    }
    pub fn launch(_: Allocator, frame: []const u8) ![]u8 {
        try launches.append(a, frame);
        var o = cbor.MapBuilder.init(a);
        try o.put("kind", cbor.string("thread"));
        try o.put("sign", .{ .bytes = frame });
        try o.put("nonce", .{ .int = @intCast(launches.items.len) });
        return @constCast(try put(o.value()));
    }
    // An update of this thread: seq, the threads it launched, prev.
    fn update(seq: i64, launched: []const []const u8, prev: ?[]const u8) ![]const u8 {
        var u = cbor.MapBuilder.init(a);
        try u.put("seq", .{ .int = seq });
        const l = try a.alloc(Value, launched.len);
        for (launched, l) |t, *x| x.* = cbor.cidv(t);
        try u.put("launched", .{ .array = l });
        if (prev) |p| try u.put("prev", cbor.cidv(p));
        return put(u.value());
    }
    // The signing thread `t` ended with the result frame `frame` (its fact kernel/thread/<t>).
    fn finished(t: []const u8, frame: []const u8) !Value {
        var res = cbor.MapBuilder.init(a);
        try res.put("frame", .{ .bytes = frame });
        try res.put("check", cbor.string("verified"));
        var u = cbor.MapBuilder.init(a);
        try u.put("state", cbor.string("finished"));
        try u.put("result", res.value());
        var rec = cbor.MapBuilder.init(a);
        try rec.put("update", cbor.cidv(try put(u.value())));
        try facts.append(a, .{ .name = try std.mem.concat(a, u8, &.{ "kernel/thread/", try cidm.format(a, t) }), .rec = rec.value() });
        var r = cbor.MapBuilder.init(a);
        try r.put("thread", cbor.cidv(t));
        try r.put("state", cbor.string("finished"));
        try r.put("result", res.value());
        return r.value();
    }
};

fn inputT(a: Allocator, identity: [33]u8, tip: ?[]const u8, resolved: []const Value) !Value {
    var self = cbor.MapBuilder.init(a);
    try self.put("identity", .{ .bytes = try a.dupe(u8, &identity) });
    var in = cbor.MapBuilder.init(a);
    try in.put("self", self.value());
    if (tip) |t| try in.put("tip", cbor.cidv(t));
    try in.put("resolved", .{ .array = try a.dupe(Value, resolved) });
    return in.value();
}

test "KeyOps: a method's answer is its signing thread's, launched once, read from resolved or the thread's fact" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    Fake.reset(a);
    // The host's wallet: a bsvz ProtoWallet over the instance's key.
    var seed: [32]u8 = @splat(0);
    seed[31] = 7;
    const host = wire.ProtoWallet.init(try ec.PrivateKey.fromBytes(seed));
    const id = (try host.getPublicKey(a, .{ .identity_key = true })).toCompressedSec1();
    const W = wire.ProtoWalletWith(KeyOpsOn(Fake));
    var pending: ?[]const u8 = null;
    var failure: ?[]const u8 = null;
    const protocol: kd.Protocol = .{ .security_level = 2, .name = " Certificate Signature " };
    const args: bsvz.wallet.proto_wallet.CreateSignatureArgs = .{ .protocol = protocol, .key_id = "k 1", .data = "the preimage" };
    const args2: bsvz.wallet.proto_wallet.EncryptArgs = .{ .protocol = .{ .security_level = 2, .name = "certificate field encryption" }, .key_id = "name", .plaintext = "field key" };

    // Step 1: nothing launched: each method launches its thread and fails NotYet.
    var w: W = .{ .key_ops = .{ .a = a, .in = try inputT(a, id, null, &.{}), .pending = &pending, .failure = &failure } };
    try testing.expectError(error.NotYet, w.createSignature(a, args));
    const t1 = pending.?;
    try testing.expectError(error.NotYet, w.encrypt(a, args2));
    const t2 = pending.?;
    try testing.expectEqual(@as(usize, 2), Fake.launches.items.len);
    // The frame is the one the signer app launches: the digest bsvz signs, the protocol normalized.
    const q = try decode(Fake.launches.items[0]);
    try testing.expectEqual(Op.create_signature, q.op);
    try testing.expectEqualStrings("certificate signature", q.protocol);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("the preimage", &digest, .{});
    try testing.expectEqualSlices(u8, &digest, &q.hash.?);
    try testing.expectEqual(Counterparty.anyone, q.counterparty);

    // Step 2, resumed by t1: the step's update (seq 1) launched both.
    const up = try Fake.update(1, &.{ t1, t2 }, null);
    const sig = try host.createSignature(a, args);
    const r1 = try Fake.finished(t1, try wire.okFrame(a, sig.asSlice()));
    w.key_ops.in = try inputT(a, id, up, &.{r1});
    const got = try w.createSignature(a, args);
    try testing.expectEqualSlices(u8, sig.asSlice(), got.asSlice());
    // encrypt: launched, not yet answered: NotYet on t2, no second launch.
    try testing.expectError(error.NotYet, w.encrypt(a, args2));
    try testing.expectEqualSlices(u8, t2, pending.?);
    try testing.expectEqual(@as(usize, 2), Fake.launches.items.len);

    // Step 3, resumed by t2: t1's answer from its fact, t2's from resolved.
    const ct = try host.encrypt(a, args2);
    const r2 = try Fake.finished(t2, try wire.okFrame(a, ct));
    const up2 = try Fake.update(2, &.{}, up);
    w.key_ops.in = try inputT(a, id, up2, &.{r2});
    try testing.expectEqualSlices(u8, sig.asSlice(), (try w.createSignature(a, args)).asSlice());
    try testing.expectEqualSlices(u8, ct, try w.encrypt(a, args2));
    try testing.expectEqual(@as(usize, 2), Fake.launches.items.len);
    // bsvz's verdicts on the answers.
    try w.verifySignature(a, .{ .protocol = protocol, .key_id = "k 1", .counterparty = .{ .type_ = .anyone }, .for_self = true, .data = "the preimage", .signature = sig.asSlice() });

    // A wallet error: KeyOperationFailed with the wallet's message.
    const args3: bsvz.wallet.proto_wallet.CreateHmacArgs = .{ .protocol = .{ .security_level = 1, .name = "swap order" }, .key_id = "1", .data = "x" };
    try testing.expectError(error.NotYet, w.createHmac(a, args3));
    const t3 = pending.?;
    const up3 = try Fake.update(3, &.{t3}, up2);
    w.key_ops.in = try inputT(a, id, up3, &.{try Fake.finished(t3, try wire.errorFrame(a, 1, "no such key"))});
    try testing.expectError(error.KeyOperationFailed, w.createHmac(a, args3));
    try testing.expectEqualStrings("no such key", failure.?);
}

test "KeyOps: a key derived with counterparty anyone needs no thread, and is the instance wallet's" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    Fake.reset(a);
    var seed: [32]u8 = @splat(0);
    seed[31] = 3;
    const host = wire.ProtoWallet.init(try ec.PrivateKey.fromBytes(seed));
    const id = (try host.getPublicKey(a, .{ .identity_key = true })).toCompressedSec1();
    var pending: ?[]const u8 = null;
    var failure: ?[]const u8 = null;
    const w: wire.ProtoWalletWith(KeyOpsOn(Fake)) = .{ .key_ops = .{ .a = a, .in = try inputT(a, id, null, &.{}), .pending = &pending, .failure = &failure } };
    for ([_]bool{ true, false }) |for_self| {
        const args: bsvz.wallet.proto_wallet.GetPublicKeyArgs = .{ .protocol = .{ .security_level = 2, .name = "certificate signature" }, .key_id = "k", .counterparty = .{ .type_ = .anyone }, .for_self = for_self };
        try testing.expectEqualSlices(u8, &(try host.getPublicKey(a, args)).toCompressedSec1(), &(try w.getPublicKey(a, args)).toCompressedSec1());
    }
    try testing.expectEqualSlices(u8, &id, &(try w.getPublicKey(a, .{ .identity_key = true })).toCompressedSec1());
    try testing.expectEqual(@as(usize, 0), Fake.launches.items.len);
}
