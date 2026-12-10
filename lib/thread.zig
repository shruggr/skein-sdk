//! A program as the kernel runs it (skein next, the step model): a thread is a kernel-held object,
//! FIELDS plus METHODS, a class. A step is one handler run and a pure function
//!
//!   (fields, ONE arrival) → (fields, the facts it stated, DONE(value) | WAIT(threads, method))
//!
//! One WASI run per step: `program` reads the input, finds the class and the method, decodes the
//! fields (zeroed on the first step, `start`) and the arrival, runs the method and writes
//! `{fields, next}`. A wait names the threads and the method that runs once all of them are at rest,
//! with their outcomes in the wait's order (`continuation`). A check answers a Verdict; a read row's
//! function answers {status, type?, headers?, body}; a call (app to app) answers a value.
//!
//!   pub fn main() u8 {
//!       return sk.program(.{
//!           .classes = .{ .create = sk.Class(struct {}, .{ .start = create }) },
//!           .checks = .{ .creatable = creatable },
//!           .reads = .{ .instances = instances },
//!           .calls = .{ .sign = signCall },
//!       });
//!   }
//!
//!   methods: fn (*F, sk.Arrival, *sk.Step) anyerror!sk.Next
//!   checks:  fn (*sk.Check, sk.CheckInput) anyerror!sk.Verdict
//!   reads:   fn (*sk.Read, sk.Request) anyerror!sk.Value
//!   calls:   fn (sk.Allocator, sk.Value) anyerror!sk.Value   (the whole call input)
//!
//! A returned error ends the run: its message (sk.errorText) on stderr, exit 1. The kernel records
//! the step `failed`, landing nothing.
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk.zig");
const fields = @import("fields.zig");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

/// A thread's identity: its origin's CID (36 bytes; the wire carries it as a CID).
pub const ThreadId = struct {
    bytes: [36]u8,

    /// The id a CID names, or null when it is not a thread origin's length.
    pub fn fromCid(c: []const u8) ?ThreadId {
        if (c.len != 36) return null;
        var t: ThreadId = undefined;
        @memcpy(&t.bytes, c);
        return t;
    }

    /// The CID's bytes.
    pub fn cid(t: *const ThreadId) []const u8 {
        return &t.bytes;
    }
};

/// The instance a program runs in: its handle and its identity key.
pub const Self = struct { handle: []const u8, identity: ?[33]u8 };
pub const Header = struct { name: []const u8, value: []const u8 };
/// A signed request's proven sender: its key and the scheme it signed under ("brc104" | "signed").
pub const Sender = struct { key: [33]u8, scheme: []const u8 };
pub const Failure = struct { kind: []const u8, message: []const u8 };
/// How a waited-on thread ended: its done value, or its failure.
pub const Outcome = union(enum) { value: Value, failed: Failure };

/// A request: the payload's fields (the path is the route), its proven sender (absent for an
/// unsigned request), and what each of the row's checks passed on, in row order (a kernel check's
/// is null).
pub const Request = struct {
    method: []const u8,
    path: []const u8,
    query: []const u8,
    headers: []const Header,
    body: []const u8,
    sender: ?Sender,
    passed: []const ?Value,
};

/// A fact delivered to an event row's handler or an `on` class: the name it came under, its record,
/// and what the row's checks passed on (empty for an `on`).
pub const Firing = struct { name: []const u8, record: Value, passed: []const ?Value = &.{} };

/// What a step runs on: exactly one, at the instance's time `at` (ms).
pub const Arrival = struct {
    at: i64,
    kind: union(enum) {
        request: Request,
        firing: Firing,
        launched: struct { value: Value },
        continuation: struct { outcomes: []const Outcome },
    },
};

/// How a step ends: done with a value, or waiting on threads, `method` running when all are in.
pub const Next = union(enum) {
    done: Value,
    wait: struct { threads: []const ThreadId, method: []const u8 },
};

/// What a method may do beside its fields: launch, end, draw random bytes.
pub const Step = struct {
    a: Allocator,
    self: Self,

    /// Launch a thread of `class` (a class of this program's app: "<class>", or "<role>.<class>")
    /// on `value` (a cbor.Value, or any type `fields` encodes): its `start` runs once this step's
    /// write lands, with `{launched: {value}}`.
    pub fn launch(s: *Step, class: []const u8, value: anytype) !ThreadId {
        const bytes = try cbor.encode(s.a, try fields.toValue(s.a, value));
        const c = try sk.result(s.a, sk.raw.launch, .{ class.ptr, n32(class.len), bytes.ptr, n32(bytes.len) });
        return ThreadId.fromCid(c) orelse sk.report("launch: the kernel answered no thread id");
    }

    /// End the step waiting on `threads` (copied): `method` runs once all of them are at rest.
    pub fn wait(s: *Step, threads: []const ThreadId, method: []const u8) !Next {
        return .{ .wait = .{ .threads = try s.a.dupe(ThreadId, threads), .method = try s.a.dupe(u8, method) } };
    }

    /// End the step done, with `value` (a cbor.Value, or any type `fields` encodes).
    pub fn done(s: *Step, value: anytype) !Next {
        return .{ .done = try fields.toValue(s.a, value) };
    }

    /// Random bytes (the step's random: deterministic, seeded by the kernel).
    pub fn random(s: *Step, out: []u8) void {
        _ = s;
        _ = std.os.wasi.random_get(out.ptr, out.len);
    }
};

/// A class: fields `F` and `methods`, a struct literal of `fn (*F, Arrival, *Step) anyerror!Next`,
/// one named `start` (the first step's).
pub fn Class(comptime F: type, comptime methods: anytype) type {
    const names = @typeInfo(@TypeOf(methods)).@"struct".fields;
    comptime {
        var start = false;
        for (names) |m| {
            if (eql(u8, m.name, "start")) start = true;
        }
        if (!start) @compileError("sk.Class: a class has a method `start`");
    }
    return struct {
        pub const Fields = F;

        /// Whether the class has a method `name`.
        pub fn has(name: []const u8) bool {
            inline for (names) |m| if (eql(u8, m.name, name)) return true;
            return false;
        }

        /// Run `method` over the fields (`bytes`, null on the first step) and `arrival`: the step's
        /// output {fields, next}.
        pub fn run(a: Allocator, method: []const u8, bytes: ?[]const u8, arrival: Arrival, s: *Step) !Value {
            var f: F = std.mem.zeroes(F);
            if (bytes) |b| f = fields.decode(F, a, b) catch |e| return if (e == error.OutOfMemory) e else sk.report("the thread's fields do not decode as the class's");
            inline for (names) |m| if (eql(u8, m.name, method)) {
                const next = try @field(methods, m.name)(&f, arrival, s);
                if (next == .wait and !has(next.wait.method)) return sk.report(try std.fmt.allocPrint(a, "wait: the class has no method {s}", .{next.wait.method}));
                return output(a, try fields.encode(a, f), next);
            };
            return sk.report(try std.fmt.allocPrint(a, "the class has no method {s}", .{method}));
        }
    };
}

/// A check's context: the instance.
pub const Check = struct { a: Allocator, self: Self };

/// What a check is handed: a request row's request (no `passed`: checks run before the handler), or
/// an event row's firing.
pub const CheckInput = struct {
    method: []const u8 = "",
    path: []const u8 = "",
    query: []const u8 = "",
    headers: []const Header = &.{},
    body: []const u8 = "",
    sender: ?Sender = null,
    row: Value,
    firing: ?Firing = null,
};

pub const Refuse = struct { status: u16, code: ?[]const u8 = null, reason: []const u8 };
/// A check's answer: pass, handing `value` on to the handler (`passed`), or refuse.
pub const Verdict = union(enum) { pass: ?Value, refuse: Refuse };

/// A read row's context: the instance and the row.
pub const Read = struct { a: Allocator, self: Self, row: Value };

/// A header's value by name, case-insensitive; null when absent.
pub fn header(hs: []const Header, name: []const u8) ?[]const u8 {
    for (hs) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    return null;
}

fn n32(x: usize) u32 {
    return @intCast(x);
}

// ---------------------------------------------------------------- the dispatch

/// The value a run writes for the input `in`, by `spec` (sk.program's): a step's {fields, next}, a
/// check's verdict, a read's answer, a call's value.
pub fn dispatch(comptime spec: anytype, a: Allocator, in: Value) !Value {
    const kind = Value.str(in.get("kind")) orelse return sk.report("the input names no kind");
    const self = try selfOf(a, in);
    if (eql(u8, kind, "step")) {
        const class = Value.str(in.get("class")) orelse return sk.report("the step names no class");
        const method = Value.str(in.get("method")) orelse return sk.report("the step names no method");
        const bytes: ?[]const u8 = if (in.get("fields")) |x| (Value.bytesOf(x) orelse return sk.report("the step's fields are not bytes")) else null;
        const arrival = try arrivalOf(a, in.get("arrival") orelse return sk.report("the step names no arrival"));
        var s: Step = .{ .a = a, .self = self };
        if (@hasField(@TypeOf(spec), "classes")) {
            inline for (@typeInfo(@TypeOf(spec.classes)).@"struct".fields) |c| if (eql(u8, c.name, class))
                return @field(spec.classes, c.name).run(a, method, bytes, arrival, &s);
        }
        return sk.report(try std.fmt.allocPrint(a, "no class {s} in this program", .{class}));
    }
    if (!eql(u8, kind, "call")) return sk.report(try std.fmt.allocPrint(a, "no input of kind {s}", .{kind}));
    const func = Value.str(in.get("fn")) orelse return sk.report("the call names no function");
    if (flag(in, "check")) {
        const arg = try argOf(a, in);
        var c: Check = .{ .a = a, .self = self };
        if (@hasField(@TypeOf(spec), "checks")) {
            inline for (@typeInfo(@TypeOf(spec.checks)).@"struct".fields) |f| if (eql(u8, f.name, func))
                return verdictValue(a, try @field(spec.checks, f.name)(&c, try checkInputOf(a, arg)));
        }
        return sk.report(try std.fmt.allocPrint(a, "no check {s} in this program", .{func}));
    }
    if (flag(in, "read")) {
        const arg = try argOf(a, in);
        var r: Read = .{ .a = a, .self = self, .row = arg.get("row") orelse .null };
        if (@hasField(@TypeOf(spec), "reads")) {
            inline for (@typeInfo(@TypeOf(spec.reads)).@"struct".fields) |f| if (eql(u8, f.name, func))
                return @field(spec.reads, f.name)(&r, try requestOf(a, arg));
        }
        return sk.report(try std.fmt.allocPrint(a, "no read {s} in this program", .{func}));
    }
    if (@hasField(@TypeOf(spec), "calls")) {
        inline for (@typeInfo(@TypeOf(spec.calls)).@"struct".fields) |f| if (eql(u8, f.name, func))
            return @field(spec.calls, f.name)(a, in);
    }
    return sk.report(try std.fmt.allocPrint(a, "no function {s} in this program", .{func}));
}

fn flag(in: Value, key: []const u8) bool {
    const f = in.get(key) orelse return false;
    return f == .bool and f.bool;
}

fn argOf(a: Allocator, in: Value) !Value {
    return cbor.decode(a, Value.bytesOf(in.get("arg")) orelse "") catch sk.report("the argument is not dag-cbor");
}

/// A step's output: {fields: bytes, next: {done: value} | {wait: [CID], method}}.
pub fn output(a: Allocator, fields_bytes: []const u8, next: Next) !Value {
    var n = cbor.MapBuilder.init(a);
    switch (next) {
        .done => |v| try n.put("done", v),
        .wait => |w| {
            const ts = try a.alloc(Value, w.threads.len);
            for (w.threads, ts) |*t, *o| o.* = .{ .cid = try a.dupe(u8, t.cid()) };
            try n.put("wait", .{ .array = ts });
            try n.put("method", cbor.string(w.method));
        },
    }
    var m = cbor.MapBuilder.init(a);
    try m.put("fields", .{ .bytes = fields_bytes });
    try m.put("next", n.value());
    return m.value();
}

/// {pass: value | null} | {refuse: {status, code?, reason}}.
pub fn verdictValue(a: Allocator, v: Verdict) !Value {
    var m = cbor.MapBuilder.init(a);
    switch (v) {
        .pass => |x| try m.list.append(.{ .key = "pass", .value = x orelse .null }),
        .refuse => |r| {
            var x = cbor.MapBuilder.init(a);
            try x.put("status", cbor.int(r.status));
            try x.put("code", cbor.optStr(r.code));
            try x.put("reason", cbor.string(r.reason));
            try m.put("refuse", x.value());
        },
    }
    return m.value();
}

fn selfOf(a: Allocator, in: Value) !Self {
    const s = in.get("self") orelse Value.null;
    const k = try sk.keyOf(a, s.get("identity"));
    return .{ .handle = Value.str(s.get("handle")) orelse "", .identity = if (k) |x| (if (sk.isKey(x)) x[0..33].* else null) else null };
}

fn bad(comptime what: []const u8) error{Reported} {
    return sk.report("the input's " ++ what ++ " is not of its shape");
}

fn text(v: Value, key: []const u8) ![]const u8 {
    const x = v.get(key) orelse return "";
    return switch (x) {
        .null => "",
        .string => |s| s,
        else => bad("text"),
    };
}

fn headersOf(a: Allocator, v: ?Value) ![]const Header {
    const x = v orelse return &.{};
    if (x == .null) return &.{};
    if (x != .map) return bad("headers");
    const out = try a.alloc(Header, x.map.len);
    for (x.map, out) |e, *o| o.* = .{ .name = e.key, .value = Value.str(e.value) orelse return bad("headers") };
    return out;
}

fn senderOf(v: ?Value) !?Sender {
    const x = v orelse return null;
    if (x == .null) return null;
    const k = Value.bytesOf(x.get("key")) orelse return bad("sender");
    if (!sk.isKey(k)) return bad("sender");
    return .{ .key = k[0..33].*, .scheme = Value.str(x.get("scheme")) orelse return bad("sender") };
}

/// A request's body (D16, strict): absent or null is empty, bytes are bytes; anything else fails
/// the run, naming it (never a silent "").
fn bodyOf(v: ?Value) error{Reported}![]const u8 {
    const x = v orelse return "";
    return switch (x) {
        .null => "",
        .bytes => |b| b,
        inline else => |_, tag| sk.report("the input's request body is " ++ @tagName(tag) ++ ", not bytes (the SDK takes a request's body as bytes only)"),
    };
}

fn passedOf(a: Allocator, v: ?Value) ![]const ?Value {
    const x = v orelse return &.{};
    if (x == .null) return &.{};
    if (x != .array) return bad("passed");
    const out = try a.alloc(?Value, x.array.len);
    for (x.array, out) |p, *o| o.* = if (p == .null) null else p;
    return out;
}

/// A request as the kernel hands it on (an arrival's, a read's): {method, path, query, headers,
/// body, sender?, passed}.
fn requestOf(a: Allocator, v: Value) !Request {
    if (v != .map) return bad("request");
    return .{
        .method = try text(v, "method"),
        .path = try text(v, "path"),
        .query = try text(v, "query"),
        .headers = try headersOf(a, v.get("headers")),
        .body = try bodyOf(v.get("body")),
        .sender = try senderOf(v.get("sender")),
        .passed = try passedOf(a, v.get("passed")),
    };
}

fn firingOf(a: Allocator, v: Value) !Firing {
    if (v != .map) return bad("firing");
    return .{ .name = Value.str(v.get("name")) orelse return bad("firing"), .record = v.get("record") orelse .null, .passed = try passedOf(a, v.get("passed")) };
}

/// An arrival: {at, request | firing | launched | continuation}.
pub fn arrivalOf(a: Allocator, v: Value) !Arrival {
    if (v != .map) return bad("arrival");
    const at = std.math.cast(i64, Value.intOf(v.get("at")) orelse return bad("arrival")) orelse return bad("arrival");
    if (v.get("request")) |r| return .{ .at = at, .kind = .{ .request = try requestOf(a, r) } };
    if (v.get("firing")) |f| return .{ .at = at, .kind = .{ .firing = try firingOf(a, f) } };
    if (v.get("launched")) |l| return .{ .at = at, .kind = .{ .launched = .{ .value = l.get("value") orelse .null } } };
    if (v.get("continuation")) |c| {
        const os = c.get("outcomes") orelse return bad("continuation");
        if (os != .array) return bad("continuation");
        const out = try a.alloc(Outcome, os.array.len);
        for (os.array, out) |x, *o| {
            if (x.get("failed")) |f| {
                o.* = .{ .failed = .{ .kind = Value.str(f.get("kind")) orelse "", .message = Value.str(f.get("message")) orelse "" } };
            } else o.* = .{ .value = x.get("value") orelse return bad("continuation") };
        }
        return .{ .at = at, .kind = .{ .continuation = .{ .outcomes = out } } };
    }
    return bad("arrival");
}

/// A check's argument: a request row's {row, method, path, query, headers, body, sender?}, an event
/// row's {row, firing: {name, record}}.
fn checkInputOf(a: Allocator, v: Value) !CheckInput {
    if (v != .map) return bad("check argument");
    const row = v.get("row") orelse Value.null;
    if (v.get("firing")) |f| return .{ .row = row, .firing = try firingOf(a, f) };
    return .{
        .method = try text(v, "method"),
        .path = try text(v, "path"),
        .query = try text(v, "query"),
        .headers = try headersOf(a, v.get("headers")),
        .body = try bodyOf(v.get("body")),
        .sender = try senderOf(v.get("sender")),
        .row = row,
    };
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

fn tid(a: Allocator, s: []const u8) !ThreadId {
    return ThreadId.fromCid(try cbor.cidOfValue(a, cbor.string(s))).?;
}

const Counter = struct { n: u32, note: []const u8 };

fn cStart(f: *Counter, arr: Arrival, s: *Step) anyerror!Next {
    f.n = 1;
    f.note = switch (arr.kind) {
        .request => |r| r.body,
        else => "",
    };
    return s.wait(&.{try tid(s.a, "child")}, "next");
}

fn cNext(f: *Counter, arr: Arrival, s: *Step) anyerror!Next {
    f.n += 1;
    return switch (arr.kind) {
        .continuation => |c| s.done(.{ .n = f.n, .first = c.outcomes[0].value }),
        else => sk.report("want a continuation"),
    };
}

fn cBad(_: *Counter, _: Arrival, s: *Step) anyerror!Next {
    return s.wait(&.{try tid(s.a, "x")}, "nowhere");
}

fn passA(c: *Check, in: CheckInput) anyerror!Verdict {
    if (in.firing != null) return .{ .refuse = .{ .status = 400, .reason = "a request row's" } };
    if (in.sender == null) return .{ .refuse = .{ .status = 401, .code = "ERR_UNSIGNED", .reason = c.self.handle } };
    return .{ .pass = cbor.string(header(in.headers, "X-Thing") orelse "") };
}

fn readIt(r: *Read, q: Request) anyerror!Value {
    var m = cbor.MapBuilder.init(r.a);
    try m.put("path", cbor.string(q.path));
    try m.put("passed", cbor.int(q.passed.len));
    return m.value();
}

fn callIt(_: Allocator, in: Value) anyerror!Value {
    return in.get("arg") orelse .null;
}

const Spec = .{
    .classes = .{ .counter = Class(Counter, .{ .start = cStart, .next = cNext }), .bad = Class(Counter, .{ .start = cBad }) },
    .checks = .{ .passa = passA },
    .reads = .{ .readit = readIt },
    .calls = .{ .callit = callIt },
};

fn stepInput(a: Allocator, class: []const u8, method: []const u8, fb: ?[]const u8, arrival: Value) !Value {
    var self = cbor.MapBuilder.init(a);
    try self.put("handle", cbor.string("t"));
    var m = cbor.MapBuilder.init(a);
    try m.put("kind", cbor.string("step"));
    try m.put("class", cbor.string(class));
    try m.put("method", cbor.string(method));
    if (fb) |b| try m.put("fields", .{ .bytes = b });
    try m.put("arrival", arrival);
    try m.put("self", self.value());
    return m.value();
}

fn requestArrival(a: Allocator, body: []const u8, sender: ?[33]u8) !Value {
    var hs = cbor.MapBuilder.init(a);
    try hs.put("x-thing", cbor.string("yes"));
    var q = cbor.MapBuilder.init(a);
    try q.put("method", cbor.string("POST"));
    try q.put("path", cbor.string("/p"));
    try q.put("query", cbor.string(""));
    try q.put("headers", hs.value());
    try q.put("body", .{ .bytes = body });
    if (sender) |k| {
        var s = cbor.MapBuilder.init(a);
        try s.put("key", .{ .bytes = try a.dupe(u8, &k) });
        try s.put("scheme", cbor.string("signed"));
        try q.put("sender", s.value());
    }
    try q.put("passed", .{ .array = try a.dupe(Value, &.{ cbor.string("a"), .null }) });
    var m = cbor.MapBuilder.init(a);
    try m.put("at", cbor.int(5));
    try m.put("request", q.value());
    return m.value();
}

test "the arrival: the four kinds decode" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const key = [_]u8{2} ++ [_]u8{7} ** 32;
    const r = try arrivalOf(a, try requestArrival(a, "hi", key));
    try testing.expectEqual(@as(i64, 5), r.at);
    try testing.expectEqualStrings("hi", r.kind.request.body);
    try testing.expectEqualStrings("yes", header(r.kind.request.headers, "X-THING").?);
    try testing.expectEqualSlices(u8, &key, &r.kind.request.sender.?.key);
    try testing.expectEqualStrings("signed", r.kind.request.sender.?.scheme);
    try testing.expectEqualStrings("a", r.kind.request.passed[0].?.string);
    try testing.expect(r.kind.request.passed[1] == null);

    var f = cbor.MapBuilder.init(a);
    try f.put("name", cbor.string("app/ev"));
    try f.put("record", cbor.string("rec"));
    try f.put("passed", .{ .array = &.{} });
    var fa = cbor.MapBuilder.init(a);
    try fa.put("at", cbor.int(6));
    try fa.put("firing", f.value());
    const fr = try arrivalOf(a, fa.value());
    try testing.expectEqualStrings("app/ev", fr.kind.firing.name);
    try testing.expectEqualStrings("rec", fr.kind.firing.record.string);

    var l = cbor.MapBuilder.init(a);
    try l.put("value", cbor.int(3));
    var la = cbor.MapBuilder.init(a);
    try la.put("at", cbor.int(7));
    try la.put("launched", l.value());
    try testing.expectEqual(@as(i128, 3), (try arrivalOf(a, la.value())).kind.launched.value.int);

    var v = cbor.MapBuilder.init(a);
    try v.put("value", cbor.string("ok"));
    var fl = cbor.MapBuilder.init(a);
    try fl.put("kind", cbor.string("failed"));
    try fl.put("message", cbor.string("exit 1"));
    var x = cbor.MapBuilder.init(a);
    try x.put("failed", fl.value());
    var c = cbor.MapBuilder.init(a);
    try c.put("outcomes", .{ .array = try a.dupe(Value, &.{ v.value(), x.value() }) });
    var ca = cbor.MapBuilder.init(a);
    try ca.put("at", cbor.int(8));
    try ca.put("continuation", c.value());
    const co = (try arrivalOf(a, ca.value())).kind.continuation.outcomes;
    try testing.expectEqualStrings("ok", co[0].value.string);
    try testing.expectEqualStrings("exit 1", co[1].failed.message);

    try testing.expectError(error.Reported, arrivalOf(a, .{ .map = &.{} }));
}

/// The request arrival with its `body` set to `body` (null: none).
fn withBody(a: Allocator, body: ?Value) !Value {
    const arr = try requestArrival(a, "", null);
    var q = cbor.MapBuilder.init(a);
    for (arr.get("request").?.map) |e| if (!eql(u8, e.key, "body")) try q.put(e.key, e.value);
    if (body) |b| try q.put("body", b);
    var m = cbor.MapBuilder.init(a);
    try m.put("at", cbor.int(5));
    try m.put("request", q.value());
    return m.value();
}

test "D16: a request's body decodes strictly — absent or null is empty, bytes are bytes, anything else fails the run naming it; a check's and a read's request the same" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("", (try arrivalOf(a, try withBody(a, null))).kind.request.body);
    try testing.expectEqualStrings("", (try arrivalOf(a, try withBody(a, .null))).kind.request.body);
    try testing.expectEqualStrings("b", (try arrivalOf(a, try withBody(a, .{ .bytes = "b" }))).kind.request.body);
    var env = cbor.MapBuilder.init(a);
    try env.put("form", cbor.string("beef"));
    try testing.expectError(error.Reported, arrivalOf(a, try withBody(a, env.value())));
    try testing.expectEqualStrings("the input's request body is map, not bytes (the SDK takes a request's body as bytes only)", sk.errorText(error.Reported));
    try testing.expectError(error.Reported, arrivalOf(a, try withBody(a, cbor.string("text"))));
    try testing.expectEqualStrings("the input's request body is string, not bytes (the SDK takes a request's body as bytes only)", sk.errorText(error.Reported));
    // A check's argument and a read's request.
    const req = (try withBody(a, env.value())).get("request").?;
    try testing.expectError(error.Reported, checkInputOf(a, req));
    try testing.expectError(error.Reported, requestOf(a, req));
}

test "program: a class's methods run over its fields; a wait names the method; done ends it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const out = try dispatch(Spec, a, try stepInput(a, "counter", "start", null, try requestArrival(a, "note", null)));
    const fb = Value.bytesOf(out.get("fields")).?;
    const f = try fields.decode(Counter, a, fb);
    try testing.expect(f.n == 1 and eql(u8, f.note, "note"));
    const w = out.get("next").?.get("wait").?;
    try testing.expectEqualSlices(u8, (try tid(a, "child")).cid(), w.array[0].cid);
    try testing.expectEqualStrings("next", out.get("next").?.get("method").?.string);

    var v = cbor.MapBuilder.init(a);
    try v.put("value", cbor.string("child's"));
    var c = cbor.MapBuilder.init(a);
    try c.put("outcomes", .{ .array = try a.dupe(Value, &.{v.value()}) });
    var ca = cbor.MapBuilder.init(a);
    try ca.put("at", cbor.int(9));
    try ca.put("continuation", c.value());
    const out2 = try dispatch(Spec, a, try stepInput(a, "counter", "next", fb, ca.value()));
    const d = out2.get("next").?.get("done").?;
    try testing.expectEqual(@as(i128, 2), d.get("n").?.int);
    try testing.expectEqualStrings("child's", d.get("first").?.string);
    try testing.expectEqual(@as(u32, 2), (try fields.decode(Counter, a, Value.bytesOf(out2.get("fields")).?)).n);
}

test "program: an unknown class, an unknown method and a wait on a method the class lacks fail the run" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const arr = try requestArrival(a, "", null);
    try testing.expectError(error.Reported, dispatch(Spec, a, try stepInput(a, "nope", "start", null, arr)));
    try testing.expectEqualStrings("no class nope in this program", sk.errorText(error.Reported));
    try testing.expectError(error.Reported, dispatch(Spec, a, try stepInput(a, "counter", "later", null, arr)));
    try testing.expectEqualStrings("the class has no method later", sk.errorText(error.Reported));
    try testing.expectError(error.Reported, dispatch(Spec, a, try stepInput(a, "bad", "start", null, arr)));
    try testing.expectEqualStrings("wait: the class has no method nowhere", sk.errorText(error.Reported));
    try testing.expect(!Spec.classes.counter.has("later") and Spec.classes.counter.has("next"));
}

test "program: a check's verdict, a read's request, a call's input" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const key = [_]u8{3} ++ [_]u8{9} ** 32;
    const req = (try requestArrival(a, "b", key)).get("request").?;
    var self = cbor.MapBuilder.init(a);
    try self.put("handle", cbor.string("inst"));
    // A check: {pass: value} for a signed request, {refuse} for an unsigned one.
    var arg = cbor.MapBuilder.init(a);
    for (req.map) |e| if (!eql(u8, e.key, "passed")) try arg.put(e.key, e.value);
    try arg.put("row", .{ .map = &.{} });
    var in = cbor.MapBuilder.init(a);
    try in.put("kind", cbor.string("call"));
    try in.put("fn", cbor.string("passa"));
    try in.put("check", .{ .bool = true });
    try in.put("arg", .{ .bytes = try cbor.encode(a, arg.value()) });
    try in.put("self", self.value());
    const p = try dispatch(Spec, a, in.value());
    try testing.expectEqualStrings("yes", p.get("pass").?.string);
    var unsigned = cbor.MapBuilder.init(a);
    for (arg.value().map) |e| if (!eql(u8, e.key, "sender")) try unsigned.put(e.key, e.value);
    try in.put("arg", .{ .bytes = try cbor.encode(a, unsigned.value()) });
    const r = (try dispatch(Spec, a, in.value())).get("refuse").?;
    try testing.expectEqual(@as(i128, 401), r.get("status").?.int);
    try testing.expectEqualStrings("ERR_UNSIGNED", r.get("code").?.string);
    try testing.expectEqualStrings("inst", r.get("reason").?.string);
    try testing.expect((try verdictValue(a, .{ .pass = null })).get("pass").? == .null);
    try testing.expect((try verdictValue(a, .{ .refuse = .{ .status = 400, .reason = "x" } })).get("refuse").?.get("code") == null);
    // A read: the request with its passed list.
    var rd = cbor.MapBuilder.init(a);
    try rd.put("kind", cbor.string("call"));
    try rd.put("fn", cbor.string("readit"));
    try rd.put("read", .{ .bool = true });
    var rarg = cbor.MapBuilder.init(a);
    for (req.map) |e| try rarg.put(e.key, e.value);
    try rarg.put("row", .{ .map = &.{} });
    try rd.put("arg", .{ .bytes = try cbor.encode(a, rarg.value()) });
    const ra = try dispatch(Spec, a, rd.value());
    try testing.expectEqualStrings("/p", ra.get("path").?.string);
    try testing.expectEqual(@as(i128, 2), ra.get("passed").?.int);
    // A call: the whole input; an unknown function fails.
    var cl = cbor.MapBuilder.init(a);
    try cl.put("kind", cbor.string("call"));
    try cl.put("fn", cbor.string("callit"));
    try cl.put("arg", .{ .bytes = "x" });
    try testing.expectEqualStrings("x", (try dispatch(Spec, a, cl.value())).bytes);
    try cl.put("fn", cbor.string("other"));
    try testing.expectError(error.Reported, dispatch(Spec, a, cl.value()));
}

test "Next and the step output: done, and wait's CIDs and method" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var s: Step = .{ .a = a, .self = .{ .handle = "", .identity = null } };
    var ids = [_]ThreadId{ try tid(a, "1"), try tid(a, "2") };
    var name = "both".*;
    const w = try s.wait(&ids, &name);
    // Copied: the caller's array and name may be on its stack.
    ids[0] = try tid(a, "3");
    name[0] = 'x';
    const o = try output(a, "", w);
    const ws = o.get("next").?.get("wait").?.array;
    try testing.expectEqualSlices(u8, (try tid(a, "1")).cid(), ws[0].cid);
    try testing.expectEqualSlices(u8, (try tid(a, "2")).cid(), ws[1].cid);
    try testing.expectEqualStrings("both", o.get("next").?.get("method").?.string);
    const d = try output(a, "f", try s.done(@as(u8, 4)));
    try testing.expectEqual(@as(i128, 4), d.get("next").?.get("done").?.int);
    try testing.expectEqualStrings("f", d.get("fields").?.bytes);
}
