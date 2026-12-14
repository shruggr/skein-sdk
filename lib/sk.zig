//! The `skein` import namespace for the Zig programs (every app's classes, checks, reads and calls):
//! preview1 imports with f(…, out, cap) → n and `take` for a result that did not fit
//! (kernel-zig/src/program.zig). A program reaches them through the context it is handed (runtime
//! stage B, E10; thread.zig): `s.state(fact)` (→ its `sk.Id`), `s.stateId(name, id)`, `s.facts(query)`, `s.read(path)`, `s.list(dir)`,
//! `s.write(path, bytes)`, `s.remove(path)`, `s.call("<app>.<fn>", arg)`, `c.sign(frame)`, `s.submit(input)` (a BEEF, a proof or a header: `sk.Submission`),
//! `s.stateTyped(name, type, bytes)` — an error
//! whose message `lastError()` holds. Nothing here opens a block by its hash. Below the imports: the
//! service requests (`srv`, `subscribe`), subscriptions (`on`), the record readers.
//!
//! skein next, the step model (thread.zig, re-exported here): a program's entry is `sk.program`. A
//! thread is fields plus methods, a class (`sk.Class`); a step is one method run over the fields and
//! ONE arrival (what else it runs in it asks for: `context()`; the time is the clock's: `now()`), ending done with a value or waiting on threads (`Step.wait`), the method named there
//! running once all of them are at rest. Later work is `Step.launch` (a thread of a class of the
//! app), a wait, and `on(name, class)`. A thread's fields are the kernel's to hold (`fields`): there
//! are no kept records and no `await`.
const std = @import("std");
const cbor = @import("cbor");

pub const Value = cbor.Value;
pub const Allocator = std.mem.Allocator;

// The step model (thread.zig) and a thread's fields (fields.zig).
const thread = @import("thread.zig");
pub const fields = @import("fields.zig");
pub const ThreadId = thread.ThreadId;
pub const Id = thread.Id;
pub const Self = thread.Self;
pub const Header = thread.Header;
pub const Sender = thread.Sender;
pub const Failure = thread.Failure;
pub const Outcome = thread.Outcome;
pub const Request = thread.Request;
pub const RequestOf = thread.RequestOf;
pub const Firing = thread.Firing;
pub const Arrival = thread.Arrival;
pub const ArrivalOf = thread.ArrivalOf;
pub const Context = thread.Context;
pub const ContextOf = thread.ContextOf;
pub const contextOf = thread.contextOf;
pub const contextOfBody = thread.contextOfBody;
pub const StepRecord = thread.StepRecord;
pub const StepRecordOf = thread.StepRecordOf;
pub const StepFact = thread.StepFact;
pub const StepArrival = thread.StepArrival;
pub const StepArrivalOf = thread.StepArrivalOf;
pub const Opening = thread.Opening;
pub const stepRecordOf = thread.stepRecordOf;
pub const stepRecordAs = thread.stepRecordAs;
pub const openingOf = thread.openingOf;
pub const stepQuery = thread.stepQuery;
pub const threadQuery = thread.threadQuery;
pub const Next = thread.Next;
pub const Step = thread.Step;
pub const Class = thread.Class;
pub const Check = thread.Check;
pub const CheckInput = thread.CheckInput;
pub const CheckInputOf = thread.CheckInputOf;
pub const Refuse = thread.Refuse;
pub const Verdict = thread.Verdict;
pub const Submitted = thread.Submitted;
pub const Passed = thread.Passed;
pub const Submission = thread.Submission;
pub const Read = thread.Read;
pub const Door = thread.Door;
pub const DoorRequest = thread.DoorRequest;
pub const DoorInput = thread.DoorInput;
pub const DoorAnswer = thread.DoorAnswer;
pub const doors = thread.doors;
pub const Call = thread.Call;
pub const DirEntry = thread.DirEntry;
pub const header = thread.header;

/// The program's Io: one single-threaded WASI process, no concurrency.
pub fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

pub const raw = struct {
    pub extern "skein" fn input(out: [*]u8, cap: u32) i32;
    /// The running program's context (dag-cbor): in a step {thread, class, method, arrival, fields?,
    /// self}; in a call made from a step {thread, self}; in a check or a read {self} (thread.zig
    /// `Context`).
    pub extern "skein" fn context(out: [*]u8, cap: u32) i32;
    /// skein next: a thread of `class` (a class of the launching program's app) on `value`
    /// (dag-cbor) → its identity (a binary CID).
    pub extern "skein" fn launch(class: [*]const u8, class_len: u32, value: [*]const u8, value_len: u32, out: [*]u8, cap: u32) i32;
    /// skein next: key work is a launched thread — a BRC-100 request frame → the signing thread's
    /// identity (the signer app's import: the kernel service `signer`).
    pub extern "skein" fn sign(frame: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    /// A fact {event: "<app>/…", …} → the ID (CID) of its content (the map without `event`).
    pub extern "skein" fn state(rec: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    /// An ID handed into this step (see thread.zig `Step.stateId`) listed under a name → 0, or -1.
    pub extern "skein" fn stateId(name: [*]const u8, name_len: u32, id: [*]const u8, id_len: u32) i32;
    /// A typed fact: `bytes` mapped by the type module `type` (its binary CID) and listed under
    /// `name` → the stored form's ID (see thread.zig `Step.stateTyped`).
    pub extern "skein" fn stateTyped(name: [*]const u8, name_len: u32, type: [*]const u8, type_len: u32, bytes: [*]const u8, bytes_len: u32, out: [*]u8, cap: u32) i32;
    /// A function of an installed app by `ref` ("<app>.<fn>" or "<app>.<role>.<fn>").
    pub extern "skein" fn call(ref: [*]const u8, ref_len: u32, arg: [*]const u8, arg_len: u32, out: [*]u8, cap: u32) i32;
    /// The same, a named call (call permissions): the kernel checks the name.
    pub extern "skein" fn callAs(ref: [*]const u8, ref_len: u32, name: [*]const u8, name_len: u32, arg: [*]const u8, arg_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn take(out: [*]u8, cap: u32) i32;
    pub extern "skein" fn @"error"(out: [*]u8, cap: u32) i32;
    /// The fact index: {name | prefix, after?, limit?, latest?, source?: "chain"} → rows (dag-cbor).
    pub extern "skein" fn facts(q: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    /// Files by path: the first part names a head.
    pub extern "skein" fn read(path: [*]const u8, path_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn list(path: [*]const u8, path_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn write(path: [*]const u8, path_len: u32, data: [*]const u8, data_len: u32) i32;
    pub extern "skein" fn remove(path: [*]const u8, path_len: u32) i32;
    pub extern "skein" fn on(name: [*]const u8, name_len: u32, func: [*]const u8, func_len: u32) i32;
    pub extern "skein" fn off(name: [*]const u8, name_len: u32, func: [*]const u8, func_len: u32) i32;
    pub extern "skein" fn srv(service: [*]const u8, service_len: u32, path: [*]const u8, path_len: u32, rec: [*]const u8, rec_len: u32) i32;
    pub extern "skein" fn submit(object: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
};

/// The chain slice: `query` (a map) with `source` set — for a check's or a read's `facts`, a read of
/// the chain area's facts (`source` "chain"; the one source: no instance reads another, so the
/// kernel refuses any other as a malformed query): [{name, version: bytes, cid, record}] in key order
/// (name, then version; a newer version sorts after), `after` a version. A step is refused it. A
/// prefix read of the chain is not held (a commit is not refused when it changes): a write that
/// depends on a fact reads that fact by name.
pub fn sourceQuery(a: Allocator, source: []const u8, query: Value) !Value {
    var m = cbor.MapBuilder.init(a);
    if (query == .map) for (query.map) |e| if (!std.mem.eql(u8, e.key, "source")) try m.put(e.key, e.value);
    try m.put("source", cbor.string(source));
    return m.value();
}

/// A service request (plan-host-events.md section 9): the kernel states the fact
/// `kernel/srv/<service>/<path>` under its own name, {from: <the calling app>, request: `record`}, in
/// this step's facts; the host's service of that name
/// reads it from the store. No permission check, no answer, no thread. `service` is one name segment,
/// `path` not empty (with it, a fact's name); neither holds NUL. Only in a step: refused in a check,
/// a read row and a kernel call. Kept when the step ends without error.
pub fn srv(a: Allocator, service: []const u8, path: []const u8, record: Value) !void {
    const bytes = try cbor.encode(a, record);
    if (raw.srv(service.ptr, n32(service.len), path.ptr, n32(path.len), bytes.ptr, n32(bytes.len)) < 0) return failed();
}

/// The service a subscription is requested of.
pub const SUB_SERVICE = "sub";

/// A subscription's path: `<source>/<fact>` (`source` a handle or "chain"; `fact` the fact's full
/// name) — the kernel's fact `kernel/srv/sub/<source>/<fact>`.
pub fn subscriptionPath(a: Allocator, source: []const u8, fact: []const u8) ![]u8 {
    return std.mem.concat(a, u8, &.{ source, "/", fact });
}

/// A subscription request's record: {route} (`route` the app's event row the host pings when the
/// fact gets a newer version), or, `end`, {route, end: true} ending that route's subscription.
pub fn subscriptionRecord(a: Allocator, route: []const u8, end: bool) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("route", cbor.string(route));
    if (end) try m.put("end", .{ .bool = true });
    return m.value();
}

/// The chain slice: subscribe `route` to `source`'s fact `fact` (`source` an instance's handle, or
/// `chain`) — the service request `sub`. Each statement is a subscription of its own (another app's,
/// or another route's, stays). When the step ends without error the host's follower delivers to
/// `route` the source's latest version, then each change once, when it happens: from an instance the
/// fact itself (its version and record, read on the host's side); from the chain area a wake-up, the
/// kernel reading the chain's fact. The kernel checks the calling app's latest statement naming
/// `route` is live and the version is newer than the one the route took last (else 409, and that
/// delivery is done) — bookkeeping that proves nothing. From an instance the fact is then passed in
/// AS A REQUEST TO `route`, which names a request row (its path), and meets that row's door: a fact
/// that is a request record is handed to the door (the default door, `kernel.signed`: a signature
/// part that verifies is admitted once and its signer is the sender); anything else has no sender
/// and gets in only at a row whose role is `anyone`, judged by its checks. The checks and the handler get a firing {name: route, record: {source, name, version,
/// cid, record}, sender}. A refusal ends a delivery; nothing is offered again. No order is promised:
/// a version that arrives after a newer one was taken is refused as not newer.
pub fn subscribe(a: Allocator, source: []const u8, fact: []const u8, route: []const u8) !void {
    return srv(a, SUB_SERVICE, try subscriptionPath(a, source, fact), try subscriptionRecord(a, route, false));
}

/// The chain slice: end the calling app's subscription of `route` to `source`'s fact `fact` (its
/// other routes, and other apps', stay).
pub fn unsubscribe(a: Allocator, source: []const u8, fact: []const u8, route: []const u8) !void {
    return srv(a, SUB_SERVICE, try subscriptionPath(a, source, fact), try subscriptionRecord(a, route, true));
}

/// `on(name, fn)` (always a class): `func` names a class of the
/// calling app — "<role>.<class>", or "<class>" for an app with one program — whose `start` runs on
/// each fact named `name` exactly that lands after this step, with `{firing: {name, record}}`. Kept
/// when the step ends without error; refused in a kernel call.
pub fn on(name: []const u8, func: []const u8) !void {
    if (raw.on(name.ptr, n32(name.len), func.ptr, n32(func.len)) < 0) return failed();
}

/// End the calling app's one subscription of `func` to `name` — the same two
/// arguments as `on`; its other subscriptions to `name` stay. When the step ends without error;
/// refused in a kernel call.
pub fn off(name: []const u8, func: []const u8) !void {
    if (raw.off(name.ptr, n32(name.len), func.ptr, n32(func.len)) < 0) return failed();
}

var last_error: [2048]u8 = undefined;
var last_error_len: usize = 0;

/// The message of the import that failed last.
pub fn lastError() []const u8 {
    return last_error[0..last_error_len];
}

pub fn failed() error{ImportFailed} {
    const n = raw.@"error"(&last_error, last_error.len);
    last_error_len = if (n < 0) 0 else @min(@as(usize, @intCast(n)), last_error.len);
    return error.ImportFailed;
}

fn n32(x: usize) u32 {
    return @intCast(x);
}

/// Run an import that writes (out, cap), taking the held result when it did not fit.
pub fn result(a: Allocator, f: anytype, args: anytype) ![]u8 {
    var buf = try a.alloc(u8, 4096);
    const n = @call(.auto, f, args ++ .{ buf.ptr, @as(u32, @intCast(buf.len)) });
    if (n < 0) return failed();
    const len: usize = @intCast(n);
    if (len <= buf.len) return buf[0..len];
    buf = try a.alloc(u8, len);
    if (raw.take(buf.ptr, @intCast(len)) != n) return failed();
    return buf;
}

fn input(a: Allocator) !Value {
    return cbor.decode(a, try result(a, raw.input, .{}));
}

/// Write the run's answer (stdout) as dag-cbor.
fn answer(a: Allocator, v: Value) !void {
    try std.Io.File.stdout().writeStreamingAll(io(), try cbor.encode(a, v));
}

pub fn isKey(b: ?[]const u8) bool {
    const k = b orelse return false;
    return k.len == 33 and (k[0] == 2 or k[0] == 3);
}

pub fn unhex(a: Allocator, s: []const u8) ?[]u8 {
    if (s.len % 2 != 0) return null;
    const out = a.alloc(u8, s.len / 2) catch return null;
    _ = std.fmt.hexToBytes(out, s) catch return null;
    return out;
}

/// The program's entry (thread.zig): `pub fn main() u8 { return sk.program(.{ .classes = .{…},
/// .checks = .{…}, .reads = .{…}, .calls = .{…} }); }`. It reads the input, runs what it names and
/// writes the answer; an error writes its message (`errorText`) on stderr and exits 1.
pub fn program(comptime spec: anytype) u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.wasm_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    runProgram(spec, a) catch |e| {
        const err = std.Io.File.stderr();
        err.writeStreamingAll(io(), errorText(e)) catch {};
        err.writeStreamingAll(io(), "\n") catch {};
        return 1;
    };
    return 0;
}

fn runProgram(comptime spec: anytype, a: Allocator) !void {
    return answer(a, try thread.dispatch(spec, a, try input(a)));
}

var reported: []const u8 = "";

/// Fail with this message (the call's error, or the step's).
pub fn report(msg: []const u8) error{Reported} {
    reported = msg;
    return error.Reported;
}

/// The message of an error from this lib: an import's (`lastError`), a
/// report's, else the error's name.
pub fn errorText(err: anyerror) []const u8 {
    return switch (err) {
        error.ImportFailed => lastError(),
        error.Reported => reported,
        else => @errorName(err),
    };
}

/// Fail with "prefix: <err's message>" (a wrapped error).
pub fn wrap(a: Allocator, prefix: []const u8, err: anyerror) anyerror {
    if (err == error.OutOfMemory) return err;
    return report(try std.fmt.allocPrint(a, "{s}: {s}", .{ prefix, errorText(err) }));
}

/// An import's failure as the program's error: its message alone.
pub fn plain(err: anyerror) anyerror {
    return if (err == error.ImportFailed) report(lastError()) else err;
}

// ---------------------------------------------------------------- keys

/// An identity key as records hold it (#33): its 33 bytes, or hex text (a
/// JSON-form sender, kept as the sender made it); null when absent or null.
pub fn keyOf(a: Allocator, v: ?Value) !?[]const u8 {
    const x = v orelse return null;
    return switch (x) {
        .null => null,
        .bytes => |b| b,
        .string => |s| unhex(a, s) orelse report(try std.fmt.allocPrint(a, "identity key \"{s}\": not hex", .{s})),
        else => report("identity key: want bytes or hex"),
    };
}

// ---------------------------------------------------------------- reading records as the handlers' shapes

/// A text field of a record: "" when absent or null; another type is an error.
pub fn textField(v: Value, key: []const u8) ![]const u8 {
    const x = v.get(key) orelse return "";
    return switch (x) {
        .null => "",
        .string => |s| s,
        else => fieldError(key, "a string"),
    };
}

/// An integer field of a record: 0 when absent or null; another type is an error.
pub fn intField(v: Value, key: []const u8) !i128 {
    const x = v.get(key) orelse return 0;
    return switch (x) {
        .null => 0,
        .int => |i| i,
        else => fieldError(key, "an integer"),
    };
}

/// A list field of a record: empty when absent or null; another type is an error.
pub fn listField(v: Value, key: []const u8) ![]const Value {
    const x = v.get(key) orelse return &.{};
    return switch (x) {
        .null => &.{},
        .array => |l| l,
        else => fieldError(key, "a list"),
    };
}

var field_error: [160]u8 = undefined;

fn fieldError(key: []const u8, want: []const u8) error{Reported} {
    return report(std.fmt.bufPrint(&field_error, "{s}: not {s}", .{ key[0..@min(key.len, 100)], want }) catch "a field of the wrong type");
}

test "the chain slice: sourceQuery sets `source` on the facts query; a subscription is the service request sub at <source>/<fact>, {route} stating it, {route, end: true} ending it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string("chain/tip"));
    try q.put("latest", .{ .bool = true });
    try q.put("source", cbor.string("old"));
    const sq = try sourceQuery(a, "chain", q.value());
    try std.testing.expectEqualStrings("chain", sq.get("source").?.string);
    try std.testing.expectEqualStrings("chain/tip", sq.get("name").?.string);
    try std.testing.expectEqual(@as(usize, 3), sq.map.len);
    try std.testing.expectEqualStrings("sub", SUB_SERVICE);
    try std.testing.expectEqualStrings("chain/chain/proof/tx/ab", try subscriptionPath(a, "chain", "chain/proof/tx/ab"));
    const f = try subscriptionRecord(a, "txstatus/status", false);
    try std.testing.expectEqual(@as(usize, 1), f.map.len);
    try std.testing.expectEqualStrings("txstatus/status", f.get("route").?.string);
    const e = try subscriptionRecord(a, "x/heard", true);
    try std.testing.expectEqual(@as(usize, 2), e.map.len);
    try std.testing.expectEqualStrings("x/heard", e.get("route").?.string);
    try std.testing.expect(e.get("end").?.bool);
}

test {
    _ = thread;
    _ = fields;
}
