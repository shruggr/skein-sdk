//! The `skein` import namespace for the Zig programs (every app's classes, checks, reads and calls):
//! preview1 imports with f(…, out, cap) → n and `take` for a result that did not fit
//! (kernel-zig/src/program.zig), wrapped so a program says `sk.get(a, cid)` and gets the bytes or an
//! error whose message `lastError()` holds. Below the imports, what a program builds on them: events
//! (`emitEvent`), subscriptions (`on`), trees, the record readers.
//!
//! skein next, the step model (thread.zig, re-exported here): a program's entry is `sk.program`. A
//! thread is fields plus methods, a class (`sk.Class`); a step is one method run over the fields and
//! ONE arrival, ending done with a value or waiting on threads (`Step.wait`), the method named there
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
pub const Self = thread.Self;
pub const Header = thread.Header;
pub const Sender = thread.Sender;
pub const Failure = thread.Failure;
pub const Outcome = thread.Outcome;
pub const Request = thread.Request;
pub const Firing = thread.Firing;
pub const Arrival = thread.Arrival;
pub const Next = thread.Next;
pub const Step = thread.Step;
pub const Class = thread.Class;
pub const Check = thread.Check;
pub const CheckInput = thread.CheckInput;
pub const Refuse = thread.Refuse;
pub const Verdict = thread.Verdict;
pub const Read = thread.Read;
pub const header = thread.header;

/// The program's Io: one single-threaded WASI process, no concurrency.
pub fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

pub const raw = struct {
    pub extern "skein" fn input(out: [*]u8, cap: u32) i32;
    pub extern "skein" fn get(cid: [*]const u8, cid_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn put(data: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn putblock(cid: [*]const u8, cid_len: u32, data: [*]const u8, len: u32) i32;
    /// skein next: a thread of `class` (a class of the launching program's app) on `value`
    /// (dag-cbor) → its identity (a binary CID).
    pub extern "skein" fn launch(class: [*]const u8, class_len: u32, value: [*]const u8, value_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn head(name: [*]const u8, name_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn advance(name: [*]const u8, name_len: u32, tree: [*]const u8, tree_len: u32) i32;
    /// skein next: key work is a launched thread — a BRC-100 request frame → the signing thread's
    /// identity (the signer app's import: the kernel service `signer`).
    pub extern "skein" fn sign(frame: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn emit(msg: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn call(prog: [*]const u8, prog_len: u32, func: [*]const u8, func_len: u32, arg: [*]const u8, arg_len: u32, out: [*]u8, cap: u32) i32;
    /// 0.20.0 (shruggr/skein call permissions): a named in-VM call; the kernel checks the name.
    pub extern "skein" fn callAs(prog: [*]const u8, prog_len: u32, func: [*]const u8, func_len: u32, name: [*]const u8, name_len: u32, arg: [*]const u8, arg_len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn take(out: [*]u8, cap: u32) i32;
    pub extern "skein" fn @"error"(out: [*]u8, cap: u32) i32;
    pub extern "skein" fn events(q: [*]const u8, len: u32, out: [*]u8, cap: u32) i32;
    pub extern "skein" fn on(name: [*]const u8, name_len: u32, func: [*]const u8, func_len: u32) i32;
    pub extern "skein" fn off(name: [*]const u8, name_len: u32, func: [*]const u8, func_len: u32) i32;
    pub extern "skein" fn srv(service: [*]const u8, service_len: u32, path: [*]const u8, path_len: u32, rec: [*]const u8, rec_len: u32) i32;
};

/// A read of the event index (shruggr/skein 0.5.0): `query` {name | prefix, after?, limit?, latest?}
/// → [{name, place: {s, i, thread}, cid, record}], newest last (`after` is such a place).
///
/// The chain slice: `source` in the query (one path segment: another instance's handle, or
/// "chain") reads that source's facts instead → [{name, version: bytes, cid, record}] in key order
/// (name, then version; a newer version sorts after), `after` a version. A check, a read and a
/// kernel call may read a source; a step and a recheck are refused it. `sourceQuery` adds it.
/// A prefix read of another source is not held (a commit is not refused when it changes): a write
/// that depends on a fact reads that fact by name.
pub fn events(a: Allocator, query: Value) !Value {
    const q = try cbor.encode(a, query);
    return cbor.decode(a, try result(a, raw.events, .{ q.ptr, n32(q.len) }));
}

/// The chain slice: `query` (a map) with `source` set — for `events`, a read of that source's facts.
pub fn sourceQuery(a: Allocator, source: []const u8, query: Value) !Value {
    var m = cbor.MapBuilder.init(a);
    if (query == .map) for (query.map) |e| if (!std.mem.eql(u8, e.key, "source")) try m.put(e.key, e.value);
    try m.put("source", cbor.string(source));
    return m.value();
}

/// A service request (plan-host-events.md section 9): the kernel states the fact
/// `kernel/srv/<service>/<path>` under its own name, {kind: "event", event, app: "kernel", from: <the
/// calling app>, request: `record`}, listed on this step's update; the host's service of that name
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

/// The chain slice: subscribe `route` to `source`'s fact `fact` — the service request `sub`. Each
/// statement is a subscription of its own (another app's, or another route's, stays). When the step
/// ends without error the host's follower pings `route` with {source, fact} on each newer version;
/// the kernel checks the calling app's latest statement naming `route` is live, reads the fact itself
/// and hands the row's handler {source, name, version, cid, record}, each version once per route.
pub fn subscribe(a: Allocator, source: []const u8, fact: []const u8, route: []const u8) !void {
    return srv(a, SUB_SERVICE, try subscriptionPath(a, source, fact), try subscriptionRecord(a, route, false));
}

/// The chain slice: end the calling app's subscription of `route` to `source`'s fact `fact` (its
/// other routes, and other apps', stay).
pub fn unsubscribe(a: Allocator, source: []const u8, fact: []const u8, route: []const u8) !void {
    return srv(a, SUB_SERVICE, try subscriptionPath(a, source, fact), try subscriptionRecord(a, route, true));
}

/// `on(name, fn)` (shruggr/skein 0.5.2; skein next: always a class): `func` names a class of the
/// calling app — "<role>.<class>", or "<class>" for an app with one program — whose `start` runs on
/// each fact named `name` exactly that lands after this step, with `{firing: {name, record}}`. Kept
/// when the step ends without error; refused in a kernel call.
pub fn on(name: []const u8, func: []const u8) !void {
    if (raw.on(name.ptr, n32(name.len), func.ptr, n32(func.len)) < 0) return failed();
}

/// End the calling app's one subscription of `func` to `name` (shruggr/skein 0.5.3) — the same two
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

pub fn getBytes(a: Allocator, c: []const u8) ![]u8 {
    return result(a, raw.get, .{ c.ptr, n32(c.len) });
}

pub fn get(a: Allocator, c: []const u8) !Value {
    return cbor.decode(a, try getBytes(a, c));
}

/// A record, or null when the store does not have it (any other failure is an error).
pub fn getOpt(a: Allocator, c: []const u8) !?Value {
    const b = getBytes(a, c) catch |err| {
        if (err == error.ImportFailed and std.mem.startsWith(u8, lastError(), "not found")) return null;
        return err;
    };
    return cbor.decode(a, b) catch null;
}

pub fn put(a: Allocator, v: Value) ![]u8 {
    const bytes = try cbor.encode(a, v);
    return result(a, raw.put, .{ bytes.ptr, n32(bytes.len) });
}

pub fn putBlock(c: []const u8, bytes: []const u8) !void {
    if (raw.putblock(c.ptr, n32(c.len), bytes.ptr, n32(bytes.len)) < 0) return failed();
}

/// The CID a head names, or null.
pub fn head(a: Allocator, name: []const u8) !?[]u8 {
    const r = try result(a, raw.head, .{ name.ptr, n32(name.len) });
    return if (r.len == 0) null else r;
}

pub fn advance(name: []const u8, c: []const u8) !void {
    if (raw.advance(name.ptr, n32(name.len), c.ptr, n32(c.len)) < 0) return failed();
}

// There is no `subscribe` import (skein-sdk 0.3.0, shruggr/skein#77): the route table is the
// kernel's, changed by root's requests at a `kernel.route` row, never by a program import. (The
// chain slice's `subscribe` above is the service request `sub` through `srv`, not a route.)

/// Key work (skein next, design section 6): a BRC-100 request frame (8, 11, 12, 13, 15) → the
/// identity of the signing thread the kernel launched for it. The thread starts when this step
/// ends; the host answers it, the kernel checks the answer where it can and ends the thread with
/// it. Only the holder of the kernel service `signer` (the signer app) may call it; every other
/// program asks the signer app (lib/signer.zig) and waits on the thread (`Step.wait`).
pub fn sign(a: Allocator, frame: []const u8) ![]u8 {
    return result(a, raw.sign, .{ frame.ptr, n32(frame.len) });
}

/// Emit an event: `event` a map {event: <name>, …fields} — a fact under the emitting app's own name
/// → the event record's CID. Stated when this step ends without error; the host reads it from the
/// store. (A transaction reaches the network by an instance's commit of its BEEF: the broadcaster
/// reads each pending status fact the chain module writes.)
pub fn emitEvent(a: Allocator, event: Value) ![]u8 {
    const bytes = try cbor.encode(a, event);
    return result(a, raw.emit, .{ bytes.ptr, n32(bytes.len) });
}

/// An in-VM call: `prog`'s function `func` with `arg` → what it wrote to stdout.
pub fn call(a: Allocator, prog: []const u8, func: []const u8, arg: []const u8) ![]u8 {
    return result(a, raw.call, .{ prog.ptr, n32(prog.len), func.ptr, n32(func.len), arg.ptr, n32(arg.len) });
}

/// An in-VM call with dag-cbor in and out.
pub fn callValue(a: Allocator, prog: []const u8, func: []const u8, arg: Value) !Value {
    return cbor.decode(a, try call(a, prog, func, try cbor.encode(a, arg)));
}

/// A named in-VM call (0.20.0, shruggr/skein call permissions): the same call stating `name`. The
/// kernel runs it only when the calling app is approved to call the callee's app under that exact
/// name (the grants' `calls`); otherwise it fails (`lastError()` says why) and the callee does not
/// run. The callee reads the name with `asName(input)`.
pub fn callAs(a: Allocator, prog: []const u8, func: []const u8, name: []const u8, arg: []const u8) ![]u8 {
    return result(a, raw.callAs, .{ prog.ptr, n32(prog.len), func.ptr, n32(func.len), name.ptr, n32(name.len), arg.ptr, n32(arg.len) });
}

/// A named in-VM call with dag-cbor in and out.
pub fn callValueAs(a: Allocator, prog: []const u8, func: []const u8, name: []const u8, arg: Value) !Value {
    return cbor.decode(a, try callAs(a, prog, func, name, try cbor.encode(a, arg)));
}

/// The name a named call was made under, as the kernel checked it (a call input's `as`); null for a
/// call that stated none, and for every step.
pub fn asName(in: Value) ?[]const u8 {
    return Value.str(in.get("as"));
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

// ---------------------------------------------------------------- trees

// Trees are git objects byte for byte (kernel-zig/src/tree.zig): "tree
// <len>\0" then entries "<mode> <name>\0<20-byte sha1>"; a file is "blob
// <len>\0<bytes>". An entry's CID is CIDv1 git-raw (0x78) sha1 (0x11) over
// its sha1.

/// The empty tree: the object "tree 0\0" under CIDv1(git-raw, sha1).
pub const empty_tree_object = "tree 0\x00";
pub const empty_tree = [_]u8{ 0x01, 0x78, 0x11, 0x14 } ++ [_]u8{ 0x4b, 0x82, 0x5d, 0xc6, 0x42, 0xcb, 0x6e, 0xb9, 0xa0, 0x60, 0xe5, 0x4b, 0xf8, 0xd6, 0x92, 0x88, 0xfb, 0xee, 0x49, 0x04 };

/// Put the empty tree into the store (so it can be run over).
pub fn putEmptyTree() !void {
    try putBlock(&empty_tree, empty_tree_object);
}

/// The tree a `run` that names none starts from: the `main` head's, else
/// the empty tree (put into the store).
pub fn startTree(a: Allocator) ![]const u8 {
    if (try head(a, "main")) |t| return t;
    try putEmptyTree();
    return &empty_tree;
}

/// A git object's body, after checking its header "<kind> <len>\0".
fn gitBody(obj: []const u8, kind: []const u8) ?[]const u8 {
    const nul = std.mem.indexOfScalar(u8, obj, 0) orelse return null;
    const h = obj[0..nul];
    if (!std.mem.startsWith(u8, h, kind) or h.len < kind.len + 2 or h[kind.len] != ' ') return null;
    const digits = h[kind.len + 1 ..];
    for (digits) |d| if (d < '0' or d > '9') return null;
    const n = std.fmt.parseInt(usize, digits, 10) catch return null;
    if (n != obj.len - nul - 1) return null;
    return obj[nul + 1 ..];
}

pub const TreeEntry = struct { mode: []const u8, name: []const u8, cid: []const u8 };

/// A tree record's entries.
pub fn readTree(a: Allocator, tree: []const u8) ![]const TreeEntry {
    var b = gitBody(try getBytes(a, tree), "tree") orelse return report("not a git tree");
    var out = std.array_list.Managed(TreeEntry).init(a);
    while (b.len > 0) {
        const sp = std.mem.indexOfScalar(u8, b, ' ') orelse return report("truncated git tree");
        const z = std.mem.indexOfScalar(u8, b, 0) orelse return report("truncated git tree");
        if (z < sp or z + 21 > b.len) return report("truncated git tree");
        const c = try a.alloc(u8, 24);
        @memcpy(c[0..4], empty_tree[0..4]);
        @memcpy(c[4..], b[z + 1 .. z + 21]);
        try out.append(.{ .mode = b[0..sp], .name = b[sp + 1 .. z], .cid = c });
        b = b[z + 21 ..];
    }
    return out.items;
}

/// The content of the regular file at `path` ("a/b.md") in `tree`; null when
/// there is no such file (a missing entry, or not a file).
pub fn readFile(a: Allocator, tree: []const u8, path: []const u8) !?[]const u8 {
    var at = tree;
    var segs = std.mem.splitScalar(u8, std.mem.trim(u8, path, "/"), '/');
    while (segs.next()) |seg| {
        const last = segs.peek() == null;
        const found = for (try readTree(a, at)) |e| {
            if (std.mem.eql(u8, e.name, seg)) break e;
        } else return null;
        if (!last and !std.mem.eql(u8, found.mode, "40000")) return null;
        if (last and !std.mem.eql(u8, found.mode, "100644") and !std.mem.eql(u8, found.mode, "100755")) return null;
        at = found.cid;
    }
    return gitBody(try getBytes(a, at), "blob") orelse report("not a git blob");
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

/// A link field of a record: its CID, "" when absent or null; another type is an error.
pub fn linkField(v: Value, key: []const u8) ![]const u8 {
    const x = v.get(key) orelse return "";
    return switch (x) {
        .null => "",
        .cid => |c| c,
        else => fieldError(key, "a CID"),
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

test "asName: a named call's input carries `as`; a nameless one, and a step, none" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var m = cbor.MapBuilder.init(a);
    try m.put("kind", cbor.string("call"));
    try m.put("as", cbor.string("1/amm pool"));
    try std.testing.expectEqualStrings("1/amm pool", asName(m.value()).?);
    var n = cbor.MapBuilder.init(a);
    try n.put("kind", cbor.string("step"));
    try std.testing.expect(asName(n.value()) == null);
}

test "the chain slice: sourceQuery sets `source` on the events query; a subscription is the service request sub at <source>/<fact>, {route} stating it, {route, end: true} ending it" {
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
    try std.testing.expectEqualStrings("chain/chain/tx/ab", try subscriptionPath(a, "chain", "chain/tx/ab"));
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
