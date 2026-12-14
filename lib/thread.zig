//! A program as the kernel runs it (skein next, the step model): a thread is a kernel-held object,
//! FIELDS plus METHODS, a class. A step is one handler run and a pure function
//!
//!   (fields, ONE arrival) → (fields, the facts it stated, DONE(value) | WAIT(threads, method))
//!
//! One WASI run per step: `program` reads the input, finds the class and the method, decodes the
//! fields (zeroed on the first step, `start`) and the arrival, runs the method and writes
//! `{fields, next}`. A wait names the threads and the method that runs once all of them are at rest,
//! with their outcomes in the wait's order (`continuation`). A check answers a Verdict (pass, or the
//! request's answer itself); a read row's function answers {status, type?, headers?, body}; a called
//! function (app to app) answers a value.
//!
//! What a check's pass guarantees: a check's reads are held at the ADMITTING step only — that step's
//! write is refused, and the checks run again, if a fact a check read changed before it lands. The
//! handler runs at a LATER step (the thread's next, its own due call) and decides over the state it
//! reads there: `passed` is what a check saw, not a promise that it still holds.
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
//!   doors:   fn (*sk.Door, sk.DoorInput) anyerror!sk.DoorAnswer
//!   calls:   fn (*sk.Call, sk.Value) anyerror!sk.Value   (the argument, decoded)
//!
//! A method is handed its routing (the class and the method: `dispatch` calls it by name), its input
//! (the `Arrival`) and its thread's variables (the fields); nothing else. What else it runs in — the
//! thread's ID, the instance's handle and identity — it asks for (`context()`), and the time it reads
//! from the clock (`now()`).
//!
//! Every kernel call is a method of the context a function is handed (runtime stage B, E10): a step
//! (`Step`) and a called function (`Call`) state facts, look facts up, read and write files by path
//! and call other apps' functions; a check (`Check`) and a read row (`Read`) look up, read and call,
//! and write nothing (they have no such method). Every one has `context()` and `now()`. Nothing an app is handed or answered is a hash it
//! could open: files come by path (`read`, `list`), facts by name (`facts`), functions by
//! "<app>.<fn>" (`call`).
//!
//! A name is one program's check, read or called function, never two of them (checked at compile
//! time): a call made inside a check or a read carries that kind's flag, and the callee's table is
//! told by the name.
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

/// The ID of something the kernel handed (runtime stage B, objects): a request's package, a fact's
/// content — its CID, opaque: dag-cbor (CIDv1, sha2-256; 36 bytes), or a bitcoin block's or
/// transaction's (`bitcoin-block` / `bitcoin-tx`, double sha2-256; 37 bytes: a typed BEEF hands each
/// transaction's). `state` answers one; `stateId` lists one under a name with nothing stored, when the
/// kernel handed it into the step (the step's request or firing `id`, a `facts` row's `id`, what the
/// step stated, the ids a typed arrival's type resolved, the thread's opening arrival) or when it is
/// a ZERO HASH (`zero`: the digest all zero, "nothing is there").
pub const Id = struct {
    buf: [37]u8,
    len: u8,

    /// The codecs an ID's CID is in.
    pub const Codec = enum { dag_cbor, bitcoin_block, bitcoin_tx };

    const dag_cbor_prefix = [_]u8{ 0x01, 0x71, 0x12, 0x20 };
    const block_prefix = [_]u8{ 0x01, 0xb0, 0x01, 0x56, 0x20 };
    const tx_prefix = [_]u8{ 0x01, 0xb1, 0x01, 0x56, 0x20 };

    /// The id a CID names, or null when it is none of the codecs above.
    pub fn fromCid(c: []const u8) ?Id {
        const ok = (c.len == 36 and std.mem.eql(u8, c[0..4], &dag_cbor_prefix)) or
            (c.len == 37 and (std.mem.eql(u8, c[0..5], &block_prefix) or std.mem.eql(u8, c[0..5], &tx_prefix)));
        if (!ok) return null;
        var t: Id = .{ .buf = undefined, .len = @intCast(c.len) };
        @memcpy(t.buf[0..c.len], c);
        return t;
    }

    /// The zero hash of a codec: its CID with the digest all zero.
    pub fn zero(codec: Codec) Id {
        const p: []const u8 = switch (codec) {
            .dag_cbor => &dag_cbor_prefix,
            .bitcoin_block => &block_prefix,
            .bitcoin_tx => &tx_prefix,
        };
        var t: Id = .{ .buf = [_]u8{0} ** 37, .len = @intCast(p.len + 32) };
        @memcpy(t.buf[0..p.len], p);
        return t;
    }

    /// Whether it is a zero hash.
    pub fn isZero(t: *const Id) bool {
        return std.mem.allEqual(u8, t.buf[t.len - 32 .. t.len], 0);
    }

    /// The id a decoded link names (a `facts` row's `id`, a request's or a firing's): null when `v`
    /// is absent or no such CID (a source row has none).
    pub fn fromValue(v: ?Value) ?Id {
        return fromCid(Value.cidOf(v) orelse return null);
    }

    /// The CID's bytes.
    pub fn cid(t: *const Id) []const u8 {
        return t.buf[0..t.len];
    }
};

/// The instance a program runs in: its handle and its identity key.
pub const Self = struct { handle: []const u8, identity: ?[33]u8 };
pub const Header = struct { name: []const u8, value: []const u8 };
/// A request's proven sender: its key, and `scheme` the name of the door that proved it (the row's
/// door: "kernel.brc104", "kernel.full", or an app's "<app>.<fn>").
pub const Sender = struct { key: [33]u8, scheme: []const u8 };
pub const Failure = struct { kind: []const u8, message: []const u8 };
/// How a waited-on thread ended: its done value, or its failure.
pub const Outcome = union(enum) { value: Value, failed: Failure };

/// A request: the payload's fields (the path is the route), its proven sender (absent for an
/// unsigned request), what each of the row's checks passed on, in row order, and its ID (the
/// request package's; set on a step's arrival, null in a read). `passed` is what the checks saw at
/// the admitting step, not a promise that it still holds (the header). On a row naming the chain
/// app's check `chain.beef`, that check's entry in `passed` is the chain's pass, {txid}
/// (`Passed.of`).
///
/// `Body`: the body as the row hands it. A row that names no type hands the body's bytes
/// (`Request`, `Body = []const u8`). A row that names a type (`type: "<CID text of its module>"`)
/// hands the type's OBJECT — the body resolved, as the module's `hydrate` gives it — and `ids`, the
/// IDs the object resolved (the type's order), which `stateId` takes: a function declares the body
/// it takes by its parameter, `RequestOf(sk.Value)` (the object as a value) or `RequestOf(T)` (the
/// object decoded as `T` by the fields codec). A row that names no type hands no `ids`.
pub fn RequestOf(comptime B: type) type {
    return struct {
        pub const Body = B;
        method: []const u8,
        path: []const u8,
        query: []const u8,
        headers: []const Header,
        body: B,
        sender: ?Sender,
        passed: []const ?Value,
        id: ?Id = null,
        ids: []const Id = &.{},
    };
}

/// The request of a row that names no type: the body's bytes.
pub const Request = RequestOf([]const u8);

/// A fact delivered to an event row's handler or an `on` class: the name it came under, its record
/// (the fact's content), what the row's checks passed on (empty for an `on`), and the content's ID
/// (set on a step's arrival; null in a check). A subscription's delivery from another instance is
/// passed in as a request to its route (a request row) and meets that row's door: `name` is the
/// route, `record` the package {source, name, version, cid, record}, and `sender` who the door
/// proved when the fact is a request record (the default door: a signature part that verifies);
/// null for anything else (then only a row whose role is `anyone` admits it, its checks judging the
/// content).
pub const Firing = struct { name: []const u8, record: Value, passed: []const ?Value = &.{}, id: ?Id = null, sender: ?Sender = null };

/// What a step runs on: exactly one. `Body`: its request's body (RequestOf); a method declares it
/// by its parameter (`sk.ArrivalOf(sk.Value)` on a typed row), `sk.Arrival` for the bytes.
pub fn ArrivalOf(comptime B: type) type {
    return struct {
        pub const Body = B;
        kind: union(enum) {
            request: RequestOf(B),
            firing: Firing,
            launched: struct { value: Value },
            continuation: struct { outcomes: []const Outcome },
        },
    };
}

/// The arrival of a row that names no type.
pub const Arrival = ArrivalOf([]const u8);

/// What `context()` answers (plan-ka-step-context). In a step's own method: `thread` (its thread's
/// ID), `class`, `method`, `arrival` and `fields` (as the method was handed them: `fields` null on a
/// thread's first step) and `self` (the instance's handle and identity key). In a called function
/// made from a step: `thread` and `self`. In a check, a read and their calls: `self` only (no step
/// runs: no thread). No time: `now()` reads the clock. `Body`: the arrival's request body, as
/// ArrivalOf (`Step.contextAs`).
pub fn ContextOf(comptime B: type) type {
    return struct {
        thread: ?ThreadId = null,
        class: ?[]const u8 = null,
        method: ?[]const u8 = null,
        arrival: ?ArrivalOf(B) = null,
        fields: ?[]const u8 = null,
        self: Self,
    };
}

/// The context of a row that names no type.
pub const Context = ContextOf([]const u8);

/// How a step ends: done with a value, or waiting on threads, `method` running when all are in.
pub const Next = union(enum) {
    done: Value,
    wait: struct { threads: []const ThreadId, method: []const u8 },
};

/// One entry of a directory (`list`): a file or a directory directly under it; `size` a file's
/// length in bytes (0 for a directory).
pub const DirEntry = struct { name: []const u8, kind: enum { file, dir }, size: u64 };

/// What a method may do beside its fields: launch, end, draw random bytes; state facts, look facts
/// up, read and write files, call another app's function.
pub const Step = struct {
    a: Allocator,

    /// The step's context (`context()`): its thread, the routing, its input and fields, the
    /// instance's self.
    pub fn context(s: *Step) !Context {
        return kernel.context(s.a);
    }

    /// The same, its arrival's request body taken as `B` (a typed row's step: RequestOf).
    pub fn contextAs(s: *Step, comptime B: type) !ContextOf(B) {
        return contextOfBody(B, s.a, try sk.result(s.a, sk.raw.context, .{}));
    }

    /// The time in milliseconds: the instance's clock (the step's call's time, plus its fuel so far).
    pub fn now(s: *Step) i64 {
        _ = s;
        return kernel.now();
    }

    /// Launch a thread of `class` (a class of this program's app: "<class>", or "<role>.<class>")
    /// on `value` (a cbor.Value, or any type `fields` encodes): its `start` runs once this step's
    /// write lands, with `{launched: {value}}`.
    pub fn launch(s: *Step, class: []const u8, value: anytype) !ThreadId {
        return kernel.launch(s.a, class, value);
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

    /// State a fact: `fact` a map {event: "<app>/…", …fields}, under this app's own name; its
    /// content is the map without `event`. It lands with the step's write, or not at all (a failed
    /// step). The content's ID comes back.
    pub fn state(s: *Step, fact: Value) !Id {
        return kernel.state(s.a, fact);
    }

    /// State `id` under `name` (this app's own): nothing stored, nothing hashed. The kernel takes
    /// an ID it handed into this step — the step's request or firing `id`, the ids a typed arrival's
    /// type resolved, a `facts` row's `id` (its calls' included), what it stated — or the thread's
    /// opening arrival's, or a zero hash (`Id.zero`: nothing is there); any other fails.
    pub fn stateId(s: *Step, name: []const u8, id: Id) !void {
        _ = s;
        return kernel.stateId(name, id);
    }

    /// State a TYPED fact: `bytes` mapped into the store by the type module `type_cid` (the binary
    /// CID of its module, as a row names it: a type's generated `cid`), under `name` (this app's
    /// own). The kernel runs the module's `map` on the bytes, checks each block's hash, stores the
    /// blocks and lists the mapped form under `name`; a read of the fact hands the type's object.
    /// The stored form's ID comes back; the IDs the object resolved are handed to this step. A
    /// type's refusal fails the import.
    pub fn stateTyped(s: *Step, name: []const u8, type_cid: []const u8, bytes: []const u8) !Id {
        return kernel.stateTyped(s.a, name, type_cid, bytes);
    }

    /// Look facts up (`kernel.facts`): {name | prefix, after?: version, limit?, latest?} → the rows
    /// [{name, version: {tick, i}, record, id}] (`id` the content's: `Id.fromValue`), newest last,
    /// the facts this step stated so far included, each at version {i} ("this step, place i": its
    /// tick is the store's to give when it settles the step).
    pub fn facts(s: *Step, query: Value) !Value {
        return kernel.facts(s.a, query);
    }

    /// A file's bytes by a path whose first part names a head ("accounts/app/www/index.html"); this
    /// step's own earlier writes seen. Null: no file there.
    pub fn read(s: *Step, path: []const u8) !?[]u8 {
        return kernel.read(s.a, path);
    }

    /// A directory's entries by path, as `read`. Null: no directory there.
    pub fn list(s: *Step, dir: []const u8) !?[]DirEntry {
        return kernel.list(s.a, dir);
    }

    /// Write a file at `path`: "<this app>/<head>/<file path…>". The kernel makes the folders; the
    /// file lands with the step's write (the head `<app>/<head>` moves), or not at all.
    pub fn write(s: *Step, path: []const u8, bytes: []const u8) !void {
        _ = s;
        return kernel.write(path, bytes);
    }

    /// Remove the file at `path` (under this app's name, as `write`).
    pub fn remove(s: *Step, path: []const u8) !void {
        _ = s;
        return kernel.remove(path);
    }

    /// Call another app's function `ref` ("<app>.<fn>", or "<app>.<role>.<fn>") with `arg` (a
    /// cbor.Value, or any type `fields` encodes): its answer. It runs inside this step, and what it
    /// states and writes lands with the step.
    pub fn call(s: *Step, ref: []const u8, arg: anytype) !Value {
        return kernel.call(s.a, ref, null, arg);
    }

    /// The same call stating `name`: the kernel runs it only when this app is approved to call the
    /// callee's app under that exact name (the grants' `calls`).
    pub fn callAs(s: *Step, ref: []const u8, name: []const u8, arg: anytype) !Value {
        return kernel.call(s.a, ref, name, arg);
    }

    /// Hand the chain a SUBMISSION (the kernel's one chain call): a BEEF object, a proof (a txid
    /// and its BUMP's object), or a header's 80 bytes (`Submission`). The chain checks it and works
    /// out what it would record, and that rides this step's write — all of it lands with the step,
    /// or none of it (a failed step lands nothing of it). Passed: a BEEF's {txid}, a proof's {txid,
    /// height}, a header's {height} (`Passed`). Refused: the chain's word (ERR_SPENT, ERR_HELD,
    /// ERR_BEEF, ERR_PROOF, ERR_HEADER, …). Any number per step; a later BEEF may spend what an
    /// earlier one of the step carried. Only an app holding the kernel service `chain` (the chain
    /// app); a step's submit states no fact: what the app follows it states itself.
    pub fn submit(s: *Step, input: Submission) !Submitted {
        return kernel.submit(s.a, try input.encode(s.a));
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

        /// Run `method` over the fields (`bytes`, null on the first step) and `arrival` (as handed:
        /// decoded with the body the method declares, ArrivalOf): the step's output {fields, next}.
        pub fn run(a: Allocator, method: []const u8, bytes: ?[]const u8, arrival: Value, s: *Step) !Value {
            var f: F = std.mem.zeroes(F);
            if (bytes) |b| f = fields.decode(F, a, b) catch |e| return if (e == error.OutOfMemory) e else sk.report("the thread's fields do not decode as the class's");
            inline for (names) |m| if (eql(u8, m.name, method)) {
                const A = @typeInfo(@TypeOf(@field(methods, m.name))).@"fn".params[1].type.?;
                const arr = try arrivalAs(A.Body, a, arrival);
                const next = try @field(methods, m.name)(&f, arr, s);
                if (next == .wait and !has(next.wait.method)) return sk.report(try std.fmt.allocPrint(a, "wait: the class has no method {s}", .{next.wait.method}));
                return output(a, try fields.encode(a, f), next);
            };
            return sk.report(try std.fmt.allocPrint(a, "the class has no method {s}", .{method}));
        }
    };
}

/// A check's context: the instance. It looks up, reads and calls; it writes nothing.
pub const Check = struct {
    a: Allocator,

    /// The check's context: `self` (no step runs: no thread).
    pub fn context(c: *Check) !Context {
        return kernel.context(c.a);
    }
    /// As `Step.now`: the arrival's time, plus the check's fuel so far.
    pub fn now(c: *Check) i64 {
        _ = c;
        return kernel.now();
    }

    /// As `Step.facts` (with `source` "chain" in the query: the chain area's facts, [{name,
    /// version, cid, record}]; no other source: no instance reads another).
    pub fn facts(c: *Check, query: Value) !Value {
        return kernel.facts(c.a, query);
    }
    /// As `Step.read`, over the committed state.
    pub fn read(c: *Check, path: []const u8) !?[]u8 {
        return kernel.read(c.a, path);
    }
    /// As `Step.list`, over the committed state.
    pub fn list(c: *Check, dir: []const u8) !?[]DirEntry {
        return kernel.list(c.a, dir);
    }
    /// As `Step.call`: the callee writes nothing either.
    pub fn call(c: *Check, ref: []const u8, arg: anytype) !Value {
        return kernel.call(c.a, ref, null, arg);
    }
    /// As `Step.submit`: what the chain would record rides the write of the step that admits the
    /// request. A BEEF's pass on a typed row: that step follows the transaction — it states
    /// `<app>/tx/<txid hex>` (this app's), the request's body typed with the row's type; a BEEF on a
    /// row that names no type fails the import.
    pub fn submit(c: *Check, input: Submission) !Submitted {
        return kernel.submit(c.a, try input.encode(c.a));
    }
};

/// What a check is handed: a request row's request (no `passed`: checks run before the handler), or
/// an event row's firing. `Body`: the request's body as the row hands it (RequestOf); a check
/// declares it by its parameter, `sk.CheckInputOf(sk.Value)` on a typed row (with `ids`),
/// `sk.CheckInput` for the bytes.
pub fn CheckInputOf(comptime B: type) type {
    return struct {
        pub const Body = B;
        method: []const u8 = "",
        path: []const u8 = "",
        query: []const u8 = "",
        headers: []const Header = &.{},
        body: B = emptyBody(B),
        ids: []const Id = &.{},
        sender: ?Sender = null,
        row: Value,
        firing: ?Firing = null,
    };
}

/// The check input of a row that names no type.
pub const CheckInput = CheckInputOf([]const u8);

/// A body when none is handed (an event row's check): "" for the bytes, null for a value, else
/// zeroed.
fn emptyBody(comptime B: type) B {
    if (B == []const u8) return "";
    if (B == Value) return .null;
    return std.mem.zeroes(B);
}

pub const Refuse = struct {
    status: u16,
    code: ?[]const u8 = null,
    reason: []const u8,

    /// The standard error as a response (a check's `.refuse`; any answer with no shape of its own):
    /// {status, type: "application/json", headers: {}, body: the JSON bytes
    /// {"status":"error","code":<code>,"description":<reason>}} (`code` left out when there is none)
    /// — byte for byte the kernel's own refusals (skein kernel-zig scheduler.zig Refusal.response),
    /// its strings written as JSON.stringify writes them (std's encodeJsonString, as the kernel's
    /// json.quote).
    pub fn response(r: Refuse, a: Allocator) !Value {
        var w: std.Io.Writer.Allocating = .init(a);
        w.writer.writeAll("{\"status\":\"error\",") catch return error.OutOfMemory;
        if (r.code) |c| {
            w.writer.writeAll("\"code\":") catch return error.OutOfMemory;
            std.json.Stringify.encodeJsonString(c, .{}, &w.writer) catch return error.OutOfMemory;
            w.writer.writeByte(',') catch return error.OutOfMemory;
        }
        w.writer.writeAll("\"description\":") catch return error.OutOfMemory;
        std.json.Stringify.encodeJsonString(r.reason, .{}, &w.writer) catch return error.OutOfMemory;
        w.writer.writeByte('}') catch return error.OutOfMemory;
        var m = cbor.MapBuilder.init(a);
        try m.put("status", cbor.int(r.status));
        try m.put("type", cbor.string("application/json"));
        try m.put("headers", .{ .map = &.{} });
        try m.put("body", .{ .bytes = w.written() });
        return m.value();
    }
};
/// What `submit` hands the chain, crossing as dag-cbor {beef: <object>} | {proof: {txid, bump}} |
/// {header: bytes(80)}:
///   beef    a BEEF object (its dag-cbor): an `sk.Value` as a row of the BEEF type hands it, or
///           the chain package's `chain.record.Object` (`beef(a, object)` takes either: any value
///           with `encode(Allocator) ![]u8`)
///   proof   a transaction's txid (internal order) and its BUMP's object ({height, levels}: as a
///           row of the BUMP type hands it)
///   header  a header's 80 bytes
pub const Submission = union(enum) {
    beef: []const u8,
    proof: struct { txid: [32]u8, bump: Value },
    header: []const u8,

    /// A BEEF object's submission.
    pub fn beefOf(a: Allocator, object: anytype) !Submission {
        return .{ .beef = try objectBytes(a, object) };
    }

    fn encode(sub: Submission, a: Allocator) ![]u8 {
        var m = cbor.MapBuilder.init(a);
        switch (sub) {
            .beef => |b| try m.put("beef", cbor.decode(a, b) catch return sk.report("submit: the BEEF object is not dag-cbor")),
            .proof => |p| {
                var q = cbor.MapBuilder.init(a);
                try q.put("txid", .{ .bytes = try a.dupe(u8, &p.txid) });
                try q.put("bump", p.bump);
                try m.put("proof", q.value());
            },
            .header => |h| try m.put("header", .{ .bytes = h }),
        }
        return cbor.encode(a, m.value());
    }
};

/// What the chain passed (`submit`; a check passes it on in `Request.passed` as it chooses): a
/// BEEF's {txid} (its subject's, internal order; its display hex names `chain/tx/<txid hex>`), a
/// proof's {txid, height} (the height of the block that proves it on our best chain), a header's
/// {height} (our best chain's at that height).
pub const Passed = struct {
    txid: ?[32]u8 = null,
    height: ?u64 = null,

    /// The pass a value is — {txid?: bytes(32), height?}, at least one — or null: not one.
    pub fn of(v: ?Value) ?Passed {
        const p = v orelse return null;
        if (p != .map) return null;
        var out: Passed = .{};
        if (p.get("txid")) |t| {
            const b = Value.bytesOf(t) orelse return null;
            if (b.len != 32) return null;
            out.txid = b[0..32].*;
        }
        if (p.get("height")) |h| out.height = std.math.cast(u64, Value.intOf(h) orelse return null) orelse return null;
        if (out.txid == null and out.height == null) return null;
        return out;
    }

    /// The pass as a value, {txid?, height?} (a check hands it on as it is).
    pub fn value(p: Passed, a: Allocator) !Value {
        var m = cbor.MapBuilder.init(a);
        if (p.txid) |t| try m.put("txid", .{ .bytes = try a.dupe(u8, &t) });
        if (p.height) |h| try m.put("height", cbor.int(@as(i64, @intCast(h))));
        return m.value();
    }
};
/// What `submit` came to: passed, or the chain's refusal as it is.
pub const Submitted = union(enum) { pass: Passed, refused: Refuse };
/// A check's answer: pass, handing `value` on to the handler (`passed`); or the request's answer,
/// nothing written — `response`, the check's own {status, type?, headers?, body} (the shape a
/// handler's done value has), given to the client as it is, or `refuse`, the standard error
/// (`Refuse.response`). A pass holds at the admitting step only (the header).
pub const Verdict = union(enum) { pass: ?Value, refuse: Refuse, response: Value };

/// A read row's context: the instance and the row. It looks up, reads and calls; it writes nothing.
pub const Read = struct {
    a: Allocator,
    row: Value,

    /// The read's context: `self` (no step runs: no thread).
    pub fn context(r: *Read) !Context {
        return kernel.context(r.a);
    }
    /// As `Step.now`: the arrival's time, plus the read's fuel so far.
    pub fn now(r: *Read) i64 {
        _ = r;
        return kernel.now();
    }

    /// As `Check.facts`.
    pub fn facts(r: *Read, query: Value) !Value {
        return kernel.facts(r.a, query);
    }
    /// As `Check.read`.
    pub fn read(r: *Read, path: []const u8) !?[]u8 {
        return kernel.read(r.a, path);
    }
    /// As `Check.list`.
    pub fn list(r: *Read, dir: []const u8) !?[]DirEntry {
        return kernel.list(r.a, dir);
    }
    /// As `Check.call`.
    pub fn call(r: *Read, ref: []const u8, arg: anytype) !Value {
        return kernel.call(r.a, ref, null, arg);
    }
};

/// A DOOR: the filter the kernel runs on a request when its row names it (`door: "<app>.<fn>"`),
/// before the row's role, its type and its checks. It is handed the request as it arrived and builds
/// the request the row goes on with (`DoorAnswer.admit`): what it keeps is what is stored, what the
/// type maps and the checks and the handler see. It may name an identity (the proven sender the row's
/// role is gated with); a door of an app does no key work (it has no way to ask the wallet). It runs
/// as a check runs: deterministic, it looks up, reads and calls, and writes nothing. The kernel's own
/// doors are `kernel.brc104` and `kernel.full` (a row that names no door gets `kernel.full`).
pub const Door = struct {
    a: Allocator,

    /// The door's context: `self` (no step runs: no thread).
    pub fn context(d: *Door) !Context {
        return kernel.context(d.a);
    }
    /// As `Step.now`: the arrival's time, plus the door's fuel so far.
    pub fn now(d: *Door) i64 {
        _ = d;
        return kernel.now();
    }
    /// As `Check.facts`.
    pub fn facts(d: *Door, query: Value) !Value {
        return kernel.facts(d.a, query);
    }
    /// As `Check.read`.
    pub fn read(d: *Door, path: []const u8) !?[]u8 {
        return kernel.read(d.a, path);
    }
    /// As `Check.list`.
    pub fn list(d: *Door, dir: []const u8) !?[]DirEntry {
        return kernel.list(d.a, dir);
    }
    /// As `Check.call`.
    pub fn call(d: *Door, ref: []const u8, arg: anytype) !Value {
        return kernel.call(d.a, ref, null, arg);
    }
};

/// A request as a door is handed it and answers it: {method, path, query, headers, body}. Handed:
/// the path as signed (not rebased on the route), every header the host gave (names lower-cased), the
/// body's bytes.
pub const DoorRequest = struct {
    method: []const u8,
    path: []const u8,
    query: []const u8,
    headers: []const Header,
    body: []const u8,
};

/// What a door is handed: the request as it arrived, the record's signature part as it came (null:
/// none), and the row that names the door.
pub const DoorInput = struct {
    request: DoorRequest,
    signature: ?Value = null,
    row: Value,
};

/// A door's answer: the request built (and the identity it proved, if any), or a refusal.
pub const DoorAnswer = union(enum) {
    admit: struct { request: DoorRequest, identity: ?[33]u8 = null },
    refuse: Refuse,
};

/// Doors the SDK provides, for an app to serve under its own name (`.doors = .{ .<fn> = sk.doors.<door> }`
/// in its program, `door: "<app>.<fn>"` on its rows).
pub const doors = struct {
    /// The no-headers door, for internally produced requests: no identity, no headers kept; the
    /// method, path, query and body as they arrived.
    pub fn noHeaders(_: *Door, in: DoorInput) anyerror!DoorAnswer {
        var r = in.request;
        r.headers = &.{};
        return .{ .admit = .{ .request = r } };
    }
};

/// A called function's context (`fn (c: *sk.Call, arg: sk.Value) anyerror!sk.Value`): it runs
/// inside its caller's step (or check, or read), answers at once and cannot wait; what it states and
/// writes lands with that step, under this app's name (the kernel refuses a write when the caller is
/// a check or a read). It may start work and answer the thread as a value. `as`: the name the call
/// was made under, as the kernel checked it; null for an unnamed call.
pub const Call = struct {
    a: Allocator,
    as: ?[]const u8 = null,

    /// The call's context: `thread` (made from a step: that step's thread) and `self`.
    pub fn context(c: *Call) !Context {
        return kernel.context(c.a);
    }
    /// As `Step.now`: the clock of the step (or check, or read) it runs in.
    pub fn now(c: *Call) i64 {
        _ = c;
        return kernel.now();
    }

    /// As `Step.launch`.
    pub fn launch(c: *Call, class: []const u8, value: anytype) !ThreadId {
        return kernel.launch(c.a, class, value);
    }
    /// As `Step.random`.
    pub fn random(c: *Call, out: []u8) void {
        _ = c;
        _ = std.os.wasi.random_get(out.ptr, out.len);
    }
    /// As `Step.state`.
    pub fn state(c: *Call, fact: Value) !Id {
        return kernel.state(c.a, fact);
    }
    /// As `Step.stateId`.
    pub fn stateId(c: *Call, name: []const u8, id: Id) !void {
        _ = c;
        return kernel.stateId(name, id);
    }
    /// As `Step.stateTyped`.
    pub fn stateTyped(c: *Call, name: []const u8, type_cid: []const u8, bytes: []const u8) !Id {
        return kernel.stateTyped(c.a, name, type_cid, bytes);
    }
    /// As `Step.facts`.
    pub fn facts(c: *Call, query: Value) !Value {
        return kernel.facts(c.a, query);
    }
    /// As `Step.read`.
    pub fn read(c: *Call, path: []const u8) !?[]u8 {
        return kernel.read(c.a, path);
    }
    /// As `Step.list`.
    pub fn list(c: *Call, dir: []const u8) !?[]DirEntry {
        return kernel.list(c.a, dir);
    }
    /// As `Step.write`.
    pub fn write(c: *Call, path: []const u8, bytes: []const u8) !void {
        _ = c;
        return kernel.write(path, bytes);
    }
    /// As `Step.remove`.
    pub fn remove(c: *Call, path: []const u8) !void {
        _ = c;
        return kernel.remove(path);
    }
    /// As `Step.call`.
    pub fn call(c: *Call, ref: []const u8, arg: anytype) !Value {
        return kernel.call(c.a, ref, null, arg);
    }
    /// As `Step.callAs`.
    pub fn callAs(c: *Call, ref: []const u8, name: []const u8, arg: anytype) !Value {
        return kernel.call(c.a, ref, name, arg);
    }
    /// As `Step.submit` (from a check: as `Check.submit`): part of the caller's step or check.
    pub fn submit(c: *Call, input: Submission) !Submitted {
        return kernel.submit(c.a, try input.encode(c.a));
    }

    /// Key work (design section 6): a BRC-100 request frame (8, 11, 12, 13, 15) → the identity of
    /// the signing thread the kernel launches for it when the step ends; its one step asks the
    /// instance's wallet, and the kernel checks the answer where it can. Only the holder of the kernel service `signer` (the
    /// signer app) may; every other program asks the signer app (lib/signer.zig) and waits on the
    /// thread. Refused in a check and a read.
    pub fn sign(c: *Call, frame: []const u8) !ThreadId {
        const t = try sk.result(c.a, sk.raw.sign, .{ frame.ptr, n32(frame.len) });
        return ThreadId.fromCid(t) orelse sk.report("sign: the kernel answered no thread id");
    }
};

/// The kernel calls behind the contexts' methods (the raw imports, sk.raw).
/// A BEEF object's dag-cbor (`submit`): an `sk.Value` encoded, or a value's own `encode(Allocator)`
/// (the chain package's `chain.record.Object`).
fn objectBytes(a: Allocator, object: anytype) ![]const u8 {
    if (@TypeOf(object) == Value) return cbor.encode(a, object);
    return object.encode(a);
}

const kernel = struct {
    fn context(a: Allocator) !Context {
        return contextOf(a, try sk.result(a, sk.raw.context, .{}));
    }

    /// The WASI clock (realtime; the kernel gives every clock the same time), in milliseconds.
    fn now() i64 {
        var t: u64 = 0;
        _ = std.os.wasi.clock_time_get(.REALTIME, 1, &t);
        return @intCast(t / std.time.ns_per_ms);
    }

    fn launch(a: Allocator, class: []const u8, value: anytype) !ThreadId {
        const bytes = try cbor.encode(a, try fields.toValue(a, value));
        const c = try sk.result(a, sk.raw.launch, .{ class.ptr, n32(class.len), bytes.ptr, n32(bytes.len) });
        return ThreadId.fromCid(c) orelse sk.report("launch: the kernel answered no thread id");
    }

    fn state(a: Allocator, fact: Value) !Id {
        const bytes = try cbor.encode(a, fact);
        const c = try sk.result(a, sk.raw.state, .{ bytes.ptr, n32(bytes.len) });
        return Id.fromCid(c) orelse sk.report("state: the kernel answered no id");
    }

    fn stateId(name: []const u8, id: Id) !void {
        const c = id.cid();
        if (sk.raw.stateId(name.ptr, n32(name.len), c.ptr, n32(c.len)) < 0) return sk.failed();
    }

    fn stateTyped(a: Allocator, name: []const u8, type_cid: []const u8, bytes: []const u8) !Id {
        const c = try sk.result(a, sk.raw.stateTyped, .{ name.ptr, n32(name.len), type_cid.ptr, n32(type_cid.len), bytes.ptr, n32(bytes.len) });
        return Id.fromCid(c) orelse sk.report("stateTyped: the kernel answered no id");
    }

    fn facts(a: Allocator, query: Value) !Value {
        const q = try cbor.encode(a, query);
        return cbor.decode(a, try sk.result(a, sk.raw.facts, .{ q.ptr, n32(q.len) }));
    }

    /// The kernel answers "not found…" when there is no file (or no directory) at a path.
    fn absent(err: anyerror) bool {
        return err == error.ImportFailed and std.mem.startsWith(u8, sk.lastError(), "not found");
    }

    fn read(a: Allocator, path: []const u8) !?[]u8 {
        return sk.result(a, sk.raw.read, .{ path.ptr, n32(path.len) }) catch |e| if (absent(e)) null else e;
    }

    fn list(a: Allocator, dir: []const u8) !?[]DirEntry {
        const bytes = sk.result(a, sk.raw.list, .{ dir.ptr, n32(dir.len) }) catch |e| return if (absent(e)) null else e;
        return try entriesOf(a, bytes);
    }

    fn write(path: []const u8, bytes: []const u8) !void {
        if (sk.raw.write(path.ptr, n32(path.len), bytes.ptr, n32(bytes.len)) < 0) return sk.failed();
    }

    fn remove(path: []const u8) !void {
        if (sk.raw.remove(path.ptr, n32(path.len)) < 0) return sk.failed();
    }

    fn submit(a: Allocator, object: []const u8) !Submitted {
        const out = try sk.result(a, sk.raw.submit, .{ object.ptr, n32(object.len) });
        const v = cbor.decode(a, out) catch return sk.report("submit: the answer is not dag-cbor");
        if (v.get("refused")) |r| return .{ .refused = .{
            .status = std.math.cast(u16, Value.intOf(r.get("status")) orelse 0) orelse 0,
            .code = Value.str(r.get("code")),
            .reason = Value.str(r.get("reason")) orelse "",
        } };
        const p = v.get("pass") orelse return sk.report("submit: the answer is neither pass nor refused");
        return .{ .pass = Passed.of(p) orelse return sk.report("submit: the pass is not {txid?: bytes(32), height?}") };
    }

    fn call(a: Allocator, ref: []const u8, name: ?[]const u8, arg: anytype) !Value {
        const b = try cbor.encode(a, try fields.toValue(a, arg));
        const out = if (name) |n|
            try sk.result(a, sk.raw.callAs, .{ ref.ptr, n32(ref.len), n.ptr, n32(n.len), b.ptr, n32(b.len) })
        else
            try sk.result(a, sk.raw.call, .{ ref.ptr, n32(ref.len), b.ptr, n32(b.len) });
        return cbor.decode(a, out) catch sk.report(try std.fmt.allocPrint(a, "call {s}: the answer is not dag-cbor", .{ref}));
    }
};

/// A `list` answer, dag-cbor [{name, kind: "file" | "dir", size}], as entries.
fn entriesOf(a: Allocator, bytes: []const u8) ![]DirEntry {
    const v = cbor.decode(a, bytes) catch return sk.report("list: the answer is not dag-cbor");
    if (v != .array) return sk.report("list: the answer is not a list");
    const out = try a.alloc(DirEntry, v.array.len);
    for (v.array, out) |e, *o| {
        const kind = Value.str(e.get("kind")) orelse return sk.report("list: an entry names no kind");
        o.* = .{
            .name = Value.str(e.get("name")) orelse return sk.report("list: an entry names no name"),
            .kind = if (eql(u8, kind, "file")) .file else if (eql(u8, kind, "dir")) .dir else return sk.report("list: an entry is neither file nor dir"),
            .size = std.math.cast(u64, Value.intOf(e.get("size")) orelse 0) orelse 0,
        };
    }
    return out;
}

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
/// check's verdict, a read's answer, a called function's value. A call input flagged `check` (or
/// `read`) naming one of the program's checks (reads) is that check (read); any other call input is
/// a called function's (one made inside a check or a read keeps that kind's flag).
pub fn dispatch(comptime spec: anytype, a: Allocator, in: Value) !Value {
    comptime distinctNames(spec);
    const kind = Value.str(in.get("kind")) orelse return sk.report("the input names no kind");
    if (eql(u8, kind, "step")) {
        const class = Value.str(in.get("class")) orelse return sk.report("the step names no class");
        const method = Value.str(in.get("method")) orelse return sk.report("the step names no method");
        const bytes: ?[]const u8 = if (in.get("fields")) |x| (Value.bytesOf(x) orelse return sk.report("the step's fields are not bytes")) else null;
        const arrival = in.get("arrival") orelse return sk.report("the step names no arrival");
        var s: Step = .{ .a = a };
        if (@hasField(@TypeOf(spec), "classes")) {
            inline for (@typeInfo(@TypeOf(spec.classes)).@"struct".fields) |c| if (eql(u8, c.name, class))
                return @field(spec.classes, c.name).run(a, method, bytes, arrival, &s);
        }
        return sk.report(try std.fmt.allocPrint(a, "no class {s} in this program", .{class}));
    }
    if (!eql(u8, kind, "call")) return sk.report(try std.fmt.allocPrint(a, "no input of kind {s}", .{kind}));
    const func = Value.str(in.get("fn")) orelse return sk.report("the call names no function");
    if (flag(in, "check") and @hasField(@TypeOf(spec), "checks")) {
        inline for (@typeInfo(@TypeOf(spec.checks)).@"struct".fields) |f| if (eql(u8, f.name, func)) {
            var c: Check = .{ .a = a };
            const I = @typeInfo(@TypeOf(@field(spec.checks, f.name))).@"fn".params[1].type.?;
            return verdictValue(a, try @field(spec.checks, f.name)(&c, try checkInputAs(I.Body, a, try argOf(a, in))));
        };
    }
    if (flag(in, "door") and @hasField(@TypeOf(spec), "doors")) {
        inline for (@typeInfo(@TypeOf(spec.doors)).@"struct".fields) |f| if (eql(u8, f.name, func)) {
            var d: Door = .{ .a = a };
            return doorAnswerValue(a, try @field(spec.doors, f.name)(&d, try doorInputOf(a, try argOf(a, in))));
        };
    }
    if (flag(in, "read") and @hasField(@TypeOf(spec), "reads")) {
        inline for (@typeInfo(@TypeOf(spec.reads)).@"struct".fields) |f| if (eql(u8, f.name, func)) {
            const arg = try argOf(a, in);
            var r: Read = .{ .a = a, .row = arg.get("row") orelse .null };
            return @field(spec.reads, f.name)(&r, try requestOf(a, arg));
        };
    }
    if (@hasField(@TypeOf(spec), "calls")) {
        inline for (@typeInfo(@TypeOf(spec.calls)).@"struct".fields) |f| if (eql(u8, f.name, func)) {
            var c: Call = .{ .a = a, .as = Value.str(in.get("as")) };
            return @field(spec.calls, f.name)(&c, try argOf(a, in));
        };
    }
    const what = if (flag(in, "check")) "check or function" else if (flag(in, "read")) "read or function" else if (flag(in, "door")) "door or function" else "function";
    return sk.report(try std.fmt.allocPrint(a, "no {s} {s} in this program", .{ what, func }));
}

/// A name is one of the program's checks, reads, doors and called functions, never two.
fn distinctNames(comptime spec: anytype) void {
    const tables = .{ "checks", "reads", "doors", "calls" };
    inline for (tables, 0..) |t, i| if (@hasField(@TypeOf(spec), t)) {
        inline for (@typeInfo(@TypeOf(@field(spec, t))).@"struct".fields) |f| {
            inline for (tables, 0..) |u, j| if (j > i and @hasField(@TypeOf(spec), u)) {
                if (@hasField(@TypeOf(@field(spec, u)), f.name)) @compileError("sk.program: " ++ f.name ++ " is in both " ++ t ++ " and " ++ u ++ " (a name is one of a program's checks, reads, doors and calls)");
            };
        }
    };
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

/// {pass: value | null} | {response: {status, type?, headers?, body}} (`refuse`: the standard error,
/// Refuse.response).
pub fn verdictValue(a: Allocator, v: Verdict) !Value {
    var m = cbor.MapBuilder.init(a);
    switch (v) {
        .pass => |x| try m.list.append(.{ .key = "pass", .value = x orelse .null }),
        .refuse => |r| try m.list.append(.{ .key = "response", .value = try r.response(a) }),
        .response => |x| try m.list.append(.{ .key = "response", .value = x }),
    }
    return m.value();
}

/// {request: {method, path, query, headers, body}, identity?: bytes(33)} | {refuse: {status, code?,
/// reason}}.
pub fn doorAnswerValue(a: Allocator, v: DoorAnswer) !Value {
    var m = cbor.MapBuilder.init(a);
    switch (v) {
        .admit => |x| {
            var h = cbor.MapBuilder.init(a);
            for (x.request.headers) |e| try h.put(e.name, cbor.string(e.value));
            var r = cbor.MapBuilder.init(a);
            try r.put("method", cbor.string(x.request.method));
            try r.put("path", cbor.string(x.request.path));
            try r.put("query", cbor.string(x.request.query));
            try r.put("headers", h.value());
            try r.put("body", .{ .bytes = x.request.body });
            try m.put("request", r.value());
            if (x.identity) |k| try m.put("identity", .{ .bytes = try a.dupe(u8, &k) });
        },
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

/// A door's argument: {request: {method, path, query, headers, body}, signature?, row}.
fn doorInputOf(a: Allocator, v: Value) !DoorInput {
    if (v != .map) return bad("door argument");
    const r = v.get("request") orelse return bad("door argument");
    if (r != .map) return bad("door argument");
    const sig = v.get("signature");
    return .{
        .request = .{
            .method = try text(r, "method"),
            .path = try text(r, "path"),
            .query = try text(r, "query"),
            .headers = try headersOf(a, r.get("headers")),
            .body = try bodyOf(r.get("body")),
        },
        .signature = if (sig) |x| (if (x == .null) null else x) else null,
        .row = v.get("row") orelse .null,
    };
}

fn selfOf(a: Allocator, in: Value) !Self {
    const s = in.get("self") orelse Value.null;
    const k = try sk.keyOf(a, s.get("identity"));
    return .{ .handle = Value.str(s.get("handle")) orelse "", .identity = if (k) |x| (if (sk.isKey(x)) x[0..33].* else null) else null };
}

/// `context()`'s answer (dag-cbor) as a Context: {thread?, class?, method?, arrival?, fields?,
/// self}.
pub fn contextOf(a: Allocator, bytes: []const u8) !Context {
    return contextOfBody([]const u8, a, bytes);
}

/// The same, the arrival's request body taken as `B` (ContextOf).
pub fn contextOfBody(comptime B: type, a: Allocator, bytes: []const u8) !ContextOf(B) {
    const v = cbor.decode(a, bytes) catch return sk.report("context: the answer is not dag-cbor");
    if (v != .map) return sk.report("context: the answer is not a map");
    const thread: ?ThreadId = if (v.get("thread")) |t| (ThreadId.fromCid(Value.cidOf(t) orelse return bad("context")) orelse return bad("context")) else null;
    const fields_bytes: ?[]const u8 = if (v.get("fields")) |f| (Value.bytesOf(f) orelse return bad("context")) else null;
    return .{
        .thread = thread,
        .class = Value.str(v.get("class")),
        .method = Value.str(v.get("method")),
        .arrival = if (v.get("arrival")) |x| try arrivalAs(B, a, x) else null,
        .fields = fields_bytes,
        .self = try selfOf(a, v),
    };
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
        inline else => |_, tag| sk.report("the input's request body is " ++ @tagName(tag) ++ ", not bytes (a function taking the body as bytes takes a row that names no type)"),
    };
}

/// A request's body as `B` (RequestOf): the bytes strictly (bodyOf); a value as handed (absent:
/// null); else the value decoded by the fields codec, failing the run naming the type.
fn bodyAs(comptime B: type, a: Allocator, v: ?Value) !B {
    if (B == []const u8) return bodyOf(v);
    if (B == Value) return v orelse .null;
    return fields.fromValue(B, a, v orelse .null) catch |e| if (e == error.OutOfMemory) e else sk.report("the input's request body does not decode as " ++ @typeName(B));
}

/// The IDs a typed row's type handed with its object: absent is none; each a dag-cbor sha2-256
/// link, else the run fails naming it.
fn idsOf(a: Allocator, v: ?Value) ![]const Id {
    const x = v orelse return &.{};
    if (x == .null) return &.{};
    if (x != .array) return bad("ids");
    const out = try a.alloc(Id, x.array.len);
    for (x.array, out) |c, *o| o.* = Id.fromValue(c) orelse return bad("ids");
    return out;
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
/// body, ids?, sender?, passed, id?}.
fn requestOf(a: Allocator, v: Value) !Request {
    return requestAs([]const u8, a, v);
}

/// The same, its body taken as `B` (RequestOf).
fn requestAs(comptime B: type, a: Allocator, v: Value) !RequestOf(B) {
    if (v != .map) return bad("request");
    return .{
        .method = try text(v, "method"),
        .path = try text(v, "path"),
        .query = try text(v, "query"),
        .headers = try headersOf(a, v.get("headers")),
        .body = try bodyAs(B, a, v.get("body")),
        .sender = try senderOf(v.get("sender")),
        .passed = try passedOf(a, v.get("passed")),
        .id = try idOf(v.get("id"), "request id"),
        .ids = try idsOf(a, v.get("ids")),
    };
}

fn firingOf(a: Allocator, v: Value) !Firing {
    if (v != .map) return bad("firing");
    return .{ .name = Value.str(v.get("name")) orelse return bad("firing"), .record = v.get("record") orelse .null, .passed = try passedOf(a, v.get("passed")), .id = try idOf(v.get("id"), "firing id"), .sender = try senderOf(v.get("sender")) };
}

/// An `id` as handed: absent is null; anything but a dag-cbor sha2-256 link fails the run naming it.
fn idOf(v: ?Value, comptime what: []const u8) !?Id {
    const x = v orelse return null;
    return Id.fromValue(x) orelse bad(what);
}

/// An arrival: {request | firing | launched | continuation}.
pub fn arrivalOf(a: Allocator, v: Value) !Arrival {
    return arrivalAs([]const u8, a, v);
}

/// The same, its request's body taken as `B` (ArrivalOf).
pub fn arrivalAs(comptime B: type, a: Allocator, v: Value) !ArrivalOf(B) {
    if (v != .map) return bad("arrival");
    if (v.get("request")) |r| return .{ .kind = .{ .request = try requestAs(B, a, r) } };
    if (v.get("firing")) |f| return .{ .kind = .{ .firing = try firingOf(a, f) } };
    if (v.get("launched")) |l| return .{ .kind = .{ .launched = .{ .value = l.get("value") orelse .null } } };
    if (v.get("continuation")) |c| return .{ .kind = .{ .continuation = .{ .outcomes = try outcomesOf(a, c) } } };
    return bad("arrival");
}

/// A continuation's {outcomes: [{value} | {failed: {kind, message}}]}.
fn outcomesOf(a: Allocator, c: Value) ![]const Outcome {
    const os = c.get("outcomes") orelse return bad("continuation");
    if (os != .array) return bad("continuation");
    const out = try a.alloc(Outcome, os.array.len);
    for (os.array, out) |x, *o| {
        if (x.get("failed")) |f| {
            o.* = .{ .failed = .{ .kind = Value.str(f.get("kind")) orelse "", .message = Value.str(f.get("message")) orelse "" } };
        } else o.* = .{ .value = x.get("value") orelse return bad("continuation") };
    }
    return out;
}

/// A STEP AS AN APP READS IT: the `record` of a `kernel/step` row, or of a `kernel/thread/<T>` row
/// at place 0 (`facts`). A step is the contract between the kernel and the host — the time of the
/// call that made it (`at`, ms), the fuel its programs used (0: a kernel step), its own arrival, its
/// statements, whether it ended its thread and the answer it gave a request's client — and the
/// kernel hands all of it in that one row; the kernel's own part is not handed.
///
/// The walk from a fact to what caused it: the fact's row's version {tick, i} → the step at that
/// tick (`facts {name: "kernel/step", after: {tick, i: -1}, limit: 1}`; `stepQuery`) → its
/// `thread` → that thread's first row (`facts {name: "kernel/thread/<thread>", limit: 1}`;
/// `threadQuery`): a request thread's admitting step, its arrival the request — its proven sender
/// and its body. `Body`: its request's body, as RequestOf (a typed row's step hands the type's
/// object: `stepRecordAs`).
pub fn StepRecordOf(comptime B: type) type {
    return struct {
    tick: i64,
    /// The step before it (null: the instance's first).
    parent: ?Id,
    thread: ThreadId,
    at: i64,
    fuel: u64,
    arrival: StepArrivalOf(B),
    /// What it stated, in place order (place = index + 1).
    facts: []const StepFact,
    ended: bool,
    /// The answer a request thread's ending step gave its client ({status, type?, headers?, body,
    /// signature?}); null for any other step.
    client: ?Value,
    };
}

/// A step of a row that names no type (its request's body the bytes).
pub const StepRecord = StepRecordOf([]const u8);

/// One statement of a step: the fact's name and its content's ID.
pub const StepFact = struct { name: []const u8, id: Id };

/// What a step ran on, as its handler was handed it: a request (an admitting step's: no `passed`,
/// the door's verdicts are the kernel's own), a delivery (an admitting step's), the chain's status
/// record (`answer`), the image record (the instance's first step), a due call's "continue now"
/// (`due`), or the outcomes of the threads a woken step waited for (`continuation`).
pub fn StepArrivalOf(comptime B: type) type {
    return union(enum) {
        request: RequestOf(B),
        firing: Firing,
        answer: Value,
        image: Value,
        due,
        continuation: []const Outcome,
    };
}

/// A step's arrival of a row that names no type.
pub const StepArrival = StepArrivalOf([]const u8);

/// A thread's opening as an app reads it: the `record` of a `kernel/thread/<T>` row at a place > 0
/// (a step that opened T, or woke it). `firing`: the fact that set T going, as T's first step is
/// handed it; `launched`: the value a launch set it going on; `record` the opening as a whole.
pub const Opening = struct { firing: ?Firing = null, launched: ?Value = null, record: Value };

/// A `kernel/step` row's record (or a `kernel/thread/<T>` row's at place 0) as a StepRecord.
pub fn stepRecordOf(a: Allocator, v: Value) !StepRecord {
    return stepRecordAs([]const u8, a, v);
}

/// The same, its request's body taken as `B` (a step of a typed row: StepRecordOf).
pub fn stepRecordAs(comptime B: type, a: Allocator, v: Value) !StepRecordOf(B) {
    if (v != .map) return bad("step");
    const int = struct {
        fn of(x: ?Value) !i64 {
            return std.math.cast(i64, Value.intOf(x) orelse return bad("step")) orelse return bad("step");
        }
    };
    const arr = v.get("arrival") orelse return bad("step");
    if (arr != .map or arr.map.len != 1) return bad("step arrival");
    const k = arr.map[0];
    const arrival: StepArrivalOf(B) = if (eql(u8, k.key, "request"))
        .{ .request = try requestAs(B, a, k.value) }
    else if (eql(u8, k.key, "firing"))
        .{ .firing = try firingOf(a, k.value) }
    else if (eql(u8, k.key, "answer"))
        .{ .answer = k.value }
    else if (eql(u8, k.key, "image"))
        .{ .image = k.value }
    else if (eql(u8, k.key, "due"))
        .due
    else if (eql(u8, k.key, "continuation"))
        .{ .continuation = try outcomesOf(a, k.value) }
    else
        return bad("step arrival");
    const fs = v.get("facts") orelse return bad("step");
    if (fs != .array) return bad("step");
    const facts = try a.alloc(StepFact, fs.array.len);
    for (fs.array, facts) |x, *f| f.* = .{ .name = Value.str(x.get("name")) orelse return bad("step"), .id = Id.fromValue(x.get("id")) orelse return bad("step") };
    const fuel = try int.of(v.get("fuel"));
    if (fuel < 0) return bad("step");
    const ended = v.get("ended") orelse return bad("step");
    if (ended != .bool) return bad("step");
    return .{
        .tick = try int.of(v.get("tick")),
        .parent = if (v.get("parent")) |p| Id.fromValue(p) orelse return bad("step") else null,
        .thread = ThreadId.fromCid(Value.cidOf(v.get("thread")) orelse return bad("step")) orelse return bad("step"),
        .at = try int.of(v.get("at")),
        .fuel = @intCast(fuel),
        .arrival = arrival,
        .facts = facts,
        .ended = ended.bool,
        .client = v.get("client"),
    };
}

/// A `kernel/thread/<T>` row's record at a place > 0 as an Opening.
pub fn openingOf(a: Allocator, v: Value) !Opening {
    if (v != .map) return bad("opening");
    const arr = v.get("arrival") orelse return .{ .record = v };
    if (arr.get("firing")) |f| return .{ .firing = try firingOf(a, f), .record = v };
    if (arr.get("launched")) |l| return .{ .launched = l.get("value") orelse .null, .record = v };
    return .{ .record = v };
}

/// The query of the step at `tick` (a fact's version's): {name: "kernel/step", after: {tick, i:
/// -1}, limit: 1}.
pub fn stepQuery(a: Allocator, tick: i64) !Value {
    var after = cbor.MapBuilder.init(a);
    try after.put("tick", cbor.int(tick));
    try after.put("i", cbor.int(-1));
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string("kernel/step"));
    try q.put("after", after.value());
    try q.put("limit", cbor.int(1));
    return q.value();
}

/// The query of thread `t`'s first row (a request thread's: its admitting step): {name:
/// "kernel/thread/<t>", limit: 1}.
pub fn threadQuery(a: Allocator, t: ThreadId) !Value {
    var q = cbor.MapBuilder.init(a);
    try q.put("name", cbor.string(try std.mem.concat(a, u8, &.{ "kernel/thread/", try cbor.cidm.format(a, t.cid()) })));
    try q.put("limit", cbor.int(1));
    return q.value();
}

/// A check's argument: a request row's {row, method, path, query, headers, body, sender?}, an event
/// row's {row, firing: {name, record}}, a delivery's {row, firing: {name, record, sender}} (its
/// sender also the input's).
fn checkInputOf(a: Allocator, v: Value) !CheckInput {
    return checkInputAs([]const u8, a, v);
}

/// The same, a request's body taken as `B` (CheckInputOf), with the `ids` a typed row hands.
fn checkInputAs(comptime B: type, a: Allocator, v: Value) !CheckInputOf(B) {
    if (v != .map) return bad("check argument");
    const row = v.get("row") orelse Value.null;
    if (v.get("firing")) |f| {
        const fr = try firingOf(a, f);
        return .{ .row = row, .firing = fr, .sender = fr.sender };
    }
    return .{
        .method = try text(v, "method"),
        .path = try text(v, "path"),
        .query = try text(v, "query"),
        .headers = try headersOf(a, v.get("headers")),
        .body = try bodyAs(B, a, v.get("body")),
        .ids = try idsOf(a, v.get("ids")),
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
    _ = c;
    if (in.sender == null) return .{ .refuse = .{ .status = 401, .code = "ERR_UNSIGNED", .reason = "unsigned" } };
    return .{ .pass = cbor.string(header(in.headers, "X-Thing") orelse "") };
}

/// A check answering the request itself: 200, its own JSON body and a header.
fn answersIt(c: *Check, _: CheckInput) anyerror!Verdict {
    var h = cbor.MapBuilder.init(c.a);
    try h.put("x-check", cbor.string("1"));
    var m = cbor.MapBuilder.init(c.a);
    try m.put("status", cbor.int(200));
    try m.put("type", cbor.string("application/json"));
    try m.put("headers", h.value());
    try m.put("body", .{ .bytes = "{\"outputs\":[]}" });
    return .{ .response = m.value() };
}

fn readIt(r: *Read, q: Request) anyerror!Value {
    var m = cbor.MapBuilder.init(r.a);
    try m.put("path", cbor.string(q.path));
    try m.put("passed", cbor.int(q.passed.len));
    return m.value();
}

fn callIt(c: *Call, arg: Value) anyerror!Value {
    var m = cbor.MapBuilder.init(c.a);
    try m.put("arg", arg);
    if (c.as) |n| try m.put("as", cbor.string(n));
    return m.value();
}

/// A typed row's method: the object as a value, the ids beside it.
fn tStart(f: *Counter, arr: ArrivalOf(Value), s: *Step) anyerror!Next {
    const r = arr.kind.request;
    f.n = @intCast(r.ids.len);
    f.note = Value.str(r.body.get("note")) orelse "";
    return s.done(@as(u32, 0));
}

/// A typed row's method taking the object decoded as a struct.
const Note = struct { n: u32 };
fn tDecoded(f: *Counter, arr: ArrivalOf(Note), s: *Step) anyerror!Next {
    f.n = arr.kind.request.body.n;
    return s.done(@as(u32, 0));
}

fn tCheck(c: *Check, in: CheckInputOf(Value)) anyerror!Verdict {
    _ = c;
    return .{ .pass = cbor.int(@as(i64, @intCast(in.ids.len))) };
}

const Spec = .{
    .classes = .{ .counter = Class(Counter, .{ .start = cStart, .next = cNext }), .bad = Class(Counter, .{ .start = cBad }), .typed = Class(Counter, .{ .start = tStart, .decoded = tDecoded }) },
    .checks = .{ .passa = passA, .typed = tCheck, .answers = answersIt },
    .reads = .{ .readit = readIt },
    .doors = .{ .bare = doors.noHeaders, .keeps = keepsDoor },
    .calls = .{ .callit = callIt },
};

/// A test door: keeps the header `x-keep` alone and names the key `x-who` holds (hex) as the
/// identity; refuses 418 a request with no `x-keep`.
fn keepsDoor(d: *Door, in: DoorInput) anyerror!DoorAnswer {
    const keep = header(in.request.headers, "x-keep") orelse return .{ .refuse = .{ .status = 418, .code = "ERR_KEEP", .reason = "no x-keep" } };
    var r = in.request;
    r.headers = try d.a.dupe(Header, &.{.{ .name = "x-keep", .value = keep }});
    var id: ?[33]u8 = null;
    if (header(in.request.headers, "x-who")) |w| {
        var k: [33]u8 = undefined;
        _ = std.fmt.hexToBytes(&k, w) catch return .{ .refuse = .{ .status = 400, .reason = "x-who" } };
        id = k;
    }
    return .{ .admit = .{ .request = r, .identity = id } };
}

fn stepInput(a: Allocator, class: []const u8, method: []const u8, fb: ?[]const u8, arrival: Value) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("kind", cbor.string("step"));
    try m.put("class", cbor.string(class));
    try m.put("method", cbor.string(method));
    if (fb) |b| try m.put("fields", .{ .bytes = b });
    try m.put("arrival", arrival);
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
        try s.put("scheme", cbor.string("kernel.full"));
        try q.put("sender", s.value());
    }
    try q.put("passed", .{ .array = try a.dupe(Value, &.{ cbor.string("a"), .null }) });
    var m = cbor.MapBuilder.init(a);
    try m.put("request", q.value());
    return m.value();
}

test "plan-ka-step-context: context()'s answer decodes — a step's {thread, class, method, arrival, fields?, self}, a call's {thread, self}, a check's or a read's {self}" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const key = [_]u8{2} ++ [_]u8{5} ** 32;
    const t = try tid(a, "t");
    var self = cbor.MapBuilder.init(a);
    try self.put("handle", cbor.string("inst"));
    try self.put("identity", .{ .bytes = &key });
    var m = cbor.MapBuilder.init(a);
    try m.put("thread", cbor.cidv(t.cid()));
    try m.put("class", cbor.string("counter"));
    try m.put("method", cbor.string("next"));
    try m.put("arrival", try requestArrival(a, "hi", null));
    try m.put("fields", .{ .bytes = "f" });
    try m.put("self", self.value());
    const c = try contextOf(a, try cbor.encode(a, m.value()));
    try testing.expectEqualSlices(u8, t.cid(), c.thread.?.cid());
    try testing.expectEqualStrings("counter", c.class.?);
    try testing.expectEqualStrings("next", c.method.?);
    try testing.expectEqualStrings("hi", c.arrival.?.kind.request.body);
    try testing.expectEqualStrings("f", c.fields.?);
    try testing.expectEqualStrings("inst", c.self.handle);
    try testing.expectEqualSlices(u8, &key, &c.self.identity.?);
    // A call made from a step: its thread and the instance.
    var cm = cbor.MapBuilder.init(a);
    try cm.put("thread", cbor.cidv(t.cid()));
    try cm.put("self", self.value());
    const cc = try contextOf(a, try cbor.encode(a, cm.value()));
    try testing.expect(cc.thread != null and cc.class == null and cc.method == null and cc.arrival == null and cc.fields == null);
    // A check or a read: the instance only.
    var km = cbor.MapBuilder.init(a);
    try km.put("self", self.value());
    const kc = try contextOf(a, try cbor.encode(a, km.value()));
    try testing.expect(kc.thread == null and kc.arrival == null);
    try testing.expectEqualStrings("inst", kc.self.handle);
}

test "the arrival: the four kinds decode" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const key = [_]u8{2} ++ [_]u8{7} ** 32;
    const r = try arrivalOf(a, try requestArrival(a, "hi", key));
    try testing.expectEqualStrings("hi", r.kind.request.body);
    try testing.expectEqualStrings("yes", header(r.kind.request.headers, "X-THING").?);
    try testing.expectEqualSlices(u8, &key, &r.kind.request.sender.?.key);
    try testing.expectEqualStrings("kernel.full", r.kind.request.sender.?.scheme);
    try testing.expectEqualStrings("a", r.kind.request.passed[0].?.string);
    try testing.expect(r.kind.request.passed[1] == null);

    var f = cbor.MapBuilder.init(a);
    try f.put("name", cbor.string("app/ev"));
    try f.put("record", cbor.string("rec"));
    try f.put("passed", .{ .array = &.{} });
    var fa = cbor.MapBuilder.init(a);
    try fa.put("firing", f.value());
    const fr = try arrivalOf(a, fa.value());
    try testing.expectEqualStrings("app/ev", fr.kind.firing.name);
    try testing.expectEqualStrings("rec", fr.kind.firing.record.string);
    try testing.expect(fr.kind.firing.sender == null);
    // A delivery whose door proved a sender: the firing carries it.
    var sd = cbor.MapBuilder.init(a);
    try sd.put("key", .{ .bytes = &key });
    try sd.put("scheme", cbor.string("kernel.full"));
    try f.put("sender", sd.value());
    var fb = cbor.MapBuilder.init(a);
    try fb.put("firing", f.value());
    const fs = try arrivalOf(a, fb.value());
    try testing.expectEqualSlices(u8, &key, &fs.kind.firing.sender.?.key);
    try testing.expectEqualStrings("kernel.full", fs.kind.firing.sender.?.scheme);

    var l = cbor.MapBuilder.init(a);
    try l.put("value", cbor.int(3));
    var la = cbor.MapBuilder.init(a);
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
    try testing.expectEqualStrings("the input's request body is map, not bytes (a function taking the body as bytes takes a row that names no type)", sk.errorText(error.Reported));
    try testing.expectError(error.Reported, arrivalOf(a, try withBody(a, cbor.string("text"))));
    try testing.expectEqualStrings("the input's request body is string, not bytes (a function taking the body as bytes takes a row that names no type)", sk.errorText(error.Reported));
    // A check's argument and a read's request.
    const req = (try withBody(a, env.value())).get("request").?;
    try testing.expectError(error.Reported, checkInputOf(a, req));
    try testing.expectError(error.Reported, requestOf(a, req));
}

test "request types by hash: a typed row's object and ids — a method and a check declare the body they take (RequestOf(Value), a struct by the fields codec); an untyped method keeps the bytes and refuses an object" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var obj = cbor.MapBuilder.init(a);
    try obj.put("note", cbor.string("typed"));
    try obj.put("n", cbor.int(5));
    const t1 = try tid(a, "one");
    const ids = [_]Value{ cbor.cidv(t1.cid()), cbor.cidv((try tid(a, "two")).cid()) };
    const arr = try withBody(a, obj.value());
    var q = cbor.MapBuilder.init(a);
    for (arr.get("request").?.map) |e| try q.put(e.key, e.value);
    try q.put("ids", .{ .array = &ids });
    var m = cbor.MapBuilder.init(a);
    try m.put("request", q.value());
    const typed = m.value();
    const r = (try arrivalAs(Value, a, typed)).kind.request;
    try testing.expectEqualStrings("typed", Value.str(r.body.get("note")).?);
    try testing.expectEqual(@as(usize, 2), r.ids.len);
    try testing.expectEqualSlices(u8, t1.cid(), r.ids[0].cid());
    // Through the program: the method's parameter picks the body.
    const out = try dispatch(Spec, a, try stepInput(a, "typed", "start", null, typed));
    const f = try fields.decode(Counter, a, Value.bytesOf(out.get("fields")).?);
    try testing.expect(f.n == 2 and eql(u8, f.note, "typed"));
    const out2 = try dispatch(Spec, a, try stepInput(a, "typed", "decoded", null, typed));
    try testing.expectEqual(@as(u32, 5), (try fields.decode(Counter, a, Value.bytesOf(out2.get("fields")).?)).n);
    // An untyped method handed an object fails the run, naming it.
    try testing.expectError(error.Reported, dispatch(Spec, a, try stepInput(a, "counter", "start", null, typed)));
    // A typed check: its input's body and ids.
    var ci = cbor.MapBuilder.init(a);
    for (q.value().map) |e| if (!eql(u8, e.key, "passed")) try ci.put(e.key, e.value);
    var call = cbor.MapBuilder.init(a);
    try call.put("kind", cbor.string("call"));
    try call.put("fn", cbor.string("typed"));
    try call.put("check", .{ .bool = true });
    try call.put("arg", .{ .bytes = try cbor.encode(a, ci.value()) });
    try testing.expectEqual(@as(i128, 2), Value.intOf((try dispatch(Spec, a, call.value())).get("pass")).?);
    // A bad id fails.
    var bq = cbor.MapBuilder.init(a);
    for (q.value().map) |e| if (!eql(u8, e.key, "ids")) try bq.put(e.key, e.value);
    try bq.put("ids", .{ .array = try a.dupe(Value, &.{cbor.string("x")}) });
    try testing.expectError(error.Reported, requestAs(Value, a, bq.value()));
}

test "a chain.beef row's request: the body the BEEF type's object, chain.beef's `passed` entry the chain's pass {txid} (Passed.of); an app check's value beside it as it is; the three pass shapes; the submissions' wire" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const txid = [_]u8{0xab} ** 32;
    const beef_pass = (Passed{ .txid = txid }).value(a) catch unreachable;
    var obj = cbor.MapBuilder.init(a);
    try obj.put("form", cbor.string("atomic"));
    const arr = try withBody(a, obj.value());
    var q = cbor.MapBuilder.init(a);
    for (arr.get("request").?.map) |e| if (!eql(u8, e.key, "passed")) try q.put(e.key, e.value);
    try q.put("passed", .{ .array = try a.dupe(Value, &.{ cbor.string("an app check's"), beef_pass }) });
    var m = cbor.MapBuilder.init(a);
    try m.put("request", q.value());
    const r = (try arrivalAs(Value, a, m.value())).kind.request;
    try testing.expectEqualStrings("atomic", Value.str(r.body.get("form")).?);
    try testing.expect(Passed.of(r.passed[0]) == null);
    const p = Passed.of(r.passed[1]).?;
    try testing.expectEqualSlices(u8, &txid, &p.txid.?);
    try testing.expect(p.height == null);
    // A proof's {txid, height}; a header's {height}.
    var pp = cbor.MapBuilder.init(a);
    try pp.put("txid", .{ .bytes = &txid });
    try pp.put("height", cbor.int(170));
    const pv = Passed.of(pp.value()).?;
    try testing.expectEqual(@as(u64, 170), pv.height.?);
    try testing.expectEqualSlices(u8, &txid, &pv.txid.?);
    var hp = cbor.MapBuilder.init(a);
    try hp.put("height", cbor.int(9));
    try testing.expect(Passed.of(hp.value()).?.txid == null);
    // Not a pass: nothing, an empty map, a txid not 32 bytes.
    try testing.expect(Passed.of(null) == null);
    try testing.expect(Passed.of(.{ .map = &.{} }) == null);
    var short = cbor.MapBuilder.init(a);
    try short.put("txid", .{ .bytes = "x" });
    try testing.expect(Passed.of(short.value()) == null);
    // The submissions as they cross: {beef: <object>}, {proof: {txid, bump}}, {header: bytes}.
    const sb = try cbor.decode(a, try (try Submission.beefOf(a, obj.value())).encode(a));
    try testing.expectEqualStrings("atomic", Value.str(sb.get("beef").?.get("form")).?);
    const sp = try cbor.decode(a, try (Submission{ .proof = .{ .txid = txid, .bump = cbor.string("bump") } }).encode(a));
    try testing.expectEqualSlices(u8, &txid, Value.bytesOf(sp.get("proof").?.get("txid")).?);
    try testing.expectEqualStrings("bump", Value.str(sp.get("proof").?.get("bump")).?);
    const sh = try cbor.decode(a, try (Submission{ .header = "h" ** 80 }).encode(a));
    try testing.expectEqual(@as(usize, 80), Value.bytesOf(sh.get("header")).?.len);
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
    // A check: {pass: value} for a signed request, {refuse} for an unsigned one.
    var arg = cbor.MapBuilder.init(a);
    for (req.map) |e| if (!eql(u8, e.key, "passed")) try arg.put(e.key, e.value);
    try arg.put("row", .{ .map = &.{} });
    var in = cbor.MapBuilder.init(a);
    try in.put("kind", cbor.string("call"));
    try in.put("fn", cbor.string("passa"));
    try in.put("check", .{ .bool = true });
    try in.put("arg", .{ .bytes = try cbor.encode(a, arg.value()) });
    const p = try dispatch(Spec, a, in.value());
    try testing.expectEqualStrings("yes", p.get("pass").?.string);
    var unsigned = cbor.MapBuilder.init(a);
    for (arg.value().map) |e| if (!eql(u8, e.key, "sender")) try unsigned.put(e.key, e.value);
    try in.put("arg", .{ .bytes = try cbor.encode(a, unsigned.value()) });
    // `.refuse`: the SDK's standard error, as the check's response ({refuse} is no answer on the wire).
    const out = try dispatch(Spec, a, in.value());
    try testing.expect(out.get("refuse") == null);
    const r = out.get("response").?;
    try testing.expectEqual(@as(i128, 401), r.get("status").?.int);
    try testing.expectEqualStrings("application/json", r.get("type").?.string);
    try testing.expectEqual(@as(usize, 0), r.get("headers").?.map.len);
    try testing.expectEqualStrings("{\"status\":\"error\",\"code\":\"ERR_UNSIGNED\",\"description\":\"unsigned\"}", Value.bytesOf(r.get("body")).?);
    try testing.expect((try verdictValue(a, .{ .pass = null })).get("pass").? == .null);
    try testing.expectEqualStrings("{\"status\":\"error\",\"description\":\"x\"}", Value.bytesOf((try verdictValue(a, .{ .refuse = .{ .status = 400, .reason = "x" } })).get("response").?.get("body")).?);
    // `.response`: the check's own answer, as it is.
    try in.put("fn", cbor.string("answers"));
    const own = (try dispatch(Spec, a, in.value())).get("response").?;
    try testing.expectEqual(@as(i128, 200), own.get("status").?.int);
    try testing.expectEqualStrings("application/json", own.get("type").?.string);
    try testing.expectEqualStrings("1", own.get("headers").?.get("x-check").?.string);
    try testing.expectEqualStrings("{\"outputs\":[]}", Value.bytesOf(own.get("body")).?);
    try testing.expectEqual(@as(usize, 4), own.map.len);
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
    // A called function: its argument decoded, the name it was called under; an unknown function
    // fails.
    var cl = cbor.MapBuilder.init(a);
    try cl.put("kind", cbor.string("call"));
    try cl.put("fn", cbor.string("callit"));
    try cl.put("arg", .{ .bytes = try cbor.encode(a, cbor.string("x")) });
    const got = try dispatch(Spec, a, cl.value());
    try testing.expectEqualStrings("x", got.get("arg").?.string);
    try testing.expect(got.get("as") == null);
    try cl.put("as", cbor.string("2/certificate signature"));
    try testing.expectEqualStrings("2/certificate signature", (try dispatch(Spec, a, cl.value())).get("as").?.string);
    try cl.put("arg", .{ .bytes = "\xff" });
    try testing.expectError(error.Reported, dispatch(Spec, a, cl.value()));
    try testing.expectEqualStrings("the argument is not dag-cbor", sk.errorText(error.Reported));
    try cl.put("arg", .{ .bytes = try cbor.encode(a, .null) });
    try cl.put("fn", cbor.string("other"));
    try testing.expectError(error.Reported, dispatch(Spec, a, cl.value()));
    try testing.expectEqualStrings("no function other in this program", sk.errorText(error.Reported));
    // A call made inside a check (or a read) keeps that kind's flag: a name that is no check (read)
    // of this program is a called function's.
    try cl.put("fn", cbor.string("callit"));
    try cl.put("check", .{ .bool = true });
    try testing.expect((try dispatch(Spec, a, cl.value())).get("arg").? == .null);
    try cl.put("fn", cbor.string("other"));
    try testing.expectError(error.Reported, dispatch(Spec, a, cl.value()));
    try testing.expectEqualStrings("no check or function other in this program", sk.errorText(error.Reported));
}

test "Refuse.response: the standard error, byte for byte the kernel's own refusal (skein scheduler.zig Refusal.response) — JSON.stringify's escaping, no code when there is none, type application/json, headers {}" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try (Refuse{ .status = 418, .code = "ERR_\"Q\"", .reason = "no \"row\"\\\n\x01é\xff" }).response(a);
    try testing.expectEqual(@as(i128, 418), r.get("status").?.int);
    try testing.expectEqualStrings("application/json", r.get("type").?.string);
    try testing.expectEqual(@as(usize, 0), r.get("headers").?.map.len);
    try testing.expectEqualStrings("{\"status\":\"error\",\"code\":\"ERR_\\\"Q\\\"\",\"description\":\"no \\\"row\\\"\\\\\\n\\u0001é\xff\"}", Value.bytesOf(r.get("body")).?);
    try testing.expectEqual(@as(usize, 4), r.map.len);
    const none = try (Refuse{ .status = 404, .reason = "no \"row\"\n" }).response(a);
    try testing.expectEqualStrings("{\"status\":\"error\",\"description\":\"no \\\"row\\\"\\n\"}", Value.bytesOf(none.get("body")).?);
}

test "doors: a door call is handed the request as it arrived and answers the request it built (and an identity), or a refusal; the SDK's no-headers door keeps no header" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const key = [_]u8{3} ++ [_]u8{9} ** 32;
    var h = cbor.MapBuilder.init(a);
    try h.put("x-keep", cbor.string("k"));
    try h.put("user-agent", cbor.string("ua"));
    try h.put("x-who", cbor.string(try std.fmt.allocPrint(a, "{x}", .{&key})));
    var r = cbor.MapBuilder.init(a);
    try r.put("method", cbor.string("POST"));
    try r.put("path", cbor.string("/@h/p"));
    try r.put("query", cbor.string("?q"));
    try r.put("headers", h.value());
    try r.put("body", .{ .bytes = "b" });
    var arg = cbor.MapBuilder.init(a);
    try arg.put("request", r.value());
    try arg.put("row", .{ .map = &.{} });
    var in = cbor.MapBuilder.init(a);
    try in.put("kind", cbor.string("call"));
    try in.put("fn", cbor.string("keeps"));
    try in.put("door", .{ .bool = true });
    try in.put("arg", .{ .bytes = try cbor.encode(a, arg.value()) });
    const got = try dispatch(Spec, a, in.value());
    const built = got.get("request").?;
    try testing.expectEqualStrings("/@h/p", built.get("path").?.string);
    try testing.expectEqualStrings("?q", built.get("query").?.string);
    try testing.expectEqualStrings("b", built.get("body").?.bytes);
    try testing.expectEqual(@as(usize, 1), built.get("headers").?.map.len);
    try testing.expectEqualStrings("k", built.get("headers").?.get("x-keep").?.string);
    try testing.expectEqualSlices(u8, &key, got.get("identity").?.bytes);
    // The SDK's no-headers door: no headers, no identity.
    try in.put("fn", cbor.string("bare"));
    const bare = try dispatch(Spec, a, in.value());
    try testing.expectEqual(@as(usize, 0), bare.get("request").?.get("headers").?.map.len);
    try testing.expectEqualStrings("POST", bare.get("request").?.get("method").?.string);
    try testing.expect(bare.get("identity") == null);
    // A refusal.
    var none = cbor.MapBuilder.init(a);
    try none.put("method", cbor.string("GET"));
    try none.put("path", cbor.string("/"));
    try none.put("query", cbor.string(""));
    try none.put("headers", .{ .map = &.{} });
    try none.put("body", .{ .bytes = "" });
    try arg.put("request", none.value());
    try in.put("arg", .{ .bytes = try cbor.encode(a, arg.value()) });
    try in.put("fn", cbor.string("keeps"));
    const no = (try dispatch(Spec, a, in.value())).get("refuse").?;
    try testing.expectEqual(@as(i128, 418), no.get("status").?.int);
    try testing.expectEqualStrings("ERR_KEEP", no.get("code").?.string);
    // A name that is no door of the program, called as a door.
    try in.put("fn", cbor.string("passa"));
    try testing.expectError(error.Reported, dispatch(Spec, a, in.value()));
    try testing.expectEqualStrings("no door or function passa in this program", sk.errorText(error.Reported));
}

test "Next and the step output: done, and wait's CIDs and method" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var s: Step = .{ .a = a };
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

test "plan-ka-step-contract: a step as an app reads it — {tick, parent?, thread, at, fuel, arrival, facts, ended, client?} decodes, each kind of arrival; an opening's firing and launch; the walk's two queries" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const key = [_]u8{2} ++ [_]u8{7} ** 32;
    const link = [_]u8{ 0x01, 0x71, 0x12, 0x20 } ++ [_]u8{9} ** 32;
    const base = struct {
        fn step(al: Allocator, arrival: Value, client: ?Value) !Value {
            var f = cbor.MapBuilder.init(al);
            try f.put("name", cbor.string("app/x"));
            try f.put("id", .{ .cid = &link });
            var m = cbor.MapBuilder.init(al);
            try m.put("tick", cbor.int(12));
            try m.put("parent", .{ .cid = &link });
            try m.put("thread", .{ .cid = &link });
            try m.put("at", cbor.int(1764547200000));
            try m.put("fuel", cbor.int(80517));
            try m.put("arrival", arrival);
            try m.put("facts", .{ .array = try al.dupe(Value, &.{f.value()}) });
            try m.put("ended", .{ .bool = client != null });
            try m.put("client", client);
            return m.value();
        }
    };
    // An admitting step: the request, its sender and body.
    const req = (try requestArrival(a, "the body", key)).get("request").?;
    var ra = cbor.MapBuilder.init(a);
    try ra.put("request", req);
    const s1 = try stepRecordOf(a, try base.step(a, ra.value(), null));
    try testing.expectEqual(@as(i64, 12), s1.tick);
    try testing.expectEqual(@as(i64, 1764547200000), s1.at);
    try testing.expectEqual(@as(u64, 80517), s1.fuel);
    try testing.expectEqualSlices(u8, &link, s1.thread.cid());
    try testing.expectEqualSlices(u8, &link, s1.parent.?.cid());
    try testing.expectEqualStrings("app/x", s1.facts[0].name);
    try testing.expect(!s1.ended and s1.client == null);
    try testing.expectEqualStrings("the body", s1.arrival.request.body);
    try testing.expectEqualSlices(u8, &key, &s1.arrival.request.sender.?.key);
    // A due call's step, ending with its client's answer.
    var da = cbor.MapBuilder.init(a);
    try da.put("due", .null);
    var cl = cbor.MapBuilder.init(a);
    try cl.put("status", cbor.int(200));
    const s2 = try stepRecordOf(a, try base.step(a, da.value(), cl.value()));
    try testing.expect(s2.arrival == .due and s2.ended);
    try testing.expectEqual(@as(i128, 200), Value.intOf(s2.client.?.get("status")).?);
    // A woken step: the outcomes.
    var v = cbor.MapBuilder.init(a);
    try v.put("value", cbor.string("ok"));
    var c = cbor.MapBuilder.init(a);
    try c.put("outcomes", .{ .array = try a.dupe(Value, &.{v.value()}) });
    var ca = cbor.MapBuilder.init(a);
    try ca.put("continuation", c.value());
    try testing.expectEqualStrings("ok", (try stepRecordOf(a, try base.step(a, ca.value(), null))).arrival.continuation[0].value.string);
    // The chain's status record, and the image record.
    var aa = cbor.MapBuilder.init(a);
    try aa.put("answer", cbor.string("status"));
    try testing.expectEqualStrings("status", (try stepRecordOf(a, try base.step(a, aa.value(), null))).arrival.answer.string);
    var ia = cbor.MapBuilder.init(a);
    try ia.put("image", cbor.string("image"));
    try testing.expectEqualStrings("image", (try stepRecordOf(a, try base.step(a, ia.value(), null))).arrival.image.string);
    // No arrival, or two: not a step.
    try testing.expectError(error.Reported, stepRecordOf(a, try base.step(a, .{ .map = &.{} }, null)));
    // An opening: its firing; a launch's value.
    var f = cbor.MapBuilder.init(a);
    try f.put("name", cbor.string("app/ev"));
    try f.put("record", cbor.string("rec"));
    var fo = cbor.MapBuilder.init(a);
    try fo.put("firing", f.value());
    var o = cbor.MapBuilder.init(a);
    try o.put("kind", cbor.string("thread"));
    try o.put("arrival", fo.value());
    try testing.expectEqualStrings("rec", (try openingOf(a, o.value())).firing.?.record.string);
    var lv = cbor.MapBuilder.init(a);
    try lv.put("value", cbor.string("go"));
    var lo = cbor.MapBuilder.init(a);
    try lo.put("launched", lv.value());
    var o2 = cbor.MapBuilder.init(a);
    try o2.put("arrival", lo.value());
    try testing.expectEqualStrings("go", (try openingOf(a, o2.value())).launched.?.string);
    // The walk's queries.
    const sq = try stepQuery(a, 12);
    try testing.expectEqualStrings("kernel/step", Value.str(sq.get("name")).?);
    try testing.expectEqual(@as(i128, 12), Value.intOf(sq.get("after").?.get("tick")).?);
    try testing.expectEqual(@as(i128, -1), Value.intOf(sq.get("after").?.get("i")).?);
    try testing.expectEqual(@as(i128, 1), Value.intOf(sq.get("limit")).?);
    const tq = try threadQuery(a, s1.thread);
    try testing.expect(std.mem.startsWith(u8, Value.str(tq.get("name")).?, "kernel/thread/bafyrei"));
    try testing.expectEqual(@as(i128, 1), Value.intOf(tq.get("limit")).?);
}

test "P6 (runtime stage B, objects): requestOf and firingOf read `id`; absent is null (a read, a check); Id.fromCid takes a dag-cbor sha2-256 CIDv1 or a bitcoin-tx / bitcoin-block one; the zero hashes; a row's id by Id.fromValue" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c = try cbor.cidOfValue(a, cbor.string("content"));
    const id = Id.fromCid(c).?;
    try testing.expectEqualSlices(u8, c, id.cid());
    // A request with an id, and one without (a read's).
    const arr = try requestArrival(a, "hi", null);
    var q = cbor.MapBuilder.init(a);
    for (arr.get("request").?.map) |e| try q.put(e.key, e.value);
    try q.put("id", cbor.cidv(c));
    var m = cbor.MapBuilder.init(a);
    try m.put("request", q.value());
    try testing.expectEqualSlices(u8, c, (try arrivalOf(a, m.value())).kind.request.id.?.cid());
    try testing.expect((try arrivalOf(a, arr)).kind.request.id == null);
    // A firing with an id, and one without (a check's).
    var f = cbor.MapBuilder.init(a);
    try f.put("name", cbor.string("app/ev"));
    try f.put("record", cbor.string("rec"));
    try f.put("passed", .{ .array = &.{} });
    try testing.expect((try firingOf(a, f.value())).id == null);
    try f.put("id", cbor.cidv(c));
    try testing.expectEqualSlices(u8, c, (try firingOf(a, f.value())).id.?.cid());
    // An id that is no dag-cbor link fails the run naming it.
    var g = cbor.MapBuilder.init(a);
    try g.put("name", cbor.string("app/ev"));
    try g.put("id", .{ .bytes = c });
    try testing.expectError(error.Reported, firingOf(a, g.value()));
    // A bitcoin-tx CID (a transaction's): taken; a zero hash of each codec is one.
    var tx_cid = [_]u8{ 0x01, 0xb1, 0x01, 0x56, 0x20 } ++ [_]u8{0x42} ** 32;
    try testing.expectEqualSlices(u8, &tx_cid, Id.fromCid(&tx_cid).?.cid());
    try testing.expect(!Id.fromCid(&tx_cid).?.isZero());
    @memset(tx_cid[5..], 0);
    try testing.expectEqualSlices(u8, &tx_cid, Id.zero(.bitcoin_tx).cid());
    try testing.expect(Id.zero(.bitcoin_tx).isZero());
    try testing.expectEqual(@as(usize, 36), Id.zero(.dag_cbor).cid().len);
    try testing.expectEqualSlices(u8, c[0..4], Id.zero(.dag_cbor).cid()[0..4]);
    // Id.fromCid: a raw-codec CID, another hash, a short one — refused.
    var raw_cid: [36]u8 = undefined;
    @memcpy(&raw_cid, c);
    raw_cid[1] = 0x55;
    try testing.expect(Id.fromCid(&raw_cid) == null);
    var other_hash: [36]u8 = undefined;
    @memcpy(&other_hash, c);
    other_hash[2] = 0x13;
    try testing.expect(Id.fromCid(&other_hash) == null);
    try testing.expect(Id.fromCid(c[0..35]) == null);
    // A facts row's id; a source row has none.
    var row = cbor.MapBuilder.init(a);
    try row.put("name", cbor.string("app/x"));
    try row.put("id", cbor.cidv(c));
    try testing.expectEqualSlices(u8, c, Id.fromValue(row.value().get("id")).?.cid());
    try testing.expect(Id.fromValue((Value{ .map = &.{} }).get("id")) == null);
}

test "list: the kernel's entries [{name, kind, size}] decode; an entry of another kind fails" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f = cbor.MapBuilder.init(a);
    try f.put("name", cbor.string("index.html"));
    try f.put("kind", cbor.string("file"));
    try f.put("size", cbor.int(12));
    var d = cbor.MapBuilder.init(a);
    try d.put("name", cbor.string("css"));
    try d.put("kind", cbor.string("dir"));
    try d.put("size", cbor.int(0));
    const es = try entriesOf(a, try cbor.encode(a, .{ .array = try a.dupe(Value, &.{ f.value(), d.value() }) }));
    try testing.expectEqual(@as(usize, 2), es.len);
    try testing.expectEqualStrings("index.html", es[0].name);
    try testing.expect(es[0].kind == .file and es[0].size == 12);
    try testing.expect(es[1].kind == .dir and eql(u8, es[1].name, "css"));
    try f.put("kind", cbor.string("link"));
    try testing.expectError(error.Reported, entriesOf(a, try cbor.encode(a, .{ .array = try a.dupe(Value, &.{f.value()}) })));
}
