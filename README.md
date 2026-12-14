# skein-sdk

The Zig package skein apps are written against: the `skein` imports and the step model, the codecs,
key work through the signer app, files, and the chain module. skein's kernel builds against it too, so
each file has one copy, here. Zig 0.16.0.

This branch, `rt-b`, is the SDK of skein next. It is not released: depend on a local clone by path
(below). How to write an app, with a worked example, is skein's
[docs/APPS.md](https://github.com/shruggr/skein/blob/rt-b/docs/APPS.md); the model behind it is
skein's [docs/MODEL.md](https://github.com/shruggr/skein/blob/rt-b/docs/MODEL.md).

## Modules

For apps:

- `sk` (`lib/sk.zig`, `lib/thread.zig`, `lib/fields.zig`): the `skein` imports and the program of the
  step model: `sk.program`, `sk.Class`, the contexts and types below, `sk.on`, `sk.off`, `sk.srv`,
  `sk.subscribe`, `sk.unsubscribe`, `sk.report`.
- `cbor` (`src/cbor.zig`): dag-cbor values, canonical encode and decode, the CID of a value.
- `dagjson` (`lib/dagjson.zig`): dag-json to and from dag-cbor values.
- `app` (`lib/app.zig`): an app's installed manifest, `manifestOf(c, "<app>")`, for its `config`.
- `files` (`lib/files.zig`): serving files from a folder for a read row, `serve(r, r.row, req, dir,
  rowOptions(r.row))`, with ETags, an index file and 404 / 405 answers.
- `signer` (`lib/signer.zig`): key work as a signing thread through the signer app: `launch`,
  `launchAs`, `outcome`, and the request frames (`Request`, `encode`).
- `brc100` (`lib/brc100.zig`): the BRC-100 wire frames of the key operations (8, 11 to 16) and their
  results. `signer` re-exports what an app needs.
- `types` (`lib/types.zig`): writing a type module (below): `types.module(.{ .map, .hydrate })`.
- `brc33` (`lib/brc33.zig`): the BRC-33 type, a messagebox send. The package builds it as the type
  module `brc33` (`sdk.artifact("brc33")`, `brc33.wasm`) and names it by the module `brc33_name`
  (`cid`, the binary CID; `text`, as a row names it).
- `cid` (`src/cid.zig`): CIDs and the codecs skein uses (raw, dag-cbor, git-raw, bitcoin-block,
  bitcoin-tx).
- `bsvz`: [bsvz](https://github.com/opldotdev/bsvz), for keys, signatures, hashes and transactions.

For the kernel and hosts:

- `chain` (`chain/src/lib.zig`): the chain module: headers and the networks' rules, BEEF, merkle proofs
  as blocks, the chain's facts. Skein's host runs it as wasm; an app hands BEEF objects to it with
  `submit`. An app may import it for the BEEF's one shape (`chain.record`): `chain.record.Object`, the
  BEEF object, made from wire bytes by `Object.fromWire` (the BEEF type's map, then the object),
  given back as bytes by `o.wire(a)`, parsed by `o.parse(a)`.
- `beef` (`types/beef/beef.zig`, with `chain`): the BEEF type. The package builds it as the type
  module `beef` (`sdk.artifact("beef")`, `beef.wasm`) and names it by the module `beef_name`. Its map
  takes a BEEF's wire bytes apart into the stored envelope and the blocks (the pointer record, each
  transaction, the merkle nodes each BUMP reveals), refusing what is not a BEEF and a BEEF that does
  not come back exactly (400 ERR_BEEF); its hydrate gives the bytes back, the BEEF object, and the
  pointer record's ID.

Present, not part of the app API on this branch, with no promise either way: `message`
(`lib/message.zig`), `mst` (`src/mst.zig`), `wallet` (`wallet/src/lib.zig`), `inscription`
(`lib/inscription.zig`), and the chain library's `Store`.

## The imports

A program talks to the kernel only through the module `skein` and the WASI preview1 clock and random
functions (`clock_time_get`, `random_get`). An import that writes a result takes `(out, cap)` and
answers the result's length; when the result is longer than `cap`, `take` hands it over. A negative
answer is a failure, whose message `error` hands over. The contexts below wrap all of this.

| import | what |
|---|---|
| `input` | what the kernel hands this run (dag-cbor) |
| `context` | what the run is part of (dag-cbor): in a step `{thread, class, method, arrival, fields?, self}`, in a call made from a step `{thread, self}`, in a check or a read `{self}` |
| `take` | the result that did not fit the last import's `out` |
| `error` | the message of the import that failed last |
| `launch` | launch a thread of one of the app's classes on a value → its thread ID |
| `sign` | launch a signing thread for a BRC-100 request frame → its thread ID (only the app holding the service `signer`) |
| `state` | state a fact `{event: <name>, …}` → the content's ID |
| `stateId` | state, under a name, an ID this step was handed |
| `stateTyped` | state a typed fact: bytes mapped by a type module (named by its binary CID) → the stored form's ID |
| `call` | call another app's function `<app>.<fn>` in this step → its answer |
| `callAs` | the same, under a name root granted |
| `facts` | look facts up: `{name \| prefix, after?, limit?, latest?, source?: "chain"}` → rows |
| `read` | a file's bytes by path (`<app>/<head>/…`) |
| `list` | a folder's entries by path |
| `write` | write a file under the app's own name |
| `remove` | remove a file under the app's own name |
| `on` | start a thread of a class on each later statement of a fact name |
| `off` | end an `on` |
| `srv` | a request to a host service: states `kernel/srv/<service>/<path>` |
| `submit` | hand a BEEF object (its dag-cbor) to the chain → pass or the chain's refusal (only an app holding the service `chain`) |
<!-- lib/sk.zig:53-82 (the raw imports, rt-b a25b5ba); skein kernel-zig/README.md "The host surface" -->

What the kernel answers to each, and the failures, are in skein's
[`kernel-zig/README.md`](https://github.com/shruggr/skein/blob/rt-b/kernel-zig/README.md).

## The program

```zig
pub fn main() u8 {
    return sk.program(.{
        .classes = .{ .claim = sk.Class(None, .{ .start = claim }) },
        .checks = .{ .free = free },
        .reads = .{ .lookup = lookup },
        .doors = .{ .internal = sk.doors.noHeaders },
        .calls = .{ .resolve = resolve },
    });
}
```

```
class method:  fn (*F, sk.Arrival, *sk.Step) anyerror!sk.Next       F: the class's fields
check:         fn (*sk.Check, sk.CheckInput) anyerror!sk.Verdict
read:          fn (*sk.Read, sk.Request) anyerror!sk.Value
door:          fn (*sk.Door, sk.DoorInput) anyerror!sk.DoorAnswer
call:          fn (*sk.Call, sk.Value) anyerror!sk.Value
```

A class has a method `start`. Its fields `F` are a Zig struct the SDK encodes as dag-cbor between steps
(booleans, integers, byte slices and arrays, arrays, optionals, structs, enums, tagged unions,
`sk.ThreadId`, `cbor.Value`); they start zeroed. A function that returns an error ends the run with
its message on stderr; `sk.report("why")` returns such an error. The full worked app is APPS.md §3.
<!-- lib/thread.zig:17-29, 252-284; lib/fields.zig:1-17 -->

### Contexts

Each function is handed a context. Every context has `a` (an allocator for the run), `context()` and
`now()`. A method is handed its routing (the class and method `sk.program` calls by name), its input
(the `sk.Arrival`) and its fields; whatever else it runs in it asks for:

- `context()` → `sk.Context`: `{thread, class, method, arrival, fields, self}` in a class method (the
  thread's ID; the routing, the input and the fields as the method was handed them; `self` the
  instance's `{handle, identity}`); `{thread, self}` in a call made from a step; `{self}` in a check,
  a read and their calls.
- `now()` → the time in milliseconds, from the clock (the kernel's: the time of the call that runs
  the step, check or read, plus the fuel spent so far).

- `sk.Step` (a class method): `launch`, `wait`, `done`, `random`, `state`, `stateId`, `stateTyped`, `facts`, `read`,
  `list`, `write`, `remove`, `call`, `callAs`, `submit`.
- `sk.Call` (a called function): the same without `wait` and `done`, plus `sign` (the signer app only)
  and `as` (the name it was called under, or null).
- `sk.Check`: `facts`, `read`, `list`, `call`, `submit`. It writes nothing.
- `sk.Read` (a read row): `facts`, `read`, `list`, `call`, and `row`. It writes nothing.
- `sk.Door` (a door a row names, `door: "<app>.<fn>"`): `facts`, `read`, `list`, `call`. It writes
  nothing and does no key work.

`sk.on`, `sk.off`, `sk.srv` and `sk.subscribe` are free functions, used in a step.

### Types

- `sk.Arrival`: `{kind}`, one of `request: sk.Request`, `firing: sk.Firing`, `launched: {value}`,
  `continuation: {outcomes: []sk.Outcome}`.
- `sk.Context`: `{thread: ?sk.ThreadId, class: ?[]const u8, method: ?[]const u8, arrival: ?sk.Arrival,
  fields: ?[]const u8, self: {handle, identity: ?[33]u8}}` (what `context()` answers; the absent parts
  null).
- `sk.Request`: `{method, path, query, headers, body, sender: ?{key, scheme}, passed, id}`. `headers`
  are the ones the row's door kept; `sender` is the key the row's door proved, `scheme` that door's name
  (`kernel.brc104`, `kernel.full`, `<app>.<fn>`). `body` is
  bytes. `passed` is what each of the row's checks passed on, in order. A row that names
  `kernel.beef` names the BEEF type (`type`, below): its body is the BEEF object, which the chain
  checked, and kernel.beef's entry in `passed` is the chain's pass.
- A row that names a type (`type: "<CID text>"`) hands its type's OBJECT as the body, and `ids`, the
  IDs the object resolved (in the type's order), which `stateId` takes. A function declares the body
  it takes by its parameter: `sk.ArrivalOf(B)`, `sk.CheckInputOf(B)`, `sk.RequestOf(B)`, with `B`
  `sk.Value` (the object as a value) or a struct the fields codec decodes it into; `sk.Arrival`,
  `sk.CheckInput` and `sk.Request` are `B = []const u8`, the bytes of a row that names no type (a
  function taking the bytes fails on an object, naming it). `s.contextAs(B)` and
  `sk.stepRecordAs(B, a, record)` read a typed row's step the same way.
- `sk.Passed`: `{txid, version, status}`; `sk.Passed.of(req.passed[i])` reads kernel.beef's entry
  (null: not a pass).
- `sk.Firing`: `{name, record, passed, id, sender}`: a fact that started the thread (`on`, an event
  row, or a subscription's delivery from another instance). For a delivery, `name` is the route,
  `record` is `{source, name, version, cid, record}`, and `sender` is who the route's door proved when
  the fact is a request record (e.g. a `kernel.full` signature part that verifies), else null. An
  `on` or an event row's firing has no sender.
- `sk.CheckInput`: the request's fields and the `row`; for a delivery, `firing` and `sender`; for an
  event row, `firing`.
- `sk.Verdict`: `.pass = ?Value`, `.response = sk.Value` (the check answers the request itself: `{status,
  type?, headers?, body}`, the shape a handler's done value has, given to the client as it is, nothing
  written) or `.refuse = sk.Refuse{status, code?, reason}` (the standard error, `sk.Refuse.response`:
  that status, `application/json`, `{"status":"error","code","description"}`, as the kernel's own refusals).
- `sk.DoorInput`: `{request: sk.DoorRequest, signature: ?Value, row}`: the request as it arrived
  (`{method, path, query, headers, body}`: the path as signed, every header the host gave, names
  lower-cased, the body's bytes) and the record's signature part, if any. `sk.DoorAnswer`: `.admit =
  {request: sk.DoorRequest, identity: ?[33]u8}` (the request the row goes on with: what is stored, what
  the type maps, what the checks and the handler see) or `.refuse = sk.Refuse`. `sk.doors.noHeaders` is
  the SDK's door for internally produced requests: no identity, no headers kept.
- `sk.Next`: `.done = Value` or `.wait = {threads, method}`, made with `s.done(v)` and
  `s.wait(threads, "method")`.
- `sk.Outcome`: `.value = Value` or `.failed = {kind, message}`.
- `sk.Submitted`: `.pass = {txid, version, status}` or `.refused = sk.Refuse`. `submit` takes the
  BEEF object: an `sk.Value` (as a BEEF row hands it) or `chain.record.Object` (any value with
  `encode(Allocator)` giving its dag-cbor); the SDK's library does not import `chain`.
- `sk.Id`, `sk.ThreadId`: a content's ID and a thread's ID.
- `sk.StepRecord`: a step as an app reads it, the record of a `kernel/step` row (or of a
  `kernel/thread/<T>` row at place 0), decoded by `sk.stepRecordOf(a, record)`: `{tick, parent: ?Id,
  thread, at, fuel, arrival: sk.StepArrival, facts: []{name, id}, ended, client: ?Value}`. `at` is the
  time of the call that made it (ms), `fuel` what its code used, `client` the answer a request
  thread's ending step gave its client. `sk.StepArrival` is what it ran on, as its handler was handed
  it: `request: sk.Request` (an admitting step's; `passed` empty), `firing: sk.Firing`, `answer`
  (the chain's status record), `image`, `due`, or `continuation: []sk.Outcome`.
- `sk.Opening`: a `kernel/thread/<T>` row's record at a place above 0 (the step that opened T, or
  woke it), decoded by `sk.openingOf(a, record)`: `{firing, launched, record}`.
- `sk.stepQuery(a, tick)` and `sk.threadQuery(a, thread)`: the `facts` queries of the step at a tick
  (`{name: "kernel/step", after: {tick, i: -1}, limit: 1}`) and of a thread's first row (`{name:
  "kernel/thread/<thread>", limit: 1}`). From any fact: its row's version's tick → `stepQuery` → the
  step's `thread` → `threadQuery` → the admitting step, whose `arrival.request` is the request that
  started it, its proven `sender` and its `body` (APPS.md §5).
<!-- lib/thread.zig:54-153, 323-362; StepRecord, stepRecordOf, stepQuery, threadQuery -->

## Type modules

A type is a wasm module named by its hash (the raw CID of its bytes). A row names it in `type` and a
step names it in `stateTyped`; the kernel runs it like a check, with `input` its only skein import,
and checks that what `map` answers hydrates back to the bytes it was handed:

```zig
pub fn main() u8 {
    return types.module(.{ .map = map, .hydrate = hydrate });
}
// map:     fn (Allocator, body: []const u8, headers: []const sk.Header) anyerror!types.Mapped
//          → .{ .stored = .{ .stored, .blocks } } or .{ .refuse = .{ .status, .code, .description } }
// hydrate: fn (Allocator, stored: Value, blocks: []const types.Block) anyerror!types.Hydrated
//          → .{ .bytes, .object, .ids }
```

Build it for `wasm32-wasi` in ReleaseSafe (its bytes are its name) and list it in the app's manifest
under `types` (`bin/<name>.wasm`).
<!-- lib/types.zig; build.zig typeModule, typeName -->

## Use it

Clone this repository on branch `rt-b` and name it by path in your `build.zig.zon`:

```zig
.dependencies = .{
    .skein_sdk = .{ .path = "../skein-sdk" },
},
```

In `build.zig`, take the modules you need. `.wallet = false, .chain = false` leaves the wallet and
chain modules out:

```zig
const sdk = b.dependency("skein_sdk", .{ .target = target, .optimize = optimize, .wallet = false, .chain = false });
// .imports = &.{ .{ .name = "cbor", .module = sdk.module("cbor") }, .{ .name = "sk", .module = sdk.module("sk") }, … }
```

APPS.md §13 has a complete `build.zig` and `build.zig.zon` that build an app for `wasm32-wasi`.

## Build and test

```
zig build test         # every module's tests, the chain's, and the wallet's vector corpus, natively
zig build test-wasm    # the wallet's and the MST's tests built for wasm32-wasi, under Node's WASI
```
<!-- run at rt-b a14d9db: 108/109 tests passed, 1 skipped (a test that reads CHAIN_HEADERS_MAINNET,
chain/src/daa.zig:360) -->

bsvz is pinned to `opldotdev/bsvz` `main` at `04f154a` (`build.zig.zon`) and fetched for every build.

To build skein against a clone of this repository without editing its `build.zig.zon`, prefix the
build with skein's `scripts/sdk-local.sh` (Zig's `--fork`); any other dependent can use
`zig build --fork=<this clone>`.

## Contributing

Issues are on this repository's GitHub issues. MIT, as skein.
