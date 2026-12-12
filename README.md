# skein-sdk

The Zig package a program for a [skein](https://github.com/shruggr/skein)
is written against: the `skein` imports, the codecs, the app-calling helper,
the chain library and the wallet library. skein's kernel and its own
programs build against it too, so each file has one copy, here. Version
**0.22.1**, Zig 0.16.0 (the skein-next work on this branch is unreleased).

## What it is

| module | file | what |
|---|---|---|
| `sk` | `lib/sk.zig`, `lib/thread.zig`, `lib/fields.zig` | the preview1 `skein` imports (`input`, `launch`, `sign`, `state`, `stateId`, `facts`, `read`, `list`, `write`, `remove`, `call`, `callAs`, `on`, `off`, `srv`, `submit`; no import opens a block by its hash) and the program of the step model: `sk.program(.{.classes, .checks, .reads, .calls})` reads the input and runs a class's method (`sk.Class(Fields, .{.start = …, …})`, one method over ONE arrival — `request`, `firing`, `launched` or `continuation` — ending `s.done(value)` or `s.wait(threads, method)`), a check (`CheckInput` → `Verdict`: `.pass` or `.refuse`; a pass holds at the admitting step only — the handler runs at a later step and decides over what it reads there), a read (`Request` → its answer) or a called function (`fn (c: *sk.Call, arg: sk.Value)` → its value; `c.as` the name it was called under). Every kernel call is a method of the context a function is handed: `sk.Step` — `launch`, `state(fact)`, `stateId(name, id)`, `facts(query)`, `read(path)`, `list(dir)`, `write(path, bytes)`, `remove(path)`, `call("<app>.<fn>", arg)`, `callAs(ref, name, arg)`, `random`, `submit(beef)` (a BEEF handed to the chain: what it would record rides the step's write, and the instance follows the transaction; `sk.Submitted` — `.pass` {txid, version, status} or `.refused`); `sk.Call` — the same but `wait`/`done`, plus `sign(frame)`; `sk.Check` — `facts`, `read`, `list`, `call`, `submit` (what the chain would record rides the admitting step); `sk.Read` — `facts`, `read`, `list`, `call` (it writes nothing). A file's path starts with a head's name (`accounts/app/www/index.html`); an app writes under `<app>/<head>/…`. A fact is a name and a content: `state({event: <name>, …})` stores the map without `event` under its own hash and answers its `sk.Id` (one content under many names is one block); `stateId(name, id)` lists an `sk.Id` the kernel handed into the step (the request's or firing's `id`, a fact row's `id`, what the step stated, or the thread's opening arrival) with nothing stored. Fact rows are `{name, version: {tick, i}, record, id}` — `version` the instance's step (`tick`) that stated it and the statement's position in that step (`i`: 0 the step's own, 1, 2, … what it stated), the order of the index — and `after` takes a version (`sk.Id.fromValue(row.get("id"))`; a `source` row — the chain area's, `source: "chain"`, the one source: no instance reads another — has no `id`, its `version` the chain's opaque bytes). A step's `Request` and `Firing` carry `id`; a check's and a read's do not. A subscription's delivery from another instance is passed in as a request to its route (a request row) and meets that row's door: its `Firing` (and the check's `CheckInput`) carries `sender` — the signer of a fact that is a signed request record addressed to this instance, else null (then only a row whose role is `anyone` admits it, its checks judging the content). A request's `body` is bytes (absent or null: empty; anything else fails the run); on a `kernel.beef` row it is the BEEF's exact bytes as sent (the kernel rebuilds them from the blocks it keeps: parse them with `chain.beef.parse`), its checks after kernel.beef see the same bytes, and kernel.beef's entry in `passed` is the chain's pass — `sk.Passed.of(req.passed[i])` gives {txid, version, status}; `fields` encodes a class's fields |
| `app` | `lib/app.zig` | an app's installed manifest, read by path: `manifestOf(c, app)` reads `<app>/app/etc/app.json` through the context `c` |
| `files` | `lib/files.zig` | files by path for an http handler (shruggr/skein#125, moved out of skein-static): `serve(r, r.row, req, "<app>/app", rowOptions(r.row))` (a read's `r: *sk.Read`, `req: sk.Request`) answers the request from the directory at that path under the row's `root`, read through `r.read`/`r.list`, with its `index` for a directory, a 301 for a directory named without its `/`, the SHA-256 of the bytes as the ETag (304 on `If-None-Match`), the content type by extension, 404 (missing, `..`, NUL, a bad escape) and 405 (`Allow: GET, HEAD`) |
| `brc100` | `lib/brc100.zig` | the BRC-100 wire frames of the ProtoWallet's key operations (8, 11-16) and their result frames, and the frame of each key operation bsvz's `ProtoWalletWith` asks of its key operations, the answers read into bsvz's types: the one builder and decoder the kernel (its signing check, its own asks), the signer client and the signer app use |
| `signer` | `lib/signer.zig` | key work as a signing thread (skein next): `launch(s, frame)`, `launchAs` (under a purpose: `1/<protocol>`, `2/<protocol>`, `*`; a protocol BRC-43 refuses is no name) and `launchAny` call the signer app's `signer.sign` (`REF`) from the context `s` and answer its `sk.ThreadId`; the step waits on it, and its continuation reads the thread's `sk.Outcome` with `outcome` (the BRC-100 result frame, or the failure's message) |
| `cbor` | `src/cbor.zig` | dag-cbor values, canonical encode/decode, the CID of a value |
| `cid` | `src/cid.zig` | CIDs: parse, format; the codecs skein uses (raw, dag-cbor, git-raw, bitcoin-block, bitcoin-tx) |
| `mst` | `src/mst.zig` | Merkle search trees over dag-cbor blocks: the chain library's `Store` and an app's maps (the kernel does not use it); `range`, `prefixed`, `floor` (the greatest key at or below one), `rangeBack` (a window greatest first, stopped at a limit) |
| `dagjson` | `lib/dagjson.zig` | dag-json (manifests, `etc/*.json`) |
| `message` | `lib/message.zig` | the mail record: `shapeProblem` (its shape and body; who sent it is the transport's to prove — a BRC-104 session, libp2p) and `problem` (plus the signature of the records that sign themselves: a claim, a host provider's answer; BRC-169's signing, checked with the sender's key alone) |
| `inscription` | `lib/inscription.zig` | script ops read as go-sdk's `script.ReadOp` reads them (`readPush`, `readOp`: `OP_RETURN` is an ordinary op, unlike bsvz's iterator) and the 1Sat `ord` envelope (`envelope` → `Inscription`) as 1sat-stack finds it; std only; moved from skein-1color |
| `chain` | `chain/src/lib.zig` | the chain library and the chain module (over bsvz; skein-next plan-chain-module.md): headers and the networks' rules (pow limit, the DAA from mainnet's 504,032: `daa`, script-rule heights), BEEF (V1, V2, Atomic, Outpoint, Subject — BRC-233; one parser), the BEEF envelope and pointer record with each BUMP inline (`record.wireOf`: the exact bytes back), SPV with the per-input flag word, merkle paths as IPLD nodes, the chain's fact names and records (`facts`), the read interface and its rules (`read`: statuses, spenders, proofs, `beefOf`), and `module`, run by the host as its own wasm (the kernel asks it through the host function `chain.check`): headers, the follow-on, proofs, a BEEF's check and recording in one call (`checkBeef`, under the kernel's `kernel.beef`), the rejection (the kernel operation `kernel.reject`, the chain instance's), and a followed transaction's status with its proof (`statusOf`) — each returns the writes, reliances and blocks for the host to commit as one conditioned write |
| `wallet` | `wallet/src/lib.zig` | the wallet library over `chain` (re-exported under the same names): BRC-29 and the BRC-100 wire frames |

The ABI itself (what the kernel answers) is skein's `kernel-zig/README.md`,
"The host surface".

**skein next:** the wallet module's combined `Wallet` record, `wallet/src/overlay.zig` and the
transaction builder are deleted (no caller at any tag): the chain is part of the host interface
(the `chain` module run by the host), an overlay's records are shruggr/skein-overlay's. The wallet module keeps BRC-29 and the wire frames.

## Use it

Depend on it by tag:

```
zig fetch --save=skein_sdk https://github.com/shruggr/skein-sdk/archive/refs/tags/<tag>.tar.gz
```

which writes into `build.zig.zon`:

```zig
.skein_sdk = .{
    .url = "https://github.com/shruggr/skein-sdk/archive/refs/tags/<tag>.tar.gz",
    .hash = "<the hash zig fetch writes>",
},
```

Take the modules you need in `build.zig`:

```zig
const wasi = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .wasi });
const sdk = b.dependency("skein_sdk", .{ .target = wasi, .optimize = .ReleaseSafe, .wallet = false });
const exe = b.addExecutable(.{
    .name = "counter",
    .root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = wasi,
        .optimize = .ReleaseSafe,
        .strip = true,
        .imports = &.{
            .{ .name = "cbor", .module = sdk.module("cbor") },
            .{ .name = "sk", .module = sdk.module("sk") },
            .{ .name = "app", .module = sdk.module("app") },
        },
    }),
});
b.installArtifact(exe);
```

`.wallet = false` leaves out `wallet` (the chain module stays); `.wallet = false,
.chain = false` leaves out both.

A minimal app, named `counter` (the step model, skein FORMAT 26): a request row whose check
admits a body `{by: n}`, n > 0, and whose class `add` states the new count as the fact
`counter/count`, and a read row answering the count. Every function is the program's, named
`<app>.<name>` in the rows:

```zig
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const dagjson = @import("dagjson");
const Value = cbor.Value;

/// A request's thread holds no fields here: it is done in its one step.
const None = struct {};

pub fn main() u8 {
    return sk.program(.{
        .classes = .{ .add = sk.Class(None, .{ .start = add }) },
        .checks = .{ .positive = positive },
        .reads = .{ .count = count },
    });
}

/// The body {by: n}, as dag-json.
fn by(a: std.mem.Allocator, body: []const u8) ?i128 {
    const b = dagjson.decode(a, body) catch return null;
    return Value.intOf(b.get("by"));
}

/// The count: the latest fact `counter/count`, or 0 (`c` a step's or a read's context).
fn current(c: anytype) !i128 {
    var q = cbor.MapBuilder.init(c.a);
    try q.put("name", cbor.string("counter/count"));
    try q.put("latest", .{ .bool = true });
    const rows = try c.facts(q.value());
    if (rows != .array or rows.array.len == 0) return 0;
    return Value.intOf(rows.array[0].get("record").?.get("n")) orelse 0;
}

fn answer(a: std.mem.Allocator, n: i128) !Value {
    var body = cbor.MapBuilder.init(a);
    try body.put("count", cbor.int(n));
    var m = cbor.MapBuilder.init(a);
    try m.put("status", cbor.int(200));
    try m.put("type", cbor.string("application/json"));
    try m.put("body", .{ .bytes = try dagjson.encode(a, body.value()) });
    return m.value();
}

/// The row's check: a body {by: n}, n > 0. Refused, nothing is written.
fn positive(c: *sk.Check, in: sk.CheckInput) anyerror!sk.Verdict {
    const n = by(c.a, in.body) orelse 0;
    if (n <= 0) return .{ .refuse = .{ .status = 400, .reason = "want a JSON body {by: n}, n > 0" } };
    return .{ .pass = null };
}

/// The class `add`, its one method `start` on the request: states the new count, done with it.
fn add(_: *None, arr: sk.Arrival, s: *sk.Step) anyerror!sk.Next {
    const n = try current(s) + by(s.a, arr.kind.request.body).?; // the check passed it
    var f = cbor.MapBuilder.init(s.a);
    try f.put("event", cbor.string("counter/count"));
    try f.put("n", cbor.int(n));
    _ = try s.state(f.value()); // its content's sk.Id
    return s.done(try answer(s.a, n));
}

/// The read row: the count, over the facts (nothing written).
fn count(r: *sk.Read, _: sk.Request) anyerror!Value {
    return answer(r.a, try current(r));
}
```

Its tree is `bin/counter.wasm` (the built module) and `etc/app.json`:

```json
{
  "kind": "app",
  "name": "counter",
  "version": "0.1.0",
  "programs": { "counter": "bin/counter.wasm" },
  "routes": [
    { "kind": "request", "path": "/counter/add", "role": "anyone", "checks": ["counter.positive"], "handler": "counter.add" },
    { "kind": "read", "path": "/counter", "role": "anyone", "handler": "counter.count" }
  ]
}
```

A request to `/counter/add` is checked (`positive`: nothing is written if it refuses), its admitting
step written (`positive`'s reads are held there only: the handler decides over what it reads), then its thread of the class `add` runs `start` on `{request: {method, path, query,
headers, body, sender?, passed}}`; `s.done(value)` ends the thread and `value` is the request's
answer. A method that must wait for other work ends with `s.wait(threads, "next")` (threads it
launched with `s.launch(class, value)`, or a signing thread from `signer.launch`): the method `next`
runs once every one is at rest, on `{continuation: {outcomes}}` in the wait's order, with the fields
the step left. A request is held open only by such a wait on a thread answered from outside (a
signing thread). A step's facts, launches and file writes land only if it ends without error.

### bsvz

Keys, signatures, hashes and transactions are [bsvz](https://github.com/opldotdev/bsvz)'s
(the BSV library), fetched for every build: `brc100`, `signer` and `message`
(the BRC-100 ProtoWallet, its key operations and its verdicts), `cid` (double
SHA-256), `chain` and `wallet`. The SDK exports it as the module `bsvz`
(`sdk.module("bsvz")`); `chain` and `wallet` re-export it (`chain.bsvz`,
`wallet.bsvz`).

| pin | commit | why |
|---|---|---|
| `opldotdev/bsvz` `main` | `04f154a` | the library itself, with the BRC-100 ProtoWallet over external key operations (`wallet.proto_wallet`, #6) and the BRC-52 certificate code (`auth.certificates`, #4) on top of Chronicle by default, Zig 0.16 and the wasm32 cast (#2, #3) |

## Build and test

```
zig build test         # cid, cbor, mst, dagjson, message, brc100, signer, files, app; chain/test.zig; the wallet's tests and vector corpus
zig build test-wasm    # the wallet's tests built for wasm32-wasi, under Node's WASI (needs node)
```

The vector corpus (`wallet/vectors/*.json`) is made by go-sdk
(`wallet/vectors/gen-go`) and cross-checked against the TS wallet-toolbox
(`wallet/vectors/gen-ts`). A run prints its counts; at 0.7.1: tx 39 (fees
429), beef 27, merkle 43, headers 46, brc29 24, wire 13, signing 10,
chronicle 3, wallet scenarios 6. The TS cross-check runs from a skein
checkout beside this one, where `@bsv/sdk` resolves:
`node ../skein-sdk/wallet/vectors/gen-ts/run.mjs`.

Developing skein and the SDK together: clone this repo next to skein and
prefix a skein build with its `scripts/sdk-local.sh`, which overrides the
fetched dependency with `../skein-sdk` (Zig's `--fork`), with no edit to any
`build.zig.zon`. Any other dependent can do the same with
`zig build --fork=<this checkout>`.

## Docs

| what | where |
|---|---|
| the ABI (imports, records, steps, facts) | skein `kernel-zig/README.md` |
| the chain app's contract | shruggr/skein-chain `docs/CHAIN.md` |

## Versions

| version | change |
|---|---|
| 0.22.1 | chain state `ingest` (David 2026-11-11: "if it's not just a TXID, we calculate what the TXID is and we look it up the same way"): every raw entry but the subject whose transaction the state holds (`txs`) is read as its txid-only entry (`State.heldAsTxidOnly`) before `spv.verify` — no scripts, nothing put, kept, added, rejected or registered again for it. A BUMP proving a held entry with no proof on our best chain (rejected included) is kept, checked against our header and saved by `addPath` (every hash it covers linked, `linked`); a BUMP proving only held entries already proven is dropped. No state shape change |
| 0.22.0 | chain state (David 2026-11-11): a status into the state means only a rejection (`REJECTED`, `INVALID`, `MALFORMED`) or a proof. The intermediate-status machinery goes: no `accepted` flag and no `txStatus` on the broadcast record, no `Change.accepted`, no `Outcome.accepted` (`applyStatus` with any other status changes nothing, `pending`); `register(txid)` takes no status. `DOUBLE_SPEND_ATTEMPTED` is no rejection word any more (the broadcaster never produces it). The state's `shape` is unchanged: a broadcast record written before keeps its old fields, ignored, and drops them when rewritten |
| 0.21.3 | `spv.verify`: a `.raw` entry no BUMP proves, for a transaction the caller holds (its `knownRawFn` answers), is treated as its txid-only entry: its scripts are not run again. Held means what the caller's `knownRawFn` names; the chain state's is its `txs` (written only by `ingest`, after this check), never bytes the store has for the hash |
| 0.21.2 | build: a dependent builds from a CLEAN clone — in the configure pass that asks for the lazy bsvz, the `chain` and `wallet` modules are named by placeholders, so a dependent's `module("chain")` no longer panics before `zig build` fetches bsvz and configures again; `-Dchain=false` never fetches bsvz. Dependents drop any first-pass workaround (`modules.get("chain") orelse return`) and change only their pin |
| 0.21.1 | `mst.Forest.prefixed`: the scan's upper bound is allocated (any prefix length); a fixed 256-byte buffer overran on a longer prefix — a fact name of 256+ bytes aborted the host reading it (the kernel's index: `subscribersOf`, `events`) |
| 0.21.0 | chain state driven by its own facts (David 2026-11-10): `putProof` is the ONE writer of the linkage between a transaction and where its proof is — every level-0 hash of a saved path reached by one descent from the verified root (`merkle.covered`; a right child equal to its left is the duplicate), held or not, gets its `proofs`/`proofHeights` rows and is listed in `State.linked` (the chain app raises `chain/proof/<txid>`); the same path again links nothing; a path whose subject is proven already still links what it newly covers. A linkage moves a settlement out of `rejected` (kept as `overrode`): a proof always overrides a rejection, also after a reorg. What follows is the subscription steps': `settleProven` (broadcast record, double spends, inputs' spent; also at intake of a transaction linked before it arrived), `reexamine` (a transaction re-derived on its parents' facts: `input-rejected` by the root, or `revived`), `blockChanged` (a block a linkage names left or came back: `State.blocks`). `reject` rejects only its transaction, never one with a proven descendant; a proof before its header is `parked` whatever the status. `State.reverted` goes. A linkage keeps its block's `height` and has ONE `proofHeights` row (re-linking moves it, keeping the watchers and the overridden record); a block is listed only when its place changed in that step; a parked path proven false once its height's header is on our chain is dropped; a proven descendant lifts any rejection (`reexamine`). The state record carries `shape: 2`; one without it is refused when opened (`error.ChainStateBeforeLinkages`). Release notes: a FRESH HOME is required (state from before is refused; transactions held before have none of the new subscriptions); a revived parent (its rejection lifted because a child is proven) stays unproven with a registered broadcast until its own proof arrives; a parked path for a fork block is dropped if a different branch's header arrives at that height (the proof must come again) |
| 0.20.0 | call permissions (shruggr/skein, David 2026-11-09): `sk.callAs(prog, fn, name, arg)` / `sk.callValueAs` — a named in-VM call over the import `callAs`, checked by the kernel against the grants' `calls`; `sk.asName(input)` — the name a callee was called under (its input's `as`), null when none |
| 0.19.0 | chain state (shruggr/skein-chain 0.10.0, David 2026-11-09): `added` lists every transaction a step newly held (`putTx`, in order: an ingest's parents first), so the chain app gives each one a status at intake; a rejection names its cause — `rejectBy(root, reason, by)`: "double-spent" by the proven winner (`rejectConflicting`, `rejectIfConflicted`), "input-rejected" by the cascade's root as before — on the settlement record (`cause`) and the change (`Change.by`); `rejectionOf(txid)` reads `{reason, by}` |
| 0.18.0 | chain state: a transaction's status is its latest fact (David 2026-11-09) — a valid proof makes it proven also after a rejection (`status` reads the proof first; `addPath` no longer returns `rejected`; the change `proven` is listed with no watchers, the inputs' `spent` recomputed); the settlement record stays, read for its reason; `spent` skips a spender whose status is rejected |
| 0.17.2 | `sk.on(name, null)` (shruggr/skein 0.5.4): with no fn the calling thread rests on the name; every fact under it wakes the thread, which rests on it again; `func` is now `?[]const u8` (a string still subscribes); in `wit/skein.wit` an empty `fn` |
| 0.17.1 | `sk.off(name, fn)` (shruggr/skein 0.5.3): the same two arguments as `sk.on`; ends only that one subscription, the app's others to the name stay; `wit/skein.wit` likewise |
| 0.17.0 | subscriptions (shruggr/skein 0.5.2): `sk.on(name, fn)` and `sk.off(name)`, both in `wit/skein.wit`; `sk.route` removed (skein 0.5.1's `route` call is gone) |
| 0.16.0 | the kernel's `events` read (shruggr/skein 0.5.0) and `route` call (0.5.1): `sk.events(a, query)`, `sk.route(a, transport, address, prefix)`, both in `wit/skein.wit` |
| 0.15.0 | a backward step: `mst` `Forest.rangeBack(root, lo, hi, limit)` — the entries with lo ≤ key < hi (null: unbounded), greatest first, at most `limit`, walking right to left and returning at the limit (it reads the nodes on the way to what it gives, never the rest of the window); the chain store's `Map.rangeBack(lo, hi, limit)` |
| 0.14.0 | one BUMP per block, selected with no merges: `merkle.pathsFor(root, height, leaves)` descends from the root for every leaf at once (each node read once), the BUMP being every leaf's siblings per level, each offset once, in offset order, an entry the level below makes left out; `State.bumps()` gathers proven transactions by block (`add` gives the block's index) and `build`s each block's BUMP once; `beefOf` uses it — `MerklePath.combine` is no longer called (it rebuilt and sorted every level per merge: K ancestors in one block cost O(K²) and more, reads ran out of fuel near 800 KB) |
| 0.13.0 | the floor of a key and a bounded range: `mst` `Forest.floor(root, key)` — the entry with the greatest key at or below `key` (null when none), by one descent, no scan; the chain store's `Map.floor(key)` and `Map.range(lo, hi)` (lo ≤ key < hi) |
| 0.12.0 | the host chain (shruggr/skein#156): `chain.host` — the host chain record and its tracker (`Host.open`, `add`, `import` from an image tree into an empty host chain, `save`; `read`); `State.pointAt(host record)`: an instance's chain state names the host chain's `headers` and `heights` roots instead of copying them, the fork found by walking back from its tip, proofs above a replaced fork reverted and their broadcasts registered again as `addHeaders` does, pending proofs retried; `image.loadMaps` (`load` over any pair of chain maps); `chain.open` (shruggr/skein-sdk#1): the one opener for readers of `chain/state`, network from the record; the `chain` module is built with `-Dwallet=false` too (`-Dchain=false` leaves it out) |
| 0.11.1 | a BEEF out of order is sorted on read, not refused (David Case, 2026-10-22): `beef.order` / `beef.sorted` (a stable topological sort, every in-BEEF parent first, proven or not; an order that already holds is kept; a cycle is the only refusal), and SPV (`spv.verify`), the chain state's `ingest` and the wallet's overlay `decode` verify and record in that order, as ts-sdk and go-sdk read; the checks are as strict as before (BUMP roots against headers, an unproven transaction's inputs earlier or held, scripts, txid-only only when held). `parse` still keeps the wire's order; a bare BEEF's subject is still its last transaction as written |
| 0.11.0 | the BEEF envelope beside the pointer record (shruggr/skein#146): the pointer record `{kind: "beef", version, txs, marks, bumps}` is the BEEF alone, no form/subject/vout; the envelope `{form, beef, subject?, vout?}` sits beside it where the bytes were; Subject BEEF (BRC-233) is one more form, `"subject"`; `record.subjectOf(env, rec)`, `record.parsed(env)`, `record.wireOf(env)` take the envelope; `record.beefOf(record)` is the BEEF without envelope |
| 0.10.0 | the wallet takes caller-supplied inputs (shruggr/skein#93): createAction `inputs` (`outpoint`, `unlockingScript` or `unlockingScriptLength`, `inputDescription`, `sequenceNumber`) and `inputBEEF`; a signable draft when any input lacks its script; signAction `spends`; fee and change over caller and wallet inputs together; the builder signs only the wallet's own inputs |
| 0.9.0 | routes, filters, roles (shruggr/skein#143): `filter`, the module a filter answers with (`{reject}`, `{answer}`, `{pass}`); `app`: no `admitted`, no `not-admitted` — the `/call` route no longer reads the dispatch rows' senders (there are none): the kernel's filters and gate admit the caller before the handler runs; no `owner` anywhere in the step or call input |
| 0.8.0 | chain `image` (shruggr/skein#132): the header-chain layout of an image tree — `chain/headers/<first height, 8 digits>` blocks of 2016 raw headers in height order, `chain/tip` `{height, hash}` — `find`, `load` (fills an empty state's `headers` and `heights` from it, verified from genesis as `Chain.add` verifies: genesis, links, targets, proof of work) and `write`; `mst` `Forest.build` (a map from sorted entries in one pass, its nodes handed to a sink as made: the same root as putting them); `MemStore` holds git-raw objects; `Maps.sink` |
| 0.7.2 | `message`: `shapeProblem` — a mail record carries no signature of its sender (shruggr/skein#126 step 4: the BRC-104 session or libp2p proves it); `problem` stays for a claim and a host provider's answer |
| 0.7.1 | chain: a proven transaction's broadcast watchers survive a reorg; the proof in the new block tells them again (shruggr/skein-chain#2) |
| 0.7.0 | intentions, `authfetch` (the kernel's BRC-104 client), no `provider(role)` (shruggr/skein#126) |
| 0.6.1 | `message`: a claim (box `claim`) may name no recipient — signed before the instance it claims exists, forwarded into it by the host; the same signing (shruggr/skein#127) |
| 0.6.0 | `files`: the file server for any http handler, moved out of shruggr/skein-static with its tests (shruggr/skein#125) |
| 0.5.1 | `State.beefOf` serves a proven subject with its own BUMP and nothing above it |
| 0.5.0 | the BEEF pointer record and `chain.record` (`beefOf`, `parsed`, `subjectOf`, `provenBy`), Outpoint BEEF in `beef.parse`/`serialize`, raw blocks in `MemStore` (shruggr/skein#121); no `State.abandonIfDue` (shruggr/skein-chain#1) |
| 0.4.0 | the `chain` module split out of `wallet`, with the chain app's state (shruggr/skein#78) |
| 0.3.0 | no `subscribe` import (the dispatch table is the kernel's); an app's record is `<app>/app` (shruggr/skein#77) |
| 0.2.0 | the `app` module |

skein's kernel and every program in skein pin the SDK by tag (URL and hash
in each `build.zig.zon`; on skein next a path dependency until release). The kernel takes its
codecs (`cid`, `cbor`), its key-operation frames (`brc100`), the `chain` module and bsvz from here, so a codec change is a log format change for skein: a new
tag, a new pin, and new stores. A dependency pinned by hash is a fixed
program: a changed codec is a different program. A change to a module's API
or to the ABI is a new minor version until 1.0.

## Contributing

Work is tracked in shruggr/skein; start at issue
[#31](https://github.com/shruggr/skein/issues/31). MIT, as skein.
