//! The chain state (shruggr/skein#78, chain/src/state.zig) over an in-memory
//! store: ingest proven and unproven BEEF, registered broadcasts, statuses, proofs (and a proof that waits for its header), a
//! rejection walking the spends, a double spend, abandonment, a reorg.
const std = @import("std");
const bsvz = @import("bsvz");
const lib = @import("src/lib.zig");

const hdr = lib.header;
const beef = lib.beef;
const State = lib.state.State;

test {
    std.testing.refAllDecls(lib);
}

fn mine(prev: [32]u8, merkle_root: [32]u8, time: u32) [80]u8 {
    var h = hdr.Header{ .version = 1, .prev_hash = prev, .merkle_root = merkle_root, .time = time, .bits = 0x207fffff, .nonce = 0 };
    while (true) : (h.nonce += 1) {
        const raw = h.serialize();
        if (hdr.powOk(&raw)) return raw;
    }
}

/// A BUMP for a block holding one transaction: its root is the txid.
fn soloPath(a: std.mem.Allocator, height: u32, txid: [32]u8) ![]const u8 {
    var path: std.ArrayList(u8) = .empty;
    try path.appendSlice(a, &.{ 0xfd, 0, 0, 0x01, 0x01, 0x00, 0x02 });
    std.mem.writeInt(u16, path.items[1..3], @intCast(height), .little);
    try path.appendSlice(a, &txid);
    return path.items;
}

fn p2pkh(pubkey: [33]u8) [25]u8 {
    var s: [25]u8 = undefined;
    s[0..3].* = .{ 0x76, 0xa9, 0x14 };
    s[3..23].* = bsvz.crypto.hash.hash160(&pubkey).bytes;
    s[23..25].* = .{ 0x88, 0xac };
    return s;
}

const priv: [32]u8 = .{0x11} ** 32;

fn pub33() ![33]u8 {
    return (try (try bsvz.primitives.ec.PrivateKey.fromBytes(priv)).publicKey()).toCompressedSec1();
}

const Tx = struct { tx: bsvz.transaction.Transaction, raw: []const u8, txid: [32]u8 };

/// The funding: one input from nowhere, `n` P2PKH outputs of 10 000 to our key.
fn funding(a: std.mem.Allocator, n: u8) !Tx {
    var raw: std.ArrayList(u8) = .empty;
    try raw.appendSlice(a, &.{ 1, 0, 0, 0, 1 });
    try raw.appendSlice(a, &([_]u8{0x72} ** 32));
    try raw.appendSlice(a, &.{ 0, 0, 0, 0, 1, 0x51, 0xff, 0xff, 0xff, 0xff, n });
    const script = p2pkh(try pub33());
    for (0..n) |_| {
        var sats: [8]u8 = undefined;
        std.mem.writeInt(u64, &sats, 10_000, .little);
        try raw.appendSlice(a, &sats);
        try raw.append(a, 25);
        try raw.appendSlice(a, &script);
    }
    try raw.appendSlice(a, &.{ 0, 0, 0, 0 });
    const tx = try bsvz.transaction.Transaction.parse(a, raw.items);
    return .{ .tx = tx, .raw = raw.items, .txid = beef.txidOf(raw.items) };
}

/// A transaction spending `src:vout` to our key again (signed P2PKH).
fn spend(a: std.mem.Allocator, src: *const bsvz.transaction.Transaction, vout: u32, sats: u64) !Tx {
    var b = bsvz.transaction.Builder.init(a);
    try b.addInputFromTx(src, vout);
    const script = p2pkh(try pub33());
    try b.addOutput(.{ .satoshis = @intCast(sats), .locking_script = bsvz.script.Script.init(try a.dupe(u8, &script)) });
    var tx = try b.build();
    const key = try bsvz.crypto.PrivateKey.fromBytes(priv);
    const prev = src.outputs[vout];
    const u = try bsvz.transaction.templates.p2pkh_spend.signAndBuildUnlockingScript(a, &tx, 0, prev.locking_script, prev.satoshis, key, bsvz.transaction.templates.p2pkh_spend.default_scope);
    @constCast(tx.inputs)[0].unlocking_script = u;
    const raw = try tx.serialize(a);
    return .{ .tx = tx, .raw = raw, .txid = beef.txidOf(raw) };
}

/// A BEEF V2 (Atomic for the last) of `proven` (each with a solo BUMP at its height) then `rest`.
fn beefOf(a: std.mem.Allocator, proven: []const struct { Tx, u32 }, rest: []const Tx) ![]const u8 {
    var entries: std.ArrayList(beef.Entry) = .empty;
    var bumps: std.ArrayList(bsvz.spv.MerklePath) = .empty;
    for (proven) |p| {
        try bumps.append(a, try bsvz.spv.MerklePath.parse(a, try soloPath(a, p[1], p[0].txid)));
        try entries.append(a, .{ .txid = p[0].txid, .format = .raw_with_bump, .bump = bumps.items.len - 1, .raw = p[0].raw, .tx = p[0].tx });
    }
    for (rest) |t| try entries.append(a, .{ .txid = t.txid, .format = .raw, .raw = t.raw, .tx = t.tx });
    return beef.serialize(a, .{ .version = beef.V2, .atomic = entries.items[entries.items.len - 1].txid, .bumps = bumps.items, .entries = entries.items });
}

const World = struct { st: State, fund: Tx, h1: [80]u8 };

/// Held, neither proven nor rejected.
fn unprovenHeld(st: *State, t: [32]u8) !bool {
    return (try st.holds(t)) and (try st.status(t)) == .unproven;
}

/// Its broadcast asked for: the latest status fact pending, or seen (reorged).
fn awaitsBroadcast(st: *State, t: [32]u8) !bool {
    const l = (try st.latestTx(t)) orelse return false;
    const s = l.getText("status").?;
    return std.mem.eql(u8, s, "pending") or std.mem.eql(u8, s, "seen");
}

/// The statuses this step stated for `t` (its `chain/tx/<t>` facts), in order.
fn said(a: std.mem.Allocator, st: *State, t: [32]u8) ![]const []const u8 {
    const name = try lib.facts.txName(a, st.app, t);
    var out: std.ArrayList([]const u8) = .empty;
    for (st.emitted.items) |f| if (std.mem.eql(u8, f.getText("event").?, name)) try out.append(a, f.getText("status").?);
    return out.items;
}

/// The spender the old `spent` map named: the first (lowest txid) held spender of `txid:vout` that
/// is not rejected, or null (the chain app states it as `chain/output/<txid>.<vout>`).
fn liveSpent(st: *State, txid: [32]u8, vout: u32) !?[32]u8 {
    for (try st.spendersOf(lib.store.outpointKey(txid, vout))) |sp| if ((try st.status(sp)) != .rejected) return sp;
    return null;
}

/// The last status this step stated for `t`, or null.
fn lastSaid(a: std.mem.Allocator, st: *State, t: [32]u8) !?[]const u8 {
    const xs = try said(a, st, t);
    return if (xs.len == 0) null else xs[xs.len - 1];
}

/// A chain to height 1 whose block holds the funding alone; the state knowing the headers.
fn world(a: std.mem.Allocator, s: lib.store.Store, n: u8) !World {
    const fund = try funding(a, n);
    const h1 = mine(hdr.hash(&lib.chain.Network.regtest.genesis()), fund.txid, 1_700_000_600);
    var st = State.init(a, s, .regtest, "chain");
    _ = try st.addHeaders(&.{&h1}, null);
    return .{ .st = st, .fund = fund, .h1 = h1 };
}

test "ingest: proven in is recorded proven, nothing registered" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    const got = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{}));
    try std.testing.expectEqual(lib.state.Status.proven, got.status);
    try std.testing.expectEqual(@as(usize, 0), got.registered.len);
    try std.testing.expectEqualSlices(u8, &lib.store.hashCid(.tx, w.fund.txid), got.tx);
    try std.testing.expect(!(try unprovenHeld(&w.st, w.fund.txid)));
    try std.testing.expect((try w.st.proofFor(w.fund.txid)) != null);
    const saved = ms.factCount();
    // A second view reads the same facts; the same ingest again changes nothing.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{}));
    try std.testing.expectEqual(saved, ms.factCount());
}

test "ingest: unproven in is registered; an intermediate status changes nothing (0.22.0), proven by its proof" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    const child = try spend(a, &w.fund.tx, 0, 9_000);
    w.st.now = 1000;
    const got = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{child}));
    try std.testing.expectEqual(lib.state.Status.unproven, got.status);
    try std.testing.expectEqual(@as(usize, 1), got.registered.len);
    try std.testing.expectEqualSlices(u8, &child.txid, &got.registered[0]);
    try std.testing.expect(try unprovenHeld(&w.st, child.txid));
    try std.testing.expectEqualSlices(u8, &child.txid, &(try liveSpent(&w.st, w.fund.txid, 0)).?);
    try std.testing.expect(try awaitsBroadcast(&w.st, child.txid));
    // The Atomic BEEF to broadcast: the child over its proven parent.
    const out = try beef.parse(a, (try w.st.beefOf(child.txid)).?);
    try std.testing.expectEqual(@as(usize, 2), out.entries.len);
    try std.testing.expectEqual(beef.Format.raw_with_bump, out.entries[0].format);

    // 0.22.0: a status that is neither a rejection nor a proof changes nothing — no fact; DOUBLE_SPEND_ATTEMPTED
    // is no rejection word.
    const before = ms.factCount();
    try std.testing.expectEqual(State.Outcome.pending, try w.st.applyStatus(child.txid, "RECEIVED", null));
    try std.testing.expectEqual(State.Outcome.pending, try w.st.applyStatus(child.txid, "SEEN_ON_NETWORK", null));
    try std.testing.expectEqual(State.Outcome.pending, try w.st.applyStatus(child.txid, "DOUBLE_SPEND_ATTEMPTED", null));
    try std.testing.expectEqual(before, ms.factCount());
    // Its proof, before its header (step 4: recorded by its root, never early): pending; the header:
    // mined in the header's step, its broadcast no longer asked for.
    const path = try soloPath(a, 2, child.txid);
    try std.testing.expectEqual(State.Outcome.pending, try w.st.applyStatus(child.txid, "MINED", path));
    try std.testing.expect(linkedHas(&w.st, child.txid));
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.addHeaders(&.{&mine(hdr.hash(&w.h1), child.txid, 1_700_001_200)}, null);
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(child.txid));
    try std.testing.expectEqualStrings("mined", (try lastSaid(a, &st2, child.txid)).?);
    try std.testing.expect(!(try awaitsBroadcast(&st2, child.txid)));
    try std.testing.expect(!(try unprovenHeld(&st2, child.txid)));
}

test "beefOf: a proven transaction is served with its BUMP alone, its parents not needed" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    // The funding's input comes from a transaction nobody holds.
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{}));
    const bytes = (try w.st.beefOf(w.fund.txid)).?;
    const out = try beef.parse(a, bytes);
    try std.testing.expectEqualSlices(u8, &w.fund.txid, &out.subject().?);
    try std.testing.expectEqual(@as(usize, 1), out.entries.len);
    try std.testing.expectEqual(beef.Format.raw_with_bump, out.entries[0].format);
    try std.testing.expectEqualSlices(u8, w.fund.raw, out.entries[0].raw.?);
    try std.testing.expectEqual(@as(usize, 1), out.bumps.len);
    try std.testing.expectEqual(@as(u32, 1), out.bumps[0].block_height);
    // Against headers alone: a state holding only the chain takes it as proven.
    var ms2 = lib.store.MemStore.init(std.testing.allocator);
    defer ms2.deinit();
    var st2 = State.init(a, ms2.store(), .regtest, "chain");
    _ = try st2.addHeaders(&.{&w.h1}, null);
    const got = try st2.ingest(bytes);
    try std.testing.expectEqual(lib.state.Status.proven, got.status);
    try std.testing.expectEqual(@as(usize, 0), got.registered.len);
}

test "beefOf: an unproven child goes out over its proven parent; once proven, alone with its BUMP" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    const child = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{child}));
    const unproven = try beef.parse(a, (try w.st.beefOf(child.txid)).?);
    try std.testing.expectEqual(@as(usize, 2), unproven.entries.len);
    try std.testing.expectEqualSlices(u8, &w.fund.txid, &unproven.entries[0].txid);
    try std.testing.expectEqual(beef.Format.raw_with_bump, unproven.entries[0].format);
    try std.testing.expectEqualSlices(u8, &child.txid, &unproven.entries[1].txid);
    try std.testing.expectEqual(beef.Format.raw, unproven.entries[1].format);
    try std.testing.expectEqual(@as(usize, 1), unproven.bumps.len);

    // Mined at 2: the child alone, with its own BUMP; the parent no longer in it.
    _ = try w.st.applyStatus(child.txid, "MINED", try soloPath(a, 2, child.txid));
    const h2 = mine(hdr.hash(&w.h1), child.txid, 1_700_001_200);
    _ = try w.st.addHeaders(&.{&h2}, null);
    try std.testing.expectEqual(lib.state.Status.proven, try w.st.status(child.txid));
    const bytes = (try w.st.beefOf(child.txid)).?;
    const proven = try beef.parse(a, bytes);
    try std.testing.expectEqual(@as(usize, 1), proven.entries.len);
    try std.testing.expectEqualSlices(u8, &child.txid, &proven.entries[0].txid);
    try std.testing.expectEqual(beef.Format.raw_with_bump, proven.entries[0].format);
    try std.testing.expectEqual(@as(u32, 2), proven.bumps[0].block_height);
    var ms2 = lib.store.MemStore.init(std.testing.allocator);
    defer ms2.deinit();
    var st2 = State.init(a, ms2.store(), .regtest, "chain");
    _ = try st2.addHeaders(&.{ &w.h1, &h2 }, null);
    try std.testing.expectEqual(lib.state.Status.proven, (try st2.ingest(bytes)).status);
}

/// A transaction spending output 0 of each of `srcs` to our key (signed P2PKH).
fn spendAll(a: std.mem.Allocator, srcs: []const *const bsvz.transaction.Transaction, sats: u64) !Tx {
    var b = bsvz.transaction.Builder.init(a);
    for (srcs) |src| try b.addInputFromTx(src, 0);
    const script = p2pkh(try pub33());
    try b.addOutput(.{ .satoshis = @intCast(sats), .locking_script = bsvz.script.Script.init(try a.dupe(u8, &script)) });
    var tx = try b.build();
    const key = try bsvz.crypto.PrivateKey.fromBytes(priv);
    for (srcs, 0..) |src, i| {
        const prev = src.outputs[0];
        const u = try bsvz.transaction.templates.p2pkh_spend.signAndBuildUnlockingScript(a, &tx, i, prev.locking_script, prev.satoshis, key, bsvz.transaction.templates.p2pkh_spend.default_scope);
        @constCast(tx.inputs)[i].unlocking_script = u;
    }
    const raw = try tx.serialize(a);
    return .{ .tx = tx, .raw = raw, .txid = beef.txidOf(raw) };
}

/// The BUMP bytes of leaf `i` of a four-leaf block at `height` (leaves `l`).
fn path4(a: std.mem.Allocator, height: u32, l: [4][32]u8, i: usize) ![]const u8 {
    const n0 = lib.store.dblSha256(&(l[0] ++ l[1]));
    const n1 = lib.store.dblSha256(&(l[2] ++ l[3]));
    const PE = std.meta.Elem(std.meta.Elem(@FieldType(bsvz.spv.MerklePath, "path")));
    const levels = try a.alloc([]PE, 2);
    const leaf: PE = .{ .offset = i, .hash = .{ .bytes = l[i] }, .txid = true };
    const sib: PE = .{ .offset = i ^ 1, .hash = .{ .bytes = l[i ^ 1] } };
    levels[0] = try a.dupe(PE, if (i & 1 == 0) &.{ leaf, sib } else &.{ sib, leaf });
    levels[1] = try a.dupe(PE, &.{.{ .offset = (i >> 1) ^ 1, .hash = .{ .bytes = if (i < 2) n1 else n0 } }});
    const p: bsvz.spv.MerklePath = .{ .block_height = height, .path = levels };
    return p.bytes(a);
}

test "beefOf: proven parents mined in one block go out under ONE BUMP for that block, selected from the tree's nodes" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 3);
    const c0 = try spend(a, &w.fund.tx, 0, 9_000);
    const c1 = try spend(a, &w.fund.tx, 1, 9_000);
    const c2 = try spend(a, &w.fund.tx, 2, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ c0, c1, c2 }));
    // Block 2: c0, c1, c2 and one other transaction.
    const block: [4][32]u8 = .{ c0.txid, c1.txid, c2.txid, .{0x99} ** 32 };
    for ([_]Tx{ c0, c1, c2 }, 0..) |c, i| _ = try w.st.applyStatus(c.txid, "MINED", try path4(a, 2, block, i));
    const root = lib.store.dblSha256(&(lib.store.dblSha256(&(block[0] ++ block[1])) ++ lib.store.dblSha256(&(block[2] ++ block[3]))));
    const h2 = mine(hdr.hash(&w.h1), root, 1_700_001_200);
    _ = try w.st.addHeaders(&.{&h2}, null);
    for ([_]Tx{ c0, c1, c2 }) |c| try std.testing.expectEqual(lib.state.Status.proven, try w.st.status(c.txid));
    // A grandchild of the funding spending c0 and c2, unmined: it goes out over both, one BUMP.
    const g = try spendAll(a, &.{ &c0.tx, &c2.tx }, 17_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ c0, c2, g }));
    const bytes = (try w.st.beefOf(g.txid)).?;
    const out = try beef.parse(a, bytes);
    try std.testing.expectEqual(@as(usize, 3), out.entries.len);
    try std.testing.expectEqual(@as(usize, 1), out.bumps.len);
    try std.testing.expectEqual(@as(u32, 2), out.bumps[0].block_height);
    for (out.entries[0..2]) |e| {
        try std.testing.expectEqual(beef.Format.raw_with_bump, e.format);
        try std.testing.expectEqual(@as(?usize, 0), e.bump);
    }
    // Both leaves (offsets 0 and 2, flagged), their siblings 1 and 3; nothing above (computable).
    try std.testing.expectEqual(@as(usize, 4), out.bumps[0].path[0].len);
    try std.testing.expectEqual(@as(usize, 0), out.bumps[0].path[1].len);
    for (out.bumps[0].path[0], 0..) |l, i| try std.testing.expectEqual(i == 0 or i == 2, l.txid orelse false);
    // Against headers alone it verifies.
    var ms2 = lib.store.MemStore.init(std.testing.allocator);
    defer ms2.deinit();
    var st2 = State.init(a, ms2.store(), .regtest, "chain");
    _ = try st2.addHeaders(&.{ &w.h1, &h2 }, null);
    _ = try st2.ingest(bytes);
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(c0.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(c2.txid));
}

test "ingest: a Subject BEEF (BRC-233) — its subject, not the last; a transaction beside it that is no ancestor; each still checked" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    const deploy = try spend(a, &w.fund.tx, 0, 9_000);
    const icon = try spend(a, &w.fund.tx, 1, 9_000);
    var b = try beef.parse(a, try beefOf(a, &.{.{ w.fund, 1 }}, &.{ deploy, icon }));
    b.atomic = deploy.txid;
    b.form = .subject;
    const bytes = try beef.serialize(a, b);
    try std.testing.expectEqualSlices(u8, &.{ 0x57, 0x09, 0xbe, 0xef }, bytes[0..4]);
    const back = try beef.parse(a, bytes);
    try std.testing.expectEqual(beef.Form.subject, back.formOf());
    try std.testing.expectEqualSlices(u8, &deploy.txid, &back.subject().?);
    const got = try w.st.ingest(bytes);
    try std.testing.expectEqualSlices(u8, &lib.store.hashCid(.tx, deploy.txid), got.tx);
    try std.testing.expectEqual(@as(usize, 2), got.registered.len);
    // A V1 inside, or a subject not in it: not a Subject BEEF.
    var v1 = b;
    v1.version = beef.V1;
    try std.testing.expectError(error.InvalidBeef, beef.serialize(a, v1));
    const in_v1 = try std.mem.concat(a, u8, &.{ bytes[0..36], try beef.serialize(a, .{ .version = beef.V1, .bumps = b.bumps, .entries = b.entries }) });
    try std.testing.expectError(error.InvalidBeef, beef.parse(a, in_v1));
    var missing = b;
    missing.atomic = .{0x99} ** 32;
    try std.testing.expectError(error.InvalidBeef, beef.parse(a, try beef.serialize(a, missing)));
    // Each transaction still passes the BRC-62 check: one whose input is neither proven nor in the bag fails.
    var ms2 = lib.store.MemStore.init(std.testing.allocator);
    defer ms2.deinit();
    var w2 = try world(a, ms2.store(), 2);
    var orphan = b;
    orphan.bumps = &.{};
    orphan.entries = b.entries[1..];
    try std.testing.expect(if (w2.st.ingest(try beef.serialize(a, orphan))) |_| false else |_| true);
}

test "ingest: out of order is sorted, then verified — a proven child before its proven parent (ts-sdk's writer), an unproven one before its parent" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    // The failing shape (2026-10-22): child proven at 2 at index 0, its parent proven at 1 at index
    // 1, the unproven subject last.
    const child = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), child.txid, 1_700_001_200)}, null);
    const subj = try spend(a, &child.tx, 0, 8_000);
    const bumps = try a.dupe(bsvz.spv.MerklePath, &.{
        try bsvz.spv.MerklePath.parse(a, try soloPath(a, 2, child.txid)),
        try bsvz.spv.MerklePath.parse(a, try soloPath(a, 1, w.fund.txid)),
    });
    const wire = try beef.serialize(a, .{ .version = beef.V2, .atomic = subj.txid, .bumps = bumps, .entries = try a.dupe(beef.Entry, &.{
        .{ .txid = child.txid, .format = .raw_with_bump, .bump = 0, .raw = child.raw, .tx = child.tx },
        .{ .txid = w.fund.txid, .format = .raw_with_bump, .bump = 1, .raw = w.fund.raw, .tx = w.fund.tx },
        .{ .txid = subj.txid, .format = .raw, .raw = subj.raw, .tx = subj.tx },
    }) });
    const parsed = try beef.parse(a, wire);
    try std.testing.expect(!beef.parentsFirst(parsed)); // parse keeps the wire's order
    const view = try beef.sorted(a, parsed);
    try std.testing.expect(beef.parentsFirst(view));
    try std.testing.expectEqualSlices(u8, &w.fund.txid, &view.entries[0].txid);
    try std.testing.expectEqualSlices(u8, &child.txid, &view.entries[1].txid);
    try std.testing.expectEqualSlices(u8, &subj.txid, &view.entries[2].txid);
    try std.testing.expectEqual(@as(?usize, 1), view.entries[0].bump); // BUMP indices unchanged
    try std.testing.expectEqualSlices(u8, &child.txid, &parsed.entries[0].txid);
    const got = try w.st.ingest(wire);
    try std.testing.expectEqualSlices(u8, &lib.store.hashCid(.tx, subj.txid), got.tx);
    try std.testing.expectEqual(lib.state.Status.unproven, got.status);
    try std.testing.expectEqual(@as(usize, 1), got.registered.len);
    try std.testing.expectEqual(lib.state.Status.proven, try w.st.status(child.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try w.st.status(w.fund.txid));

    // Unproven before unproven: tb (spending ta) ahead of ta; registered parents first.
    var ms2 = lib.store.MemStore.init(std.testing.allocator);
    defer ms2.deinit();
    var w2 = try world(a, ms2.store(), 2);
    const ta = try spend(a, &w2.fund.tx, 0, 9_000);
    const tb = try spend(a, &ta.tx, 0, 8_000);
    const fund_bump = try a.dupe(bsvz.spv.MerklePath, &.{try bsvz.spv.MerklePath.parse(a, try soloPath(a, 1, w2.fund.txid))});
    const fund_entry: beef.Entry = .{ .txid = w2.fund.txid, .format = .raw_with_bump, .bump = 0, .raw = w2.fund.raw, .tx = w2.fund.tx };
    const ta_entry: beef.Entry = .{ .txid = ta.txid, .format = .raw, .raw = ta.raw, .tx = ta.tx };
    const tb_entry: beef.Entry = .{ .txid = tb.txid, .format = .raw, .raw = tb.raw, .tx = tb.tx };
    const back = try beef.serialize(a, .{ .version = beef.V2, .atomic = tb.txid, .bumps = fund_bump, .entries = try a.dupe(beef.Entry, &.{ tb_entry, ta_entry, fund_entry }) });
    const got2 = try w2.st.ingest(back);
    try std.testing.expectEqualSlices(u8, &lib.store.hashCid(.tx, tb.txid), got2.tx);
    try std.testing.expectEqual(@as(usize, 2), got2.registered.len);
    try std.testing.expectEqualSlices(u8, &ta.txid, &got2.registered[0]);
    try std.testing.expectEqualSlices(u8, &tb.txid, &got2.registered[1]);

    // Still as strict: a parent genuinely missing fails MissingInput, sorted or not ...
    var ms3 = lib.store.MemStore.init(std.testing.allocator);
    defer ms3.deinit();
    var w3 = try world(a, ms3.store(), 2);
    const missing = try beef.serialize(a, .{ .version = beef.V2, .atomic = tb.txid, .bumps = fund_bump, .entries = try a.dupe(beef.Entry, &.{ tb_entry, fund_entry }) });
    try std.testing.expectError(error.MissingInput, w3.st.ingest(missing));
    // ... a txid-only parent not held fails UnknownTxidOnly ...
    const txid_only = try beef.serialize(a, .{ .version = beef.V2, .atomic = tb.txid, .bumps = &.{}, .entries = try a.dupe(beef.Entry, &.{ tb_entry, .{ .txid = ta.txid, .format = .txid_only } }) });
    try std.testing.expectError(error.UnknownTxidOnly, w3.st.ingest(txid_only));
    // ... and a cycle (here a transaction naming itself as its input's source) is refused.
    const self_ref = [_]beef.Entry{.{ .txid = ta.tx.inputs[0].previous_outpoint.txid.bytes, .format = .raw, .raw = ta.raw, .tx = ta.tx }};
    try std.testing.expectError(error.InvalidBeef, beef.order(a, &self_ref));
    // An order that already holds is kept as it is.
    const ok = try beef.parse(a, try beefOf(a, &.{.{ w2.fund, 1 }}, &.{ ta, tb }));
    try std.testing.expectEqual(ok.entries.ptr, (try beef.sorted(a, ok)).entries.ptr);
}

test "a rejection walks the spends; a proven competing spend is a double spend; never mined stays unproven" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    const ta = try spend(a, &w.fund.tx, 0, 9_000);
    const tb = try spend(a, &ta.tx, 0, 8_000);
    const got = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ ta, tb }));
    try std.testing.expectEqual(@as(usize, 2), got.registered.len);
    w.st = State.init(a, ms.store(), .regtest, "chain");

    // A rejected: only A at the source (0.21.0); B by its parents' subscription (`reexamine`):
    // input-rejected; the funding's output free again.
    w.st.now = 5000;
    try std.testing.expectEqual(State.Outcome.rejected, try w.st.applyStatus(ta.txid, "REJECTED", null));
    try std.testing.expectEqual(lib.state.Status.unproven, try w.st.status(tb.txid));
    try std.testing.expectEqual(@as(usize, 1), w.st.emitted.items.len);
    try std.testing.expectEqual(lib.state.Reexamined.rejected, try w.st.reexamine(tb.txid));
    try std.testing.expectEqual(lib.state.Status.rejected, try w.st.status(tb.txid));
    try std.testing.expectEqual(@as(usize, 2), w.st.emitted.items.len);
    try std.testing.expectEqualStrings("input-rejected", w.st.emitted.items[1].getText("reason").?);
    try std.testing.expect((try liveSpent(&w.st, w.fund.txid, 0)) == null);
    try std.testing.expect(!(try awaitsBroadcast(&w.st, ta.txid)) and !(try awaitsBroadcast(&w.st, tb.txid)));

    // Another spend of the funding's output 0, proven at 2: A double-spent (on a store where A was
    // never rejected).
    var ms2 = lib.store.MemStore.init(std.testing.allocator);
    defer ms2.deinit();
    var w2 = try world(a, ms2.store(), 2);
    _ = try w2.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ ta, tb }));
    var st2 = State.init(a, ms2.store(), .regtest, "chain");
    const other = try spend(a, &w.fund.tx, 0, 7_000);
    _ = try st2.addHeaders(&.{&mine(hdr.hash(&w.h1), other.txid, 1_700_001_200)}, null);
    const g2 = try st2.ingest(try beefOf(a, &.{ .{ w.fund, 1 }, .{ other, 2 } }, &.{}));
    try std.testing.expectEqual(lib.state.Status.proven, g2.status);
    // Mined at intake: what that settles is done in the same step.
    try std.testing.expectEqual(lib.state.Status.rejected, try st2.status(ta.txid));
    try std.testing.expectEqualStrings("double-spent", (try st2.rejectionOf(ta.txid)).?.reason);
    try std.testing.expectEqualSlices(u8, &other.txid, &(try liveSpent(&st2, w.fund.txid, 0)).?);
    // Ingesting A again now: rejected at once.
    const g3 = try st2.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ta}));
    try std.testing.expectEqual(lib.state.Status.rejected, g3.status);

    // Never mined: no clock here, it stays unproven however long it waits (B on the second store,
    // never re-examined there).
    var st3 = State.init(a, ms2.store(), .regtest, "chain");
    st3.now = 365 * 24 * 3_600_000;
    try std.testing.expectEqual(lib.state.Status.unproven, try st3.status(tb.txid));
}

test "added (0.19.0): every transaction newly held, parents first, once; a txid-only subject, a proof, a re-ingest add none" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    const ta = try spend(a, &w.fund.tx, 0, 9_000);
    const tb = try spend(a, &ta.tx, 0, 8_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ ta, tb }));
    try std.testing.expectEqual(@as(usize, 3), w.st.added.items.len);
    try std.testing.expectEqualSlices(u8, &w.fund.txid, &w.st.added.items[0]);
    try std.testing.expectEqualSlices(u8, &ta.txid, &w.st.added.items[1]);
    try std.testing.expectEqualSlices(u8, &tb.txid, &w.st.added.items[2]);

    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ ta, tb }));
    try std.testing.expectEqual(@as(usize, 0), st2.added.items.len);
    _ = try st2.applyStatus(ta.txid, "SEEN_ON_NETWORK", null);
    try std.testing.expectEqual(@as(usize, 0), st2.added.items.len);
}

test "a rejection's cause (0.19.0): double-spent names the proven winner, input-rejected the root; a network rejection none" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    const ta = try spend(a, &w.fund.tx, 0, 9_000);
    const tb = try spend(a, &ta.tx, 0, 8_000);
    const tc = try spend(a, &tb.tx, 0, 7_500);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ ta, tb, tc }));

    // A proven competitor of A: A double-spent by it, B and C input-rejected with A as the cause.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    const other = try spend(a, &w.fund.tx, 0, 7_000);
    _ = try st2.addHeaders(&.{&mine(hdr.hash(&w.h1), other.txid, 1_700_001_200)}, null);
    _ = try st2.ingest(try beefOf(a, &.{ .{ w.fund, 1 }, .{ other, 2 } }, &.{})); // mined at intake: A double-spent
    try std.testing.expectEqual(lib.state.Reexamined.rejected, try st2.reexamine(tb.txid)); // B: A's fact
    try std.testing.expectEqual(lib.state.Reexamined.rejected, try st2.reexamine(tc.txid)); // C: B's fact
    const ra = (try st2.rejectionOf(ta.txid)).?;
    try std.testing.expectEqualStrings("double-spent", ra.reason);
    try std.testing.expectEqualSlices(u8, &other.txid, &ra.by.?);
    const rc = (try st2.rejectionOf(tc.txid)).?;
    try std.testing.expectEqualStrings("input-rejected", rc.reason);
    try std.testing.expectEqualSlices(u8, &ta.txid, &rc.by.?);
    // The step's facts: the winner mined, then A, B, C rejected, each naming its cause.
    try std.testing.expectEqual(@as(usize, 4), st2.emitted.items.len);
    try std.testing.expectEqualStrings("mined", st2.emitted.items[0].getText("status").?);
    try std.testing.expectEqualStrings(try lib.facts.txName(a, "chain", ta.txid), st2.emitted.items[1].getText("event").?);
    try std.testing.expectEqualStrings(&hdr.toHex(other.txid), st2.emitted.items[1].getText("by").?);
    try std.testing.expectEqualStrings(&hdr.toHex(ta.txid), st2.emitted.items[3].getText("by").?);
    try std.testing.expect((try st2.rejectionOf(other.txid)) == null);

    // A network rejection: its reason, no cause (on a store where A was never double-spent).
    var ms3 = lib.store.MemStore.init(std.testing.allocator);
    defer ms3.deinit();
    var w3 = try world(a, ms3.store(), 2);
    _ = try w3.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ ta, tb, tc }));
    var st3 = State.init(a, ms3.store(), .regtest, "chain");
    _ = try st3.applyStatus(ta.txid, "REJECTED", null);
    const r3 = (try st3.rejectionOf(ta.txid)).?;
    try std.testing.expectEqualStrings("REJECTED", r3.reason);
    try std.testing.expect(r3.by == null);
    try std.testing.expect(st3.emitted.items[0].get("by") == null);
}

test "a proof is the latest fact: a rejected transaction proven later is proven, its `mined` fact the latest" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const ta = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ta}));
    try std.testing.expectEqual(State.Outcome.rejected, try w.st.applyStatus(ta.txid, "REJECTED", null));
    try std.testing.expect((try liveSpent(&w.st, w.fund.txid, 0)) == null);

    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.addHeaders(&.{&mine(hdr.hash(&w.h1), ta.txid, 1_700_001_200)}, null);
    try std.testing.expectEqual(State.Outcome.proven, try st2.applyStatus(ta.txid, "MINED", try soloPath(a, 2, ta.txid)));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(ta.txid));
    try std.testing.expectEqualStrings("mined", (try st2.latestTx(ta.txid)).?.getText("status").?);
    try std.testing.expect((try st2.rejectionOf(ta.txid)) == null);
    try std.testing.expectEqualSlices(u8, &ta.txid, &(try liveSpent(&st2, w.fund.txid, 0)).?);
    try std.testing.expect(!(try unprovenHeld(&st2, ta.txid)));
}

test "a reorg turns a proven transaction back to unproven, its broadcast registered again; proven in another block again" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const child = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{child}));
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), child.txid, 1_700_001_200)}, null);
    try std.testing.expectEqual(State.Outcome.proven, try w.st.applyStatus(child.txid, "MINED", try soloPath(a, 2, child.txid)));
    try std.testing.expectEqualStrings("mined", (try lastSaid(a, &w.st, child.txid)).?);
    try std.testing.expect(!(try awaitsBroadcast(&w.st, child.txid)));

    // A heavier branch without it: unproven again (`seen`, reorged), its broadcast asked for again —
    // in the header step itself (the replaced header's root read before the new one is stated).
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    const alt1 = mine(hdr.hash(&w.h1), .{3} ** 32, 1_700_001_201);
    const alt2 = mine(hdr.hash(&alt1), .{4} ** 32, 1_700_001_202);
    try std.testing.expectEqual(@as(u32, 1), (try st2.addHeaders(&.{ &alt1, &alt2 }, 2)).replaced);
    try std.testing.expectEqual(lib.state.Status.unproven, try st2.status(child.txid));
    const l2 = (try st2.latestTx(child.txid)).?;
    try std.testing.expectEqualStrings("seen", l2.getText("status").?);
    try std.testing.expectEqualStrings("reorged", l2.getText("reason").?);
    try std.testing.expect((try awaitsBroadcast(&st2, child.txid)));
    try std.testing.expect(try unprovenHeld(&st2, child.txid));

    // Mined again at 4, in another block: proven again.
    var st3 = State.init(a, ms.store(), .regtest, "chain");
    const alt3 = mine(hdr.hash(&alt2), child.txid, 1_700_001_203);
    _ = try st3.addHeaders(&.{&alt3}, null);
    try std.testing.expectEqual(State.Outcome.proven, try st3.applyStatus(child.txid, "MINED", try soloPath(a, 4, child.txid)));
    try std.testing.expectEqual(lib.state.Status.proven, try st3.status(child.txid));
    try std.testing.expectEqualStrings("mined", (try lastSaid(a, &st3, child.txid)).?);
    try std.testing.expectEqual(@as(u32, 4), (try st3.proofFor(child.txid)).?.block_height);
    try std.testing.expect(!(try awaitsBroadcast(&st3, child.txid)));
    try std.testing.expect(!(try unprovenHeld(&st3, child.txid)));
}

/// The envelope the door would put for `bytes` (skein kernel-zig/src/beef.zig `envelope`), its
/// pointer record and blocks put: each transaction under its txid, each BUMP's bytes as a raw block.
fn envelopeOf(a: std.mem.Allocator, s: lib.store.Store, bytes: []const u8) !lib.cbor.Value {
    const cbor = lib.cbor;
    const b = try beef.parse(a, bytes);
    const txs = try a.alloc(cbor.Value, b.entries.len);
    const marks = try a.alloc(cbor.Value, b.entries.len);
    for (b.entries, txs, marks) |e, *t, *m| {
        const c = try a.dupe(u8, &lib.store.hashCid(.tx, e.txid));
        if (e.raw) |r| try s.putBlock(c, r);
        t.* = .{ .cid = c };
        m.* = switch (e.format) {
            .txid_only => .{ .text = "txid" },
            .raw_with_bump => .{ .uint = e.bump.? },
            .raw => .null,
        };
    }
    const bumps = try a.alloc(cbor.Value, b.bumps.len);
    for (b.bumps, bumps) |*p, *v| {
        const pb = try p.bytes(a);
        var d: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(pb, &d, .{});
        const c = try a.dupe(u8, &([_]u8{ 0x01, 0x55, 0x12, 0x20 } ++ d));
        try s.putBlock(c, pb);
        v.* = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "height", .value = .{ .uint = p.block_height } },
            .{ .key = "path", .value = .{ .cid = c } },
            .{ .key = "block", .value = .null },
            .{ .key = "proves", .value = .{ .array = &.{} } },
        }) };
    }
    const rc = try s.putValue(a, .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "beef" } },
        .{ .key = "version", .value = .{ .uint = if (b.version == beef.V1) 1 else 2 } },
        .{ .key = "txs", .value = .{ .array = txs } },
        .{ .key = "marks", .value = .{ .array = marks } },
        .{ .key = "bumps", .value = .{ .array = bumps } },
    }) });
    const form = b.formOf();
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "form", .value = .{ .text = @tagName(form) } },
        .{ .key = "beef", .value = .{ .cid = rc } },
    });
    if (form != .beef) try es.append(a, .{ .key = "subject", .value = .{ .cid = try a.dupe(u8, &lib.store.hashCid(.tx, b.atomic.?)) } });
    if (b.vout) |o| try es.append(a, .{ .key = "vout", .value = .{ .uint = o } });
    return .{ .map = es.items };
}

test "record: wireOf gives back the exact bytes of every form (V2 Atomic, V1, Outpoint, V2 with a txid-only entry, Subject)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();
    const fund = try funding(a, 2);
    const child = try spend(a, &fund.tx, 0, 9_000);
    const atomic = try beefOf(a, &.{.{ fund, 1 }}, &.{child});
    const parsed = try beef.parse(a, atomic);
    var v1 = parsed;
    v1.atomic = null;
    v1.version = beef.V1;
    var outpoint = parsed;
    outpoint.vout = 1;
    var txid_only = parsed;
    txid_only.atomic = null;
    const es = try a.dupe(beef.Entry, parsed.entries);
    es[0] = .{ .txid = fund.txid, .format = .txid_only };
    txid_only.entries = es;
    var subject = parsed;
    subject.form = .subject;
    for ([_][]const u8{ atomic, try beef.serialize(a, v1), try beef.serialize(a, outpoint), try beef.serialize(a, txid_only), try beef.serialize(a, subject) }) |wire| {
        const env = try envelopeOf(a, s, wire);
        try std.testing.expectEqualSlices(u8, wire, try lib.record.wireOf(a, s, env));
        const got = try lib.record.parsed(a, s, env);
        try std.testing.expectEqualSlices(u8, &child.txid, &got.subject().?);
        const e = lib.record.envelopeOf(env).?;
        try std.testing.expectEqualSlices(u8, &child.txid, &lib.record.subjectOf(e, try s.getValue(a, e.beef)).?);
    }
    const op = try beef.parse(a, try beef.serialize(a, outpoint));
    try std.testing.expectEqual(@as(?u32, 1), op.vout);
    // Atomic and Subject over one BEEF: one pointer record, the BEEF alone.
    const ea = lib.record.envelopeOf(try envelopeOf(a, s, atomic)).?;
    const es2 = lib.record.envelopeOf(try envelopeOf(a, s, try beef.serialize(a, subject))).?;
    try std.testing.expectEqualSlices(u8, ea.beef, es2.beef);
    try std.testing.expectEqual(beef.Form.subject, es2.form);
    try std.testing.expectEqualSlices(u8, atomic[36..], try lib.record.beefOf(a, s, ea.beef));
    // Not a pointer record: refused.
    try std.testing.expectError(error.NotARecord, lib.record.encode(a, s, .{ .map = &.{} }));
}

/// A regtest chain from genesis: `n` headers, the genesis first.
fn regtestChain(a: std.mem.Allocator, n: usize) ![][80]u8 {
    const out = try a.alloc([80]u8, n);
    out[0] = lib.chain.Network.regtest.genesis();
    for (out[1..], 1..) |*h, i| h.* = mine(hdr.hash(&out[i - 1]), .{@as(u8, @truncate(i))} ** 32, 1_700_000_000 + @as(u32, @intCast(i)) * 600);
    return out;
}

// ------------------------------------------------------------ plan-facts-index step 3: headers attach by height

test "step 3: a run attaches by height — after the tip or at `from`, its first header's parent ours at the height below; known skipped; anything else Unconnected; `check` writes nothing; a heavier branch from `from` replaces ours; a lighter one is ignored" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();
    const hs = try regtestChain(a, 5);
    var st = State.init(a, s, .regtest, "chain");
    const ch = st.chain();

    // Nothing held: the genesis alone is known; a run follows it from height 1, or names 1.
    try std.testing.expect((try ch.tip()) == null);
    try std.testing.expectError(error.Unconnected, st.addHeaders(&.{&hs[2]}, null));
    try std.testing.expectError(error.Unconnected, st.addHeaders(&.{&hs[1]}, 2));
    const g = try st.addHeaders(&.{&hs[0]}, null);
    try std.testing.expectEqual(@as(u32, 1), g.known);
    try std.testing.expect((try ch.tip()) == null); // the genesis is the network's: no fact
    try std.testing.expectEqual(@as(usize, 0), ms.factCount());
    const r1 = try st.addHeaders(&.{ &hs[0], &hs[1], &hs[2] }, 0);
    try std.testing.expectEqual(@as(u32, 1), r1.known);
    try std.testing.expectEqual(@as(u32, 2), r1.added);
    try std.testing.expectEqual(@as(u32, 2), r1.tip);
    // Following the tip; then at `from` = tip + 1.
    try std.testing.expectEqual(@as(u32, 3), (try st.addHeaders(&.{&hs[3]}, null)).tip);
    try std.testing.expectEqual(@as(u32, 4), (try st.addHeaders(&.{&hs[4]}, 4)).tip);
    try std.testing.expect(try ch.isAt(3, hdr.hash(&hs[3])));
    try std.testing.expect(!try ch.isAt(3, hdr.hash(&hs[2])));
    try std.testing.expect(!try ch.isAt(9, hdr.hash(&hs[3])));
    // Held already at its heights: known.
    const k = try st.addHeaders(&.{ &hs[2], &hs[3] }, 2);
    try std.testing.expectEqual(@as(u32, 2), k.known);
    try std.testing.expectEqual(@as(u32, 0), k.added);
    // The right header at the wrong height, a height past the tip + 1, the genesis named above 0: Unconnected.
    try std.testing.expectError(error.Unconnected, st.addHeaders(&.{&hs[3]}, 2));
    try std.testing.expectError(error.Unconnected, st.addHeaders(&.{&hs[3]}, 6));
    try std.testing.expectError(error.Unconnected, st.addHeaders(&.{&hs[0]}, 1));
    // A broken link inside the run.
    try std.testing.expectError(error.BadLink, st.addHeaders(&.{ &hs[3], &hs[3] }, 3));

    // A heavier branch from 3 (three headers over our two): `check` says so and writes nothing; `add` takes it.
    const b3 = mine(hdr.hash(&hs[2]), .{0xb3} ** 32, 1_800_000_003);
    const b4 = mine(hdr.hash(&b3), .{0xb4} ** 32, 1_800_000_004);
    const b5 = mine(hdr.hash(&b4), .{0xb5} ** 32, 1_800_000_005);
    const before = ms.factCount();
    const plan = try ch.check(&.{ &b3, &b4, &b5 }, 3);
    try std.testing.expectEqual(@as(u32, 3), plan.start);
    try std.testing.expectEqual(@as(u32, 3), plan.take);
    try std.testing.expectEqual(@as(?u32, 4), try ch.tip());
    try std.testing.expectEqual(before, ms.factCount());
    const r = try st.addHeaders(&.{ &b3, &b4, &b5 }, 3);
    try std.testing.expectEqual(@as(u32, 3), r.added);
    try std.testing.expectEqual(@as(u32, 2), r.replaced);
    try std.testing.expectEqual(@as(u32, 5), r.tip);
    try std.testing.expect(try ch.isAt(3, hdr.hash(&b3)));
    // Our old branch back from 3, now lighter (two headers against three): ignored, nothing changed.
    const lighter = try st.addHeaders(&.{ &hs[3], &hs[4] }, 3);
    try std.testing.expectEqual(@as(u32, 2), lighter.ignored);
    try std.testing.expectEqual(@as(u32, 0), lighter.added);
    try std.testing.expectEqual(@as(?u32, 5), try ch.tip());
    try std.testing.expect(try ch.isAt(4, hdr.hash(&b4)));
}

test "step 3: addHeaders over facts — the same facts whether a run comes at once or by `from`; a heavier branch from the fork reverts the proofs above it" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();

    // Block 1 holds the funding.
    const fund = try funding(a, 1);
    const h1 = mine(hdr.hash(&lib.chain.Network.regtest.genesis()), fund.txid, 1_700_000_600);
    var st = State.init(a, s, .regtest, "chain");
    const r1 = try st.addHeaders(&.{&h1}, 1);
    try std.testing.expectEqual(@as(u32, 1), r1.tip);
    var ms_copy = lib.store.MemStore.init(std.testing.allocator);
    defer ms_copy.deinit();
    var copy = State.init(a, ms_copy.store(), .regtest, "chain");
    _ = try copy.addHeaders(&.{&h1}, null);
    try std.testing.expectEqual(ms.factCount(), ms_copy.factCount());
    try std.testing.expectEqual((try st.chain().tipFact()).?.hash, (try copy.chain().tipFact()).?.hash);

    // The child, unproven; mined at 2; its proof applies.
    const child = try spend(a, &fund.tx, 0, 9_000);
    _ = try st.ingest(try beefOf(a, &.{.{ fund, 1 }}, &.{child}));
    const h2 = mine(hdr.hash(&h1), child.txid, 1_700_001_200);
    try std.testing.expectEqual(@as(u32, 2), (try st.addHeaders(&.{&h2}, 2)).tip);
    try std.testing.expectEqual(State.Outcome.proven, try st.applyStatus(child.txid, "MINED", try soloPath(a, 2, child.txid)));
    const proven = ms.factCount();

    // The same run again: known, nothing changes.
    var again = State.init(a, s, .regtest, "chain");
    try std.testing.expectEqual(@as(u32, 1), (try again.addHeaders(&.{&h2}, 2)).known);
    try std.testing.expectEqual(proven, ms.factCount());

    // A heavier branch from 2 replacing 2: unproven again, its broadcast registered again.
    const alt2 = mine(hdr.hash(&h1), .{3} ** 32, 1_700_001_201);
    const alt3 = mine(hdr.hash(&alt2), .{4} ** 32, 1_700_001_202);
    var st2 = State.init(a, s, .regtest, "chain");
    const r3 = try st2.addHeaders(&.{ &alt2, &alt3 }, 2);
    try std.testing.expectEqual(@as(u32, 3), r3.tip);
    try std.testing.expectEqual(@as(u32, 1), r3.replaced);
    try std.testing.expectEqual(lib.state.Status.unproven, try st2.status(child.txid));
    try std.testing.expectEqualStrings("seen", (try lastSaid(a, &st2, child.txid)).?);
    try std.testing.expect((try awaitsBroadcast(&st2, child.txid)));
    try std.testing.expect(try unprovenHeld(&st2, child.txid));
    try std.testing.expectEqual(@as(?u32, 3), try st2.chain().tip());

    // Another network's header: no parent of ours (the main genesis is not regtest's).
    var main_st = State.init(a, s, .main, "chain");
    try std.testing.expectError(error.Unconnected, main_st.addHeaders(&.{&h1}, null));
}

// ------------------------------------------------------------ 0.21.0: a saved path links every transaction it covers

/// A BUMP for a block of two transactions: level 0 = {0: left, 1: right}; `flag` the BRC-74 txid flag per leaf.
fn pairPath(a: std.mem.Allocator, height: u32, left: [32]u8, right: [32]u8, flag_left: bool, flag_right: bool) !bsvz.spv.MerklePath {
    return bsvz.spv.MerklePath.parse(a, try pairBytes(a, height, left, right, flag_left, flag_right));
}

fn pairBytes(a: std.mem.Allocator, height: u32, left: [32]u8, right: [32]u8, flag_left: bool, flag_right: bool) ![]const u8 {
    var path: std.ArrayList(u8) = .empty;
    try path.appendSlice(a, &.{ 0xfd, 0, 0, 0x01, 0x02, 0x00, if (flag_left) 0x02 else 0x00 });
    std.mem.writeInt(u16, path.items[1..3], @intCast(height), .little);
    try path.appendSlice(a, &left);
    try path.appendSlice(a, &.{ 0x01, if (flag_right) 0x02 else 0x00 });
    try path.appendSlice(a, &right);
    return path.items;
}

fn pairRoot(left: [32]u8, right: [32]u8) [32]u8 {
    return lib.store.dblSha256(&(left ++ right));
}

/// A BEEF V2 (Atomic for `atomic`) of `bumps` and `entries` as given.
fn beefWith(a: std.mem.Allocator, atomic: [32]u8, bumps: []const bsvz.spv.MerklePath, entries: []const beef.Entry) ![]const u8 {
    return beef.serialize(a, .{ .version = beef.V2, .atomic = atomic, .bumps = try a.dupe(bsvz.spv.MerklePath, bumps), .entries = try a.dupe(beef.Entry, entries) });
}

const Pair = struct { w: World, p: Tx, x: Tx, c: Tx, h2: [80]u8 };

/// The funding at 1; P spends it, X spends P, both mined in block 2 (P at 0, X at 1); C spends X, unmined.
fn pairWorld(a: std.mem.Allocator, s: lib.store.Store) !Pair {
    var w = try world(a, s, 1);
    const p = try spend(a, &w.fund.tx, 0, 9_000);
    const x = try spend(a, &p.tx, 0, 8_000);
    const c = try spend(a, &x.tx, 0, 7_000);
    const h2 = mine(hdr.hash(&w.h1), pairRoot(p.txid, x.txid), 1_700_001_200);
    _ = try w.st.addHeaders(&.{&h2}, null);
    return .{ .w = w, .p = p, .x = x, .c = c, .h2 = h2 };
}

/// How many `chain/proven/…` facts were emitted since the store held `from` facts (what a step newly
/// recorded under a root).
fn linkedSince(ms: *const lib.store.MemStore, from: usize) usize {
    var n: usize = 0;
    for (ms.fact_rows.items[from..]) |f| {
        if (std.mem.indexOf(u8, f.name, "/proven/") != null) n += 1;
    }
    return n;
}

/// Recorded under a merkle root (a `chain/proven/<txid>/<root>` fact), held or not.
fn linkedHas(st: *State, txid: [32]u8) bool {
    const pre = lib.facts.provenPrefix(st.arena, st.app, txid) catch return false;
    const rows = st.store.facts(st.arena, .{ .name = pre, .prefix = true }) catch return false;
    return rows.len > 0;
}

test "0.21.0 the live sequence: P's path saved (X's leaf unflagged); X arrives bare with an unproven child C — X proven on arrival, never registered; C's bundle carries X proven" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    const path2 = try pairPath(a, 2, z.p.txid, z.x.txid, true, false);

    // P with its path (and the funding proven at 1): P and X linked, both, at their own offsets.
    _ = try z.w.st.ingest(try beefWith(a, z.p.txid, &.{ try bsvz.spv.MerklePath.parse(a, try soloPath(a, 1, z.w.fund.txid)), path2 }, &.{
        .{ .txid = z.w.fund.txid, .format = .raw_with_bump, .bump = 0, .raw = z.w.fund.raw, .tx = z.w.fund.tx },
        .{ .txid = z.p.txid, .format = .raw_with_bump, .bump = 1, .raw = z.p.raw, .tx = z.p.tx },
    }));
    try std.testing.expect(linkedHas(&z.w.st, z.p.txid) and linkedHas(&z.w.st, z.x.txid));
    const px = (try z.w.st.proofOf(z.x.txid)).?;
    try std.testing.expectEqual(@as(u64, 1), px.pos.offset);
    try std.testing.expectEqual(@as(u32, 2), px.height);
    try std.testing.expectEqualSlices(u8, &hdr.hash(&z.h2), &px.hash);
    try std.testing.expect(!(try z.w.st.holds(z.x.txid)));
    try std.testing.expectEqual(lib.state.Status.proven, try z.w.st.minedStatus(z.x.txid));
    const s1 = ms.factCount();

    // The same path again: nothing written, nothing linked.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.addProof(z.p.txid, try pairBytes(a, 2, z.p.txid, z.x.txid, true, false));
    try std.testing.expectEqual(s1, ms.factCount());

    // X bare (P txid-only: held) with its unproven child C.
    var st3 = State.init(a, ms.store(), .regtest, "chain");
    const before3 = ms.factCount();
    const g = try st3.ingest(try beefWith(a, z.c.txid, &.{}, &.{
        .{ .txid = z.p.txid, .format = .txid_only },
        .{ .txid = z.x.txid, .format = .raw, .raw = z.x.raw, .tx = z.x.tx },
        .{ .txid = z.c.txid, .format = .raw, .raw = z.c.raw, .tx = z.c.tx },
    }));
    try std.testing.expectEqual(lib.state.Status.proven, try st3.status(z.x.txid));
    try std.testing.expectEqual(@as(usize, 1), g.registered.len);
    try std.testing.expectEqualSlices(u8, &z.c.txid, &g.registered[0]);
    try std.testing.expect(!(try awaitsBroadcast(&st3, z.x.txid)));
    try std.testing.expectEqual(@as(usize, 0), linkedSince(&ms, before3));

    // Our own outgoing bundle for C: X goes proven (raw with its BUMP, its leaf flagged), and no entry
    // is bare while a BUMP in the bundle covers its hash.
    const out = try beef.parse(a, (try st3.beefOf(z.c.txid)).?);
    var saw_x = false;
    for (out.entries) |e| {
        if (std.mem.eql(u8, &e.txid, &z.x.txid)) {
            saw_x = true;
            try std.testing.expectEqual(beef.Format.raw_with_bump, e.format);
            var flagged = false;
            for (out.bumps[e.bump.?].path[0]) |leaf| if (leaf.hash) |h| if (std.mem.eql(u8, &h.bytes, &z.x.txid)) {
                flagged = leaf.txid orelse false;
            };
            try std.testing.expect(flagged);
        }
        if (e.format == .raw) for (out.bumps) |bp| try std.testing.expect(!beef.bumpHas(bp, e.txid));
        try std.testing.expect(!std.mem.eql(u8, &e.txid, &z.p.txid)); // X proven: its parent is not needed
    }
    try std.testing.expect(saw_x);
}

test "0.21.0 a proof after the transaction: X held pending, then P's path (X unflagged) — X mined in that step, its broadcast no longer asked for" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    const g = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{ z.p, z.x }));
    try std.testing.expectEqual(@as(usize, 2), g.registered.len);

    var st2 = State.init(a, ms.store(), .regtest, "chain");
    try std.testing.expectEqual(State.Outcome.proven, try st2.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, z.x.txid, true, false)));
    try std.testing.expect(linkedHas(&st2, z.p.txid) and linkedHas(&st2, z.x.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(z.x.txid));
    // Both mined in the proof's own step (step 4: no subscription step in between).
    try std.testing.expect(!(try awaitsBroadcast(&st2, z.x.txid)));
    try std.testing.expectEqual(@as(usize, 2), st2.emitted.items.len);
    try std.testing.expectEqualStrings("mined", (try lastSaid(a, &st2, z.x.txid)).?);
    // The same path again: nothing.
    const n = ms.factCount();
    _ = try st2.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, z.x.txid, true, false));
    try std.testing.expectEqual(n, ms.factCount());
    try std.testing.expect(!(try unprovenHeld(&st2, z.x.txid)));
}

test "0.21.0 held rejected, then a path covering it: proven (the latest fact), its inputs' spent again" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{ z.p, z.x }));
    _ = try z.w.st.applyStatus(z.x.txid, "REJECTED", null);
    try std.testing.expectEqual(lib.state.Status.rejected, try z.w.st.status(z.x.txid));
    try std.testing.expect((try liveSpent(&z.w.st, z.p.txid, 0)) == null);

    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, z.x.txid, true, false));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(z.x.txid));
    try std.testing.expectEqualStrings("mined", (try st2.latestTx(z.x.txid)).?.getText("status").?);
    try std.testing.expectEqualSlices(u8, &z.x.txid, &(try liveSpent(&st2, z.p.txid, 0)).?);
}

test "0.21.0 reorg: the block leaves — P and X both unproven, both reverted; proven in another block, linked again" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{ z.p, z.x }));
    _ = try z.w.st.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, z.x.txid, true, false));

    var st2 = State.init(a, ms.store(), .regtest, "chain");
    const alt2 = mine(hdr.hash(&z.w.h1), .{3} ** 32, 1_700_001_201);
    const alt3 = mine(hdr.hash(&alt2), .{4} ** 32, 1_700_001_202);
    _ = try st2.addHeaders(&.{ &alt2, &alt3 }, 2);
    try std.testing.expectEqual(lib.state.Status.unproven, try st2.status(z.p.txid));
    try std.testing.expectEqual(lib.state.Status.unproven, try st2.status(z.x.txid));
    // Both reverted in the header step: `seen`, reorged.
    try std.testing.expectEqualStrings("seen", (try lastSaid(a, &st2, z.p.txid)).?);
    try std.testing.expectEqualStrings("seen", (try lastSaid(a, &st2, z.x.txid)).?);
    try std.testing.expect((try awaitsBroadcast(&st2, z.x.txid)));

    // Both mined again at 4: one path, both linked again, at the new block.
    var st3 = State.init(a, ms.store(), .regtest, "chain");
    const alt4 = mine(hdr.hash(&alt3), pairRoot(z.p.txid, z.x.txid), 1_700_001_203);
    _ = try st3.addHeaders(&.{&alt4}, null);
    _ = try st3.applyStatus(z.p.txid, "MINED", try pairBytes(a, 4, z.p.txid, z.x.txid, true, false));
    try std.testing.expect(linkedHas(&st3, z.p.txid) and linkedHas(&st3, z.x.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try st3.status(z.x.txid));
}

test "0.21.0 negatives: a path whose root is not the header's mines nothing; a duplicate slot is no transaction; nothing above level 0" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{ z.p, z.x }));

    // Wrong root (step 4): recorded under the root it proves, which is no header of ours — nothing mined.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    try std.testing.expectEqual(State.Outcome.pending, try st2.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, .{9} ** 32, true, false)));
    try std.testing.expect(linkedHas(&st2, z.p.txid));
    try std.testing.expectEqual(lib.state.Status.unproven, try st2.status(z.p.txid));
    try std.testing.expectEqual(@as(usize, 0), st2.emitted.items.len);

    // A block of three: A, B, C; C's path names C at 2 and again at 3 (the duplicate written out),
    // and H(A,B) above. Only C is recorded, at offset 2.
    var ms3 = lib.store.MemStore.init(std.testing.allocator);
    defer ms3.deinit();
    var w = try world(a, ms3.store(), 1);
    const ta: [32]u8 = .{0xa1} ** 32;
    const tb: [32]u8 = .{0xb2} ** 32;
    const tc = z.p.txid;
    const ab = pairRoot(ta, tb);
    const root = pairRoot(ab, pairRoot(tc, tc));
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), root, 1_700_001_300)}, null);
    var bytes: std.ArrayList(u8) = .empty;
    try bytes.appendSlice(a, &.{ 0xfd, 2, 0, 0x02, 0x02, 0x02, 0x02 });
    try bytes.appendSlice(a, &tc);
    try bytes.appendSlice(a, &.{ 0x03, 0x00 });
    try bytes.appendSlice(a, &tc);
    try bytes.appendSlice(a, &.{ 0x01, 0x00, 0x00 });
    try bytes.appendSlice(a, &ab);
    const p3 = try bsvz.spv.MerklePath.parse(a, bytes.items);
    const before = ms3.factCount();
    try w.st.putProof(tc, p3);
    try std.testing.expectEqual(@as(usize, 1), linkedSince(&ms3, before));
    try std.testing.expect(linkedHas(&w.st, tc));
    try std.testing.expectEqual(@as(u64, 2), (try w.st.proofOf(tc)).?.pos.offset);
    try std.testing.expectEqual(lib.state.Status.unproven, try w.st.minedStatus(ab));
}

// ------------------------------------------------------------ 0.21.0 phase 2: dependencies re-examined from the state

test "0.21.0 parents: P rejected — only P at the source; X and C (X's child) rejected input-rejected by reexamine; P proven later — X revived, then C" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{ z.p, z.x, z.c }));

    var st = State.init(a, ms.store(), .regtest, "chain");
    _ = try st.applyStatus(z.p.txid, "REJECTED", null);
    try std.testing.expectEqual(lib.state.Status.rejected, try st.status(z.p.txid));
    try std.testing.expectEqual(lib.state.Status.unproven, try st.status(z.x.txid)); // no walk at the source
    try std.testing.expectEqual(lib.state.Reexamined.unchanged, try st.reexamine(z.c.txid)); // its parent X is not rejected yet
    try std.testing.expectEqual(lib.state.Reexamined.rejected, try st.reexamine(z.x.txid)); // P's fact
    try std.testing.expectEqual(lib.state.Reexamined.rejected, try st.reexamine(z.c.txid)); // X's fact
    const rc = (try st.rejectionOf(z.c.txid)).?;
    try std.testing.expectEqualStrings("input-rejected", rc.reason);
    try std.testing.expectEqualSlices(u8, &z.p.txid, &rc.by.?); // the root
    try std.testing.expectEqual(lib.state.Reexamined.unchanged, try st.reexamine(z.x.txid)); // idempotent

    // P proven (block 2 holds P and X): X is linked too — proven, its input-rejected overridden; C revived.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, z.x.txid, true, false));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(z.p.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(z.x.txid));
    try std.testing.expectEqual(lib.state.Status.rejected, try st2.status(z.c.txid));
    try std.testing.expectEqual(lib.state.Reexamined.revived, try st2.reexamine(z.c.txid)); // X's fact
    try std.testing.expectEqual(lib.state.Status.unproven, try st2.status(z.c.txid));
    try std.testing.expect((try awaitsBroadcast(&st2, z.c.txid)));
    try std.testing.expectEqual(@as(usize, 1), st2.revived.items.len);
    try std.testing.expectEqualSlices(u8, &z.c.txid, &st2.revived.items[0]);
    try std.testing.expectEqual(lib.state.Reexamined.unchanged, try st2.reexamine(z.c.txid));
}

test "0.21.0 parents: P rejected, its child X unmined — revived when P's rejection is overturned by P's own proof (P alone in its block)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const p = try spend(a, &w.fund.tx, 0, 9_000);
    const x = try spend(a, &p.tx, 0, 8_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ p, x }));
    _ = try w.st.applyStatus(p.txid, "REJECTED", null);
    _ = try w.st.reexamine(x.txid);
    try std.testing.expectEqual(lib.state.Status.rejected, try w.st.status(x.txid));
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), p.txid, 1_700_001_200)}, null);
    _ = try w.st.applyStatus(p.txid, "MINED", try soloPath(a, 2, p.txid));
    try std.testing.expectEqual(lib.state.Reexamined.revived, try w.st.reexamine(x.txid));
    try std.testing.expectEqual(lib.state.Status.unproven, try w.st.status(x.txid));
}

test "0.21.0 a rejection is refused while a descendant is proven (a proven child proves its parents mined)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const p = try spend(a, &w.fund.tx, 0, 9_000);
    const x = try spend(a, &p.tx, 0, 8_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ p, x }));
    // X proven in a block of its own; P (its parent) has no proof here.
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), x.txid, 1_700_001_200)}, null);
    _ = try w.st.applyStatus(x.txid, "MINED", try soloPath(a, 2, x.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try w.st.status(x.txid));
    try std.testing.expectEqual(State.Outcome.pending, try w.st.applyStatus(p.txid, "REJECTED", null));
    try std.testing.expectEqual(lib.state.Status.unproven, try w.st.status(p.txid));
    try std.testing.expect((try w.st.rejectionOf(p.txid)) == null);
    try std.testing.expectEqual(@as(usize, 0), (try w.st.reject(p.txid, "REJECTED")).len);
}

test "0.21.0 a proof always overrides rejected: proven after a rejection, then reorged out — unproven, not rejected; a later rejection is rejected again" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const t = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{t}));
    _ = try w.st.applyStatus(t.txid, "REJECTED", null);
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), t.txid, 1_700_001_200)}, null);
    _ = try w.st.applyStatus(t.txid, "MINED", try soloPath(a, 2, t.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try w.st.status(t.txid));
    try std.testing.expectEqualStrings("mined", (try w.st.latestTx(t.txid)).?.getText("status").?); // the later fact of the name
    try std.testing.expect((try w.st.rejectionOf(t.txid)) == null);
    const alt2 = mine(hdr.hash(&w.h1), .{3} ** 32, 1_700_001_201);
    const alt3 = mine(hdr.hash(&alt2), .{4} ** 32, 1_700_001_202);
    _ = try w.st.addHeaders(&.{ &alt2, &alt3 }, 2);
    try std.testing.expectEqual(lib.state.Status.unproven, try w.st.status(t.txid));
    _ = try w.st.applyStatus(t.txid, "REJECTED", null);
    try std.testing.expectEqual(lib.state.Status.rejected, try w.st.status(t.txid));
}

test "step 4: a proof before its header for a rejected transaction is recorded by its root, and mined by the header's step" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const t = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{t}));
    _ = try w.st.applyStatus(t.txid, "REJECTED", null);
    try std.testing.expect(!(try awaitsBroadcast(&w.st, t.txid)));
    try std.testing.expectEqual(State.Outcome.rejected, try w.st.applyStatus(t.txid, "MINED", try soloPath(a, 2, t.txid)));
    try std.testing.expect(linkedHas(&w.st, t.txid));
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.addHeaders(&.{&mine(hdr.hash(&w.h1), t.txid, 1_700_001_200)}, null);
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(t.txid));
    try std.testing.expectEqualStrings("mined", (try lastSaid(a, &st2, t.txid)).?);
}

test "0.21.0 a path whose subject is proven already still links what it newly covers; covering nothing new, nothing" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{z.p}));
    // P's path (X its sibling); then the same path again, flagged differently: nothing new.
    const n0 = ms.factCount();
    _ = try z.w.st.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, z.x.txid, true, false));
    try std.testing.expectEqual(@as(usize, 2), linkedSince(&ms, n0));
    const s1 = ms.factCount();
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, z.x.txid, true, true));
    try std.testing.expectEqual(s1, ms.factCount());
}

test "0.21.0 a compound path for a proven subject links its other leaves (a four-leaf block, P proven by its own path, then a path naming all four)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const p = try spend(a, &w.fund.tx, 0, 9_000);
    const l: [4][32]u8 = .{ p.txid, .{0x21} ** 32, .{0x22} ** 32, .{0x23} ** 32 };
    const n0 = lib.store.dblSha256(&(l[0] ++ l[1]));
    const n1 = lib.store.dblSha256(&(l[2] ++ l[3]));
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), lib.store.dblSha256(&(n0 ++ n1)), 1_700_001_200)}, null);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{p}));
    const k0 = ms.factCount();
    _ = try w.st.applyStatus(p.txid, "MINED", try path4(a, 2, l, 0)); // P and its sibling 1
    try std.testing.expectEqual(@as(usize, 2), linkedSince(&ms, k0));
    // A proof event for P carrying a compound path: P is proven already; 2 and 3 are new.
    var st3 = State.init(a, ms.store(), .regtest, "chain");
    const k1 = ms.factCount();
    const PE = std.meta.Elem(std.meta.Elem(@FieldType(bsvz.spv.MerklePath, "path")));
    const levels = try a.alloc([]PE, 2);
    levels[0] = try a.dupe(PE, &.{ .{ .offset = 0, .hash = .{ .bytes = l[0] }, .txid = true }, .{ .offset = 1, .hash = .{ .bytes = l[1] } }, .{ .offset = 2, .hash = .{ .bytes = l[2] } }, .{ .offset = 3, .hash = .{ .bytes = l[3] } } });
    levels[1] = try a.dupe(PE, &.{});
    const compound: bsvz.spv.MerklePath = .{ .block_height = 2, .path = levels };
    _ = try st3.applyStatus(p.txid, "MINED", try compound.bytes(a));
    try std.testing.expectEqual(@as(usize, 2), linkedSince(&ms, k1));
    try std.testing.expect(linkedHas(&st3, l[2]) and linkedHas(&st3, l[3]));
    // The same block's path for leaf 2 (names 2 and 3): nothing new.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    const k2 = ms.factCount();
    try st2.putProof(l[2], try bsvz.spv.MerklePath.parse(a, try path4(a, 2, l, 2)));
    try std.testing.expectEqual(k2, ms.factCount());
}

test "0.21.0 a leaf with no sibling path is not linked; an inconsistent node refuses the path, nothing linked" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const l: [4][32]u8 = .{ .{0x31} ** 32, .{0x32} ** 32, .{0x33} ** 32, .{0x34} ** 32 };
    const n0 = lib.store.dblSha256(&(l[0] ++ l[1]));
    const n1 = lib.store.dblSha256(&(l[2] ++ l[3]));
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), lib.store.dblSha256(&(n0 ++ n1)), 1_700_001_200)}, null);
    const PE = std.meta.Elem(std.meta.Elem(@FieldType(bsvz.spv.MerklePath, "path")));
    // Leaf 2 with its sibling 3 and n0 above; leaf 0 given alone (no sibling 1): 0 is not reached.
    var levels = try a.alloc([]PE, 2);
    levels[0] = try a.dupe(PE, &.{ .{ .offset = 0, .hash = .{ .bytes = l[0] } }, .{ .offset = 2, .hash = .{ .bytes = l[2] }, .txid = true }, .{ .offset = 3, .hash = .{ .bytes = l[3] } } });
    levels[1] = try a.dupe(PE, &.{.{ .offset = 0, .hash = .{ .bytes = n0 } }});
    const k0 = ms.factCount();
    try w.st.putProof(l[2], .{ .block_height = 2, .path = levels });
    try std.testing.expectEqual(@as(usize, 2), linkedSince(&ms, k0));
    try std.testing.expect(!linkedHas(&w.st, l[0]));
    // A node given that conflicts with the one its children make: refused, nothing linked.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    levels = try a.alloc([]PE, 2);
    levels[0] = try a.dupe(PE, &.{ .{ .offset = 0, .hash = .{ .bytes = l[0] }, .txid = true }, .{ .offset = 1, .hash = .{ .bytes = l[1] } }, .{ .offset = 2, .hash = .{ .bytes = l[2] } }, .{ .offset = 3, .hash = .{ .bytes = l[3] } } });
    levels[1] = try a.dupe(PE, &.{.{ .offset = 1, .hash = .{ .bytes = .{9} ** 32 } }});
    const k1 = ms.factCount();
    try std.testing.expectError(error.BadProof, st2.putProof(l[0], .{ .block_height = 2, .path = levels }));
    try std.testing.expectEqual(k1, ms.factCount());
}

test "0.21.0 an unheld X linked in block A; A reorged out; X arrives — pending, registered; relinked in block B — listed again, mined" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{z.p}));
    _ = try z.w.st.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, z.x.txid, true, false));
    try std.testing.expect(linkedHas(&z.w.st, z.x.txid));
    // A heavier branch without block 2: P reverted in the header step; X unheld is skipped.
    const alt2 = mine(hdr.hash(&z.w.h1), .{3} ** 32, 1_700_001_201);
    const alt3 = mine(hdr.hash(&alt2), .{4} ** 32, 1_700_001_202);
    var st1 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st1.addHeaders(&.{ &alt2, &alt3 }, 2);
    try std.testing.expectEqual(@as(usize, 1), st1.emitted.items.len); // P only
    try std.testing.expectEqualStrings("seen", (try lastSaid(a, &st1, z.p.txid)).?);
    // X arrives: its linkage's block is off our chain — pending, registered.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    const g = try st2.ingest(try beefWith(a, z.x.txid, &.{}, &.{ .{ .txid = z.p.txid, .format = .txid_only }, .{ .txid = z.x.txid, .format = .raw, .raw = z.x.raw, .tx = z.x.tx } }));
    try std.testing.expectEqual(lib.state.Status.unproven, try st2.status(z.x.txid));
    try std.testing.expectEqual(@as(usize, 1), g.registered.len);
    // Mined again in block 4 (P and X): X linked again, at the new block.
    const alt4 = mine(hdr.hash(&alt3), pairRoot(z.p.txid, z.x.txid), 1_700_001_203);
    _ = try st2.addHeaders(&.{&alt4}, null);
    _ = try st2.applyStatus(z.p.txid, "MINED", try pairBytes(a, 4, z.p.txid, z.x.txid, true, false));
    try std.testing.expect(linkedHas(&st2, z.x.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(z.x.txid));
}

test "step 4 reorg out and back: the block leaves (its transaction `seen`, reorged), comes back (mined again) — each in the header step" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();
    const fund = try funding(a, 1);
    const h1 = mine(hdr.hash(&lib.chain.Network.regtest.genesis()), fund.txid, 1_700_000_600);
    const child = try spend(a, &fund.tx, 0, 9_000);
    const h2 = mine(hdr.hash(&h1), child.txid, 1_700_001_200);
    var st = State.init(a, s, .regtest, "chain");
    _ = try st.addHeaders(&.{ &h1, &h2 }, null);
    try std.testing.expectEqual(@as(usize, 0), st.emitted.items.len); // the first run changes no status
    _ = try st.ingest(try beefOf(a, &.{ .{ fund, 1 }, .{ child, 2 } }, &.{}));
    // Out: a heavier branch from 2 (its parent h1, ours at 1).
    const alt2 = mine(hdr.hash(&h1), .{3} ** 32, 1_700_001_201);
    const alt3 = mine(hdr.hash(&alt2), .{4} ** 32, 1_700_001_202);
    var st2 = State.init(a, s, .regtest, "chain");
    _ = try st2.addHeaders(&.{ &alt2, &alt3 }, 2);
    try std.testing.expectEqualStrings("seen", (try lastSaid(a, &st2, child.txid)).?);
    try std.testing.expect((try awaitsBroadcast(&st2, child.txid)));
    // Back: the first branch from 2, heavier again.
    const h3 = mine(hdr.hash(&h2), .{5} ** 32, 1_700_001_203);
    const h4 = mine(hdr.hash(&h3), .{6} ** 32, 1_700_001_204);
    var st3 = State.init(a, s, .regtest, "chain");
    _ = try st3.addHeaders(&.{ &h2, &h3, &h4 }, 2);
    try std.testing.expectEqualStrings("mined", (try lastSaid(a, &st3, child.txid)).?);
    try std.testing.expectEqual(lib.state.Status.proven, try st3.status(child.txid));
    try std.testing.expect(!(try awaitsBroadcast(&st3, child.txid)));
}

// ------------------------------------------------------------ 0.21.0 review fixes

test "step 4 a reorg reverts by the replaced headers' roots: P, X in B2; reorg out; B4 = {P, C}; a second reorg from 2 reverts what B4 mined — P and C; B2 not again" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{ z.p, z.x }));
    _ = try z.w.st.applyStatus(z.p.txid, "MINED", try pairBytes(a, 2, z.p.txid, z.x.txid, true, false));
    // First reorg: B2 out — P and X seen.
    const alt2 = mine(hdr.hash(&z.w.h1), .{3} ** 32, 1_700_001_201);
    const alt3 = mine(hdr.hash(&alt2), .{4} ** 32, 1_700_001_202);
    var st1 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st1.addHeaders(&.{ &alt2, &alt3 }, 2);
    try std.testing.expectEqual(@as(usize, 2), st1.emitted.items.len);
    // C (X's child) held; B4 = {P, C} at height 4: P and C mined there.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.ingest(try beefWith(a, z.c.txid, &.{}, &.{ .{ .txid = z.x.txid, .format = .txid_only }, .{ .txid = z.c.txid, .format = .raw, .raw = z.c.raw, .tx = z.c.tx } }));
    const b4 = mine(hdr.hash(&alt3), pairRoot(z.p.txid, z.c.txid), 1_700_001_203);
    _ = try st2.addHeaders(&.{&b4}, null);
    _ = try st2.applyStatus(z.p.txid, "MINED", try pairBytes(a, 4, z.p.txid, z.c.txid, true, false));
    try std.testing.expectEqual(@as(u32, 4), (try st2.proofOf(z.p.txid)).?.height);
    try std.testing.expectEqualStrings("mined", (try st2.latestTx(z.c.txid)).?.getText("status").?);
    // Second reorg from height 2: B4 leaves — P and C seen; nothing of B2 again (off our chain already).
    var st3 = State.init(a, ms.store(), .regtest, "chain");
    var run: [4][80]u8 = undefined;
    var prev = hdr.hash(&z.w.h1);
    for (&run, 0..) |*r, i| {
        r.* = mine(prev, .{@as(u8, @intCast(0x50 + i))} ** 32, 1_700_002_000 + @as(u32, @intCast(i)));
        prev = hdr.hash(r);
    }
    _ = try st3.addHeaders(&.{ &run[0], &run[1], &run[2], &run[3] }, 2);
    try std.testing.expectEqual(@as(usize, 2), st3.emitted.items.len); // P and C
    try std.testing.expectEqualStrings("seen", (try lastSaid(a, &st3, z.p.txid)).?);
    try std.testing.expect((try lastSaid(a, &st3, z.x.txid)) == null);
    try std.testing.expect(try unprovenHeld(&st3, z.c.txid));
    try std.testing.expect((try awaitsBroadcast(&st3, z.c.txid)));
}

test "step 4: a path at a future height whose root is not the block's — recorded under its root, never mined when the header comes; later headers fine; a malformed path refused" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const t = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{t}));
    // A path for t at height 3 (no header yet): recorded by its root.
    try std.testing.expectEqual(State.Outcome.pending, try w.st.applyStatus(t.txid, "MINED", try soloPath(a, 3, t.txid)));
    try std.testing.expect(linkedHas(&w.st, t.txid));
    // The chain reaches 3 with another block (an orphaned block's path, or a bogus root): not mined.
    const h2 = mine(hdr.hash(&w.h1), .{7} ** 32, 1_700_001_200);
    const h3 = mine(hdr.hash(&h2), .{8} ** 32, 1_700_001_201);
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.addHeaders(&.{ &h2, &h3 }, null);
    try std.testing.expectEqual(lib.state.Status.unproven, try st2.status(t.txid));
    try std.testing.expectEqual(@as(usize, 0), st2.emitted.items.len);
    _ = try st2.addHeaders(&.{&mine(hdr.hash(&h3), .{9} ** 32, 1_700_001_202)}, null); // not wedged
    // A malformed path (its leaf not under its root: two leaves, the subject absent): BadProof at once.
    const n = ms.factCount();
    try std.testing.expectError(error.BadProof, st2.applyStatus(t.txid, "MINED", try (try pairPath(a, 9, .{1} ** 32, .{2} ** 32, true, false)).bytes(a)));
    try std.testing.expectEqual(n, ms.factCount());
}

test "step 4: a proof arriving after a reorg whose new block holds T: T seen in the header step, mined once by its proof" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const t = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{t}));
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), t.txid, 1_700_001_200)}, null);
    _ = try w.st.applyStatus(t.txid, "MINED", try soloPath(a, 2, t.txid));
    // Reorg: block A (2) leaves; the heavier branch's block 3 holds T; T's proof in it arrives after.
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    const alt2 = mine(hdr.hash(&w.h1), .{3} ** 32, 1_700_001_201);
    const alt3 = mine(hdr.hash(&alt2), t.txid, 1_700_001_202);
    _ = try st2.addHeaders(&.{ &alt2, &alt3 }, 2);
    try std.testing.expectEqualStrings("seen", (try lastSaid(a, &st2, t.txid)).?);
    _ = try st2.applyStatus(t.txid, "MINED", try soloPath(a, 3, t.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(t.txid));
    const xs = try said(a, &st2, t.txid);
    try std.testing.expectEqual(@as(usize, 2), xs.len);
    try std.testing.expectEqualStrings("mined", xs[1]);
    try std.testing.expect(!(try awaitsBroadcast(&st2, t.txid)));
}

test "0.21.0 a parent rejected earlier whose child is proven later: the rejection is lifted (unproven, broadcast again), not made mined" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const p = try spend(a, &w.fund.tx, 0, 9_000);
    const x = try spend(a, &p.tx, 0, 8_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ p, x }));
    _ = try w.st.applyStatus(p.txid, "REJECTED", null);
    try std.testing.expectEqual(lib.state.Status.rejected, try w.st.status(p.txid));
    // X proven (alone in block 2): its parent is mined in fact; we hold no path for P.
    _ = try w.st.addHeaders(&.{&mine(hdr.hash(&w.h1), x.txid, 1_700_001_200)}, null);
    _ = try w.st.applyStatus(x.txid, "MINED", try soloPath(a, 2, x.txid));
    try std.testing.expectEqual(lib.state.Reexamined.revived, try w.st.reexamine(p.txid)); // X's fact steps P (`children`)
    try std.testing.expectEqual(lib.state.Status.unproven, try w.st.status(p.txid));
    try std.testing.expect((try awaitsBroadcast(&w.st, p.txid)));
    try std.testing.expectEqual(@as(usize, 1), w.st.revived.items.len);
    try std.testing.expect((try w.st.proofOf(p.txid)) == null); // no proof invented
}

/// `t` with its input 0's unlocking script replaced by OP_1: a P2PKH spend whose script fails.
fn broken(a: std.mem.Allocator, t: Tx) !Tx {
    var tx = t.tx;
    const ins = try a.dupe(bsvz.transaction.Input, tx.inputs);
    ins[0].unlocking_script = bsvz.script.Script.init(try a.dupe(u8, &.{0x51}));
    tx.inputs = ins;
    const raw = try tx.serialize(a);
    return .{ .tx = try bsvz.transaction.Transaction.parse(a, raw), .raw = raw, .txid = beef.txidOf(raw) };
}

/// A context holding exactly `held` (txid → raw); no headers.
const Held = struct {
    held: []const Tx,
    fn rootAt(_: *anyopaque, _: u32) anyerror!?[32]u8 {
        return null;
    }
    fn knownRaw(ptr: *anyopaque, _: std.mem.Allocator, txid: [32]u8) anyerror!?[]const u8 {
        const self: *Held = @ptrCast(@alignCast(ptr));
        for (self.held) |t| if (std.mem.eql(u8, &t.txid, &txid)) return t.raw;
        return null;
    }
    fn ctx(self: *Held) lib.spv.Context {
        return .{ .ptr = self, .rootAtFn = rootAt, .knownRawFn = knownRaw };
    }
};

test "0.21.3 spv: a raw entry with no proof for a held transaction is not script-checked again; not held, ScriptFailed" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const fund = try funding(a, 1);
    const bad = try broken(a, try spend(a, &fund.tx, 0, 9_000));
    const b = try beef.parse(a, try beefOf(a, &.{}, &.{bad}));
    // Held: treated as its txid-only entry; its (failing) script is not run.
    var held = Held{ .held = &.{ fund, bad } };
    const r = try lib.spv.verify(a, b, held.ctx());
    try std.testing.expect(!r.proven[0]);
    // The same transaction not held: its script runs and fails.
    var not_held = Held{ .held = &.{fund} };
    try std.testing.expectError(error.ScriptFailed, lib.spv.verify(a, b, not_held.ctx()));
}

test "0.21.3 ingest: held means in the chain state's `txs` — bytes in the store for the hash are not held, still fully checked" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    const bad = try broken(a, try spend(a, &w.fund.tx, 0, 9_000));
    const wire = try beefOf(a, &.{.{ w.fund, 1 }}, &.{bad});
    // Its bytes stored (the block a txs row would link), but no `txs` row: not held — ScriptFailed.
    _ = try ms.store().putBitcoin(a, .tx, bad.raw);
    try std.testing.expect(!(try w.st.holds(bad.txid)));
    try std.testing.expectError(error.ScriptFailed, w.st.ingest(wire));
    // In `txs`: held, so the raw copy is not script-checked again.
    _ = try w.st.putTx(bad.txid, bad.raw);
    _ = try w.st.ingest(wire);
}

/// A store counting the bitcoin blocks put and kept through it (transactions, merkle nodes, headers).
const Counting = struct {
    inner: lib.store.Store,
    puts: usize = 0,
    keeps: usize = 0,
    fn store(self: *Counting) lib.store.Store {
        return .{ .ptr = self, .getFn = get, .putFn = put, .putBlockFn = putBlock, .keepFn = keep, .edgesFn = edges, .eventsFn = events, .emitFn = emit };
    }
    fn events(ptr: *anyopaque, a: std.mem.Allocator, q: lib.store.FactQuery) anyerror![]const lib.store.Fact {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        return self.inner.facts(a, q);
    }
    fn emit(ptr: *anyopaque, a: std.mem.Allocator, f: lib.cbor.Value) anyerror!void {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        return self.inner.emit(a, f);
    }
    fn get(ptr: *anyopaque, a: std.mem.Allocator, cid: []const u8) anyerror![]const u8 {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        return self.inner.get(a, cid);
    }
    fn put(ptr: *anyopaque, a: std.mem.Allocator, bytes: []const u8) anyerror![]const u8 {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        return self.inner.put(a, bytes);
    }
    fn putBlock(ptr: *anyopaque, cid: []const u8, bytes: []const u8) anyerror!void {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        if (lib.store.bitcoinHash(cid) != null) self.puts += 1;
        return self.inner.putBlock(cid, bytes);
    }
    fn keep(ptr: *anyopaque, cid: []const u8) anyerror!void {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        if (lib.store.bitcoinHash(cid) != null) self.keeps += 1;
        return self.inner.keep(cid);
    }
    fn edges(ptr: *anyopaque, a: std.mem.Allocator, to: []const u8, rel: ?[]const u8) anyerror![]const lib.store.Edge {
        const self: *Counting = @ptrCast(@alignCast(ptr));
        return self.inner.edges(a, to, rel);
    }
};

/// The pair world's funding, P and X proven (P and X under one path, both flagged), then `rest` raw, then `subject`.
fn pairBeef(a: std.mem.Allocator, z: Pair, rest: []const Tx, subject: Tx) ![]const u8 {
    var es: std.ArrayList(beef.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .txid = z.w.fund.txid, .format = .raw_with_bump, .bump = 0, .raw = z.w.fund.raw, .tx = z.w.fund.tx },
        .{ .txid = z.p.txid, .format = .raw_with_bump, .bump = 1, .raw = z.p.raw, .tx = z.p.tx },
        .{ .txid = z.x.txid, .format = .raw_with_bump, .bump = 1, .raw = z.x.raw, .tx = z.x.tx },
    });
    for (rest) |t| try es.append(a, .{ .txid = t.txid, .format = .raw, .raw = t.raw, .tx = t.tx });
    try es.append(a, .{ .txid = subject.txid, .format = .raw, .raw = subject.raw, .tx = subject.tx });
    return beefWith(a, subject.txid, &.{ try bsvz.spv.MerklePath.parse(a, try soloPath(a, 1, z.w.fund.txid)), try pairPath(a, 2, z.p.txid, z.x.txid, true, true) }, es.items);
}

/// N held raw unmined ancestors (each with a failing script: held, never run again) over X, and a new
/// subject spending the last: the blocks put and kept by its ingest, and what it registered.
fn heldRun(n: usize) !struct { puts: usize, keeps: usize, registered: usize, added: usize, linked: usize } {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try pairBeef(a, z, &.{}, z.c)); // the funding, P, X proven and held
    var held: std.ArrayList(Tx) = .empty;
    var prev = z.x;
    for (0..n) |k| {
        const t = try broken(a, try spend(a, &prev.tx, 0, 8_000 - 10 * (k + 1)));
        _ = try z.w.st.putTx(t.txid, t.raw);
        try held.append(a, t);
        prev = t;
    }
    const subject = try spend(a, &prev.tx, 0, 1_000);
    // The subject's own script runs: broken, refused.
    {
        var st = State.init(a, ms.store(), .regtest, "chain");
        try std.testing.expectError(error.ScriptFailed, st.ingest(try pairBeef(a, z, held.items, try broken(a, subject))));
    }
    var cs = Counting{ .inner = ms.store() };
    var st = State.init(a, cs.store(), .regtest, "chain");
    const before = ms.factCount();
    const g = try st.ingest(try pairBeef(a, z, held.items, subject));
    try std.testing.expectEqual(lib.state.Status.unproven, g.status);
    for (held.items) |t| try std.testing.expectEqual(lib.state.Status.unproven, try st.status(t.txid));
    return .{ .puts = cs.puts, .keeps = cs.keeps, .registered = g.registered.len, .added = st.added.items.len, .linked = linkedSince(&ms, before) };
}

test "0.22.1 ingest: N held raw unmined ancestors + a new subject — scripts for the subject alone; only the subject put, kept, added, registered; the same for any N" {
    const one = try heldRun(1);
    const many = try heldRun(6);
    inline for (.{ one, many }) |r| {
        try std.testing.expectEqual(@as(usize, 1), r.puts); // the subject's block; no merkle node again
        try std.testing.expectEqual(@as(usize, 1), r.keeps);
        try std.testing.expectEqual(@as(usize, 1), r.registered);
        try std.testing.expectEqual(@as(usize, 1), r.added);
        try std.testing.expectEqual(@as(usize, 0), r.linked);
    }
}

test "0.22.1 ingest: held unmined P and X, their BUMP arriving beside a new subject — linked (the proof fact), proven, the subject registered alone; the same BUMP again stores nothing" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    // P and X held, unproven (registered for broadcast).
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{ z.p, z.x }));
    try std.testing.expectEqual(lib.state.Status.unproven, try z.w.st.status(z.x.txid));

    // The same P and X raw with their BUMP, and C new: P and X are txid-only entries, but the BUMP
    // proves what we lack — checked against our header, saved, both linked.
    var cs = Counting{ .inner = ms.store() };
    var st2 = State.init(a, cs.store(), .regtest, "chain");
    const before2 = ms.factCount();
    const g = try st2.ingest(try pairBeef(a, z, &.{}, z.c));
    try std.testing.expect(linkedHas(&st2, z.p.txid) and linkedHas(&st2, z.x.txid));
    try std.testing.expectEqual(@as(usize, 2), linkedSince(&ms, before2)); // not the funding: proven already
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(z.p.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(z.x.txid));
    try std.testing.expectEqual(@as(usize, 1), g.registered.len);
    try std.testing.expectEqualSlices(u8, &z.c.txid, &g.registered[0]);
    try std.testing.expectEqual(@as(usize, 1), st2.added.items.len); // C alone
    try std.testing.expectEqual(@as(usize, 2), cs.keeps); // C and the path's node (the block's root)

    // A bogus root for a held entry's BUMP (step 4): recorded under the root it proves, which is no
    // header of ours — nothing it says changes P's or X's status.
    {
        var st = State.init(a, ms.store(), .regtest, "chain");
        const bad = try beefWith(a, z.c.txid, &.{ try bsvz.spv.MerklePath.parse(a, try soloPath(a, 1, z.w.fund.txid)), try pairPath(a, 2, z.x.txid, z.p.txid, true, true) }, &.{
            .{ .txid = z.w.fund.txid, .format = .raw_with_bump, .bump = 0, .raw = z.w.fund.raw, .tx = z.w.fund.tx },
            .{ .txid = z.p.txid, .format = .raw_with_bump, .bump = 1, .raw = z.p.raw, .tx = z.p.tx },
            .{ .txid = z.x.txid, .format = .raw_with_bump, .bump = 1, .raw = z.x.raw, .tx = z.x.tx },
            .{ .txid = z.c.txid, .format = .raw, .raw = z.c.raw, .tx = z.c.tx },
        });
        _ = try st.ingest(bad);
        try std.testing.expectEqual(lib.state.Status.proven, try st.status(z.x.txid));
        try std.testing.expectEqual(@as(u32, 2), (try st.proofOf(z.x.txid)).?.height);
        try std.testing.expectEqual(@as(usize, 0), st.emitted.items.len);
    }

    // The same BEEF again: everything in it held and proven (C the subject, held): nothing put, kept
    // or recorded; the BUMPs dropped.
    const s2 = ms.factCount();
    var cs3 = Counting{ .inner = ms.store() };
    var st3 = State.init(a, cs3.store(), .regtest, "chain");
    const before3 = ms.factCount();
    const g3 = try st3.ingest(try pairBeef(a, z, &.{}, z.c));
    try std.testing.expectEqual(@as(usize, 0), cs3.puts);
    try std.testing.expectEqual(@as(usize, 0), cs3.keeps);
    try std.testing.expectEqual(@as(usize, 0), linkedSince(&ms, before3));
    try std.testing.expectEqual(@as(usize, 0), g3.registered.len);
    // The subject's restatement is the record step's (`restate`), not the ingest's: nothing here.
    try std.testing.expectEqual(s2, ms.factCount());
}

test "0.22.1 ingest: held rejected X with its BUMP beside a new subject — the proof overrides the rejection" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{ z.p, z.x }));
    _ = try z.w.st.applyStatus(z.x.txid, "REJECTED", null);
    try std.testing.expectEqual(lib.state.Status.rejected, try z.w.st.status(z.x.txid));
    var st2 = State.init(a, ms.store(), .regtest, "chain");
    _ = try st2.ingest(try pairBeef(a, z, &.{}, z.c));
    try std.testing.expect(linkedHas(&st2, z.x.txid));
    try std.testing.expectEqual(lib.state.Status.proven, try st2.status(z.x.txid));
    try std.testing.expectEqualStrings("mined", (try st2.latestTx(z.x.txid)).?.getText("status").?);
}

test "0.22.1 heldAsTxidOnly: the subject is never made txid-only; a BUMP proving only held proven entries is dropped, the others' indices remapped" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var z = try pairWorld(a, ms.store());
    _ = try z.w.st.ingest(try beefOf(a, &.{.{ z.w.fund, 1 }}, &.{}));
    // The funding held and proven; P new (proven by the pair path); the subject P.
    const b = try beef.parse(a, try beefWith(a, z.p.txid, &.{ try bsvz.spv.MerklePath.parse(a, try soloPath(a, 1, z.w.fund.txid)), try pairPath(a, 2, z.p.txid, z.x.txid, true, false) }, &.{
        .{ .txid = z.w.fund.txid, .format = .raw_with_bump, .bump = 0, .raw = z.w.fund.raw, .tx = z.w.fund.tx },
        .{ .txid = z.p.txid, .format = .raw_with_bump, .bump = 1, .raw = z.p.raw, .tx = z.p.tx },
    }));
    const v = try z.w.st.heldAsTxidOnly(b, z.p.txid);
    try std.testing.expectEqual(beef.Format.txid_only, v.beef.entries[0].format);
    try std.testing.expectEqual(@as(usize, 1), v.beef.bumps.len);
    try std.testing.expectEqual(@as(?usize, 0), v.beef.entries[1].bump);
    try std.testing.expect(v.proof[0] == null and v.proof[1] == null);
    // The funding as the subject: kept raw.
    const v2 = try z.w.st.heldAsTxidOnly(b, z.w.fund.txid);
    try std.testing.expectEqual(beef.Format.raw_with_bump, v2.beef.entries[0].format);
    try std.testing.expectEqual(@as(usize, 2), v2.beef.bumps.len);
}

// ---------------------------------------------------------------- skein next (SPEC 6)

test "skein next: spentInput — the second of two transactions spending one output names the first; a rejected spender does not count" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const ta = try spend(a, &w.fund.tx, 0, 9_000);
    const tb = try spend(a, &w.fund.tx, 0, 8_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ta}));
    try std.testing.expect((try w.st.spentInput(ta.txid, ta.tx)) == null); // its own spend
    const sp = (try w.st.spentInput(tb.txid, tb.tx)).?;
    try std.testing.expectEqualSlices(u8, &ta.txid, &sp.by);
    try std.testing.expectEqualSlices(u8, &lib.store.outpointKey(w.fund.txid, 0), &sp.op);
    _ = try w.st.reject(ta.txid, "REJECTED");
    try std.testing.expect((try w.st.spentInput(tb.txid, tb.tx)) == null);
}

test "skein next: checkProof (step 4) — ok for a held transaction whatever our headers say (a path is true under its own root): early, another root; a malformed path, an unheld transaction refused; nothing put" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const child = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{child}));
    const before = ms.factCount();
    // No header at 2 yet: passes (no 425).
    try w.st.checkProof(child.txid, try soloPath(a, 2, child.txid));
    // The header at 1 holds the funding alone: a solo path for the child at 1 gives another root: passes.
    try w.st.checkProof(child.txid, try soloPath(a, 1, child.txid));
    try std.testing.expectError(error.UnknownTransaction, w.st.checkProof(.{9} ** 32, try soloPath(a, 1, .{9} ** 32)));
    try std.testing.expectError(error.BadProof, w.st.checkProof(child.txid, &.{ 1, 2, 3 }));
    try std.testing.expectError(error.BadProof, w.st.checkProof(child.txid, try (try pairPath(a, 2, .{1} ** 32, .{2} ** 32, true, false)).bytes(a)));
    try std.testing.expectEqual(lib.state.Status.unproven, try w.st.status(child.txid)); // nothing put
    try std.testing.expectEqual(before, ms.factCount());
}

test "skein next: the txid-only rule is held and not rejected — a rejected transaction named by txid alone is refused at ingest, as at the check" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 2);
    const ta = try spend(a, &w.fund.tx, 0, 9_000);
    _ = try w.st.ingest(try beefOf(a, &.{.{ w.fund, 1 }}, &.{ta}));
    const tb = try spend(a, &ta.tx, 0, 8_000);
    const named = try beef.serialize(a, .{ .version = beef.V2, .atomic = tb.txid, .bumps = &.{}, .entries = try a.dupe(beef.Entry, &.{ .{ .txid = ta.txid, .format = .txid_only }, .{ .txid = tb.txid, .format = .raw, .raw = tb.raw, .tx = tb.tx } }) });
    // Held, unproven: passes.
    var ok = State.init(a, ms.store(), .regtest, "chain");
    _ = try ok.ingest(named);
    // Held, rejected: refused (it may not be named by txid alone), its spender with it.
    var no = State.init(a, ms.store(), .regtest, "chain");
    _ = try no.reject(ta.txid, "REJECTED");
    try std.testing.expectError(error.UnknownTxidOnly, no.ingest(named));
    // A txid-only subject that is rejected: refused.
    const subj = try beef.serialize(a, .{ .version = beef.V2, .atomic = ta.txid, .bumps = &.{}, .entries = try a.dupe(beef.Entry, &.{.{ .txid = ta.txid, .format = .txid_only }}) });
    try std.testing.expectError(error.UnknownTxidOnly, no.ingest(subj));
}

// ---------------------------------------------------------------- watchers (skein next, step 1: the node)

fn txidOf(n: u8) [32]u8 {
    var t: [32]u8 = @splat(0x5a);
    t[31] = n;
    return t;
}

fn wtx(a: std.mem.Allocator, t: [32]u8) []const u8 {
    return lib.facts.watchedTx(a, t) catch unreachable;
}

fn wout(a: std.mem.Allocator, t: [32]u8, v: u32) []const u8 {
    return lib.facts.watchedOutput(a, t, v) catch unreachable;
}

test "skein next watchers: addWatch says whether the row is new; watches asks for one; an empty watcher id or a bad watched name is refused" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var st = State.init(a, ms.store(), .regtest, "chain");
    const t1 = txidOf(1);
    const t2 = txidOf(2);
    try std.testing.expect(try st.addWatch(wtx(a, t1), "ov1/overlay/chain"));
    try std.testing.expect(!(try st.addWatch(wtx(a, t1), "ov1/overlay/chain")));
    try std.testing.expect(try st.watches(wtx(a, t1), "ov1/overlay/chain"));
    try std.testing.expect(!(try st.watches(wtx(a, t1), "ov2/overlay/chain")));
    try std.testing.expect(!(try st.watches(wtx(a, t2), "ov1/overlay/chain")));
    // An output is its own watched name: watching t1's output 0 is not watching t1.
    try std.testing.expect(try st.addWatch(wout(a, t1, 0), "ov1/overlay/chain"));
    try std.testing.expect(!(try st.addWatch(wout(a, t1, 0), "ov1/overlay/chain")));
    try std.testing.expect(!(try st.watches(wout(a, t1, 1), "ov1/overlay/chain")));
    try std.testing.expectError(error.BadWatcher, st.addWatch(wtx(a, t1), ""));
    try std.testing.expectError(error.BadWatcher, st.watches(wtx(a, t1), ""));
    try std.testing.expectError(error.BadWatched, st.addWatch("tx/00", "ov1/overlay/chain"));
    try std.testing.expectError(error.BadWatched, st.watchersOf("block/x"));
}

test "skein next watchers: a watched name is exactly tx/<64 lower hex> or output/<64 lower hex>.<vout>" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const t = txidOf(7);
    const hex = hdr.toHex(t);
    switch (lib.facts.parseWatched(wtx(a, t)).?) {
        .tx => |x| try std.testing.expectEqualSlices(u8, &t, &x),
        else => return error.TestUnexpectedResult,
    }
    switch (lib.facts.parseWatched(wout(a, t, 4294967295)).?) {
        .output => |o| {
            try std.testing.expectEqualSlices(u8, &t, &o.txid);
            try std.testing.expectEqual(@as(u32, 4294967295), o.vout);
        },
        else => return error.TestUnexpectedResult,
    }
    const upper = try std.ascii.allocUpperString(a, &hex);
    for ([_][]const u8{
        "",                                                             "tx/",
        try std.fmt.allocPrint(a, "tx/{s}", .{hex[0..63]}),             try std.fmt.allocPrint(a, "tx/{s}", .{upper}),
        try std.fmt.allocPrint(a, "tx/{s}/x", .{&hex}),                 try std.fmt.allocPrint(a, "output/{s}", .{&hex}),
        try std.fmt.allocPrint(a, "output/{s}.", .{&hex}),              try std.fmt.allocPrint(a, "output/{s}.01", .{&hex}),
        try std.fmt.allocPrint(a, "output/{s}.4294967296", .{&hex}),    try std.fmt.allocPrint(a, "output/{s}.-1", .{&hex}),
        try std.fmt.allocPrint(a, "block/{s}", .{&hex}),                try std.fmt.allocPrint(a, "chain/tx/{s}", .{&hex}),
    }) |bad| try std.testing.expect(lib.facts.parseWatched(bad) == null);
    // A fact's watched name: its name less `<app>/`, only for the two kinds.
    try std.testing.expectEqualStrings(wtx(a, t), lib.facts.watchedOf("chain", try std.fmt.allocPrint(a, "chain/tx/{s}", .{&hex})).?);
    try std.testing.expectEqualStrings(wout(a, t, 3), lib.facts.watchedOf("chain", try std.fmt.allocPrint(a, "chain/output/{s}.3", .{&hex})).?);
    try std.testing.expect(lib.facts.watchedOf("chain", try std.fmt.allocPrint(a, "chain/proof/{s}/{s}", .{ &hex, &hex })) == null);
    try std.testing.expect(lib.facts.watchedOf("chain", try std.fmt.allocPrint(a, "other/tx/{s}", .{&hex})) == null);
}

test "skein next watchers: watchersOf lists a watched name's watchers in key order, nothing of a neighbour (another txid, output 1 vs 10, the tx vs its output)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var st = State.init(a, ms.store(), .regtest, "chain");
    const t1 = txidOf(1);
    const t2 = txidOf(2);
    const t0 = txidOf(0);
    _ = try st.addWatch(wtx(a, t1), "ov2/overlay/chain");
    _ = try st.addWatch(wtx(a, t1), "ov1/overlay/chain");
    _ = try st.addWatch(wtx(a, t1), "ov1/x/y");
    _ = try st.addWatch(wtx(a, t2), "ov1/overlay/chain");
    _ = try st.addWatch(wout(a, t1, 1), "ov3/overlay/chain");
    _ = try st.addWatch(wout(a, t1, 10), "ov4/overlay/chain");
    const w1 = try st.watchersOf(wtx(a, t1));
    try std.testing.expectEqual(@as(usize, 3), w1.len);
    try std.testing.expectEqualStrings("ov1/overlay/chain", w1[0]);
    try std.testing.expectEqualStrings("ov1/x/y", w1[1]);
    try std.testing.expectEqualStrings("ov2/overlay/chain", w1[2]);
    const w2 = try st.watchersOf(wtx(a, t2));
    try std.testing.expectEqual(@as(usize, 1), w2.len);
    try std.testing.expectEqualStrings("ov1/overlay/chain", w2[0]);
    try std.testing.expectEqual(@as(usize, 0), (try st.watchersOf(wtx(a, t0))).len);
    try std.testing.expectEqual(@as(usize, 0), (try st.watchersOf(wtx(a, txidOf(3)))).len);
    const o1 = try st.watchersOf(wout(a, t1, 1));
    try std.testing.expectEqual(@as(usize, 1), o1.len);
    try std.testing.expectEqualStrings("ov3/overlay/chain", o1[0]);
    const o10 = try st.watchersOf(wout(a, t1, 10));
    try std.testing.expectEqual(@as(usize, 1), o10.len);
    try std.testing.expectEqualStrings("ov4/overlay/chain", o10[0]);
    try std.testing.expectEqual(@as(usize, 0), (try st.watchersOf(wout(a, t1, 0))).len);
}

test "skein next watchers: watcher facts read back by a later step; re-adding one emits nothing" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    var w = try world(a, ms.store(), 1);
    const t1 = txidOf(1);
    _ = try w.st.addWatch(wtx(a, w.fund.txid), "ov1/overlay/chain");
    _ = try w.st.addWatch(wtx(a, t1), "ov1/overlay/chain");
    _ = try w.st.addWatch(wtx(a, t1), "ov2/overlay/chain");
    _ = try w.st.addWatch(wout(a, t1, 2), "ov2/overlay/chain");
    const saved = ms.factCount();
    var st = State.init(a, ms.store(), .regtest, "chain");
    const ws = try st.watchersOf(wtx(a, t1));
    try std.testing.expectEqual(@as(usize, 2), ws.len);
    try std.testing.expectEqualStrings("ov1/overlay/chain", ws[0]);
    try std.testing.expectEqualStrings("ov2/overlay/chain", ws[1]);
    try std.testing.expect(try st.watches(wtx(a, w.fund.txid), "ov1/overlay/chain"));
    try std.testing.expect(!(try st.watches(wtx(a, w.fund.txid), "ov2/overlay/chain")));
    try std.testing.expect(!(try st.addWatch(wtx(a, t1), "ov2/overlay/chain")));
    try std.testing.expect(!(try st.addWatch(wout(a, t1, 2), "ov2/overlay/chain")));
    try std.testing.expectEqual(saved, ms.factCount());
    // The facts' names: `chain/watcher/tx/<txid>/<handle>/<callback>` and
    // `chain/watcher/output/<txid>.<vout>/<handle>/<callback>`.
    try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "chain/watcher/tx/{s}/ov2/overlay/chain", .{&hdr.toHex(t1)}), ms.fact_rows.items[saved - 2].name);
    try std.testing.expectEqualStrings(try std.fmt.allocPrint(a, "chain/watcher/output/{s}.2/ov2/overlay/chain", .{&hdr.toHex(t1)}), ms.fact_rows.items[saved - 1].name);
}
