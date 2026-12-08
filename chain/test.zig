//! The chain library's codecs over an in-memory store: the BEEF envelope and pointer record
//! (`record`), SPV over held transactions (`spv`); the chain module's tests (module_test.zig, over
//! a test host: test_host.zig).
const std = @import("std");
const bsvz = @import("bsvz");
const lib = @import("src/lib.zig");

const hdr = lib.header;
const beef = lib.beef;

test {
    std.testing.refAllDecls(lib);
    _ = @import("module_test.zig");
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

/// The envelope the transaction check puts for `bytes`, its pointer record and the transactions put
/// (each under its txid; each BUMP inline in the record).
fn envelopeOf(a: std.mem.Allocator, s: lib.store.Store, bytes: []const u8) !lib.cbor.Value {
    const b = try beef.parse(a, bytes);
    for (b.entries) |e| if (e.raw) |r| try s.putBlock(&lib.store.hashCid(.tx, e.txid), r);
    const checked = try a.alloc(lib.record.Checked, b.bumps.len);
    for (b.bumps, checked) |p, *c| c.* = .{ .block = null, .proves = &.{}, .root = (try lib.merkle.reveal(a, p)).root };
    const rc = try s.putValue(a, try lib.record.pointerRecord(a, b, checked));
    return lib.record.envelope(a, b, rc);
}

test "record: wireOf gives back the exact bytes of every form (V2 Atomic, V1, Outpoint, V2 with a txid-only entry, Subject)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var ms = lib.store.MemStore.init(std.testing.allocator);
    defer ms.deinit();
    const s = ms.store();
    const g = ms.getter();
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
        try std.testing.expectEqualSlices(u8, wire, try lib.record.wireOf(a, g, env));
        const got = try lib.record.parsed(a, g, env);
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
    try std.testing.expectEqualSlices(u8, atomic[36..], try lib.record.beefOf(a, g, ea.beef));
    // Not a pointer record: refused.
    try std.testing.expectError(error.NotARecord, lib.record.encode(a, g, .{ .map = &.{} }));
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
    fn coinHeight(_: *anyopaque, _: [32]u8) anyerror!?u32 {
        return null;
    }
    fn ctx(self: *Held) lib.spv.Context {
        return .{ .ptr = self, .rootAtFn = rootAt, .knownRawFn = knownRaw, .coinHeightFn = coinHeight, .heights = lib.chain.Network.regtest.heights(), .spend_height = 1, .median_time_past = 0 };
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
