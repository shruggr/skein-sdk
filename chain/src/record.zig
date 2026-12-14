//! The BEEF's ONE SHAPE (shruggr/skein#121, #146; request types by hash): how a BEEF is held in the
//! store, and the object it is handed as. The shape is a function of the BEEF's bytes alone: each
//! transaction stored once as its `bitcoin-tx` block (CID = txid), the merkle nodes each BUMP reveals as
//! `bitcoin-tx` blocks of 64 bytes, and this pointer record — no raw block. What the chain finds of a
//! BEEF (which header a BUMP's root is, which transactions it proves there) is the chain's own facts
//! (`chain/proof/tx/<txid>`, `chain/proof/root/<root>/<txid>`: the BUMP record below), never this shape.
//!
//! The envelope is not BEEF (#146). Where the bytes were (an http body) the BEEF type stores the
//! envelope, a map beside the link to the pointer record:
//!
//!   {form: "beef" | "atomic" | "outpoint" | "subject",   the pattern the bytes started with
//!                                           (BRC-62/96, BRC-95, BRC-158, BRC-233)
//!    beef: <pointer record CID>,
//!    subject?: <bitcoin-tx CID>,            an enveloped form's subject txid (absent for "beef":
//!                                           a bare BEEF's subject is its last transaction)
//!    vout?: int,                            Outpoint BEEF: the subject output
//!    txid: <hex, display order>}            the subject's txid (the envelope's, or the last
//!                                           transaction's)
//!
//! The pointer record is the BEEF alone, so two envelopes over the same BEEF share one record:
//!
//!   {kind: "beef",
//!    version: 1 | 2,                         the BEEF's
//!    txs: [<bitcoin-tx CID>, …],             every transaction, in wire order (a V2 txid-only one too)
//!    marks: [<int> | null | "txid", …],      per transaction: the BUMP index the wire names, none,
//!                                            or a V2 txid-only entry
//!    bumps: [{height,                        the block height the BUMP names
//!             root: <bitcoin-tx CID>,        the root node of the tree it reveals
//!             levels: [[{offset, flags, hash: <bitcoin-tx CID> | null}, …], …]}]}
//!                                            the BUMP's own entries (BRC-74), level by level in wire
//!                                            order: flags bit 0 a duplicate (no hash), bit 1 a client
//!                                            txid; every hash a link (a txid or a merkle node)
//!
//! THE BEEF OBJECT is the same shape with its nodes resolved — the value a BEEF is handed as (a check
//! and a handler on a row of the BEEF type; the chain's check; a program's `submit`):
//!
//!   {form, subject?, vout?, txid,            the envelope's, as stored
//!    version, txs: [bytes | <bitcoin-tx CID>, …], marks, bumps: [{height, levels}, …]}
//!                                            the pointer record's: each transaction its bytes (a V2
//!                                            txid-only entry, which carries none, stays its link)
//!
//! The two conversions, pure: wire bytes ↔ object (`take` → `objectOf`; `wireOfObject`), and object ↔
//! stored form and blocks (`storedOf` over `parseObject`; `objectOf`). `take` is the BEEF type's map: it
//! refuses bytes that are not a BEEF and a BEEF that does not come back from its stored form byte for
//! byte (NotCanonical: a varint not minimal, or BUMP flags beyond two bits; the sender re-encodes it).
//! `wireOf` gives the exact wire bytes back from the envelope, the record and the blocks they name
//! (lossless, what a signature covered stays reconstructible); `beefOf` the BEEF a record stands for,
//! no envelope; `parsed` the same bytes through `beef.parse`; `restore` every envelope in a value put
//! back as its bytes.
//!
//! THE BUMP RECORD is one BUMP (BRC-74) as a block of its own, the pointer record's `bumps` entry
//! shape — {height, root: <bitcoin-tx CID>, levels} — its nodes the `bitcoin-tx` blocks it reveals. The
//! BUMP type stores a bare BUMP so (`takeBump`); the chain's proof facts link it. Its object is
//! {height, levels} (the BEEF object's bump entry); its wire bytes `bumpWire`.
const std = @import("std");
const bsvz = @import("bsvz");
const cbor = @import("cbor.zig");
const store_mod = @import("store.zig");
const beef = @import("beef.zig");
const merkle = @import("merkle.zig");
const read = @import("read.zig");

const Blocks = read.Blocks;
const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const MerklePath = bsvz.spv.MerklePath;
const PathElement = std.meta.Elem(std.meta.Elem(@FieldType(MerklePath, "path")));

pub const Error = error{ NotARecord, OutOfMemory };

/// Whether a value is a pointer record (kind "beef").
pub fn isRecord(v: Value) bool {
    return std.mem.eql(u8, v.getText("kind") orelse "", "beef");
}

/// An envelope, read: its form, its pointer record's CID, an enveloped form's subject and vout.
pub const Envelope = struct {
    form: beef.Form,
    beef: []const u8,
    subject: ?[32]u8 = null,
    vout: ?u32 = null,
};

/// The envelope a value is (the map where the bytes were), or null: not one. An enveloped form names
/// its subject; only an Outpoint BEEF a vout.
pub fn envelopeOf(v: Value) ?Envelope {
    const form = std.meta.stringToEnum(beef.Form, v.getText("form") orelse return null) orelse return null;
    var e = Envelope{ .form = form, .beef = v.getCid("beef") orelse return null };
    if (form == .beef) return e;
    e.subject = store_mod.bitcoinHash(v.getCid("subject") orelse return null) orelse return null;
    if (form == .outpoint) e.vout = std.math.cast(u32, v.getUint("vout") orelse return null) orelse return null;
    return e;
}

fn txLink(a: Allocator, hash: [32]u8) !Value {
    return .{ .cid = try a.dupe(u8, &store_mod.hashCid(.tx, hash)) };
}

/// The envelope for a parsed BEEF whose pointer record is `pointer` and whose subject is `subject`
/// (internal order; its `txid`, display order).
pub fn envelope(a: Allocator, b: beef.Beef, pointer: []const u8, subject: [32]u8) !Value {
    const form = b.formOf();
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "form", .value = .{ .text = @tagName(form) } },
        .{ .key = "beef", .value = .{ .cid = pointer } },
        .{ .key = "txid", .value = .{ .text = try txidHex(a, subject) } },
    });
    if (form != .beef) try es.append(a, .{ .key = "subject", .value = try txLink(a, b.atomic.?) });
    if (b.vout) |o| try es.append(a, .{ .key = "vout", .value = .{ .uint = o } });
    return .{ .map = es.items };
}

/// A txid (internal order) as the chain's facts name it: hex, display order.
fn txidHex(a: Allocator, t: [32]u8) ![]const u8 {
    var d = t;
    std.mem.reverse(u8, &d);
    return a.dupe(u8, &std.fmt.bytesToHex(d, .lower));
}

/// Per BUMP: the root of the tree it reveals (merkle.reveal).
pub const Checked = struct { root: [32]u8 };

/// The pointer record for a parsed BEEF (the shape above); `checked` is per BUMP.
pub fn pointerRecord(a: Allocator, b: beef.Beef, checked: []const Checked) !Value {
    const txs = try a.alloc(Value, b.entries.len);
    const marks = try a.alloc(Value, b.entries.len);
    for (b.entries, txs, marks) |e, *t, *m| {
        t.* = try txLink(a, e.txid);
        m.* = switch (e.format) {
            .txid_only => .{ .text = "txid" },
            .raw_with_bump => .{ .uint = e.bump.? },
            .raw => .null,
        };
    }
    const bumps = try a.alloc(Value, b.bumps.len);
    for (b.bumps, bumps, checked) |p, *v, ck| v.* = try bumpRecord(a, p, ck.root);
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "beef" } },
        .{ .key = "version", .value = .{ .uint = if (b.version == beef.V1) 1 else 2 } },
        .{ .key = "txs", .value = .{ .array = txs } },
        .{ .key = "marks", .value = .{ .array = marks } },
        .{ .key = "bumps", .value = .{ .array = bumps } },
    }) };
}

/// THE BUMP RECORD of a merkle path whose tree has root `root` (merkle.reveal): {height, root,
/// levels} — a pointer record's `bumps` entry, and the block the chain's proof facts link.
pub fn bumpRecord(a: Allocator, p: MerklePath, root: [32]u8) !Value {
    const levels = try a.alloc(Value, p.path.len);
    for (p.path, levels) |level, *lv| {
        const leaves = try a.alloc(Value, level.len);
        for (level, leaves) |l, *x| {
            const flags: u64 = @as(u64, @intFromBool(l.duplicate orelse false)) | @as(u64, @intFromBool(l.txid orelse false)) << 1;
            x.* = .{ .map = try a.dupe(cbor.Entry, &.{
                .{ .key = "offset", .value = .{ .uint = l.offset } },
                .{ .key = "flags", .value = .{ .uint = flags } },
                .{ .key = "hash", .value = if (l.hash) |h| try txLink(a, h.bytes) else .null },
            }) };
        }
        lv.* = .{ .array = leaves };
    }
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "height", .value = .{ .uint = p.block_height } },
        .{ .key = "root", .value = .{ .cid = try a.dupe(u8, &merkle.nodeCid(root)) } },
        .{ .key = "levels", .value = .{ .array = levels } },
    }) };
}

/// A BUMP's stored form: its record (a value), the record's CID, and the blocks — the record's own
/// block, then the nodes the path reveals — each once; its root (internal order).
pub const BumpStored = struct { record: Value, cid: []const u8, root: [32]u8, blocks: []const Block };

/// The BUMP record of a merkle path and its blocks. error.BadProof: a path malformed or whose nodes
/// conflict (merkle.reveal).
pub fn bumpStored(a: Allocator, p: MerklePath) !BumpStored {
    const rev = merkle.reveal(a, p) catch |e| return if (e == error.OutOfMemory) e else error.BadProof;
    const rec = try bumpRecord(a, p, rev.root);
    const bytes = try cbor.encode(a, rec);
    const cid = try a.dupe(u8, &cbor.cidOf(bytes));
    var blocks: std.ArrayList(Block) = .empty;
    try blocks.append(a, .{ .cid = cid, .bytes = bytes });
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    for (rev.nodes) |n| {
        const c = try a.dupe(u8, &merkle.nodeCid(n.hash));
        if ((try seen.getOrPut(a, c)).found_existing) continue;
        try blocks.append(a, .{ .cid = c, .bytes = try a.dupe(u8, &n.bytes) });
    }
    return .{ .record = rec, .cid = cid, .root = rev.root, .blocks = blocks.items };
}

/// A BUMP record's object: {height, levels} (the BEEF object's bump entry).
pub fn bumpObject(a: Allocator, rec: Value) !Value {
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "height", .value = rec.get("height") orelse return error.NotARecord },
        .{ .key = "levels", .value = rec.get("levels") orelse return error.NotARecord },
    }) };
}

/// A BUMP record's (or a BUMP object's) wire bytes (BRC-74).
pub fn bumpWire(a: Allocator, rec: Value) ![]u8 {
    return (try bumpOf(a, rec)).bytes(a);
}

/// `takeBump`'s refusal of bytes that are no BUMP, or a BUMP whose nodes do not make one tree.
pub const BAD_BUMP = "BadProof: the BUMP is malformed, or its nodes conflict";
/// `takeBump`'s refusal of a BUMP its record does not give back byte for byte.
pub const NOT_CANONICAL_BUMP = "NotCanonical: the BUMP is not in its canonical encoding (a varint not minimal, or flags beyond BRC-74's two bits): the sender re-encodes it";

pub const BumpTaken = union(enum) { ok: struct { path: MerklePath, stored: BumpStored }, refused: Refusal };

/// THE BUMP TYPE'S MAP: a BUMP's wire bytes (BRC-74, the whole body) taken apart into its record and
/// blocks (`bumpStored`), pure. Refused (400 ERR_PROOF): bytes that do not parse as one BUMP or whose
/// nodes conflict (BAD_BUMP); a BUMP its record does not give back byte for byte (NOT_CANONICAL_BUMP).
pub fn takeBump(a: Allocator, bytes: []const u8) !BumpTaken {
    const bad: BumpTaken = .{ .refused = .{ .status = 400, .code = "ERR_PROOF", .reason = BAD_BUMP } };
    var cur: usize = 0;
    const p = MerklePath.parseFromCursor(a, bytes, &cur) catch |e| return if (e == error.OutOfMemory) e else bad;
    if (cur != bytes.len) return bad;
    const s = bumpStored(a, p) catch |e| return if (e == error.BadProof) bad else e;
    if (!std.mem.eql(u8, try bumpWire(a, s.record), bytes)) return .{ .refused = .{ .status = 400, .code = "ERR_PROOF", .reason = NOT_CANONICAL_BUMP } };
    return .{ .ok = .{ .path = p, .stored = s } };
}

/// A pointer record's BUMP (an entry of its `bumps`, a BUMP record, or a BUMP object) as a merkle
/// path, in its wire order.
pub fn bumpOf(a: Allocator, bump: Value) !MerklePath {
    const height = std.math.cast(u32, bump.getUint("height") orelse return error.NotARecord) orelse return error.NotARecord;
    const levels = bump.getArray("levels") orelse return error.NotARecord;
    if (levels.len == 0 or levels.len > 255) return error.NotARecord;
    const path = try a.alloc([]PathElement, levels.len);
    for (levels, path) |lv, *out| {
        if (lv != .array) return error.NotARecord;
        out.* = try a.alloc(PathElement, lv.array.len);
        for (lv.array, out.*) |l, *e| {
            const flags = l.getUint("flags") orelse return error.NotARecord;
            if (flags > 3) return error.NotARecord;
            e.* = .{ .offset = l.getUint("offset") orelse return error.NotARecord };
            if (flags & 1 != 0) e.duplicate = true;
            if (flags & 2 != 0) e.txid = true;
            if (flags & 1 == 0) e.hash = .{ .bytes = store_mod.bitcoinHash(l.getCid("hash") orelse return error.NotARecord) orelse return error.NotARecord };
        }
    }
    return .{ .block_height = height, .path = path };
}

fn putVarint(a: Allocator, out: *std.ArrayList(u8), v: u64) !void {
    var b: [9]u8 = undefined;
    try out.appendSlice(a, b[0 .. bsvz.primitives.varint.VarInt.encodeInto(&b, v) catch unreachable]);
}

fn putU32(a: Allocator, out: *std.ArrayList(u8), v: u32) !void {
    try out.appendSlice(a, &std.mem.toBytes(std.mem.nativeToLittle(u32, v)));
}

fn getBlock(a: Allocator, blocks: Blocks, cid: []const u8) ![]const u8 {
    return (try blocks.get(a, cid)) orelse error.NotFound;
}

/// The BEEF a pointer record (by CID) stands for, no envelope.
pub fn beefOf(a: Allocator, blocks: Blocks, record: []const u8) ![]u8 {
    return encode(a, blocks, try cbor.decode(a, try getBlock(a, blocks, record)));
}

/// The wire bytes an envelope (the value where the bytes were) stands for: exactly the bytes the check
/// decoded — the envelope's prefix, then the BEEF its record stands for. error.NotARecord: not an
/// envelope, or a Subject BEEF over a V1 record.
pub fn wireOf(a: Allocator, blocks: Blocks, env: Value) ![]u8 {
    const e = envelopeOf(env) orelse return error.NotARecord;
    return wireWith(a, blocks, e, try cbor.decode(a, try getBlock(a, blocks, e.beef)));
}

/// The wire bytes of envelope `e` over the pointer record `rec` (a value): the envelope's prefix, then
/// the BEEF the record stands for.
fn wireWith(a: Allocator, blocks: Blocks, e: Envelope, rec: Value) ![]u8 {
    if (e.form == .beef) return encode(a, blocks, rec);
    if (e.form == .subject and rec.getUint("version") != 2) return error.NotARecord;
    var out: std.ArrayList(u8) = .empty;
    try putU32(a, &out, switch (e.form) {
        .atomic => beef.ATOMIC,
        .outpoint => beef.OUTPOINT,
        .subject => beef.SUBJECT,
        .beef => unreachable,
    });
    try out.appendSlice(a, &e.subject.?);
    if (e.vout) |o| try putU32(a, &out, o);
    try out.appendSlice(a, try encode(a, blocks, rec));
    return out.items;
}

/// The BEEF an envelope stands for, parsed (beef.parse over wireOf): its form, subject and vout the
/// envelope's.
pub fn parsed(a: Allocator, blocks: Blocks, env: Value) !beef.Beef {
    return beef.parse(a, try wireOf(a, blocks, env));
}

/// The BEEF a pointer record stands for, from the blocks it names (no envelope). error.NotARecord for
/// anything else; a block it names that is not held: error.NotFound.
pub fn encode(a: Allocator, blocks: Blocks, rec: Value) ![]u8 {
    if (!isRecord(rec)) return error.NotARecord;
    const version = rec.getUint("version") orelse return error.NotARecord;
    if (version != 1 and version != 2) return error.NotARecord;
    const txs = rec.getArray("txs") orelse return error.NotARecord;
    const marks = rec.getArray("marks") orelse return error.NotARecord;
    const bumps = rec.getArray("bumps") orelse return error.NotARecord;
    if (marks.len != txs.len) return error.NotARecord;
    var out: std.ArrayList(u8) = .empty;
    try putU32(a, &out, if (version == 1) beef.V1 else beef.V2);
    try putVarint(a, &out, bumps.len);
    for (bumps) |b| try out.appendSlice(a, try (try bumpOf(a, b)).bytes(a));
    try putVarint(a, &out, txs.len);
    for (txs, marks) |t, m| {
        if (t != .cid) return error.NotARecord;
        if (m == .text) {
            if (version != 2 or !std.mem.eql(u8, m.text, "txid")) return error.NotARecord;
            try out.append(a, 2);
            try out.appendSlice(a, &(store_mod.bitcoinHash(t.cid) orelse return error.NotARecord));
            continue;
        }
        const raw = try getBlock(a, blocks, t.cid);
        const idx: ?u64 = switch (m) {
            .null => null,
            .uint => |i| i,
            else => return error.NotARecord,
        };
        if (version == 1) {
            try out.appendSlice(a, raw);
            if (idx) |i| {
                try out.append(a, 1);
                try putVarint(a, &out, i);
            } else try out.append(a, 0);
        } else if (idx) |i| {
            try out.append(a, 1);
            try putVarint(a, &out, i);
            try out.appendSlice(a, raw);
        } else {
            try out.append(a, 0);
            try out.appendSlice(a, raw);
        }
    }
    return out.items;
}

/// The subject's txid (internal byte order): the envelope's, else (a bare BEEF) the record's last
/// transaction.
pub fn subjectOf(e: Envelope, rec: Value) ?[32]u8 {
    if (e.subject) |t| return t;
    const txs = rec.getArray("txs") orelse return null;
    if (txs.len == 0 or txs[txs.len - 1] != .cid) return null;
    return store_mod.bitcoinHash(txs[txs.len - 1].cid);
}

/// The bytes a value's envelopes stand for, put back (the lossless rule's other half): each envelope
/// whose pointer record is named in `pointers` replaced by the bytes it and its record give
/// (`wireOf`).
pub fn restore(a: Allocator, blocks: Blocks, v: Value, pointers: []const []const u8) !Value {
    switch (v) {
        .map => |m| {
            if (envelopeOf(v)) |e| for (pointers) |x| if (std.mem.eql(u8, x, e.beef)) {
                return .{ .bytes = try wireOf(a, blocks, v) };
            };
            const out = try a.alloc(cbor.Entry, m.len);
            for (m, out) |e, *o| o.* = .{ .key = e.key, .value = try restore(a, blocks, e.value, pointers) };
            return .{ .map = out };
        },
        .array => |xs| {
            const out = try a.alloc(Value, xs.len);
            for (xs, out) |x, *o| o.* = try restore(a, blocks, x, pointers);
            return .{ .array = out };
        },
        else => return v,
    }
}

// ---------------------------------------------------------------- the BEEF object and its two conversions

/// A block: its CID and its bytes.
pub const Block = struct { cid: []const u8, bytes: []const u8 };

/// A refusal of bytes that are not a BEEF, or of a BEEF the shape cannot hold: {status, code, reason}.
pub const Refusal = struct { status: u16, code: []const u8, reason: []const u8 };

/// `take`'s refusal of bytes that start with no BEEF pattern.
pub const NOT_A_BEEF_BODY = "the body is not a BEEF (kernel.beef takes a request whose whole body is a BEEF)";
/// `take`'s refusal of bytes that start with a BEEF pattern and do not decode.
pub const INVALID_BEEF = "InvalidBeef: a BEEF that does not decode (it starts with a BEEF pattern)";
/// A BEEF with no transaction: it names no subject (its `txid`).
pub const NO_TRANSACTION = "the BEEF carries no transaction";
/// `take`'s refusal of a BEEF its stored form does not give back byte for byte.
pub const NOT_CANONICAL = "NotCanonical: the BEEF is not in its canonical encoding (a varint not minimal, or BUMP flags beyond BRC-74's two bits): the sender re-encodes it";

/// A BEEF's stored form: the envelope (the value where its bytes were), its pointer record's CID, and
/// the blocks they link — each transaction carried, the merkle nodes every BUMP reveals, the pointer
/// record — each once.
pub const Stored = struct { envelope: Value, pointer: []const u8, blocks: []const Block };

pub const StoredOut = union(enum) { ok: Stored, refused: Refusal };

fn refusedAs(comptime T: type, a: Allocator, comptime f: []const u8, args: anytype) !T {
    return .{ .refused = .{ .status = 400, .code = "ERR_BEEF", .reason = try std.fmt.allocPrint(a, f, args) } };
}

/// THE STORED FORM of a parsed BEEF (the shape above), a function of its bytes alone: no chain read.
/// Refused: a BEEF with no transaction (no subject), a BUMP whose nodes do not make one tree.
pub fn storedOf(a: Allocator, b: beef.Beef) !StoredOut {
    const subject = b.subject() orelse return refusedAs(StoredOut, a, NO_TRANSACTION, .{});
    var blocks: std.ArrayList(Block) = .empty;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    const Put = struct {
        fn put(al: Allocator, l: *std.ArrayList(Block), s: *std.StringHashMapUnmanaged(void), cid: []const u8, bytes: []const u8) !void {
            if ((try s.getOrPut(al, cid)).found_existing) return;
            try l.append(al, .{ .cid = cid, .bytes = bytes });
        }
    };
    for (b.entries) |e| if (e.raw) |raw| try Put.put(a, &blocks, &seen, try a.dupe(u8, &store_mod.hashCid(.tx, e.txid)), raw);
    const checked = try a.alloc(Checked, b.bumps.len);
    for (b.bumps, checked, 0..) |p, *c, i| {
        const rev = merkle.reveal(a, p) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return refusedAs(StoredOut, a, "BUMP {d} (height {d}): malformed, or its nodes conflict", .{ i, p.block_height }),
        };
        c.* = .{ .root = rev.root };
        for (rev.nodes) |n| try Put.put(a, &blocks, &seen, try a.dupe(u8, &merkle.nodeCid(n.hash)), try a.dupe(u8, &n.bytes));
    }
    const rec_bytes = try cbor.encode(a, try pointerRecord(a, b, checked));
    const pointer = try a.dupe(u8, &cbor.cidOf(rec_bytes));
    try Put.put(a, &blocks, &seen, pointer, rec_bytes);
    return .{ .ok = .{ .envelope = try envelope(a, b, pointer, subject), .pointer = pointer, .blocks = blocks.items } };
}

/// Blocks as a getter.
pub const BlockList = struct {
    blocks: []const Block,
    fn get(ptr: *anyopaque, _: Allocator, cid: []const u8) anyerror!?[]const u8 {
        const s: *BlockList = @ptrCast(@alignCast(ptr));
        for (s.blocks) |x| if (std.mem.eql(u8, x.cid, cid)) return x.bytes;
        return null;
    }
    pub fn getter(s: *BlockList) Blocks {
        return .{ .ptr = s, .getFn = get };
    }
};

pub const Taken = union(enum) { ok: struct { beef: beef.Beef, stored: Stored }, refused: Refusal };

/// THE BEEF TYPE'S MAP: a BEEF's wire bytes taken apart into its stored form (`storedOf`), pure.
/// Refused (400 ERR_BEEF): bytes that start with no BEEF pattern (NOT_A_BEEF_BODY) or do not decode
/// (INVALID_BEEF); a BEEF the shape cannot hold (`storedOf`'s); a BEEF the stored form does not give
/// back byte for byte (NOT_CANONICAL).
pub fn take(a: Allocator, bytes: []const u8) !Taken {
    if (beef.recognize(bytes) == null) return refusedAs(Taken, a, NOT_A_BEEF_BODY, .{});
    const b = beef.parse(a, bytes) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refusedAs(Taken, a, INVALID_BEEF, .{}),
    };
    const s = switch (try storedOf(a, b)) {
        .refused => |r| return .{ .refused = r },
        .ok => |x| x,
    };
    var bl = BlockList{ .blocks = s.blocks };
    const back = wireOf(a, bl.getter(), s.envelope) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refusedAs(Taken, a, "NotCanonical: the BEEF does not come back from its record ({s})", .{@errorName(e)}),
    };
    if (!std.mem.eql(u8, back, bytes)) return refusedAs(Taken, a, NOT_CANONICAL, .{});
    return .{ .ok = .{ .beef = b, .stored = s } };
}

/// THE BEEF OBJECT a stored form stands for (the BEEF type's hydrate): the envelope's fields and its
/// pointer record's, each transaction resolved to its bytes from `blocks` (a txid-only entry stays its
/// link). error.NotARecord: `env` is not an envelope over a pointer record; a block not held:
/// error.NotFound.
pub fn objectOf(a: Allocator, blocks: Blocks, env: Value) !Value {
    const e = envelopeOf(env) orelse return error.NotARecord;
    const txid = env.getText("txid") orelse return error.NotARecord;
    const rec = try cbor.decode(a, try getBlock(a, blocks, e.beef));
    if (!isRecord(rec)) return error.NotARecord;
    const version = rec.getUint("version") orelse return error.NotARecord;
    const txs = rec.getArray("txs") orelse return error.NotARecord;
    const marks = rec.getArray("marks") orelse return error.NotARecord;
    const bumps = rec.getArray("bumps") orelse return error.NotARecord;
    if (marks.len != txs.len) return error.NotARecord;
    const out_txs = try a.alloc(Value, txs.len);
    for (txs, marks, out_txs) |t, m, *o| {
        if (t != .cid) return error.NotARecord;
        o.* = if (m == .text) t else .{ .bytes = try getBlock(a, blocks, t.cid) };
    }
    const out_bumps = try a.alloc(Value, bumps.len);
    for (bumps, out_bumps) |b, *o| o.* = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "height", .value = b.get("height") orelse return error.NotARecord },
        .{ .key = "levels", .value = b.get("levels") orelse return error.NotARecord },
    }) };
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "form", .value = .{ .text = @tagName(e.form) } },
        .{ .key = "txid", .value = .{ .text = txid } },
        .{ .key = "version", .value = .{ .uint = version } },
        .{ .key = "txs", .value = .{ .array = out_txs } },
        .{ .key = "marks", .value = .{ .array = marks } },
        .{ .key = "bumps", .value = .{ .array = out_bumps } },
    });
    if (env.get("subject")) |s| try es.append(a, .{ .key = "subject", .value = s });
    if (env.get("vout")) |v| try es.append(a, .{ .key = "vout", .value = v });
    return .{ .map = es.items };
}

/// The wire bytes a BEEF object stands for — the bytes it was made from: its envelope's prefix, then
/// the BEEF. error.NotAnObject: not a BEEF object.
pub fn wireOfObject(a: Allocator, obj: Value) ![]u8 {
    if (obj != .map) return error.NotAnObject;
    const form = std.meta.stringToEnum(beef.Form, obj.getText("form") orelse return error.NotAnObject) orelse return error.NotAnObject;
    var e = Envelope{ .form = form, .beef = "" };
    if (form != .beef) e.subject = store_mod.bitcoinHash(obj.getCid("subject") orelse return error.NotAnObject) orelse return error.NotAnObject;
    if (form == .outpoint) e.vout = std.math.cast(u32, obj.getUint("vout") orelse return error.NotAnObject) orelse return error.NotAnObject;
    const txs = obj.getArray("txs") orelse return error.NotAnObject;
    var blocks: std.ArrayList(Block) = .empty;
    const links = try a.alloc(Value, txs.len);
    for (txs, links) |t, *l| switch (t) {
        .bytes => |raw| {
            const c = try a.dupe(u8, &store_mod.hashCid(.tx, beef.txidOf(raw)));
            try blocks.append(a, .{ .cid = c, .bytes = raw });
            l.* = .{ .cid = c };
        },
        .cid => l.* = t,
        else => return error.NotAnObject,
    };
    const rec: Value = .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "beef" } },
        .{ .key = "version", .value = obj.get("version") orelse return error.NotAnObject },
        .{ .key = "txs", .value = .{ .array = links } },
        .{ .key = "marks", .value = obj.get("marks") orelse return error.NotAnObject },
        .{ .key = "bumps", .value = obj.get("bumps") orelse return error.NotAnObject },
    }) };
    var bl = BlockList{ .blocks = blocks.items };
    return wireWith(a, bl.getter(), e, rec) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.NotAnObject,
    };
}

/// A BEEF object parsed (`beef.parse` over `wireOfObject`), its `txid` its subject's.
/// error.NotAnObject: not a BEEF object.
pub fn parseObject(a: Allocator, obj: Value) !beef.Beef {
    const b = beef.parse(a, try wireOfObject(a, obj)) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.NotAnObject,
    };
    const subject = b.subject() orelse return error.NotAnObject;
    if (!std.mem.eql(u8, obj.getText("txid") orelse "", try txidHex(a, subject))) return error.NotAnObject;
    return b;
}

/// THE BEEF OBJECT, the one Zig type an app's code uses for it: its value (the shape above, a chain
/// dag-cbor value). It crosses to the kernel, and to the SDK's `submit`, as its dag-cbor (`encode`).
pub const Object = struct {
    value: Value,

    pub const Out = union(enum) { ok: Object, refused: Refusal };

    /// The object a BEEF's wire bytes stand for (`take`, then `objectOf` over the stored form): what a
    /// row of the BEEF type is handed for those bytes. Refused: `take`'s refusal.
    pub fn fromWire(a: Allocator, bytes: []const u8) !Out {
        const t = switch (try take(a, bytes)) {
            .refused => |r| return .{ .refused = r },
            .ok => |x| x,
        };
        return .{ .ok = try fromStored(a, t.stored) };
    }

    /// The object a stored form stands for, from its own blocks (`objectOf`).
    pub fn fromStored(a: Allocator, s: Stored) !Object {
        var bl = BlockList{ .blocks = s.blocks };
        return .{ .value = try objectOf(a, bl.getter(), s.envelope) };
    }

    /// The object from its dag-cbor (as a row's handler is handed it). error.NotAnObject: not a BEEF
    /// object.
    pub fn decode(a: Allocator, bytes: []const u8) !Object {
        const v = cbor.decode(a, bytes) catch return error.NotAnObject;
        _ = try parseObject(a, v);
        return .{ .value = v };
    }

    /// Its dag-cbor (canonical): how it crosses to the kernel.
    pub fn encode(o: Object, a: Allocator) ![]u8 {
        return cbor.encode(a, o.value);
    }

    /// The wire bytes it stands for, exactly (`wireOfObject`).
    pub fn wire(o: Object, a: Allocator) ![]u8 {
        return wireOfObject(a, o.value);
    }

    /// The BEEF parsed (`parseObject`).
    pub fn parse(o: Object, a: Allocator) !beef.Beef {
        return parseObject(a, o.value);
    }

    /// The subject's txid (internal order).
    pub fn txid(o: Object, a: Allocator) ![32]u8 {
        return (try o.parse(a)).subject().?;
    }
};
