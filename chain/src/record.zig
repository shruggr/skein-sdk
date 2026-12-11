//! The BEEF envelope and pointer record (shruggr/skein#121, #146): how a BEEF that came into a skein
//! is held. The chain module's transaction check (module.zig `pointerOf`, under the kernel's `kernel.beef`) takes
//! the BEEF apart: each transaction stored once as its `bitcoin-tx` block (CID = txid), the merkle
//! nodes each BUMP reveals as `bitcoin-tx` blocks of 64 bytes, and this pointer record — no raw block.
//!
//! The envelope is not BEEF (#146). Where the bytes were (an http body) the check puts the envelope, a
//! map beside the link to the pointer record:
//!
//!   {form: "beef" | "atomic" | "outpoint" | "subject",   the pattern the bytes started with
//!                                           (BRC-62/96, BRC-95, BRC-158, BRC-233)
//!    beef: <pointer record CID>,
//!    subject?: <bitcoin-tx CID>,            an enveloped form's subject txid (absent for "beef":
//!                                           a bare BEEF's subject is its last transaction)
//!    vout?: int}                            Outpoint BEEF: the subject output
//!
//! The pointer record is the BEEF alone, so two envelopes over the same BEEF share one record:
//!
//!   {kind: "beef",
//!    version: 1 | 2,                         the BEEF's
//!    txs: [<bitcoin-tx CID>, …],             every transaction, in wire order (a V2 txid-only one too)
//!    marks: [<int> | null | "txid", …],      per transaction: the BUMP index the wire names, none,
//!                                            or a V2 txid-only entry
//!    bumps: [{height,                        the block height the BUMP names
//!             block: <bitcoin-block CID> | null,   the header whose root it gives (null: no header
//!                                            of ours gives it)
//!             proves: [<tx index>, …],       the transactions it proves on our chain
//!             root: <bitcoin-tx CID>,        the root node of the tree it reveals
//!             levels: [[{offset, flags, hash: <bitcoin-tx CID> | null}, …], …]}]}
//!                                            the BUMP's own entries (BRC-74), level by level in wire
//!                                            order: flags bit 0 a duplicate (no hash), bit 1 a client
//!                                            txid; every hash a link (a txid or a merkle node)
//!
//! `wireOf` gives the exact wire bytes back from the envelope, the record and the blocks they name
//! (lossless, what a signature covered stays reconstructible). A BUMP level written out of offset order
//! comes back so (beef.zig keeps the wire order); a varint not minimal, or BUMP flags beyond two bits,
//! would not, and the check refuses that BEEF (NotCanonical: the sender re-encodes); `beefOf` the BEEF a record stands for, no envelope; `parsed` the same bytes
//! through `beef.parse`; `restore` every envelope in a value put back as its bytes.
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

/// The envelope for a parsed BEEF whose pointer record is `pointer`.
pub fn envelope(a: Allocator, b: beef.Beef, pointer: []const u8) !Value {
    const form = b.formOf();
    var es: std.ArrayList(cbor.Entry) = .empty;
    try es.appendSlice(a, &.{
        .{ .key = "form", .value = .{ .text = @tagName(form) } },
        .{ .key = "beef", .value = .{ .cid = pointer } },
    });
    if (form != .beef) try es.append(a, .{ .key = "subject", .value = try txLink(a, b.atomic.?) });
    if (b.vout) |o| try es.append(a, .{ .key = "vout", .value = .{ .uint = o } });
    return .{ .map = es.items };
}

/// What the check found per BUMP: the header whose merkle root it gives (null: none of ours), the
/// transactions it proves there (indexes in wire order), and the root of the tree it reveals.
pub const Checked = struct { block: ?[]const u8, proves: []const usize, root: [32]u8 };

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
    for (b.bumps, bumps, checked) |p, *v, ck| {
        const proves = try a.alloc(Value, ck.proves.len);
        for (ck.proves, proves) |k, *x| x.* = .{ .uint = k };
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
        v.* = .{ .map = try a.dupe(cbor.Entry, &.{
            .{ .key = "height", .value = .{ .uint = p.block_height } },
            .{ .key = "block", .value = if (ck.block) |c| .{ .cid = c } else .null },
            .{ .key = "proves", .value = .{ .array = proves } },
            .{ .key = "root", .value = .{ .cid = try a.dupe(u8, &merkle.nodeCid(ck.root)) } },
            .{ .key = "levels", .value = .{ .array = levels } },
        }) };
    }
    return .{ .map = try a.dupe(cbor.Entry, &.{
        .{ .key = "kind", .value = .{ .text = "beef" } },
        .{ .key = "version", .value = .{ .uint = if (b.version == beef.V1) 1 else 2 } },
        .{ .key = "txs", .value = .{ .array = txs } },
        .{ .key = "marks", .value = .{ .array = marks } },
        .{ .key = "bumps", .value = .{ .array = bumps } },
    }) };
}

/// A pointer record's BUMP (an entry of its `bumps`) as a merkle path, in its wire order.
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
    const rec = try cbor.decode(a, try getBlock(a, blocks, e.beef));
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

/// Per transaction (the record's order), the index of the BUMP that proves it (the check found it
/// against our header), or null: it entered unproven.
pub fn provenBy(a: Allocator, rec: Value) ![]?usize {
    const txs = rec.getArray("txs") orelse return error.NotARecord;
    const out = try a.alloc(?usize, txs.len);
    @memset(out, null);
    for (rec.getArray("bumps") orelse &.{}, 0..) |b, i| for (b.getArray("proves") orelse &.{}) |k| {
        if (k != .uint or k.uint >= txs.len) return error.NotARecord;
        out[@intCast(k.uint)] = i;
    };
    return out;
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
