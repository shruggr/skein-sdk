//! BEEF (BRC-62 V1, BRC-96 V2, BRC-95 Atomic, BRC-158 Outpoint, BRC-233 Subject): parse and
//! serialize, keeping
//! the transactions in the order they were written (`sorted` gives the
//! parents-first view that verification and recording use). bsvz's own Beef keeps
//! them in a hash map and serializes in txid order, which breaks BRC-96's
//! parents-first rule; only its MerklePath and Transaction parsers are used
//! here. All memory comes from the caller's arena.
const std = @import("std");
const bsvz = @import("bsvz");

const MerklePath = bsvz.spv.MerklePath;
const Transaction = bsvz.transaction.Transaction;
const VarInt = bsvz.primitives.varint.VarInt;

pub const V1: u32 = 0xEFBE0001;
pub const V2: u32 = 0xEFBE0002;
pub const ATOMIC: u32 = 0x01010101;
/// BRC-158 (Outpoint BEEF): 16 a7 be ef, then the subject txid and vout (u32 LE), then a BEEF.
pub const OUTPOINT: u32 = 0xEFBEA716;
/// BRC-233 (Subject BEEF): 57 09 be ef, then the subject txid, then a BEEF V2; the subject must be
/// in it, the other transactions any (not only the subject's ancestors).
pub const SUBJECT: u32 = 0xEFBE0957;

/// The envelope a BEEF came in (shruggr/skein#146): bare, Atomic, Outpoint or Subject.
pub const Form = enum { beef, atomic, outpoint, subject };

pub const Error = error{ InvalidBeef, OutOfMemory };

pub const Format = enum(u8) { raw = 0, raw_with_bump = 1, txid_only = 2 };

pub const Entry = struct {
    /// Internal byte order.
    txid: [32]u8,
    format: Format,
    bump: ?usize = null,
    /// The standard serialization (null for txid_only).
    raw: ?[]const u8 = null,
    tx: ?Transaction = null,
};

pub const Beef = struct {
    version: u32,
    /// BRC-95: the txid an Atomic BEEF names (BRC-158: an Outpoint BEEF's, with `vout`; BRC-233: a
    /// Subject BEEF's, with `form` .subject).
    atomic: ?[32]u8 = null,
    /// The envelope as parsed. Only .subject decides anything (`formOf`): the other forms follow
    /// `atomic` and `vout`, so a Beef built or edited by hand needs none.
    form: ?Form = null,
    /// BRC-158: the subject output of an Outpoint BEEF (`atomic` its txid).
    vout: ?u32 = null,
    bumps: []MerklePath,
    entries: []Entry,

    /// The envelope: bare with no `atomic`; Outpoint with a `vout`; Subject when `form` says so;
    /// else Atomic.
    pub fn formOf(self: Beef) Form {
        if (self.atomic == null) return .beef;
        if (self.vout != null) return .outpoint;
        return if (self.form == .subject) .subject else .atomic;
    }

    /// The transaction the BEEF is about: an enveloped form's (Atomic, Outpoint, Subject), else the
    /// last one.
    pub fn subject(self: Beef) ?[32]u8 {
        if (self.atomic) |a| return a;
        if (self.entries.len == 0) return null;
        return self.entries[self.entries.len - 1].txid;
    }

    pub fn find(self: Beef, txid: [32]u8) ?*const Entry {
        for (self.entries) |*e| if (std.mem.eql(u8, &e.txid, &txid)) return e;
        return null;
    }

    pub fn indexOf(self: Beef, txid: [32]u8) ?usize {
        for (self.entries, 0..) |e, i| if (std.mem.eql(u8, &e.txid, &txid)) return i;
        return null;
    }
};

/// The form `b` starts as, or null: not a BEEF. An envelope's pattern takes only when an inner BEEF's
/// magic follows its subject (Atomic, Subject: 32 bytes; Outpoint: 36).
pub fn recognize(b: []const u8) ?Form {
    if (b.len < 4) return null;
    const magic = std.mem.readInt(u32, b[0..4], .little);
    if (magic == V1 or magic == V2) return .beef;
    const head: usize, const form: Form = switch (magic) {
        ATOMIC => .{ 32, .atomic },
        SUBJECT => .{ 32, .subject },
        OUTPOINT => .{ 36, .outpoint },
        else => return null,
    };
    if (b.len < 4 + head + 4) return null;
    const inner = std.mem.readInt(u32, b[4 + head ..][0..4], .little);
    return if (inner == V1 or inner == V2) form else null;
}

pub fn txidOf(raw: []const u8) [32]u8 {
    return bsvz.crypto.hash.hash256(raw).bytes;
}

fn readU32(b: []const u8, pos: *usize) Error!u32 {
    if (b.len < pos.* + 4) return error.InvalidBeef;
    defer pos.* += 4;
    return std.mem.readInt(u32, b[pos.*..][0..4], .little);
}

fn readVarInt(b: []const u8, pos: *usize) Error!u64 {
    if (pos.* >= b.len) return error.InvalidBeef;
    const v = VarInt.parse(b[pos.*..]) catch return error.InvalidBeef;
    pos.* += v.len;
    return v.value;
}

fn readTx(arena: std.mem.Allocator, b: []const u8, pos: *usize) Error!struct { raw: []const u8, tx: Transaction, txid: [32]u8 } {
    const start = pos.*;
    const tx = Transaction.parseFromCursor(arena, b, pos) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidBeef,
    };
    const raw = b[start..pos.*];
    // Extended-format bytes are not a BEEF transaction: the txid is of the standard form.
    const std_bytes = tx.serialize(arena) catch return error.InvalidBeef;
    if (!std.mem.eql(u8, std_bytes, raw)) return error.InvalidBeef;
    return .{ .raw = raw, .tx = tx, .txid = txidOf(raw) };
}

/// How many times `parse` ran, in a test build (#50: a submit parses its BEEF
/// exactly once; programs/overlay's tests read it). Always 0 otherwise.
pub var parses: usize = 0;

/// Each level of a BUMP put back in the order its bytes wrote it. bsvz's parser sorts a level by offset
/// (as ts-sdk's and go-sdk's do); a writer may not (go-sdk's TestBeefVerify carries mainnet BEEFs
/// written leaf first, sibling second), and the pointer record keeps the wire order so `wireOf` gives
/// the bytes back. Nothing computed from a BUMP depends on its order. `wire` is the BUMP's own bytes,
/// already parsed by bsvz from the same slice: every read here is in bounds.
fn wireOrder(p: MerklePath, wire: []const u8) void {
    var i: usize = (VarInt.parse(wire) catch unreachable).len + 1;
    for (p.path) |level| {
        i += (VarInt.parse(wire[i..]) catch unreachable).len;
        for (level) |*leaf| {
            const off = VarInt.parse(wire[i..]) catch unreachable;
            i += off.len;
            const flags = wire[i];
            i += 1;
            leaf.* = .{ .offset = off.value, .duplicate = if (flags & 1 != 0) true else null, .txid = if (flags & 2 != 0) true else null };
            if (flags & 1 == 0) {
                leaf.hash = .{ .bytes = wire[i..][0..32].* };
                i += 32;
            }
        }
    }
}

pub fn parse(arena: std.mem.Allocator, bytes: []const u8) Error!Beef {
    if (@import("builtin").is_test) parses += 1;
    var pos: usize = 0;
    var atomic: ?[32]u8 = null;
    var vout: ?u32 = null;
    var form: Form = .beef;
    var version = try readU32(bytes, &pos);
    if (version == ATOMIC or version == SUBJECT) {
        if (bytes.len < 36) return error.InvalidBeef;
        form = if (version == ATOMIC) .atomic else .subject;
        atomic = bytes[4..36].*;
        pos = 36;
        version = try readU32(bytes, &pos);
        if (form == .subject and version != V2) return error.InvalidBeef; // BRC-233: a BEEF V2 only
    } else if (version == OUTPOINT) {
        form = .outpoint;
        if (bytes.len < 40) return error.InvalidBeef;
        atomic = bytes[4..36].*;
        pos = 36;
        vout = try readU32(bytes, &pos);
        version = try readU32(bytes, &pos);
    }
    if (version != V1 and version != V2) return error.InvalidBeef;

    const nbumps = try readVarInt(bytes, &pos);
    if (nbumps > bytes.len) return error.InvalidBeef;
    const bumps = try arena.alloc(MerklePath, @intCast(nbumps));
    for (bumps) |*p| {
        const start = pos;
        p.* = MerklePath.parseFromCursor(arena, bytes, &pos) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidBeef,
        };
        wireOrder(p.*, bytes[start..pos]);
    }

    const ntx = try readVarInt(bytes, &pos);
    if (ntx > bytes.len) return error.InvalidBeef;
    const entries = try arena.alloc(Entry, @intCast(ntx));
    for (entries) |*e| {
        if (version == V1) {
            const t = try readTx(arena, bytes, &pos);
            if (pos >= bytes.len) return error.InvalidBeef;
            const has_bump = bytes[pos];
            pos += 1;
            e.* = .{ .txid = t.txid, .format = .raw, .raw = t.raw, .tx = t.tx };
            if (has_bump == 1) {
                e.format = .raw_with_bump;
                e.bump = std.math.cast(usize, try readVarInt(bytes, &pos)) orelse return error.InvalidBeef;
            } else if (has_bump != 0) return error.InvalidBeef;
        } else {
            if (pos >= bytes.len) return error.InvalidBeef;
            const fmt = std.enums.fromInt(Format, bytes[pos]) orelse return error.InvalidBeef;
            pos += 1;
            switch (fmt) {
                .txid_only => {
                    if (bytes.len < pos + 32) return error.InvalidBeef;
                    e.* = .{ .txid = bytes[pos..][0..32].*, .format = .txid_only };
                    pos += 32;
                },
                .raw_with_bump => {
                    const idx = std.math.cast(usize, try readVarInt(bytes, &pos)) orelse return error.InvalidBeef;
                    const t = try readTx(arena, bytes, &pos);
                    e.* = .{ .txid = t.txid, .format = .raw_with_bump, .bump = idx, .raw = t.raw, .tx = t.tx };
                },
                .raw => {
                    const t = try readTx(arena, bytes, &pos);
                    e.* = .{ .txid = t.txid, .format = .raw, .raw = t.raw, .tx = t.tx };
                },
            }
        }
        if (e.bump) |i| if (i >= bumps.len) return error.InvalidBeef;
    }
    if (pos != bytes.len) return error.InvalidBeef;
    for (entries, 0..) |e, i| for (entries[0..i]) |prev| if (std.mem.eql(u8, &e.txid, &prev.txid)) return error.InvalidBeef;
    if (atomic) |a| {
        var found = false;
        for (entries) |e| found = found or std.mem.eql(u8, &e.txid, &a);
        if (!found) return error.InvalidBeef;
    }
    return .{ .version = version, .atomic = atomic, .form = form, .vout = vout, .bumps = bumps, .entries = entries };
}

fn appendVarInt(arena: std.mem.Allocator, out: *std.ArrayList(u8), v: u64) Error!void {
    var buf: [9]u8 = undefined;
    const n = VarInt.encodeInto(&buf, v) catch return error.InvalidBeef;
    try out.appendSlice(arena, buf[0..n]);
}

/// Serialize in entry order (which must already be parents-first; `parse`
/// keeps the writer's order, `build.order` produces one).
pub fn serialize(arena: std.mem.Allocator, b: Beef) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const form = b.formOf();
    if (form != .beef) {
        const a = b.atomic orelse return error.InvalidBeef;
        if (form == .subject and b.version != V2) return error.InvalidBeef;
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, switch (form) {
            .atomic => ATOMIC,
            .outpoint => OUTPOINT,
            .subject => SUBJECT,
            .beef => unreachable,
        }, .little);
        try out.appendSlice(arena, &hdr);
        try out.appendSlice(arena, &a);
        if (form == .outpoint) {
            const o = b.vout.?;
            std.mem.writeInt(u32, &hdr, o, .little);
            try out.appendSlice(arena, &hdr);
        }
    }
    var ver: [4]u8 = undefined;
    std.mem.writeInt(u32, &ver, b.version, .little);
    try out.appendSlice(arena, &ver);
    try appendVarInt(arena, &out, b.bumps.len);
    for (b.bumps) |*p| try out.appendSlice(arena, p.bytes(arena) catch return error.InvalidBeef);
    try appendVarInt(arena, &out, b.entries.len);
    for (b.entries) |e| {
        if (b.version == V1) {
            if (e.format == .txid_only) return error.InvalidBeef;
            try out.appendSlice(arena, e.raw orelse return error.InvalidBeef);
            if (e.bump) |i| {
                try out.append(arena, 1);
                try appendVarInt(arena, &out, i);
            } else try out.append(arena, 0);
        } else {
            try out.append(arena, @intFromEnum(e.format));
            switch (e.format) {
                .txid_only => try out.appendSlice(arena, &e.txid),
                .raw_with_bump => {
                    try appendVarInt(arena, &out, e.bump orelse return error.InvalidBeef);
                    try out.appendSlice(arena, e.raw orelse return error.InvalidBeef);
                },
                .raw => try out.appendSlice(arena, e.raw orelse return error.InvalidBeef),
            }
        }
    }
    return out.toOwnedSlice(arena);
}

/// The entries' indices with every in-BEEF parent before its children (BRC-62 §Ordering, BRC-96):
/// a stable topological sort. A writer's order that already holds is kept as it is; otherwise each
/// entry is preceded by its parents not yet placed (proven or not: a BUMP proves a transaction, it
/// does not reorder it), and txid-only entries stay where they were (they have no inputs to wait
/// on). ts-sdk and go-sdk sort on read too, and some writers (ts-sdk's serializer emits proven
/// transactions in encounter order) put a proven child before its proven parent. error.InvalidBeef:
/// a cycle (a transaction spending itself or a descendant), which no order puts parents first.
pub fn order(arena: std.mem.Allocator, entries: []const Entry) Error![]usize {
    var at = std.AutoHashMapUnmanaged([32]u8, usize).empty;
    try at.ensureTotalCapacity(arena, @intCast(entries.len));
    for (entries, 0..) |e, i| at.putAssumeCapacity(e.txid, i);
    // 0 not reached, 1 its parents being placed, 2 placed.
    const mark = try arena.alloc(u8, entries.len);
    @memset(mark, 0);
    const out = try arena.alloc(usize, entries.len);
    var n: usize = 0;
    const Frame = struct { i: usize, k: usize = 0 };
    var stack: std.ArrayList(Frame) = .empty;
    for (0..entries.len) |root| {
        if (mark[root] != 0) continue;
        mark[root] = 1;
        try stack.append(arena, .{ .i = root });
        while (stack.items.len > 0) {
            const top = &stack.items[stack.items.len - 1];
            if (entries[top.i].tx) |t| if (top.k < t.inputs.len) {
                const src = t.inputs[top.k].previous_outpoint.txid.bytes;
                top.k += 1;
                const j = at.get(src) orelse continue;
                switch (mark[j]) {
                    0 => {
                        mark[j] = 1;
                        try stack.append(arena, .{ .i = j });
                    },
                    1 => return error.InvalidBeef,
                    else => {},
                }
                continue;
            };
            mark[top.i] = 2;
            out[n] = top.i;
            n += 1;
            _ = stack.pop();
        }
    }
    return out;
}

/// The same BEEF with its entries parents-first (`order`): a view to verify and record from, the
/// parsed one (and the wire bytes, and a pointer record's indices) untouched. The BUMPs and their
/// indices are the same. A bare BEEF's subject is the parsed one's last transaction: take it
/// (`subject`) before sorting. An order that already holds gives `b` back as it is.
pub fn sorted(arena: std.mem.Allocator, b: Beef) Error!Beef {
    const ord = try order(arena, b.entries);
    var same = true;
    for (ord, 0..) |j, i| same = same and i == j;
    if (same) return b;
    const entries = try arena.alloc(Entry, b.entries.len);
    for (entries, ord) |*e, j| e.* = b.entries[j];
    var out = b;
    out.entries = entries;
    return out;
}

/// Whether every transaction's in-BEEF parents come before it (`sorted` makes it so).
pub fn parentsFirst(b: Beef) bool {
    for (b.entries, 0..) |e, i| {
        const tx = e.tx orelse continue;
        for (tx.inputs) |in| {
            const j = b.indexOf(in.previous_outpoint.txid.bytes) orelse continue;
            if (j >= i) return false;
        }
    }
    return true;
}

/// Whether a BUMP's level 0 holds this txid.
pub fn bumpHas(p: MerklePath, txid: [32]u8) bool {
    if (p.path.len == 0) return false;
    for (p.path[0]) |leaf| if (leaf.hash) |h| if (std.mem.eql(u8, &h.bytes, &txid)) return true;
    return false;
}

/// The merkle root a BUMP gives for a txid in it.
pub fn rootFor(arena: std.mem.Allocator, p: MerklePath, txid: [32]u8) ?[32]u8 {
    if (!bumpHas(p, txid)) return null;
    const r = p.computeRoot(arena, .{ .bytes = txid }) catch return null;
    return r.bytes;
}
