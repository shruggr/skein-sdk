//! Script ops and the 1Sat `ord` inscription envelope, read as the Go reference reads them
//! (std only). Moved, not rewritten, from skein-1color (`src/brc162.zig` `Push`, `readPush`;
//! `src/brc161.zig` `readOp`, `Inscription`, `envelope`) so an app that reads scripts has one copy.
//!
//! **Ops follow go-sdk's `script.ReadOp`** (go-sdk `script/script_chunk.go`, which 1sat-stack's
//! inscription and OpNS decoders call): a push's data is read; every other op, `OP_0` and
//! `OP_RETURN` included, is an op with no data, and the walk goes on after it. bsvz's
//! `script.parser.ScriptIterator` is NOT used: at an `OP_RETURN` outside any `OP_IF` it hands back
//! the rest of the script as one chunk and stops (the script engine's reading), so an envelope or a
//! state field after a top-level `OP_RETURN` would not be read the way Go reads it (the test
//! "an envelope after a top-level OP_RETURN is read through" pins this).
//!
//! The envelope is found exactly as 1sat-stack finds it (pkg/template/inscription `Decode`):
//!
//! - The script is walked op by op from the start. The envelope starts at
//!   the first op that is the direct push `0x03 "ord"` whose two preceding
//!   BYTES are `OP_0 OP_IF` (`00 63`): it may sit anywhere, after any lock
//!   (the "prefix") or before it (the "suffix"). A malformed push before it
//!   ends the walk (not an inscription).
//! - Then (tag, value) op pairs. Either op above `OP_16` ends the envelope
//!   without content. A tag is `OP_1`..`OP_16` (its number), `OP_1NEGATE`
//!   (-1), `OP_RESERVED` (0, as Go's `op - 80` gives), a one-byte push (that
//!   byte), an empty push (0), or a longer push (a named field, skipped).
//!   Tag 1 is the content type (kept only when under 256 bytes of valid
//!   UTF-8; the last one wins); tag 0 is the content and ends the fields.
//! - After the content, the next op must be `OP_ENDIF` or the end of the
//!   script; anything else and the walk resumes after that op, looking for
//!   another envelope.
const std = @import("std");

pub const OP_0 = 0x00;
pub const OP_PUSHDATA1 = 0x4c;
pub const OP_PUSHDATA2 = 0x4d;
pub const OP_PUSHDATA4 = 0x4e;
pub const OP_1NEGATE = 0x4f;
pub const OP_RESERVED = 0x50;
pub const OP_1 = 0x51;
pub const OP_16 = 0x60;
pub const OP_IF = 0x63;
pub const OP_ENDIF = 0x68;

pub const Push = struct {
    op: u8,
    data: []const u8,
    /// Offset of the next operation.
    next: usize,
};

/// The push operation at `pos`, or null when the operation there is not a
/// push or runs past the end of the script.
pub fn readPush(script: []const u8, pos: usize) ?Push {
    if (pos >= script.len) return null;
    const op = script[pos];
    var at = pos + 1;
    const len: usize = switch (op) {
        OP_0 => 0,
        0x01...0x4b => op,
        OP_PUSHDATA1 => blk: {
            if (at + 1 > script.len) return null;
            at += 1;
            break :blk script[at - 1];
        },
        OP_PUSHDATA2 => blk: {
            if (at + 2 > script.len) return null;
            at += 2;
            break :blk std.mem.readInt(u16, script[at - 2 ..][0..2], .little);
        },
        OP_PUSHDATA4 => blk: {
            if (at + 4 > script.len) return null;
            at += 4;
            break :blk std.mem.readInt(u32, script[at - 4 ..][0..4], .little);
        },
        OP_1NEGATE, OP_1...OP_16 => return .{ .op = op, .data = &.{}, .next = at },
        else => return null,
    };
    if (len > script.len - at) return null;
    return .{ .op = op, .data = script[at .. at + len], .next = at + len };
}

/// One op as `readOp` reads it: the opcode byte and a push's data (empty for any other op).
pub const Op = struct { op: u8, data: []const u8 };

/// Go's `script.ReadOp`: the op at `pos.*`, advancing it; null when a push
/// runs past the end (or `pos.*` is at the end).
pub fn readOp(script: []const u8, pos: *usize) ?Op {
    if (pos.* >= script.len) return null;
    const op = script[pos.*];
    if (op >= 0x01 and op <= OP_PUSHDATA4) {
        const p = readPush(script, pos.*) orelse return null;
        pos.* = p.next;
        return .{ .op = op, .data = p.data };
    }
    // Every other op, OP_0 included, carries no data.
    pos.* += 1;
    return .{ .op = op, .data = &.{} };
}

/// An `ord` envelope: its content type (tag 1), its content (tag 0), and the
/// locking script before the envelope's `OP_0 OP_IF` and after its `OP_ENDIF`.
pub const Inscription = struct {
    content_type: ?[]const u8 = null,
    content: []const u8,
    prefix: []const u8,
    suffix: []const u8,
};

/// The first `ord` envelope in `script` that carries content (see the file
/// comment), or null.
pub fn envelope(script: []const u8) ?Inscription {
    var pos: usize = 0;
    while (pos < script.len) {
        const start = pos;
        const first = readOp(script, &pos) orelse return null;
        if (!(start >= 2 and first.op == 0x03 and std.mem.eql(u8, first.data, "ord") and
            script[start - 2] == OP_0 and script[start - 1] == OP_IF)) continue;

        var ct: ?[]const u8 = null;
        const content = while (true) {
            const tag = readOp(script, &pos) orelse return null;
            if (tag.op > OP_16) return null;
            const val = readOp(script, &pos) orelse return null;
            if (val.op > OP_16) return null;
            const field: i32 = if (tag.op > OP_PUSHDATA4)
                @as(i32, tag.op) - (OP_RESERVED)
            else if (tag.data.len == 1)
                tag.data[0]
            else if (tag.data.len > 1)
                continue
            else
                0;
            switch (field) {
                0 => break val.data,
                1 => if (val.data.len < 256 and std.unicode.utf8ValidateSlice(val.data)) {
                    ct = val.data;
                },
                else => {},
            }
        };
        const end = pos;
        const after = readOp(script, &pos);
        if (after == null or after.?.op == OP_ENDIF) return .{
            .content_type = ct,
            .content = content,
            .prefix = script[0 .. start - 2],
            .suffix = script[if (after == null) end else pos..],
        };
    }
    return null;
}

// ------------------------------------------------------------------ tests

const testing = std.testing;

/// A P2PKH lock (any 20-byte hash).
const p2pkh_lock = [_]u8{ 0x76, 0xa9, 0x14 } ++ [_]u8{0x11} ** 20 ++ [_]u8{ 0x88, 0xac };
const bsv20 = "application/bsv-20";

fn cat(a: std.mem.Allocator, parts: []const []const u8) []u8 {
    return std.mem.concat(a, u8, parts) catch @panic("OOM");
}

fn pushOf(a: std.mem.Allocator, data: []const u8) []u8 {
    if (data.len < 0x4c) return cat(a, &.{ &.{@intCast(data.len)}, data });
    if (data.len <= 0xff) return cat(a, &.{ &.{ 0x4c, @intCast(data.len) }, data });
    return cat(a, &.{ &.{ 0x4d, @intCast(data.len & 0xff), @intCast(data.len >> 8) }, data });
}

/// A 1Sat ord envelope (content type `ct`, body `body`) before `lock`.
fn inscription(a: std.mem.Allocator, ct: []const u8, body: []const u8, lock: []const u8) []u8 {
    return cat(a, &.{ &.{ 0x00, 0x63, 0x03, 'o', 'r', 'd', 0x51 }, pushOf(a, ct), &.{0x00}, pushOf(a, body), &.{0x68}, lock });
}

// Carried from skein-1color test.zig "brc161: the envelope, where 1sat-stack finds it" (its envelope
// cases, asserted on `envelope` itself rather than through the BSV-21 body decoder).
test "the envelope, where 1sat-stack finds it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const body = "{\"p\":\"bsv-20\",\"op\":\"transfer\",\"id\":\"" ++ "ab" ** 32 ++ "_3\",\"amt\":\"42\"}";

    // Before the lock (as 1sat-stack writes it) and after it.
    const before = envelope(inscription(a, bsv20, body, &p2pkh_lock)).?;
    try testing.expectEqualStrings(bsv20, before.content_type.?);
    try testing.expectEqualStrings(body, before.content);
    try testing.expectEqual(@as(usize, 0), before.prefix.len);
    try testing.expectEqualSlices(u8, &p2pkh_lock, before.suffix);
    const suffixed = cat(a, &.{ &p2pkh_lock, inscription(a, bsv20, body, &.{}) });
    const t2 = envelope(suffixed).?;
    try testing.expectEqualSlices(u8, &p2pkh_lock, t2.prefix);
    try testing.expectEqual(@as(usize, 0), t2.suffix.len);
    try testing.expectEqualStrings(body, t2.content);

    // Named fields (a multi-byte tag) are skipped; content type 1 may repeat
    // (the last wins); a one-byte push tag works like OP_1.
    const named = cat(a, &.{ &.{ 0x00, 0x63, 0x03, 'o', 'r', 'd', 0x02, 'x', 'y', 0x01, 0x07, 0x51, 0x04, 't', 'e', 'x', 't', 0x01, 0x01 }, pushOf(a, bsv20), &.{0x00}, pushOf(a, body), &.{0x68}, &p2pkh_lock });
    const n = envelope(named).?;
    try testing.expectEqualStrings(bsv20, n.content_type.?);
    try testing.expectEqualStrings(body, n.content);
    // The content followed by the end of the script (no OP_ENDIF) is still an envelope.
    const open_end = cat(a, &.{ &.{ 0x00, 0x63, 0x03, 'o', 'r', 'd', 0x51 }, pushOf(a, bsv20), &.{0x00}, pushOf(a, body) });
    const o = envelope(open_end).?;
    try testing.expectEqualStrings(body, o.content);
    try testing.expectEqual(@as(usize, 0), o.suffix.len);

    // Not an envelope: anything but OP_ENDIF after the content; "ord" not
    // preceded by OP_0 OP_IF; "ord" through PUSHDATA1; a non-push tag.
    const no_endif = cat(a, &.{ &.{ 0x00, 0x63, 0x03, 'o', 'r', 'd', 0x51 }, pushOf(a, bsv20), &.{0x00}, pushOf(a, body), &.{0x76}, &p2pkh_lock });
    try testing.expect(envelope(no_endif) == null);
    const no_if = cat(a, &.{ &.{ 0x00, 0x00, 0x03, 'o', 'r', 'd', 0x51 }, pushOf(a, bsv20), &.{0x00}, pushOf(a, body), &.{0x68} });
    try testing.expect(envelope(no_if) == null);
    const pd1 = cat(a, &.{ &.{ 0x00, 0x63, 0x4c, 0x03, 'o', 'r', 'd', 0x51 }, pushOf(a, bsv20), &.{0x00}, pushOf(a, body), &.{0x68} });
    try testing.expect(envelope(pd1) == null);
    const bad_tag = cat(a, &.{ &.{ 0x00, 0x63, 0x03, 'o', 'r', 'd', 0x76 }, pushOf(a, bsv20), &.{0x00}, pushOf(a, body), &.{0x68} });
    try testing.expect(envelope(bad_tag) == null);
    // Another content type is read as written (1Color's body decoder refuses it, not the envelope);
    // no content type: null.
    try testing.expectEqualStrings("application/json", envelope(inscription(a, "application/json", body, &p2pkh_lock)).?.content_type.?);
    const no_ct = cat(a, &.{ &.{ 0x00, 0x63, 0x03, 'o', 'r', 'd', 0x00 }, pushOf(a, body), &.{0x68} });
    const nc = envelope(no_ct).?;
    try testing.expect(nc.content_type == null);
    try testing.expectEqualStrings(body, nc.content);
}

test "an envelope after a top-level OP_RETURN is read through (go-sdk ReadOp, not bsvz's iterator)" {
    // OP_RETURN OP_0 OP_IF "ord" OP_1 "x" OP_0 "y" OP_ENDIF
    const s = [_]u8{ 0x6a, 0x00, 0x63, 0x03, 'o', 'r', 'd', 0x51, 0x01, 'x', 0x00, 0x01, 'y', 0x68 };
    const ins = envelope(&s).?;
    try testing.expectEqualStrings("x", ins.content_type.?);
    try testing.expectEqualStrings("y", ins.content);
    try testing.expectEqualSlices(u8, &.{0x6a}, ins.prefix);
    try testing.expectEqual(@as(usize, 0), ins.suffix.len);
    // And readOp reads the OP_RETURN as one op with no data, then goes on.
    var pos: usize = 0;
    const r = readOp(&s, &pos).?;
    try testing.expectEqual(@as(u8, 0x6a), r.op);
    try testing.expectEqual(@as(usize, 0), r.data.len);
    try testing.expectEqual(@as(usize, 1), pos);
    try testing.expectEqual(@as(u8, OP_0), readOp(&s, &pos).?.op);
}

test "readPush and readOp: the push forms, and a push that runs past the end" {
    const s = [_]u8{ 0x00, 0x02, 'a', 'b', 0x4c, 0x01, 'c', 0x4d, 0x01, 0x00, 'd', 0x4e, 0x01, 0x00, 0x00, 0x00, 'e', 0x51, 0x4f, 0x76 };
    var pos: usize = 0;
    const want = [_]struct { op: u8, data: []const u8 }{
        .{ .op = 0x00, .data = "" },  .{ .op = 0x02, .data = "ab" }, .{ .op = 0x4c, .data = "c" },
        .{ .op = 0x4d, .data = "d" }, .{ .op = 0x4e, .data = "e" },  .{ .op = 0x51, .data = "" },
        .{ .op = 0x4f, .data = "" },  .{ .op = 0x76, .data = "" },
    };
    for (want) |w| {
        const o = readOp(&s, &pos).?;
        try testing.expectEqual(w.op, o.op);
        try testing.expectEqualStrings(w.data, o.data);
    }
    try testing.expect(readOp(&s, &pos) == null);
    try testing.expect(readPush(&s, s.len - 1) == null); // OP_DUP is not a push
    var p2: usize = 0;
    try testing.expect(readOp(&.{ 0x03, 'a', 'b' }, &p2) == null);
    try testing.expect(readPush(&.{ 0x4d, 0x05 }, 0) == null);
}
