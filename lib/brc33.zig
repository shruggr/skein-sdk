//! The BRC-33 type (a messagebox send, BRC-33 JSON or BRC-231 dag-cbor): a type module's `map` and
//! `hydrate` (types.zig) for a `/sendMessage` request body. It takes out the message's body as a
//! block of its own — M, the body's value exactly as the messagebox reads it — and keeps the rest of
//! the request's bytes around it, so the request is given back byte for byte and its body block is
//! the one a recipient's fact can name.
//!
//! What it refuses (a body it cannot map; the messagebox's codes and texts, 400): ERR_BAD_BODY (not
//! dag-cbor for `content-type: application/cbor`, else not JSON), ERR_MESSAGE_REQUIRED (no
//! `message`), ERR_INVALID_MESSAGE_BODY (no `message.body`; a BRC-231 body that is not canonical
//! dag-cbor bytes; an empty JSON text body). Everything else about a send is the app's to read.
//!
//! M: for BRC-231 the body's bytes, decoded (they are its block, canonical). For JSON a text body is
//! read as DAG-JSON, else kept as the text; any other JSON value is read as DAG-JSON through its
//! text.
//!
//! The stored form: `{before: bytes, body: <link M>, after: bytes, literal?: bytes}`. `before` and
//! `after` are the request's bytes around the body: for JSON around the JSON value of
//! `message.body`; for BRC-231 around the body's bytes (its byte string's header in `before`).
//! `literal` (JSON only) is the body's JSON value as received, kept when spelling M back does not
//! give it byte for byte; M is spelled as a JSON string: M itself when it is a string, else M's
//! DAG-JSON text. Hydrate: BRC-231 `before ++ M's bytes ++ after`, JSON `before ++ (literal orelse
//! the spelling) ++ after` — which of the two by the request's first byte that is not JSON
//! whitespace (`{` for JSON, a map's header for dag-cbor).
//!
//! The object: the request's body as a value (JSON values as they are: strings stay strings) with
//! `message.body` M's value. Its ids: [M].
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");
const dagjson = @import("dagjson");
const types = @import("types");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

fn no(code: []const u8, description: []const u8) types.Mapped {
    return .{ .refuse = .{ .status = 400, .code = code, .description = description } };
}

/// Whether the request asked for BRC-231 (dag-cbor): its `content-type`'s media type is
/// application/cbor (the messagebox's reading).
pub fn isCbor(hs: []const sk.Header) bool {
    const ct = sk.header(hs, "content-type") orelse return false;
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, ct[0 .. std.mem.indexOfScalar(u8, ct, ';') orelse ct.len], " "), "application/cbor");
}

/// `map`: the request's body taken apart (the module's doc), or the type's refusal.
pub fn map(a: Allocator, body: []const u8, hs: []const sk.Header) !types.Mapped {
    return if (isCbor(hs)) mapCbor(a, body) else mapJson(a, body);
}

fn mapCbor(a: Allocator, bytes: []const u8) !types.Mapped {
    const v = cbor.decode(a, bytes) catch return no("ERR_BAD_BODY", "The body is not dag-cbor or JSON.");
    const m = v.get("message") orelse return no("ERR_MESSAGE_REQUIRED", "Please provide a valid message to send!");
    const mb = m.get("body") orelse return no("ERR_INVALID_MESSAGE_BODY", "Invalid message body.");
    const b = Value.bytesOf(mb) orelse return no("ERR_INVALID_MESSAGE_BODY", "A BRC-231 body is dag-cbor bytes.");
    const value = cbor.decode(a, b) catch return no("ERR_INVALID_MESSAGE_BODY", "The body is not dag-cbor.");
    const blk = try cbor.block(a, value);
    if (!eql(u8, blk.bytes, b)) return no("ERR_INVALID_MESSAGE_BODY", "The body is not canonical dag-cbor.");
    const span = cborBodySpan(bytes) orelse return sk.report("brc33: the message's body is not found in the bytes");
    var s = cbor.MapBuilder.init(a);
    try s.put("before", .{ .bytes = bytes[0..span.start] });
    try s.put("body", cbor.cidv(blk.cid));
    try s.put("after", .{ .bytes = bytes[span.end..] });
    return .{ .stored = .{ .stored = s.value(), .blocks = try a.dupe(types.Block, &.{.{ .cid = blk.cid, .bytes = blk.bytes }}) } };
}

fn mapJson(a: Allocator, bytes: []const u8) !types.Mapped {
    if (bytes.len == 0) return no("ERR_MESSAGE_REQUIRED", "Please provide a valid message to send!");
    const v = (try jsonValue(a, bytes)) orelse return no("ERR_BAD_BODY", "The body is not dag-cbor or JSON.");
    const m = v.get("message") orelse return no("ERR_MESSAGE_REQUIRED", "Please provide a valid message to send!");
    const mb = m.get("body") orelse return no("ERR_INVALID_MESSAGE_BODY", "Invalid message body.");
    const value: Value = if (Value.str(mb)) |text| blk: {
        if (text.len == 0) return no("ERR_INVALID_MESSAGE_BODY", "Invalid message body.");
        break :blk dagjson.decode(a, text) catch Value{ .string = text };
    } else dagjson.decode(a, try dagjson.encode(a, mb)) catch mb;
    const blk = try cbor.block(a, value);
    const span = (try jsonBodySpan(a, bytes)) orelse return sk.report("brc33: the message's body is not found in the bytes");
    const source = bytes[span.start..span.end];
    var s = cbor.MapBuilder.init(a);
    try s.put("before", .{ .bytes = bytes[0..span.start] });
    try s.put("body", cbor.cidv(blk.cid));
    try s.put("after", .{ .bytes = bytes[span.end..] });
    // M as hydrate reads it back (its block decoded), spelled: kept as received when that differs.
    if (!eql(u8, try spell(a, try cbor.decode(a, blk.bytes)), source)) try s.put("literal", .{ .bytes = source });
    return .{ .stored = .{ .stored = s.value(), .blocks = try a.dupe(types.Block, &.{.{ .cid = blk.cid, .bytes = blk.bytes }}) } };
}

/// `hydrate`: the request's bytes, the object and its ids (the module's doc).
pub fn hydrate(a: Allocator, stored: Value, blocks: []const types.Block) !types.Hydrated {
    const link = Value.cidOf(stored.get("body")) orelse return sk.report("brc33: the stored form links no body");
    const mbytes = types.blockIn(blocks, link) orelse return sk.report("brc33: the body's block is not handed");
    const mv = cbor.decode(a, mbytes) catch return sk.report("brc33: the body's block is not dag-cbor");
    const before = Value.bytesOf(stored.get("before")) orelse return sk.report("brc33: the stored form has no before");
    const after = Value.bytesOf(stored.get("after")) orelse return sk.report("brc33: the stored form has no after");
    const json = isJsonText(before);
    const mid = if (!json) mbytes else Value.bytesOf(stored.get("literal")) orelse try spell(a, mv);
    const bytes = try std.mem.concat(a, u8, &.{ before, mid, after });
    const whole: Value = if (json)
        (try jsonValue(a, bytes)) orelse return sk.report("brc33: the bytes are not JSON")
    else
        cbor.decode(a, bytes) catch return sk.report("brc33: the bytes are not dag-cbor");
    return .{ .bytes = bytes, .object = try withBody(a, whole, mv), .ids = try a.dupe([]const u8, &.{link}) };
}

/// The request's body as a value with `message.body` set to `body`.
fn withBody(a: Allocator, whole: Value, body: Value) !Value {
    if (whole != .map) return whole;
    const out = try a.dupe(cbor.Entry, whole.map);
    for (out) |*e| if (eql(u8, e.key, "message") and e.value == .map) {
        const m = try a.dupe(cbor.Entry, e.value.map);
        for (m) |*x| if (eql(u8, x.key, "body")) {
            x.value = body;
        };
        e.value = .{ .map = m };
    };
    return .{ .map = out };
}

/// Whether the stored bytes before the body are JSON's: their first byte that is not JSON
/// whitespace is `{` (a dag-cbor request starts with a map's header).
fn isJsonText(before: []const u8) bool {
    for (before) |c| switch (c) {
        ' ', '\t', '\n', '\r' => continue,
        else => return c == '{',
    };
    return false;
}

/// M spelled as JSON: a JSON string of M when it is one, else of M's DAG-JSON text.
fn spell(a: Allocator, m: Value) ![]const u8 {
    const text = if (m == .string) m.string else try dagjson.encode(a, m);
    var out: std.Io.Writer.Allocating = .init(a);
    try std.json.Stringify.value(text, .{}, &out.writer);
    return out.written();
}

/// The request's JSON as values (a request's own fields, no DAG-JSON reading: strings stay
/// strings), or null: not JSON (a duplicate key included, std.json's default).
fn jsonValue(a: Allocator, bytes: []const u8) !?Value {
    const j = std.json.parseFromSliceLeaky(std.json.Value, a, bytes, .{}) catch return null;
    return try plainJson(a, j);
}

fn plainJson(a: Allocator, j: std.json.Value) !Value {
    return switch (j) {
        .null => .null,
        .bool => |b| .{ .bool = b },
        .integer => |i| .{ .int = i },
        .float => |f| .{ .float = f },
        .number_string => |s| .{ .string = s },
        .string => |s| .{ .string = s },
        .array => |arr| blk: {
            const out = try a.alloc(Value, arr.items.len);
            for (arr.items, 0..) |x, i| out[i] = try plainJson(a, x);
            break :blk .{ .array = out };
        },
        .object => |o| blk: {
            var l: std.ArrayList(cbor.Entry) = .empty;
            var it = o.iterator();
            while (it.next()) |e| try l.append(a, .{ .key = e.key_ptr.*, .value = try plainJson(a, e.value_ptr.*) });
            break :blk .{ .map = l.items };
        },
    };
}

const Span = struct { start: usize, end: usize };

/// Where the JSON value of `message.body` is in `text` (valid JSON, no duplicate key: jsonValue
/// read it), or null.
fn jsonBodySpan(a: Allocator, text: []const u8) !?Span {
    var s = std.json.Scanner.initCompleteInput(a, text);
    if ((s.next() catch return null) != .object_begin) return null;
    while (true) {
        const key = switch (s.nextAlloc(a, .alloc_if_needed) catch return null) {
            .string => |k| k,
            .allocated_string => |k| k,
            else => return null,
        };
        if (!eql(u8, key, "message")) {
            s.skipValue() catch return null;
            continue;
        }
        if ((s.peekNextTokenType() catch return null) != .object_begin) return null;
        _ = s.next() catch return null;
        while (true) {
            const k2 = switch (s.nextAlloc(a, .alloc_if_needed) catch return null) {
                .string => |k| k,
                .allocated_string => |k| k,
                else => return null,
            };
            if (!eql(u8, k2, "body")) {
                s.skipValue() catch return null;
                continue;
            }
            _ = s.peekNextTokenType() catch return null;
            const start = s.cursor;
            s.skipValue() catch return null;
            return .{ .start = start, .end = s.cursor };
        }
    }
}

/// Where the content of `message.body`'s byte string is in `bytes` (dag-cbor cbor.decode read: no
/// duplicate key, definite lengths), or null.
fn cborBodySpan(bytes: []const u8) ?Span {
    var pos: usize = 0;
    const top = cborHead(bytes, &pos) orelse return null;
    if (top.major != 5) return null;
    var i: u64 = 0;
    while (i < top.arg) : (i += 1) {
        const key = cborText(bytes, &pos) orelse return null;
        if (!eql(u8, key, "message")) {
            cborSkip(bytes, &pos) orelse return null;
            continue;
        }
        const m = cborHead(bytes, &pos) orelse return null;
        if (m.major != 5) return null;
        var j: u64 = 0;
        while (j < m.arg) : (j += 1) {
            const k2 = cborText(bytes, &pos) orelse return null;
            if (!eql(u8, k2, "body")) {
                cborSkip(bytes, &pos) orelse return null;
                continue;
            }
            const b = cborHead(bytes, &pos) orelse return null;
            if (b.major != 2 or b.arg > bytes.len - pos) return null;
            return .{ .start = pos, .end = pos + @as(usize, @intCast(b.arg)) };
        }
        return null;
    }
    return null;
}

const Head = struct { major: u8, minor: u8, arg: u64 };

fn cborHead(b: []const u8, pos: *usize) ?Head {
    if (pos.* >= b.len) return null;
    const ib = b[pos.*];
    pos.* += 1;
    const minor = ib & 31;
    const n: usize = switch (minor) {
        0...23 => 0,
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        else => return null,
    };
    if (n > b.len - pos.*) return null;
    var arg: u64 = if (n == 0) minor else 0;
    for (b[pos.* .. pos.* + n]) |x| arg = (arg << 8) | x;
    pos.* += n;
    return .{ .major = ib >> 5, .minor = minor, .arg = arg };
}

fn cborText(b: []const u8, pos: *usize) ?[]const u8 {
    const h = cborHead(b, pos) orelse return null;
    if (h.major != 3 or h.arg > b.len - pos.*) return null;
    const s = b[pos.* .. pos.* + @as(usize, @intCast(h.arg))];
    pos.* += s.len;
    return s;
}

fn cborSkip(b: []const u8, pos: *usize) ?void {
    const h = cborHead(b, pos) orelse return null;
    switch (h.major) {
        0, 1, 7 => {
            // A float's bytes are its argument's (half, single, double).
        },
        2, 3 => {
            if (h.arg > b.len - pos.*) return null;
            pos.* += @intCast(h.arg);
        },
        4 => {
            var i: u64 = 0;
            while (i < h.arg) : (i += 1) cborSkip(b, pos) orelse return null;
        },
        5 => {
            var i: u64 = 0;
            while (i < h.arg * 2) : (i += 1) cborSkip(b, pos) orelse return null;
        },
        6 => cborSkip(b, pos) orelse return null,
        else => return null,
    }
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

const json_headers = [_]sk.Header{.{ .name = "content-type", .value = "application/json" }};
const cbor_headers = [_]sk.Header{.{ .name = "content-type", .value = "application/cbor; charset=x" }};

/// map, then hydrate over map's blocks: the stored form, the bytes, the object, the ids.
const Round = struct { stored: Value, bytes: []const u8, object: Value, ids: []const []const u8, blocks: []const types.Block };

fn round(a: Allocator, body: []const u8, hs: []const sk.Header) !Round {
    const m = try map(a, body, hs);
    const st = m.stored;
    // Through the module's wire (dag-cbor in and out), as the kernel runs it.
    const spec = .{ .map = map, .hydrate = hydrate };
    var in = cbor.MapBuilder.init(a);
    try in.put("op", cbor.string("hydrate"));
    try in.put("stored", try cbor.decode(a, try cbor.encode(a, st.stored)));
    try in.put("blocks", try types.blocksValue(a, st.blocks));
    const h = try types.answer(spec, a, try cbor.decode(a, try cbor.encode(a, in.value())));
    const ids = h.get("ids").?.array;
    const out = try a.alloc([]const u8, ids.len);
    for (ids, out) |x, *o| o.* = Value.cidOf(x).?;
    return .{ .stored = st.stored, .bytes = Value.bytesOf(h.get("bytes")).?, .object = h.get("object").?, .ids = out, .blocks = st.blocks };
}

fn refusal(a: Allocator, body: []const u8, hs: []const sk.Header) !types.Refuse {
    return (try map(a, body, hs)).refuse;
}

test "BRC-33 JSON: exact for odd spacing, key order, escapes and a body that is DAG-JSON text or plain text; M is the body's value as the messagebox reads it; the object holds M's value; ids [M]" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sends = [_][]const u8{
        // The stock client's spelling: a DAG-JSON text body, JSON.stringify's spacing.
        "{\"message\":{\"recipient\":\"02aa\",\"messageBox\":\"inbox\",\"messageId\":\"m1\",\"body\":\"{\\\"encryptedMessage\\\":\\\"AAEC\\\"}\"}}",
        // Odd spacing everywhere, the body last and first.
        " \n{ \"message\" :\t{ \"body\" :  \"hello there\" , \"messageBox\":\"inbox\" } ,\"payload\" : [ 1 , 2 ] }\r\n",
        // Keys in another order, the body's DAG-JSON with keys unsorted and spaces (kept as received).
        "{\"payload\":{\"x\":1},\"message\":{\"messageBox\":\"b\",\"body\":\"{ \\\"z\\\": 1, \\\"a\\\": [true, null] }\",\"recipient\":[\"02aa\"]}}",
        // Escapes: \\u spellings, a slash, unicode raw and escaped.
        "{\"message\":{\"body\":\"caf\\u00e9 \\/ \\u2603 \xe2\x98\x83 \\\"q\\\" \\n\",\"messageBox\":\"x\"}}",
        // A JSON value sent as it is (not text), and a number body.
        "{\"message\":{\"body\":{\"b\":[1,2.5,\"s\"],\"a\":{\"/\":{\"bytes\":\"AAEC\"}}}}}",
        "{\"message\":{\"body\":12}}",
        // A text body that is DAG-JSON of a string, and one that is a number's text.
        "{\"message\":{\"body\":\"\\\"inner\\\"\"}}",
        "{\"message\":{\"body\":\"42\"}}",
    };
    for (sends) |send| {
        const r = try round(a, send, &json_headers);
        try testing.expectEqualSlices(u8, send, r.bytes);
        try testing.expectEqual(@as(usize, 1), r.ids.len);
        try testing.expectEqualSlices(u8, r.blocks[0].cid, r.ids[0]);
        try testing.expectEqualSlices(u8, r.ids[0], Value.cidOf(r.stored.get("body")).?);
        // The object's message.body is M's value (its block decoded).
        const mv = try cbor.decode(a, r.blocks[0].bytes);
        try testing.expectEqualSlices(u8, try cbor.encode(a, mv), try cbor.encode(a, r.object.get("message").?.get("body").?));
    }
    // M as readMessage computes it: DAG-JSON text read as DAG-JSON; plain text kept as text; a
    // value sent as it is read through its text (a {"/": {"bytes"}} is bytes); "\"inner\"" a string.
    const m0 = try cbor.decode(a, (try round(a, sends[0], &json_headers)).blocks[0].bytes);
    try testing.expectEqualStrings("AAEC", Value.str(m0.get("encryptedMessage")).?);
    try testing.expectEqualStrings("hello there", (try cbor.decode(a, (try round(a, sends[1], &json_headers)).blocks[0].bytes)).string);
    try testing.expectEqualSlices(u8, "\x00\x01\x02", Value.bytesOf((try cbor.decode(a, (try round(a, sends[4], &json_headers)).blocks[0].bytes)).get("a")).?);
    try testing.expectEqualStrings("inner", (try cbor.decode(a, (try round(a, sends[6], &json_headers)).blocks[0].bytes)).string);
    try testing.expectEqual(@as(i128, 42), (try cbor.decode(a, (try round(a, sends[7], &json_headers)).blocks[0].bytes)).int);
    // `literal` only where spelling M back does not give the source: the stock client's spelling
    // and plain text need none; unsorted keys, spaces, escapes, a value sent as it is do.
    try testing.expect((try round(a, sends[0], &json_headers)).stored.get("literal") == null);
    try testing.expect((try round(a, sends[1], &json_headers)).stored.get("literal") == null);
    try testing.expect((try round(a, sends[7], &json_headers)).stored.get("literal") == null);
    try testing.expect((try round(a, sends[2], &json_headers)).stored.get("literal") != null);
    try testing.expect((try round(a, sends[3], &json_headers)).stored.get("literal") != null);
    try testing.expect((try round(a, sends[4], &json_headers)).stored.get("literal") != null);
    // The rest of the object: the request's JSON values as they are (strings stay strings).
    const o2 = (try round(a, sends[2], &json_headers)).object;
    try testing.expectEqualStrings("b", Value.str(o2.get("message").?.get("messageBox")).?);
    try testing.expectEqual(@as(i128, 1), Value.intOf(o2.get("payload").?.get("x")).?);
    // Two sends that differ only in spelling store one body block.
    const same = try round(a, "{\"message\":{\"body\":\"{\\\"a\\\":1}\"}}", &json_headers);
    const spaced = try round(a, "{ \"message\" : { \"body\" : \"{ \\\"a\\\" : 1 }\" } }", &json_headers);
    try testing.expectEqualSlices(u8, same.ids[0], spaced.ids[0]);
}

test "BRC-33 JSON refusals: not JSON, a duplicate key (std.json refuses it, as the messagebox's read does), no message, no body, an empty text body — the messagebox's codes and texts" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = [_]struct { body: []const u8, code: []const u8, text: []const u8 }{
        .{ .body = "{not json", .code = "ERR_BAD_BODY", .text = "The body is not dag-cbor or JSON." },
        .{ .body = "{\"message\":{\"body\":\"a\",\"body\":\"b\"}}", .code = "ERR_BAD_BODY", .text = "The body is not dag-cbor or JSON." },
        .{ .body = "{\"message\":{\"body\":\"a\"},\"message\":{\"body\":\"b\"}}", .code = "ERR_BAD_BODY", .text = "The body is not dag-cbor or JSON." },
        .{ .body = "", .code = "ERR_MESSAGE_REQUIRED", .text = "Please provide a valid message to send!" },
        .{ .body = "{\"payload\":1}", .code = "ERR_MESSAGE_REQUIRED", .text = "Please provide a valid message to send!" },
        .{ .body = "[1]", .code = "ERR_MESSAGE_REQUIRED", .text = "Please provide a valid message to send!" },
        .{ .body = "{\"message\":{\"messageBox\":\"x\"}}", .code = "ERR_INVALID_MESSAGE_BODY", .text = "Invalid message body." },
        .{ .body = "{\"message\":{\"body\":\"\"}}", .code = "ERR_INVALID_MESSAGE_BODY", .text = "Invalid message body." },
    };
    for (cases) |c| {
        const r = try refusal(a, c.body, &json_headers);
        try testing.expectEqual(@as(u16, 400), r.status);
        try testing.expectEqualStrings(c.code, r.code);
        try testing.expectEqualStrings(c.text, r.description);
    }
}

fn cborSend(a: Allocator, body_bytes: Value, extra: bool) ![]const u8 {
    var m = cbor.MapBuilder.init(a);
    try m.put("recipient", .{ .bytes = &([_]u8{2} ** 33) });
    try m.put("messageBox", cbor.string("inbox"));
    try m.put("body", body_bytes);
    if (extra) try m.put("nonce", .{ .bytes = "nnnn" });
    var r = cbor.MapBuilder.init(a);
    try r.put("message", m.value());
    if (extra) try r.put("payload", cbor.int(7));
    return cbor.encode(a, r.value());
}

test "BRC-231 dag-cbor: exact; M's block is the body's bytes; before holds the byte string's header; refusals with the messagebox's texts" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var inner = cbor.MapBuilder.init(a);
    try inner.put("text", cbor.string("hi"));
    try inner.put("n", cbor.int(3));
    const body = try cbor.encode(a, inner.value());
    for ([_]bool{ false, true }) |extra| {
        const send = try cborSend(a, .{ .bytes = body }, extra);
        const r = try round(a, send, &cbor_headers);
        try testing.expectEqualSlices(u8, send, r.bytes);
        try testing.expectEqualSlices(u8, body, r.blocks[0].bytes);
        const before = Value.bytesOf(r.stored.get("before")).?;
        try testing.expectEqual(@as(u8, 0x40 | @as(u8, @intCast(body.len))), before[before.len - 1]);
        try testing.expect(r.stored.get("literal") == null);
        try testing.expectEqualStrings("hi", Value.str(r.object.get("message").?.get("body").?.get("text")).?);
        try testing.expectEqualStrings("inbox", Value.str(r.object.get("message").?.get("messageBox")).?);
    }
    // Not canonical keys order in the request itself (only the body must be canonical): exact.
    const unsorted = try std.mem.concat(a, u8, &.{ "\xa1\x67message\xa2\x64body", &.{0x40 | @as(u8, @intCast(body.len))}, body, "\x6amessageBox\x65inbox" });
    try testing.expectEqualSlices(u8, unsorted, (try round(a, unsorted, &cbor_headers)).bytes);
    // Refusals.
    try testing.expectEqualStrings("ERR_BAD_BODY", (try refusal(a, "{\"message\":{}}", &cbor_headers)).code);
    var nm = cbor.MapBuilder.init(a);
    try nm.put("payload", cbor.int(1));
    try testing.expectEqualStrings("ERR_MESSAGE_REQUIRED", (try refusal(a, try cbor.encode(a, nm.value()), &cbor_headers)).code);
    const texts = [_]struct { v: Value, text: []const u8 }{
        .{ .v = cbor.string("text"), .text = "A BRC-231 body is dag-cbor bytes." },
        .{ .v = .{ .bytes = "\xff" }, .text = "The body is not dag-cbor." },
        .{ .v = .{ .bytes = "\xa2\x61z\x01\x61a\x02" }, .text = "The body is not canonical dag-cbor." },
    };
    for (texts) |t| {
        const r = try refusal(a, try cborSend(a, t.v, false), &cbor_headers);
        try testing.expectEqualStrings("ERR_INVALID_MESSAGE_BODY", r.code);
        try testing.expectEqualStrings(t.text, r.description);
    }
}
