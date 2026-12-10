//! Files by path, for a read row's handler (moved out of shruggr/skein-static
//! by shruggr/skein#125: serving files is a function any handler calls, not
//! an app). skein next: a read row's handler is `fn (r: *sk.Read, req:
//! sk.Request)` — the request (`path` the route, the kernel cuts a
//! `/@<handle>` off; `method`, `query`, `headers`) and the row that matched,
//! as stored (`r.row`; the fields the row rule does not know, `root` and
//! `index`, are the handler's own settings, carried in it: kernel-zig
//! dispatch.zig). The handler names the directory it serves from by path —
//! its own app's install (`"<app>/app"`), or a head of its own — and answers
//! `serve(r, r.row, req, "<app>/app", rowOptions(r.row))`; the files are read
//! through the context's `read` and `list` (runtime stage B: no tree is
//! walked in the app, no block opened by its hash):
//!
//!   a read row  {kind: "read", path: "/", prefix: true, role: "anyone",
//!                handler: "<app>.<fn>", root?: "www", index?: "index.html"}
//!               (or an exact row, no `prefix`)
//!
//! The path served is the route past the row's prefix (`row.path` when
//! `row.prefix` is true; an exact row serves its root), percent-decoded,
//! split on `/`; empty and `.` segments are dropped. `root` (default: the
//! directory's top) and the path are both under the directory served; a `..`
//! segment, a NUL, or a bad escape is a 404 (nothing is served from outside
//! the root). A path ending in `/` names a directory: its `index` (default
//! `index.html`); so does an exact row whose root is a directory. A directory
//! named without the `/` (the bare prefix too) is a 301 to the same path with
//! it, as a RELATIVE reference (its last segment and `/`, the query kept): the
//! handler sees only the route, so a relative Location is right under a host
//! name and under a `/@<handle>` mount alike. A root that is a file serves
//! that file at the row itself (`{path: "/favicon.ico", root:
//! "www/favicon.ico"}`). Only regular files are served (a listing names files
//! and directories only).
//!
//!   GET/HEAD → 200 {type: by extension, body: the file (HEAD: none), headers: {etag, cache-control: no-cache}}
//!              304 when `If-None-Match` names the ETag (or `*`)
//!              404 no such file; 405 any other method (`Allow: GET, HEAD`)
//! The ETag is the SHA-256 of the file's bytes, hex, in quotes (E8: data the
//! handler computed, not a store hash): the same bytes answer the same ETag
//! in any instance and any directory. (skein next keeps only the headers a
//! request signs, so `If-None-Match` does not reach a handler there today: the
//! 304 is answered only where a host hands that header in.)
const std = @import("std");
const cbor = @import("cbor");
const sk = @import("sk");

const Value = cbor.Value;
const Allocator = std.mem.Allocator;
const eql = std.mem.eql;

pub const DEFAULT_INDEX = "index.html";

// ---------------------------------------------------------------- answers

const Answer = struct {
    status: u64,
    type: []const u8 = "text/plain; charset=utf-8",
    body: []const u8 = "",
    etag: ?[]const u8 = null,
    location: ?[]const u8 = null,
    allow: bool = false,

    fn value(r: Answer, a: Allocator) !Value {
        var h = cbor.MapBuilder.init(a);
        if (r.etag) |e| {
            try h.put("etag", cbor.string(e));
            // The ETag names the bytes: a revalidation is one cheap 304, so caches (a browser, a CDN in
            // front of the host) keep nothing stale — without this a CDN applies its own default lifetime.
            try h.put("cache-control", cbor.string("no-cache"));
        }
        if (r.location) |l| try h.put("location", cbor.string(l));
        if (r.allow) try h.put("allow", cbor.string("GET, HEAD"));
        var m = cbor.MapBuilder.init(a);
        try m.put("status", cbor.int(r.status));
        try m.put("type", cbor.string(r.type));
        try m.put("body", .{ .bytes = r.body });
        try m.put("headers", h.value());
        return m.value();
    }
};

fn notFound(head: bool) Answer {
    return .{ .status = 404, .body = if (head) "" else "not found\n" };
}

/// The row's own settings, as the kernel hands them to a read row's handler in
/// its `row`: `root` (default: the served directory's top) and `index`
/// (default `index.html`).
pub fn rowOptions(row: Value) Options {
    return .{
        .root = Value.str(row.get("root")) orelse "",
        .index = Value.str(row.get("index")) orelse DEFAULT_INDEX,
    };
}

/// Where under the served directory a request is served from.
pub const Options = struct {
    /// A path under it: a directory, or a single file for an exact row ("" its top).
    root: []const u8 = "",
    /// A directory's file.
    index: []const u8 = DEFAULT_INDEX,
};

/// The answer to `req` (a read row handler's request: `method`, `path` (the
/// route), `query`, `headers`) from the directory at path `dir` ("<app>/app":
/// an app's install; "" names none, every file is a 404), under `opt.root`,
/// read through `c` (a context: `c.a`, `c.read`, `c.list`, as `*sk.Read` has
/// them). The prefix a path is taken past is the matched row's (`row`:
/// `prefix`, `path`).
pub fn serve(c: anytype, row: Value, req: sk.Request, dir: []const u8, opt: Options) !Value {
    const a = c.a;
    const method = if (req.method.len == 0) "GET" else req.method;
    const head = eql(u8, method, "HEAD");
    if (!head and !eql(u8, method, "GET")) {
        const r = Answer{ .status = 405, .body = "method not allowed (GET, HEAD)\n", .allow = true };
        return r.value(a);
    }
    const route = if (req.path.len == 0) "/" else req.path;
    const rest = restOf(route, prefixOf(row)) orelse return notFound(head).value(a);
    const p = (try resolvePath(a, opt.root, rest)) orelse return notFound(head).value(a);
    if (dir.len == 0) return notFound(head).value(a);

    var path = try joinPath(a, dir, p.segs);
    var name = if (p.segs.len > 0) p.segs[p.segs.len - 1] else "";
    var bytes = try c.read(path);
    if (bytes == null) {
        // No file there: a directory, or nothing.
        _ = (try c.list(path)) orelse return notFound(head).value(a);
        // Not for an exact route (its path is the only one it answers).
        const bare_prefix = rest.len == 0 and prefixOf(row) != null and !std.mem.endsWith(u8, route, "/");
        if (!p.dir or bare_prefix) {
            // The directory without its `/`: relative links would resolve against the parent.
            const r = Answer{ .status = 301, .location = try slashLocation(a, route, req.query) };
            return r.value(a);
        }
        const ix = (try resolvePath(a, "", opt.index)) orelse return notFound(head).value(a);
        path = try joinPath(a, path, ix.segs);
        name = opt.index;
        bytes = (try c.read(path)) orelse return notFound(head).value(a);
    } else if (rest.len > 0 and p.dir) return notFound(head).value(a); // a file named as a directory
    // (An exact route, or the bare prefix, whose root is a file serves that file.)
    const body = bytes.?;

    const etag = try etagOf(a, body);
    const ctype = contentType(name);
    if (matches(etag, sk.header(req.headers, "if-none-match"))) {
        const r = Answer{ .status = 304, .type = ctype, .etag = etag };
        return r.value(a);
    }
    const r = Answer{ .status = 200, .type = ctype, .body = if (head) "" else body, .etag = etag };
    return r.value(a);
}

/// The ETag of a file's bytes: their SHA-256, hex, in quotes.
pub fn etagOf(a: Allocator, bytes: []const u8) ![]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &h, .{});
    return std.fmt.allocPrint(a, "\"{s}\"", .{std.fmt.bytesToHex(h, .lower)});
}

/// `dir` and the segments as one path ("accounts/app" + [www, a.css] → "accounts/app/www/a.css").
fn joinPath(a: Allocator, dir: []const u8, segs: []const []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, std.mem.trimEnd(u8, dir, "/"));
    for (segs) |seg| {
        try out.append(a, '/');
        try out.appendSlice(a, seg);
    }
    return out.items;
}

/// Whether `If-None-Match` (a list of entity tags, weak or strong, or `*`) names `etag`.
pub fn matches(etag: []const u8, header: ?[]const u8) bool {
    const h = header orelse return false;
    var it = std.mem.splitScalar(u8, h, ',');
    while (it.next()) |raw| {
        var t = std.mem.trim(u8, raw, " \t");
        if (eql(u8, t, "*")) return true;
        if (std.mem.startsWith(u8, t, "W/")) t = t[2..];
        if (eql(u8, t, etag)) return true;
    }
    return false;
}

// ---------------------------------------------------------------- paths

/// A prefix row's path (skein next: `prefix: true`, its `path`), or null: an exact row.
pub fn prefixOf(row: Value) ?[]const u8 {
    const p = row.get("prefix") orelse return null;
    if (p == .bool and p.bool) return Value.str(row.get("path"));
    return null;
}

/// The 301's Location for a directory named without its `/`: a relative reference, the route's last
/// segment and `/`, then the query as given (`""` or `"?…"`). Resolved against the request's own URL
/// it names the same path with the `/`, whatever the route was mounted under (a host name, a
/// `/@<handle>`). A segment holding `:` is written `./<segment>/`, so it is not read as a scheme.
pub fn slashLocation(a: Allocator, route: []const u8, query: []const u8) ![]u8 {
    const seg = route[if (std.mem.lastIndexOfScalar(u8, route, '/')) |i| i + 1 else 0..];
    const dot: []const u8 = if (std.mem.indexOfScalar(u8, seg, ':') != null) "./" else "";
    return std.mem.concat(a, u8, &.{ dot, seg, "/", query });
}

/// The part of `route` past the route's prefix; null when the prefix ends
/// mid-segment (`/sitemap` under `/site`). An exact route (no prefix): "".
pub fn restOf(route: []const u8, prefix: ?[]const u8) ?[]const u8 {
    const p = prefix orelse return "";
    if (!std.mem.startsWith(u8, route, p)) return null;
    const rest = route[p.len..];
    if (rest.len > 0 and !std.mem.endsWith(u8, p, "/") and rest[0] != '/') return null;
    return rest;
}

pub const Resolved = struct {
    /// The path's segments under the served directory, root's first.
    segs: []const []const u8,
    /// The request named a directory (it ended in `/`, or was empty).
    dir: bool,
};

/// `root` and the percent-decoded `rest` as one path under the served directory; null when
/// either escapes (a `..` segment), holds a NUL, or has a bad `%` escape.
pub fn resolvePath(a: Allocator, root: []const u8, rest: []const u8) !?Resolved {
    var segs: std.ArrayList([]const u8) = .empty;
    if (!try appendSegments(a, &segs, root, false)) return null;
    if (!try appendSegments(a, &segs, rest, true)) return null;
    const dir = rest.len == 0 or rest[rest.len - 1] == '/';
    return .{ .segs = segs.items, .dir = dir };
}

fn appendSegments(a: Allocator, segs: *std.ArrayList([]const u8), path: []const u8, decode: bool) !bool {
    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |raw| {
        const seg = if (decode) (try percentDecode(a, raw)) orelse return false else raw;
        if (seg.len == 0 or eql(u8, seg, ".")) continue;
        if (eql(u8, seg, "..")) return false;
        // A decoded `/` or NUL is not part of a file's name.
        if (std.mem.indexOfAny(u8, seg, "/\x00") != null) return false;
        try segs.append(a, seg);
    }
    return true;
}

/// `%XX` decoded; null on a bad escape.
pub fn percentDecode(a: Allocator, s: []const u8) !?[]const u8 {
    if (std.mem.indexOfScalar(u8, s, '%') == null) return s;
    const out = try a.alloc(u8, s.len);
    var i: usize = 0;
    var o: usize = 0;
    while (i < s.len) : (o += 1) {
        if (s[i] != '%') {
            out[o] = s[i];
            i += 1;
            continue;
        }
        if (i + 3 > s.len) return null;
        out[o] = std.fmt.parseInt(u8, s[i + 1 .. i + 3], 16) catch return null;
        i += 3;
    }
    return out[0..o];
}

// ---------------------------------------------------------------- content types

const types = [_][2][]const u8{
    .{ "html", "text/html; charset=utf-8" },
    .{ "htm", "text/html; charset=utf-8" },
    .{ "css", "text/css; charset=utf-8" },
    .{ "js", "text/javascript; charset=utf-8" },
    .{ "mjs", "text/javascript; charset=utf-8" },
    .{ "json", "application/json" },
    .{ "map", "application/json" },
    .{ "svg", "image/svg+xml" },
    .{ "png", "image/png" },
    .{ "jpg", "image/jpeg" },
    .{ "jpeg", "image/jpeg" },
    .{ "gif", "image/gif" },
    .{ "webp", "image/webp" },
    .{ "ico", "image/x-icon" },
    .{ "txt", "text/plain; charset=utf-8" },
    .{ "md", "text/markdown; charset=utf-8" },
    .{ "wasm", "application/wasm" },
    .{ "woff2", "font/woff2" },
    .{ "pdf", "application/pdf" },
};

/// The content type of a file name, by its extension (any case); default octet-stream.
pub fn contentType(name: []const u8) []const u8 {
    const dot = std.mem.lastIndexOfScalar(u8, name, '.') orelse return "application/octet-stream";
    if (dot == 0) return "application/octet-stream"; // a dotfile: no extension
    const ext = name[dot + 1 ..];
    for (types) |x| if (std.ascii.eqlIgnoreCase(x[0], ext)) return x[1];
    return "application/octet-stream";
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "content types by extension" {
    try testing.expectEqualStrings("text/html; charset=utf-8", contentType("index.html"));
    try testing.expectEqualStrings("text/html; charset=utf-8", contentType("INDEX.HTML"));
    try testing.expectEqualStrings("text/css; charset=utf-8", contentType("a.b.css"));
    try testing.expectEqualStrings("text/javascript; charset=utf-8", contentType("app.js"));
    try testing.expectEqualStrings("text/javascript; charset=utf-8", contentType("mod.mjs"));
    try testing.expectEqualStrings("application/json", contentType("x.json"));
    try testing.expectEqualStrings("image/svg+xml", contentType("logo.svg"));
    try testing.expectEqualStrings("image/png", contentType("a.png"));
    try testing.expectEqualStrings("image/jpeg", contentType("a.jpg"));
    try testing.expectEqualStrings("image/gif", contentType("a.gif"));
    try testing.expectEqualStrings("image/webp", contentType("a.webp"));
    try testing.expectEqualStrings("image/x-icon", contentType("favicon.ico"));
    try testing.expectEqualStrings("text/plain; charset=utf-8", contentType("a.txt"));
    try testing.expectEqualStrings("text/markdown; charset=utf-8", contentType("README.md"));
    try testing.expectEqualStrings("application/wasm", contentType("k.wasm"));
    try testing.expectEqualStrings("font/woff2", contentType("f.woff2"));
    try testing.expectEqualStrings("application/pdf", contentType("d.pdf"));
    try testing.expectEqualStrings("application/octet-stream", contentType("Makefile"));
    try testing.expectEqualStrings("application/octet-stream", contentType(".htaccess"));
    try testing.expectEqualStrings("application/octet-stream", contentType("a.tar.zst"));
    try testing.expectEqualStrings("application/octet-stream", contentType("trailing."));
}

fn expectSegs(want: []const []const u8, dir: bool, got: ?Resolved) !void {
    const r = got orelse return error.TestExpectedResolved;
    try testing.expectEqual(want.len, r.segs.len);
    for (want, r.segs) |w, g| try testing.expectEqualStrings(w, g);
    try testing.expectEqual(dir, r.dir);
}

test "path normalisation" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectSegs(&.{ "www", "css", "a.css" }, false, try resolvePath(a, "www", "/css/a.css"));
    try expectSegs(&.{ "www", "css", "a.css" }, false, try resolvePath(a, "/www/", "//css/./a.css"));
    try expectSegs(&.{"www"}, true, try resolvePath(a, "www", ""));
    try expectSegs(&.{"www"}, true, try resolvePath(a, "www", "/"));
    try expectSegs(&.{ "www", "docs" }, true, try resolvePath(a, "www", "/docs/"));
    try expectSegs(&.{ "www", "docs" }, false, try resolvePath(a, "www", "/docs"));
    try expectSegs(&.{"a.css"}, false, try resolvePath(a, "", "/a.css"));
    try expectSegs(&.{"my file.html"}, false, try resolvePath(a, "", "/my%20file.html"));
    try expectSegs(&.{"%.txt"}, false, try resolvePath(a, "", "/%25.txt"));
}

test "escaping the root is refused" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expect(try resolvePath(a, "www", "/../etc/routes.json") == null);
    try testing.expect(try resolvePath(a, "www", "/css/../../x") == null);
    try testing.expect(try resolvePath(a, "www", "/..") == null);
    try testing.expect(try resolvePath(a, "www", "/%2e%2e/etc/routes.json") == null);
    try testing.expect(try resolvePath(a, "www", "/%2E%2E/x") == null);
    try testing.expect(try resolvePath(a, "www", "/a%2f..%2f..%2fx") == null); // an encoded `/` is not a separator
    try testing.expect(try resolvePath(a, "www", "/a%00b") == null);
    try testing.expect(try resolvePath(a, "www", "/a%zz") == null);
    try testing.expect(try resolvePath(a, "www", "/a%2") == null);
    try testing.expect(try resolvePath(a, "../www", "/a") == null);
}

test "a row's prefix: its path when prefix is true" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var m = cbor.MapBuilder.init(a);
    try m.put("kind", cbor.string("read"));
    try m.put("path", cbor.string("/static/site"));
    try m.put("prefix", .{ .bool = true });
    try testing.expectEqualStrings("/static/site", prefixOf(m.value()).?);
    var e = cbor.MapBuilder.init(a);
    try e.put("path", cbor.string("/static/"));
    try testing.expect(prefixOf(e.value()) == null); // no `prefix`: an exact row
    var f = cbor.MapBuilder.init(a);
    try f.put("path", cbor.string("/static/"));
    try f.put("prefix", .{ .bool = false });
    try testing.expect(prefixOf(f.value()) == null);
    // The old shape's `address` is not read.
    var o = cbor.MapBuilder.init(a);
    try o.put("address", cbor.string("/static/"));
    try o.put("prefix", .{ .bool = true });
    try testing.expect(prefixOf(o.value()) == null);
    try testing.expect(prefixOf(.null) == null);
}

test "the root row: every route past `/`" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var m = cbor.MapBuilder.init(a);
    try m.put("path", cbor.string("/"));
    try m.put("prefix", .{ .bool = true });
    const p = prefixOf(m.value()).?;
    try testing.expectEqualStrings("/", p);
    try testing.expectEqualStrings("app.js", restOf("/app.js", p).?);
    try testing.expectEqualStrings("account/status", restOf("/account/status", p).?);
    try testing.expectEqualStrings("", restOf("/", p).?);
    try expectSegs(&.{ "www", "account", "status" }, false, try resolvePath(a, "www", restOf("/account/status", p).?));
    try expectSegs(&.{"www"}, true, try resolvePath(a, "www", restOf("/", p).?));
}

test "the 301's Location: relative, right under a host name and under /@<handle>" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("accounts/", try slashLocation(a, "/accounts", ""));
    try testing.expectEqualStrings("account/?x=1", try slashLocation(a, "/account", "?x=1"));
    try testing.expectEqualStrings("docs/", try slashLocation(a, "/site/docs", ""));
    try testing.expectEqualStrings("my%20dir/", try slashLocation(a, "/my%20dir", ""));
    try testing.expectEqualStrings("./a:b/", try slashLocation(a, "/a:b", ""));
    // Resolved against the request's own URL (RFC 3986 5.2: the base's path up to its last `/`, then
    // the reference), the same Location names the directory with its `/` under both mounts.
    const host = "/accounts";
    const mount = "/@accounts/accounts";
    const loc = try slashLocation(a, "/accounts", "");
    try testing.expectEqualStrings("/accounts/", try std.mem.concat(a, u8, &.{ host[0 .. std.mem.lastIndexOfScalar(u8, host, '/').? + 1], loc }));
    try testing.expectEqualStrings("/@accounts/accounts/", try std.mem.concat(a, u8, &.{ mount[0 .. std.mem.lastIndexOfScalar(u8, mount, '/').? + 1], loc }));
}

test "the part past the prefix" {
    try testing.expectEqualStrings("/a.css", restOf("/site/a.css", "/site").?);
    try testing.expectEqualStrings("", restOf("/site", "/site").?);
    try testing.expectEqualStrings("a.css", restOf("/site/a.css", "/site/").?);
    try testing.expectEqualStrings("/x", restOf("/x", "").?);
    try testing.expect(restOf("/sitemap.xml", "/site") == null);
    try testing.expectEqualStrings("", restOf("/", null).?);
}

test "If-None-Match" {
    const e = "\"bafyx\"";
    try testing.expect(matches(e, "\"bafyx\""));
    try testing.expect(matches(e, "W/\"bafyx\""));
    try testing.expect(matches(e, "\"other\", \"bafyx\""));
    try testing.expect(matches(e, "*"));
    try testing.expect(!matches(e, "\"other\""));
    try testing.expect(!matches(e, null));
    try testing.expect(!matches(e, "bafyx"));
}

test "a row's settings: root and index, with defaults" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var m = cbor.MapBuilder.init(a);
    try m.put("kind", cbor.string("read"));
    try m.put("path", cbor.string("/"));
    try m.put("prefix", .{ .bool = true });
    try m.put("root", cbor.string("www"));
    try m.put("index", cbor.string("home.html"));
    const o = rowOptions(m.value());
    try testing.expectEqualStrings("www", o.root);
    try testing.expectEqualStrings("home.html", o.index);
    // A row naming neither: the defaults.
    var bare = cbor.MapBuilder.init(a);
    try bare.put("path", cbor.string("/"));
    const b = rowOptions(bare.value());
    try testing.expectEqualStrings("", b.root);
    try testing.expectEqualStrings(DEFAULT_INDEX, b.index);
    // A `match` (the old shape's) is not read.
    var old = cbor.MapBuilder.init(a);
    try old.put("match", m.value());
    try testing.expectEqualStrings("", rowOptions(old.value()).root);
    const d = rowOptions(.null);
    try testing.expectEqualStrings("", d.root);
    try testing.expectEqualStrings(DEFAULT_INDEX, d.index);
}

/// A context serving a fixed set of files (path → bytes) under "site/app"; a directory is any path
/// some file lies under.
const Stub = struct {
    a: Allocator,
    files: []const [2][]const u8,
    reads: usize = 0,

    pub fn read(s: *Stub, path: []const u8) !?[]u8 {
        s.reads += 1;
        for (s.files) |f| if (eql(u8, f[0], path)) return try s.a.dupe(u8, f[1]);
        return null;
    }
    pub fn list(s: *Stub, path: []const u8) !?[]sk.DirEntry {
        var out: std.ArrayList(sk.DirEntry) = .empty;
        for (s.files) |f| if (f[0].len > path.len + 1 and std.mem.startsWith(u8, f[0], path) and f[0][path.len] == '/') {
            const tail = f[0][path.len + 1 ..];
            const end = std.mem.indexOfScalar(u8, tail, '/');
            try out.append(s.a, .{ .name = tail[0 .. end orelse tail.len], .kind = if (end != null) .dir else .file, .size = f[1].len });
        };
        return if (out.items.len == 0) null else out.items;
    }
};

fn rowOf(a: Allocator, path: []const u8, prefix: bool, root: ?[]const u8) !Value {
    var m = cbor.MapBuilder.init(a);
    try m.put("kind", cbor.string("read"));
    try m.put("path", cbor.string(path));
    if (prefix) try m.put("prefix", .{ .bool = true });
    if (root) |r| try m.put("root", cbor.string(r));
    return m.value();
}

fn get(path: []const u8, query: []const u8, headers: []const sk.Header) sk.Request {
    return .{ .method = "GET", .path = path, .query = query, .headers = headers, .body = "", .sender = null, .passed = &.{} };
}

test "serve: files by path under the served directory — 200 with its type and the SHA-256 ETag, a directory's index, 301 without the `/`, 404, 304, HEAD, 405" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var s = Stub{ .a = a, .files = &.{
        .{ "site/app/www/index.html", "<h1>home</h1>" },
        .{ "site/app/www/css/a.css", "body{}" },
        .{ "site/app/www/docs/index.html", "docs" },
        .{ "site/app/www/favicon.ico", "ico" },
        .{ "site/app/etc/app.json", "{}" },
    } };
    const row = try rowOf(a, "/", true, "www");
    const opt = rowOptions(row);
    const ok = try serve(&s, row, get("/css/a.css", "", &.{}), "site/app", opt);
    try testing.expectEqual(@as(i128, 200), ok.get("status").?.int);
    try testing.expectEqualStrings("text/css; charset=utf-8", ok.get("type").?.string);
    try testing.expectEqualStrings("body{}", ok.get("body").?.bytes);
    // The ETag: SHA-256 of the bytes, hex, quoted (no store hash).
    const etag = ok.get("headers").?.get("etag").?.string;
    try testing.expectEqualStrings(try etagOf(a, "body{}"), etag);
    try testing.expectEqualStrings("\"7c98040a541657584690ae2a1cc3b42a8b53b159cc60c5d3abbfecbaeac6c94a\"", etag);
    try testing.expectEqualStrings("no-cache", ok.get("headers").?.get("cache-control").?.string);
    // A directory with its `/`: its index; the root itself.
    try testing.expectEqualStrings("docs", (try serve(&s, row, get("/docs/", "", &.{}), "site/app", opt)).get("body").?.bytes);
    const home = try serve(&s, row, get("/", "", &.{}), "site/app", opt);
    try testing.expectEqualStrings("<h1>home</h1>", home.get("body").?.bytes);
    try testing.expectEqualStrings("text/html; charset=utf-8", home.get("type").?.string);
    // A directory without its `/`: 301, relative.
    const moved = try serve(&s, row, get("/docs", "?x=1", &.{}), "site/app", opt);
    try testing.expectEqual(@as(i128, 301), moved.get("status").?.int);
    try testing.expectEqualStrings("docs/?x=1", moved.get("headers").?.get("location").?.string);
    // None: 404; outside the root: 404 (the manifest beside www is not served).
    try testing.expectEqual(@as(i128, 404), (try serve(&s, row, get("/nope.html", "", &.{}), "site/app", opt)).get("status").?.int);
    try testing.expectEqual(@as(i128, 404), (try serve(&s, row, get("/../etc/app.json", "", &.{}), "site/app", opt)).get("status").?.int);
    try testing.expectEqual(@as(i128, 404), (try serve(&s, row, get("/css/a.css/", "", &.{}), "site/app", opt)).get("status").?.int);
    try testing.expectEqual(@as(i128, 404), (try serve(&s, row, get("/css/a.css", "", &.{}), "", opt)).get("status").?.int);
    // If-None-Match naming the ETag: 304, no body.
    const nm = try serve(&s, row, get("/css/a.css", "", &.{.{ .name = "If-None-Match", .value = etag }}), "site/app", opt);
    try testing.expectEqual(@as(i128, 304), nm.get("status").?.int);
    try testing.expectEqualStrings("", nm.get("body").?.bytes);
    try testing.expectEqualStrings(etag, nm.get("headers").?.get("etag").?.string);
    // HEAD: the headers, no body; another method: 405.
    var hd = get("/css/a.css", "", &.{});
    hd.method = "HEAD";
    const hr = try serve(&s, row, hd, "site/app", opt);
    try testing.expectEqual(@as(i128, 200), hr.get("status").?.int);
    try testing.expectEqualStrings("", hr.get("body").?.bytes);
    hd.method = "POST";
    try testing.expectEqual(@as(i128, 405), (try serve(&s, row, hd, "site/app", opt)).get("status").?.int);
    // An exact row whose root is a file serves that file at the row itself.
    const fav = try rowOf(a, "/favicon.ico", false, "www/favicon.ico");
    const f = try serve(&s, fav, get("/favicon.ico", "", &.{}), "site/app", rowOptions(fav));
    try testing.expectEqualStrings("ico", f.get("body").?.bytes);
    try testing.expectEqualStrings("image/x-icon", f.get("type").?.string);
}
