// skein-sdk: what a program for a skein VM is written against (issue #71), as a
// Zig package. Zig 0.16.0.
//
// Modules (`b.dependency("skein_sdk", .{ .target = t, .optimize = o }).module(name)`):
//
//   cid        CIDs: parse, format, the codecs skein uses (imports bsvz)        src/cid.zig
//   cbor       dag-cbor values, encode/decode, CIDs of values (imports cid)    src/cbor.zig
//   mst        Merkle search trees over dag-cbor blocks (imports cbor, cid)    src/mst.zig
//   bsvz       the BSV library (opldotdev/bsvz, build.zig.zon): keys, signatures,
//              the BRC-100 ProtoWallet, hashes, transactions
//   sk         the preview1 `skein` imports and the helpers over them          lib/sk.zig
//   dagjson    dag-json (imports cbor)                                         lib/dagjson.zig
//   message    the mail record: its shape; a claim's or a provider's signature lib/message.zig
//              (imports cbor, bsvz)
//   inscription script ops as go-sdk's ReadOp reads them, and the 1Sat `ord`   lib/inscription.zig
//              envelope (std only; moved from skein-1color brc161/brc162)
//   files      files from a git tree for a read row's handler: paths, index, lib/files.zig
//              301, ETag/304, content types, 404/405 (imports cbor, sk;
//              shruggr/skein#125, moved out of skein-static)
//   check      answering as a check (skein next: a row's checks and recheck): lib/check.zig
//              {reject} | {pass} (imports cbor, sk)
//   signer     key work through the signer app (shruggr/skein-signer): the     lib/signer.zig
//              names a request is called under (level + protocol), bsvz's
//              ProtoWallet over signing threads (imports cbor, cid, sk, bsvz,
//              brc100)
//   brc100     the BRC-100 wire: request and result frames, the frame of each lib/brc100.zig
//              key operation bsvz's ProtoWallet asks for (imports bsvz)
//   app        calling an app (skein docs/APPS.md §4): {fn, args} dispatch     lib/app.zig
//              by the manifest's `provides`, args checked, `writes` enforced,
//              the answer message; the `/call` route (imports cbor, sk, dagjson)
//   cabi       malloc/realloc/free/abort/strlen for wit-bindgen's C bindings   wit/zig/cabi.zig
//   skein_wit  the `skein` calls over the WIT interface, for a component       wit/zig/skein_wit.zig
//              build (the C bindings compiled in: wit/bindings/c)
//   chaindoor  the chain app's checks before the entry (skein next): the     chain/door/lib.zig
//              BEEF check (`chain.beef`) and its pointer-record and envelope
//              builders, moved out of the kernel (imports cbor, cid, mst, chain,
//              bsvz)
//   chain      the chain library: headers and the chain tracker, merkle       chain/src/lib.zig
//              paths, BEEF, SPV, the record store and its index maps, and
//              `state`, the chain app's records (shruggr/skein#78; over bsvz)
//   wallet     the wallet library over `chain` (re-exported under the same    wallet/src/lib.zig
//              names): BRC-29 and the BRC-100 wire frames (over bsvz)
//
// `wallet` imports the same `chain` module this package exports, so a
// program may import either or both.
//
// The WIT package itself is wit/ (`dep.path("wit/…")` for a component build).
//
//   zig build test          every module's tests and the wallet's vector corpus, natively
//   zig build test-wasm     the wallet's and the MST's tests built for wasm32-wasi, run under Node's WASI
//
// bsvz is a URL dependency (build.zig.zon), fetched for every build. `-Dwallet=false` leaves the
// wallet module out (the skein kernel builds that way); `-Dwallet=false -Dchain=false` leaves both out.
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const with_wallet = b.option(bool, "wallet", "include the wallet module") orelse true;
    const with_chain = (b.option(bool, "chain", "include the chain module (the wallet implies it)") orelse true) or with_wallet;

    const bsvz = b.dependency("bsvz", .{ .target = target, .optimize = optimize }).module("bsvz");
    b.modules.put(b.graph.arena, "bsvz", bsvz) catch @panic("OOM");
    const c = codecs(b, target, optimize);
    b.modules.put(b.graph.arena, "cid", c.cid) catch @panic("OOM");
    b.modules.put(b.graph.arena, "cbor", c.cbor) catch @panic("OOM");
    b.modules.put(b.graph.arena, "mst", c.mst) catch @panic("OOM");
    const sk = b.addModule("sk", .{ .root_source_file = b.path("lib/sk.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "cbor", .module = c.cbor }} });
    const dagjson = b.addModule("dagjson", .{ .root_source_file = b.path("lib/dagjson.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "cbor", .module = c.cbor }} });
    const message = b.addModule("message", .{ .root_source_file = b.path("lib/message.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "bsvz", .module = bsvz } } });
    const inscription = b.addModule("inscription", .{ .root_source_file = b.path("lib/inscription.zig"), .target = target, .optimize = optimize });
    const files = b.addModule("files", .{ .root_source_file = b.path("lib/files.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk } } });
    const check = b.addModule("check", .{ .root_source_file = b.path("lib/check.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk } } });
    const brc100 = b.addModule("brc100", .{ .root_source_file = b.path("lib/brc100.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "bsvz", .module = bsvz }} });
    const signer = b.addModule("signer", .{ .root_source_file = b.path("lib/signer.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "cid", .module = c.cid }, .{ .name = "sk", .module = sk }, .{ .name = "bsvz", .module = bsvz }, .{ .name = "brc100", .module = brc100 } } });
    const app = b.addModule("app", .{ .root_source_file = b.path("lib/app.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "dagjson", .module = dagjson } } });

    // The component glue: no wasi-libc (wit/README.md says why).
    const cabi = b.addModule("cabi", .{ .root_source_file = b.path("wit/zig/cabi.zig"), .target = target, .optimize = optimize });
    const wit = b.addModule("skein_wit", .{ .root_source_file = b.path("wit/zig/skein_wit.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "cabi", .module = cabi }} });
    wit.addIncludePath(b.path("wit/bindings/c"));
    wit.addIncludePath(b.path("wit/zig/c"));
    wit.addCSourceFile(.{ .file = b.path("wit/bindings/c/program.c"), .flags = &.{"-O2"} });
    wit.addObjectFile(b.path("wit/bindings/c/program_component_type.o"));

    const test_step = b.step("test", "every module's tests and the wallet's vector corpus, natively");
    for ([_]*std.Build.Module{ c.cid, c.cbor, c.mst, dagjson, message, inscription, files, check, app, brc100, signer }) |m| {
        test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = m })).step);
    }

    if (!with_chain) return;
    const chain = chainModule(b, "chain/src/lib.zig", target, optimize, c.mst);
    b.modules.put(b.graph.arena, "chain", chain) catch @panic("OOM");
    const ctests = b.addTest(.{ .root_module = chainModule(b, "chain/test.zig", target, optimize, c.mst) });
    test_step.dependOn(&b.addRunArtifact(ctests).step);
    // skein next: the chain app's checks before the entry (the BEEF check moved out of the kernel).
    const door = doorModule(b, target, optimize, c, chain);
    b.modules.put(b.graph.arena, "chaindoor", door) catch @panic("OOM");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = doorModule(b, target, optimize, c, chain) })).step);

    if (!with_wallet) return;
    const wallet = walletModule(b, "wallet/src/lib.zig", target, optimize, c.mst, chain);
    b.modules.put(b.graph.arena, "wallet", wallet) catch @panic("OOM");
    const wtests = b.addTest(.{ .root_module = walletModule(b, "wallet/test.zig", target, optimize, c.mst, chain) });
    test_step.dependOn(&b.addRunArtifact(wtests).step);

    // The same tests for wasm32-wasi, run with Node's WASI (wallet/scripts/run-wasi.mjs).
    const wasi = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .wasi });
    const wmst = codecs(b, wasi, optimize).mst;
    const wasm_tests = b.addTest(.{ .root_module = walletModule(b, "wallet/test.zig", wasi, optimize, wmst, chainModule(b, "chain/src/lib.zig", wasi, optimize, wmst)) });
    const run_wasm = b.addSystemCommand(&.{ "node", "--no-warnings" });
    run_wasm.addFileArg(b.path("wallet/scripts/run-wasi.mjs"));
    run_wasm.addArtifactArg(wasm_tests);
    const test_wasm = b.step("test-wasm", "the wallet's and the MST's tests built for wasm32-wasi, under Node's WASI");
    test_wasm.dependOn(&run_wasm.step);
    // WP-S2: the MST's own tests in wasm32 too (its counters overflowed only there: usize is 32 bits).
    const run_mst = b.addSystemCommand(&.{ "node", "--no-warnings" });
    run_mst.addFileArg(b.path("wallet/scripts/run-wasi.mjs"));
    run_mst.addArtifactArg(b.addTest(.{ .root_module = wmst }));
    test_wasm.dependOn(&run_mst.step);
}

const Codecs = struct { cid: *std.Build.Module, cbor: *std.Build.Module, mst: *std.Build.Module };

/// The codecs for one target: cid, cbor over it, mst over both.
fn codecs(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) Codecs {
    const bsvz = b.dependency("bsvz", .{ .target = target, .optimize = optimize }).module("bsvz");
    const cid = b.createModule(.{ .root_source_file = b.path("src/cid.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "bsvz", .module = bsvz }} });
    const cbor = b.createModule(.{ .root_source_file = b.path("src/cbor.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "cid", .module = cid }} });
    const mst = b.createModule(.{ .root_source_file = b.path("src/mst.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = cbor }, .{ .name = "cid", .module = cid } } });
    return .{ .cid = cid, .cbor = cbor, .mst = mst };
}

/// The chain library (or its test root) over bsvz and the SDK's mst.
fn chainModule(b: *std.Build, root: []const u8, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, mst: *std.Build.Module) *std.Build.Module {
    const bsvz = b.dependency("bsvz", .{ .target = target, .optimize = optimize });
    return b.createModule(.{
        .root_source_file = b.path(root),
        .target = target,
        .optimize = optimize,
        .imports = &.{ .{ .name = "bsvz", .module = bsvz.module("bsvz") }, .{ .name = "mst", .module = mst } },
    });
}

/// chaindoor (chain/door/lib.zig): the chain app's BEEF check over the SDK's codecs and the chain module.
fn doorModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, c: Codecs, chain: *std.Build.Module) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("chain/door/lib.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "cid", .module = c.cid }, .{ .name = "mst", .module = c.mst }, .{ .name = "chain", .module = chain }, .{ .name = "bsvz", .module = b.dependency("bsvz", .{ .target = target, .optimize = optimize }).module("bsvz") } },
    });
}

/// The wallet library (or its test root) over bsvz, the SDK's mst and the chain library.
fn walletModule(b: *std.Build, root: []const u8, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, mst: *std.Build.Module, chain: *std.Build.Module) *std.Build.Module {
    const bsvz = b.dependency("bsvz", .{ .target = target, .optimize = optimize });
    return b.createModule(.{
        .root_source_file = b.path(root),
        .target = target,
        .optimize = optimize,
        .imports = &.{ .{ .name = "bsvz", .module = bsvz.module("bsvz") }, .{ .name = "mst", .module = mst }, .{ .name = "chain", .module = chain } },
    });
}
