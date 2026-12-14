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
//   sk         the preview1 `skein` imports; the step model (sk.program,     lib/sk.zig
//              sk.Class, the arrival, the verdict) with every kernel call a    lib/thread.zig
//              method of the context (thread.zig); the fields codec            lib/fields.zig
//   dagjson    dag-json (imports cbor)                                         lib/dagjson.zig
//   message    the mail record: its shape; a claim's or a provider's signature lib/message.zig
//              (imports cbor, bsvz)
//   inscription script ops as go-sdk's ReadOp reads them, and the 1Sat `ord`   lib/inscription.zig
//              envelope (std only; moved from skein-1color brc161/brc162)
//   files      files by path for a read row's handler: paths, index, 301,  lib/files.zig
//              ETag/304, content types, 404/405 (imports cbor, sk;
//              shruggr/skein#125, moved out of skein-static)
//   signer     key work through the signer app (shruggr/skein-signer): the     lib/signer.zig
//              names a request is called under (level + protocol), launching
//              a signing thread, its outcome (imports cbor, cid, sk, bsvz,
//              brc100)
//   brc100     the BRC-100 wire: request and result frames, the frame of each lib/brc100.zig
//              key operation bsvz's ProtoWallet asks for (imports bsvz)
//   types      a type module's entry and wire (request types by hash):         lib/types.zig
//              map and hydrate (imports cbor, sk)
//   brc33      the BRC-33 type: a messagebox send's body taken out as a block  lib/brc33.zig
//              of its own, the rest kept around it (imports cbor, sk, dagjson,
//              types); built as the type module `brc33` (artifact: brc33.wasm,
//              always ReleaseSafe) named by `brc33_name` (`cid`, `text`)
//   beef       the BEEF type: a BEEF's wire bytes as the chain package's one     types/beef/beef.zig
//              shape (chain/src/record.zig); built as the type module `beef`
//              (artifact: beef.wasm, always ReleaseSafe) named by `beef_name`;
//              with the chain module only
//   bump       the BUMP type: one BUMP (BRC-74) as the chain package's BUMP     types/bump/bump.zig
//              record; the type module `bump` (bump.wasm) named by `bump_name`
//   header     the header type: one block header (80 bytes), kept as its      types/header/header.zig
//              bytes; the type module `header` (header.wasm) named by
//              `header_name`
//   app        an app's installed manifest, `<app>/app/etc/app.json` by path  lib/app.zig
//              (imports cbor, sk, dagjson)
//   chain      the chain library and the chain module: headers and the       chain/src/lib.zig
//              networks' rules, merkle paths, BEEF, SPV, the envelope and
//              pointer record, the chain's facts, the read interface, and the
//              module's methods (`module`: headers, proof, header, the BEEF
//              check and its recording, and the reads the host's messages
//              take: bump, spendBeef)
//              (shruggr/skein#78; plan-chain-module.md; over bsvz)
//   wallet     the wallet library over `chain` (re-exported under the same    wallet/src/lib.zig
//              names): BRC-29 and the BRC-100 wire frames (over bsvz)
//
// `wallet` imports the same `chain` module this package exports, so a
// program may import either or both.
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
    const brc100 = b.addModule("brc100", .{ .root_source_file = b.path("lib/brc100.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "bsvz", .module = bsvz }} });
    const signer = b.addModule("signer", .{ .root_source_file = b.path("lib/signer.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "brc100", .module = brc100 } } });
    const app = b.addModule("app", .{ .root_source_file = b.path("lib/app.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "dagjson", .module = dagjson } } });

    const types = b.addModule("types", .{ .root_source_file = b.path("lib/types.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk } } });
    const brc33 = b.addModule("brc33", .{ .root_source_file = b.path("lib/brc33.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "dagjson", .module = dagjson }, .{ .name = "types", .module = types } } });

    // The BRC-33 type module and its name (types/brc33/main.zig, types/name.zig).
    const brc33_wasm = typeModule(b, "brc33", "types/brc33/main.zig");
    b.installArtifact(brc33_wasm);
    b.step("brc33", "the BRC-33 type module: zig-out/bin/brc33.wasm").dependOn(&b.addInstallArtifact(brc33_wasm, .{}).step);
    _ = b.addModule("brc33_name", .{ .root_source_file = typeName(b, brc33_wasm) });

    const test_step = b.step("test", "every module's tests and the wallet's vector corpus, natively");
    for ([_]*std.Build.Module{ c.cid, c.cbor, c.mst, sk, dagjson, message, inscription, files, app, brc100, signer, types, brc33 }) |m| {
        test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = m })).step);
    }

    if (!with_chain) return;
    const chain = chainModule(b, "chain/src/lib.zig", target, optimize, c.mst);
    b.modules.put(b.graph.arena, "chain", chain) catch @panic("OOM");
    const ctests = b.addTest(.{ .root_module = chainModule(b, "chain/test.zig", target, optimize, c.mst) });
    test_step.dependOn(&b.addRunArtifact(ctests).step);

    // The BEEF type module and its name (types/beef/main.zig over types/beef/beef.zig and the chain
    // package's one shape, chain/src/record.zig).
    const beef_wasm = typeModule(b, "beef", "types/beef/main.zig");
    b.installArtifact(beef_wasm);
    b.step("beef", "the BEEF type module: zig-out/bin/beef.wasm").dependOn(&b.addInstallArtifact(beef_wasm, .{}).step);
    _ = b.addModule("beef_name", .{ .root_source_file = typeName(b, beef_wasm) });
    const beef_type = b.createModule(.{ .root_source_file = b.path("types/beef/beef.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "types", .module = types }, .{ .name = "chain", .module = chain } } });
    const btests = b.addTest(.{ .root_module = b.createModule(.{ .root_source_file = b.path("types/beef/test.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "types", .module = types }, .{ .name = "chain", .module = chain }, .{ .name = "beef", .module = beef_type } } }) });
    test_step.dependOn(&b.addRunArtifact(btests).step);

    // The BUMP and header type modules and their names (types/bump, types/header over the chain
    // package).
    inline for (.{ "bump", "header" }) |tname| {
        const wasm = typeModule(b, tname, "types/" ++ tname ++ "/main.zig");
        b.installArtifact(wasm);
        b.step(tname, "the " ++ tname ++ " type module: zig-out/bin/" ++ tname ++ ".wasm").dependOn(&b.addInstallArtifact(wasm, .{}).step);
        _ = b.addModule(tname ++ "_name", .{ .root_source_file = typeName(b, wasm) });
        const tmod = b.createModule(.{ .root_source_file = b.path("types/" ++ tname ++ "/" ++ tname ++ ".zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "types", .module = types }, .{ .name = "chain", .module = chain } } });
        const ttests = b.addTest(.{ .root_module = b.createModule(.{ .root_source_file = b.path("types/" ++ tname ++ "/test.zig"), .target = target, .optimize = optimize, .imports = &.{ .{ .name = "cbor", .module = c.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "types", .module = types }, .{ .name = "chain", .module = chain }, .{ .name = tname, .module = tmod } } }) });
        test_step.dependOn(&b.addRunArtifact(ttests).step);
    }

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

/// A type module (lib/types.zig) built from `root` for wasm32-wasi. ALWAYS ReleaseSafe, whatever the
/// build's mode: its bytes are its name (the raw CID a row's `type` names), so every build of one
/// source names the same type. (The bytes also follow the Zig version: mise pins it.)
fn typeModule(b: *std.Build, name: []const u8, root: []const u8) *std.Build.Step.Compile {
    const wasi = b.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .wasi });
    const w = codecs(b, wasi, .ReleaseSafe);
    const sk = b.createModule(.{ .root_source_file = b.path("lib/sk.zig"), .target = wasi, .optimize = .ReleaseSafe, .imports = &.{.{ .name = "cbor", .module = w.cbor }} });
    const dagjson = b.createModule(.{ .root_source_file = b.path("lib/dagjson.zig"), .target = wasi, .optimize = .ReleaseSafe, .imports = &.{.{ .name = "cbor", .module = w.cbor }} });
    const types = b.createModule(.{ .root_source_file = b.path("lib/types.zig"), .target = wasi, .optimize = .ReleaseSafe, .imports = &.{ .{ .name = "cbor", .module = w.cbor }, .{ .name = "sk", .module = sk } } });
    const brc33 = b.createModule(.{ .root_source_file = b.path("lib/brc33.zig"), .target = wasi, .optimize = .ReleaseSafe, .imports = &.{ .{ .name = "cbor", .module = w.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "dagjson", .module = dagjson }, .{ .name = "types", .module = types } } });
    const chain = chainModule(b, "chain/src/lib.zig", wasi, .ReleaseSafe, w.mst);
    const beef = b.createModule(.{ .root_source_file = b.path("types/beef/beef.zig"), .target = wasi, .optimize = .ReleaseSafe, .imports = &.{ .{ .name = "cbor", .module = w.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "types", .module = types }, .{ .name = "chain", .module = chain } } });
    const bump = b.createModule(.{ .root_source_file = b.path("types/bump/bump.zig"), .target = wasi, .optimize = .ReleaseSafe, .imports = &.{ .{ .name = "cbor", .module = w.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "types", .module = types }, .{ .name = "chain", .module = chain } } });
    const header = b.createModule(.{ .root_source_file = b.path("types/header/header.zig"), .target = wasi, .optimize = .ReleaseSafe, .imports = &.{ .{ .name = "cbor", .module = w.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "types", .module = types }, .{ .name = "chain", .module = chain } } });
    return b.addExecutable(.{ .name = name, .root_module = b.createModule(.{
        .root_source_file = b.path(root),
        .target = wasi,
        .optimize = .ReleaseSafe,
        .single_threaded = true,
        .strip = true,
        .imports = &.{ .{ .name = "cbor", .module = w.cbor }, .{ .name = "sk", .module = sk }, .{ .name = "types", .module = types }, .{ .name = "brc33", .module = brc33 }, .{ .name = "beef", .module = beef }, .{ .name = "bump", .module = bump }, .{ .name = "header", .module = header } },
    }) });
}

/// A type module's name (types/name.zig, run on the build machine): a generated Zig file with
/// `pub const cid` (binary) and `pub const text`.
fn typeName(b: *std.Build, module: *std.Build.Step.Compile) std.Build.LazyPath {
    const host = codecs(b, b.graph.host, .Debug);
    const tool = b.addExecutable(.{ .name = "type_name", .root_module = b.createModule(.{
        .root_source_file = b.path("types/name.zig"),
        .target = b.graph.host,
        .optimize = .Debug,
        .imports = &.{.{ .name = "cid", .module = host.cid }},
    }) });
    const run = b.addRunArtifact(tool);
    run.addFileArg(module.getEmittedBin());
    return run.addOutputFileArg("type_name.zig");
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
