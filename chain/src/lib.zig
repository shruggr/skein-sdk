//! The chain library (shruggr/skein#78) and the chain module (plan-chain-module.md): headers and the
//! networks' rules (the difficulty rule too), merkle paths as IPLD nodes, BEEF (one parser), SPV, the
//! BEEF envelope and pointer record, the chain's fact names and records, the read interface and its
//! rules, and the module's methods. Over bsvz. The wallet library (`wallet`) builds on this module and
//! re-exports it under the names it always had.
pub const cbor = @import("cbor.zig");
pub const header = @import("header.zig");
pub const beef = @import("beef.zig");
pub const chain = @import("chain.zig");
/// The difficulty rule (bitcoin-sv pow.cpp), enforced on mainnet from 504,032.
pub const daa = @import("daa.zig");
pub const spv = @import("spv.zig");
pub const merkle = @import("merkle.zig");
pub const store = @import("store.zig");
/// The chain's fact names and records.
pub const facts = @import("facts.zig");
/// The BEEF envelope and pointer record (shruggr/skein#121, #146): `wireOf`, `beefOf`, the encoders.
pub const record = @import("record.zig");
/// The read interface (`Reader`) and the reading rules every reader shares.
pub const read = @import("read.zig");
/// The chain module: headers, proofs, a header's standing, the transaction check and its recording, the reads the host's messages take.
pub const module = @import("module.zig");
/// bsvz itself, for programs built on this library.
pub const bsvz = @import("bsvz");

test {
    @import("std").testing.refAllDecls(@This());
}
