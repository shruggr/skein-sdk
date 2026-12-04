//! The chain library (shruggr/skein#78): what verifying a transaction
//! against the chain takes, and the chain state the chain module
//! (shruggr/skein-chain) keeps — headers and our chain tracker, merkle
//! paths as IPLD nodes, BEEF, SPV, the record store and its index maps, and
//! `state`: the chain app's facts (transactions, proofs, headers, settlement,
//! watchers; plan-facts-index step 4), read with the kernel's `events`. Over bsvz. The wallet library (`wallet`) builds on
//! this module and re-exports it under the names it always had.
pub const cbor = @import("cbor.zig");
pub const header = @import("header.zig");
pub const beef = @import("beef.zig");
pub const chain = @import("chain.zig");
pub const spv = @import("spv.zig");
pub const merkle = @import("merkle.zig");
pub const store = @import("store.zig");
pub const state = @import("state.zig");
/// The chain app's fact names and records (plan-facts-index step 4: the chain app keeps only facts).
pub const facts = @import("facts.zig");
/// The BEEF envelope and pointer record (shruggr/skein#121, #146): `wireOf`, `beefOf`, the encoders.
pub const record = @import("record.zig");
/// bsvz itself, for programs built on this library.
pub const bsvz = @import("bsvz");

test {
    @import("std").testing.refAllDecls(@This());
}
