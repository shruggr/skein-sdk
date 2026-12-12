// The BRC-33 type module (lib/brc33.zig): `zig build` → brc33.wasm, named by its raw CID (`brc33_name`).
const types = @import("types");
const brc33 = @import("brc33");

pub fn main() u8 {
    return types.module(.{ .map = brc33.map, .hydrate = brc33.hydrate });
}
