// The BEEF type module (types/beef/beef.zig): `zig build` → beef.wasm, named by its raw CID (`beef_name`).
const types = @import("types");
const beef = @import("beef");

pub fn main() u8 {
    return types.module(.{ .map = beef.map, .hydrate = beef.hydrate });
}
