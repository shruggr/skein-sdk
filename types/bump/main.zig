// The BUMP type module (types/bump/bump.zig): `zig build` → bump.wasm, named by its raw CID (`bump_name`).
const types = @import("types");
const bump = @import("bump");

pub fn main() u8 {
    return types.module(.{ .map = bump.map, .hydrate = bump.hydrate });
}
