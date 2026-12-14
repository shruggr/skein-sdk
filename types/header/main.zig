// The header type module (types/header/header.zig): `zig build` → header.wasm, named by its raw CID
// (`header_name`).
const types = @import("types");
const header = @import("header");

pub fn main() u8 {
    return types.module(.{ .map = header.map, .hydrate = header.hydrate });
}
