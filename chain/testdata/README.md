# Mainnet header fixtures (chain/src/daa.zig tests; moved from the Go host's difficulty_test.go)

Raw 80-byte block headers, concatenated in height order. Taken from go-chaintracks' bootstrap CDN
(`https://chaintracks-cdn-us-1.bsvb.tech`, files `mainNet_0.headers` … `mainNet_9.headers`, each checked
against the SHA-256 and count in `mainNetBlockHeaders.json`), cut to the heights below, on 2026-12-07.

| file | heights | headers | sha256 |
|---|---|---|---|
| `mainnet_503885_506101.bin` | 503,885 … 506,101 | 2,217 | `27d477fa299462221484d09f925f9a82bd1d09452c8eb56eeb866486c9a51236` |
| `mainnet_950477_952644.bin` | 950,477 … 952,644 | 2,168 | `cb66ae48085ff38eb90f3e7dceb1ad7ca24eb2057fd277cc166693d0ce01eaab` |

The first file starts 147 headers below 504,032, the first height the DAA alone judges (daaHeight 504,031,
bitcoin-sv src/chainparams.cpp), so every header from 504,032 on has its whole window. Pinned hashes:
503,885 `000000000000000004384022a14090241319ed8999767e1371c339a4149becda`, 504,031
`0000000000000000011ebf65b60d0a3de80b8175be709d653b4c1a1beeb6ab9c`, 506,101
`000000000000000000cc59cbfe019a503dc05a785f41bd9adacb052896465fa4`, 950,477
`00000000000000000c615d8b67933db849a417059b0728f3019d72d558e93ccb`, 952,644
`00000000000000000e9fb6da708d2ca2fdcff035f3ae7f339c23fa49170c52c4`.

The whole chain (0 … 952,644, the same CDN files concatenated) is checked by the test
"daa: the whole mainnet chain …" when `CHAIN_HEADERS_MAINNET` names that file.
