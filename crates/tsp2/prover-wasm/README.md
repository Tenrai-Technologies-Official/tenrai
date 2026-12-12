# tenrai-tsp2-prover-wasm

The browser prover uses the same TSP-2 circuits as `tenrai-tsp2-prove`. The
wallet builds the input locally, runs `prove(input)` in a worker and assembles
the statement from the proof.

The worker requires Web Crypto. A random-source failure stops proving.
The shared Rust prover can restart only on degenerate public challenges,
with a new seed and transcript each time, up to five attempts in total.
The worker may wait for memory before proving. Do not retry an entropy
failure in the worker or reuse an earlier seed.

The crate uses its pinned nightly Rust toolchain. Its Cargo configuration
enables SIMD128 and sets a 64 MiB stack.

Run from the repository root.

```powershell
./scripts/package-prover.ps1
```

The script writes both builds to `package/` and lists their SHA-256 hashes in
`release.json`.

| Build | Runs on | Needs |
| --- | --- | --- |
| `plain` | One worker thread | Standard WebAssembly support |
| `threads` | Rayon workers with shared memory | `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp` |

`web/worker.js` verifies the module hash, reserves memory and runs one proof
per worker. It reports progress and posts the proof before exiting. The page
needs `script-src 'self' blob: 'wasm-unsafe-eval'` and `worker-src 'self' blob:`
for the prover's folder.
