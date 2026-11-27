# TSP-2 circuits

The circuits define the TRANSFER, ENTER and EXIT relations and their native
AIR. The node verifies proofs through `tenrai-tsp2-verifier`. Native and
browser wallets use the prover crates.

## Build and test

Run from this directory. Rustup uses the nightly toolchain pinned here.

```sh
cargo build --release --locked
cargo test --release --locked --lib
```

End-to-end proof suites run separately because they require substantially more
memory than the unit tests.
On Windows, build the test binary before starting the qualification driver.

```powershell
cargo test --release --locked --lib --no-run
./tools/run_full_qualification.ps1 -OutDir './target/qualification'
```

| Tool | Use |
| --- | --- |
| `tools/run_full_qualification.ps1` | Run the five circuit shapes under a memory cap |
| `tools/q1_security.py` | Calculate Q1's soundness budget under the stated assumptions |
| `tools/proof_layout.py` | Inspect proof encodings |
| `tools/proof_size_bound.py` | Calculate the encoded size bound |
| `tools/build_verifier_crate.py` | Regenerate the verifier with the five pinned key digests |
| `tools/stwo_patch_set.py` | Compare the fork with the pinned upstream archive |

See the [Q1 specification](../../../docs/tsp2/zk-protocol-spec.md)
and [security argument](../../../docs/tsp2/security-argument.md).

## Vendored backend

The backend is based on `starkware-libs/proving` commit
`916aefb53d128fbef51309d7a6ba305bd5fef032`. Compare it with upstream from the
repository root.

```sh
python3 crates/tsp2/circuits/tools/stwo_patch_set.py '<output-directory>'
```

Pass a local upstream archive as the second argument for offline use. The
tool verifies the archive and writes the file list and patch to the output
directory.
