# Mainnet qualification suites

Run a named suite with `scripts/check-mainnet-production.ps1` on its native
target. Results are written to `target/mainnet-production-ci` by default.

```powershell
./scripts/check-mainnet-production.ps1 -Suite core -Target x86_64-unknown-linux-gnu
./scripts/check-mainnet-production.ps1 -Suite node -Target x86_64-pc-windows-msvc
```

| Suite | Coverage |
| --- | --- |
| `core` | Ledger, staking, commitments and private execution |
| `storage` | Durable state, recovery and retained history |
| `node` | Consensus service, HTTP API and P2P |
| `verifier` | Pinned proofs, encoding and verifier limits |
| `stratum` | Stratum sessions and submission queues |
| `validators`, `validator-split`, `validator-conflicts` | Multi-validator tests over local TCP |
| `tenq` | Work vectors and Full/Light equivalence |
| `production-tenq` | Production vector and 2 GiB dataset checks |
| `validator-outage` | Long quorum outage and recovery |
| `private-cross-pool` | Runtime prover and retry paths across private pools |

For `private-cross-pool`, set `TENRAI_TSP2_PROVER` to the path of a compatible
`tenrai-tsp2-prove` binary. Pass `-TestBinary` to use a previously built test
executable for a suite that accepts one. `-CatalogOnly` lists its selected tests.
