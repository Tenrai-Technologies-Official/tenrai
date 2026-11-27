# Tenrai Virtual Compute Machine

TVCM defines deterministic runtime dispatch for verified compute workloads. The
node resolves a job's exact, case-sensitive `runtime_id` through the compiled
registry. Node configuration and plugins cannot add or replace runtimes.

## Layout

| Package | Responsibility |
| --- | --- |
| `crates/tvcm` | Runtime IDs, profiles, and fail-closed dispatch |
| `crates/runtimes/aivm` | Bounded integer AIVM execution |
| `crates/runtimes/<runtime>` | Isolated implementation for a registered runtime |

## Registry

| Runtime ID | Registry state | Workload family |
| --- | --- | --- |
| `AIVM-Q8-1` | enabled | Deterministic quantized AI inference |
| `AIVM-TRAIN-1` | reserved | AI training |
| `WASM-1` | reserved | General deterministic compute |
| `SIMD-1` | reserved | Numeric and scientific compute |
| `ZK-1` | reserved | Proof verification |
| `MN-1` | reserved | External-work coordination |

A reserved ID rejects every dispatch request. It reserves a namespace and
resource boundary only; it does not authorize execution, mining, settlement,
or host access.

## Runtime invariants

- Canonical input and output encoding.
- Integer-only deterministic arithmetic where required by the runtime.
- Explicit instruction, memory, trace, and proof limits.
- No filesystem, network, clock, randomness, or host-process access.
- Resource accounting that is independent of machine architecture.

A runtime becomes executable only with a canonical specification, bounded
resource model, conformance vectors, independent review, and a consensus
activation rule.
