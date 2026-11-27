# Q1 proof parameters

The release verifier checks the Q1 profile and one of the five pinned circuit
keys. The proof uses the M31 base field, QM31 extension challenges and
384-bit SHAKE256 digests.

| Parameter | Value |
| --- | ---: |
| FRI blowup | 4 |
| FRI queries | 151 |
| Out-of-domain points | 2 |
| Independent LogUp instances | 2 |
| FRI fold factors for a trace of size 2^19 | 16, 16, 16, 16, 8 |
| Query grinding bits | 26 |
| Maximum proof carried by a mainnet private statement | 1,100,000 bytes |

| Round | Grinding bits |
| --- | ---: |
| LogUp | 20 |
| Constraint batching | 13 |
| DEEP | 16 |
| DEEP batching | 26 |
| FRI folds | 25, 21, 17, 13, 9 |

The verifier derives the profile tag from these settings. The
[release verifier](../../crates/tsp2/verifier/src/native/gates/release.rs)
pins the keys and circuit identities. The
[mainnet resource schedule](../../crates/traidag/src/tsp2/profile.rs)
sets the proof size limit.

`python3 crates/tsp2/circuits/tools/q1_security.py q1` evaluates the probability
bounds under the assumptions in the [security argument](security-argument.md).
