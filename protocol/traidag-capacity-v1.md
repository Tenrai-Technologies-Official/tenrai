# TRAIDAG capacity

Mainnet and Testnet use the same work limits. Testnet100 has a higher target
work rate and shorter cuts.

| Resource | Mainnet and Testnet | Testnet100 |
| --- | ---: | ---: |
| Work blocks/s | 50 | 100 |
| Cut interval | 2.5 s | 1.5 s |
| Nominal blocks per cut | 125 | 150 |
| Nominal single-authorization slots/s | 500 | 1,000 |
| Registrations per cut | 250 | 300 |
| Executions per cut | 256 | 300 |
| Encoded work bytes per batch | 11,776,000 | 14,131,200 |
| Logical mass per batch | 24,000,000 | 28,800,000 |
| Authorizations per batch | 2,500 | 3,000 |

The bytes, mass and authorization limits apply separately to registration and
execution. Each work body is limited to 47,104 bytes, ten transactions, ten
authorizations, 1,024 transparent payload bytes and 96,000 mass. See
[resource limits](resource-limits-v1.md) for the mass formula and
[registration](traidag-registration-pipeline-v1.md) for queue service.

The slot rates assume distinct one-signature transactions in every slot.
Inline witnesses can hit the byte limit first. Multi-input and threshold
spends consume multiple authorization slots. Duplicate transactions can fill
mined slots without producing additional executions. The per-cut ceiling
allows bursts and backlog service at the same sustained work-rate target.

## Witness sizes

An inline witness is 5,262 bytes, including the 1,952-byte ML-DSA-65 public
key. An authenticated key reference reduces it to 3,310 bytes. Both carry
the full 3,309-byte signature.

| Canonical payment | Inline bytes | Referenced bytes |
| --- | ---: | ---: |
| One input, two outputs | 5,563 | 3,611 |
| Two inputs, two outputs | 10,877 | 6,973 |
| Four inputs, two outputs | 21,505 | 13,697 |
| Eight inputs, two outputs | 42,761 | 27,145 |

These are complete wire transactions from the canonical serializer. See
[UTXO locks and witnesses](utxo-lock-witness-v1.md) for the key registry and
authorization rules. Key registration takes effect in finalized state.

## Committee

The public profiles allow 64 active validators and require the selected
committee to cover at least 80% of eligible stake. Certificates contain
individual ML-DSA-65 signatures. The certificate is issued per cut, so
signature traffic depends on the cut cadence and the signer count.

See [committee and stake](../docs/security/committee-and-stake.md) for quorum,
rotation and release of bonded stake.
