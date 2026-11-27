# UTXO locks and witnesses

This document specifies Tenrai transaction outputs, addresses, transaction
identity, and input authorization.

## Output locks

Every output has an unsigned `value` in atomic TRAI units and a 41-byte
`SpendLock`:

| Byte range | Meaning |
| --- | --- |
| 0 | Authentication profile: `1` ML-DSA-65, `2` threshold ML-DSA-65, `3` native V1 condition |
| 1..40 | 40-byte lock commitment |

For profile `1` the commitment is `SHAKE256("TRAI_LOCK_V1" || 0x01 || public_key)`
read to 40 bytes, over the 1,952-byte ML-DSA-65 public key. The public key
is revealed in the spend witness. Profile `2` commits to a canonical
2-of-3 or 3-of-5 threshold descriptor of ML-DSA-65 keys.

All three profiles authorize spends with ML-DSA-65. Profile `3` adds bounded
height/hash conditions and an HTLC refund branch. Its descriptor and witness
rules, protocol activation and supported roles are specified in
[Native UTXO conditions V1](native-utxo-locks-v1.md). There is no classical
signature profile an attacker could negotiate or downgrade to; decoders reject
unknown profile bytes.

## Address and payment URI

An address serializes one address-format byte (`1`) followed by the canonical
41-byte lock envelope. It uses lower-case Bech32m only:

| Network | HRP | URI scheme |
| --- | --- | --- |
| Mainnet | `trai` | `trai:` |
| Testnet | `ttrai` | `trai-test:` |
| Development | `dtrai` | `trai-dev:` |

A mainnet address begins `trai1...`; its payment URI begins `trai:trai1...`.
Parsers reject mixed case, an invalid checksum, a wrong HRP, invalid payloads,
and unsupported lock data. The URI carries a destination only; the parser
refuses any query. Wallets build payment requests with `amount` and `payload`
parameters on top of it, a convention of their own (TCC-0006).

## Transaction identity and authorization

A transaction has a witness-free `TransactionBody` and ordered witnesses. The
body commits to protocol version, chain ID, ledger-rules hash, type, validity
interval, sorted inputs, outputs, bounded opaque payload, and any native
operation.

`txid = SHA-384("TRAI_TX_V1", canonical_body)` identifies the body under the
standard length framing. The work-body root commits each transaction's witness
identifier, `SHA-384("TRAI_WITNESS_V1", txid, canonical_witnesses)`.

The authorization message for one input is a length-framed SHA-384 digest over
the chain ID, protocol version, transaction ID, input index, anchored amount,
and anchored `SpendLock`. It is signed with ML-DSA-65 under
`TRAI/UTXO/SPEND/1`.

For profile `1`, the witness public key must reproduce the spent output's lock
commitment. Profile `2` verifies the committed threshold descriptor and its
selected member keys. Profile `3` verifies the committed native descriptor, its
height/hash conditions and the selected owner's public-key commitment. Each
profile checks its required signatures against the anchored authorization
message. Every input has exactly one witness; inputs are strictly ordered and
unique.

An inline witness carries the 1,952-byte public key and a 3,309-byte signature,
5,262 bytes per input; a referenced witness takes the key from the finalized key
registry and is 3,310 bytes. Witnesses dominate transaction size, which sets the
input limit.

## Bounds

| Resource | Limit |
| --- | ---: |
| Transaction wire size | 46 KiB (47,104 bytes) |
| Inputs | 8 |
| Outputs | 8 |
| Opaque payload | 1 KiB |
| Work body size | 46 KiB (47,104 bytes) |

These are consensus bounds. Fee policy and block selection are separate from
validity.

## Spendability and confirmations

An output created at height `h` is eligible as an input at height `h + 1`.
Transactions cannot spend another transaction's output in the same block.
Confirmation counts, spendability and validator finality are distinct values.

## Post-quantum status

Spend authorization is ML-DSA-65 (FIPS 204), which is NIST security category 3.
Lock commitments use SHAKE256. Forging a spend requires breaking one of those,
not a classical signature.

Transaction, work, state, and cut identifiers use SHA-384 with fixed domains and
length framing. The 384-bit output preserves the intended margin against generic
quantum search while the spend authorization remains ML-DSA-65.

The typed lock envelope allows a further profile without changing UTXO
ownership semantics. Any such profile needs exact key and signature encodings,
verification rules, fee weight, resource limits, test vectors and an activation
rule before nodes accept it.
