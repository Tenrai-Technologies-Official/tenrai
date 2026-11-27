# TSP-2 confidential payments

TSP-2 adds confidential TRAI notes alongside transparent UTXOs. Mainnet
includes the private profile in its genesis rule set. Other networks follow
their own [rule schedules](traidag-upgrades-v1.md). Wallets check the
authenticated `GET /v1/private/status` before offering private operations.

| Class | Sources | Destinations |
| --- | --- | --- |
| ENTER | Authorized transparent inputs | One or two notes |
| TRANSFER | Two notes | Two notes |
| EXIT | One or two notes | A transparent destination |

Each shape has its own pinned Q1 verifier key. See [ENTER and
EXIT](tsp2-enter-exit.md) for the bridge statements and frames.

## Private state

The append-only note log binds each note commitment, its capsule digest and
its creation lineage. The position stays fixed after a spend. A permanent
nullifier set marks spent notes. Nullifiers are derived from the source
opening, the owner's secret and the note's creation context. An upgrade
preserves the spend identity of existing notes.

The recipient registry binds an ML-KEM-768 public key, a spend lock and an
owner-secret commitment. A `PrivateRegister` funding transaction binds the
owner's signed registration. The funding and registration are applied together.

The private state root commits the note log, recovery data, registry, nullifier
set and private value. The cut binds it through the compute root. Inactive
rules require the disabled root.

## Transfer statement

Integers are unsigned and big-endian. The transfer statement is 700 bytes.
Its 412-byte prefix uses the [common layout](tsp2-enter-exit.md#encoding)
with statement version 3.

| Offset | Field | Bytes |
| ---: | --- | ---: |
| 0 | Statement version | 2 |
| 2 | Protocol version | 2 |
| 4 | Chain ID | 48 |
| 52 | Rules hash | 48 |
| 100 | Suite binding digest | 48 |
| 148 | Resource schedule digest | 48 |
| 196 | First valid height | 8 |
| 204 | Last valid height | 8 |
| 212 | Fee in atoms | 16 |
| 228 | Intent nonce | 32 |
| 260 | Anchor height | 8 |
| 268 | Anchor cut ID | 48 |
| 316 | Anchor state root | 48 |
| 364 | Anchor private state root | 48 |
| 412 | Two strictly ascending nullifiers | 96 |
| 508 | First note commitment and capsule digest | 96 |
| 604 | Second note commitment and capsule digest | 96 |

The statement digest uses framed SHA-384 under
`TRAI_TSP2_V4_PUBLIC_TRANSFER_STATEMENT_V3`. The TRANSFER frame carries the
statement, two 1,420-byte capsules and the encoded proof. The complete frame
is at most 1,103,546 bytes. The proof limit is 1,100,000 bytes.

The proof verifies source membership at the finalized anchor, recipient
membership, authorization, derivation of the nullifiers, exact integer balance
and construction of each note and capsule. Capsules use ML-KEM-768,
domain-separated SHAKE256 and XChaCha20-Poly1305. The note commitment and
creation context bind the encrypted opening. The receiver decrypts locally and
checks the opening against its commitment.

## Admission and execution

The validity window is inclusive and refers to the execution cut. Execution
starts after the anchor and must occur within 1,800 cuts of it. Nodes check the
chain, rules, anchor, declared horizon, conflicts and resource envelope before
proof verification. A private note must hold at least 100,000 atoms.

Registrations execute first in registration ID order. Transfers, ENTERs and
EXITs follow in that order, each by statement digest. The private stage
follows transparent work. Nodes check the proofs and repeat conflict checks
against the state being installed. Nullifiers, note commitments and capsule
digests must be unique within the applicable transition. An ENTER's funding
inputs must still be unspent. A cut that changes rules carries no private
items.

The cut accepts at most four statements across all shapes and 16 recipient
registrations. Fees follow the pinned resource schedule. Private fees are split
between burn and the stake pool. Private value and transparent bridge effects
are included in the same checked supply equation.

## Recovery

Wallets recover from their seed by scanning authenticated note rows and
opening capsules with the account's recovery key. They verify the note log
against a certified anchor and check derived nullifiers against its committed
set. Missing history leaves recovery incomplete. Use a node that can serve the
requested range.

Nodes retain the private anchor window even when old executed frames are
pruned. A snapshot carries the authenticated private state and the required
anchor lineage. The note log, registry, nullifier set and current value remain
committed across a restart.

See the [Q1 construction](../docs/tsp2/zk-protocol-spec.md)
and [conformance vectors](test-vectors/).
