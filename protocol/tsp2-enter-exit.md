# TSP-2 ENTER and EXIT

ENTER moves transparent TRAI into confidential notes. EXIT consumes notes and
pays a transparent destination or the burn lock. Every shape has a pinned
verifier key. Mainnet enables the private profile at genesis.

| Class | Sources | Destinations |
| --- | --- | --- |
| ENTER | Signed transparent UTXOs | One or two notes |
| TRANSFER | Two notes | Two notes |
| EXIT | One or two notes | A transparent destination |

## Circuits

Each class and count is a fixed circuit with its own verifier key: ENTER with one output, ENTER with
two outputs, EXIT with one source, EXIT with two sources. No circuit switches a part on or off, so
every constraint of every circuit always applies. All four use the Q1 protocol (Circle-STARK over
M31, SHAKE256-384, blowup 4, 151 queries, the hardened profile and its blinding) and the native gate
components of the transfer circuit, including the separate table relation for blinding entries.
They reuse the qualified gadgets of the transfer relation unchanged:

- ENTER: the output part of TRANSFER (note opening, canonical note ID, commitment, minimum note
  value, ML-KEM-768 capsule with KDF and AEAD, membership of the recipient record at the anchor),
  and the 128-bit balance gadget with the public entered amount as its only input.
- EXIT: the source part of TRANSFER (note opening, owner authorization, nullifier derivation, note
  membership at the anchor, membership of the owner's record), and the balance gadget with the public
  exit amount as its only output.

Each circuit is qualified on its own: lowering audit, lookup audit, manipulated witnesses, invalid
statements, proof tampering, zero-knowledge rank checks, full proof of work, and E2E through nodes.

## Statements

Every statement starts like the transfer statement: statement version, protocol version, chain ID,
rules hash, suite binding digest, resource schedule digest, valid-from and valid-until height, fee,
intent nonce, and the anchor (height, cut ID, state root, private-state root). Then:

- ENTER: the entered amount (the sum of the input values), the digest of the ordered input outpoints,
  and per output its note commitment and capsule digest.
- EXIT: the nullifiers in ascending order, the destination lock and the amount.

The intent from which output note IDs are derived binds, in ENTER, the input outpoint digest instead
of nullifiers: each UTXO can be spent once, so every ENTER has a unique intent. The signatures of the
transparent inputs cover the whole transaction, statement digest included, so the inputs cannot be
moved to another proof. EXIT creates no note and has no intent: its statement digest, the proof's
public input, covers the nullifiers, the destination and the amount, so a proof cannot be redirected.

### Encoding

Integers are big-endian; `hash` is 48 bytes. Both statements share the first 412 bytes with the
transfer statement, with their own statement version 1:

| Offset | Field | Bytes |
| --- | --- | --- |
| 0 | statement version (1) | 2 |
| 2 | protocol version | 2 |
| 4 | chain ID | 48 |
| 52 | rules hash | 48 |
| 100 | suite binding digest | 48 |
| 148 | resource schedule digest | 48 |
| 196 | valid from height | 8 |
| 204 | valid until height | 8 |
| 212 | fee | 16 |
| 228 | intent nonce | 32 |
| 260 | anchor height | 8 |
| 268 | anchor cut ID | 48 |
| 316 | anchor state root | 48 |
| 364 | anchor TSP-2 root | 48 |

ENTER continues with the entered amount (16 bytes at 412), the inputs digest (48 at 428), the output
count (1 byte at 476, value 1 or 2) and per output its note commitment and capsule digest (96 bytes
each from 477): 573 bytes with one output, 669 with two. EXIT continues with the amount (16 at 412),
the destination lock (41 at 428), the source count (1 at 469) and the nullifiers (48 each from 470):
518 bytes with one source, 566 with two.

| Value | Definition |
| --- | --- |
| ENTER statement digest | SHA-384 domain hash `TRAI_TSP2_ENTER_STATEMENT_V1` over the statement bytes |
| EXIT statement digest | SHA-384 domain hash `TRAI_TSP2_EXIT_STATEMENT_V1` over the statement bytes |
| ENTER intent | domain hash `TRAI_TSP2_ENTER_INTENT_V1` over intent version 1 (2 bytes) and the statement bytes before the outputs (477 bytes) |
| Output note ID | as in a transfer: domain hash `TRAI_TSP2_V4_NOTE_ID_V1` over note ID version, intent and output index |
| Relation separators | `TRAI_TSP2_ENTER_RELATION_K_V1`, `TRAI_TSP2_EXIT_RELATION_K_V1` over the statement digest, used inside the circuit only |

The circuits require: statement version 1; the count byte of their shape; a fee that is not zero;
in ENTER an intent nonce that is not zero, in EXIT an amount that is not zero; in EXIT with two
sources strictly ascending nullifiers and distinct note positions; outputs, nullifiers, values and
the anchor as in the transfer relation.

### Value conservation

All three classes use one balance gadget over 16-bit limbs: two values on the input side, the fee and
two values on the output side, unused slots zero. The carry of a limb lies in -2 to +1 and is encoded
as 0 to 3.

## What stays public, what is hidden

### ENTER

| Value | Visibility | Reason |
| --- | --- | --- |
| Input UTXOs: outpoints, owners' locks, values | Public | Transparent side: spending a UTXO publishes it. |
| Entered amount (sum of the inputs) and fee | Public | Follows from the inputs; the node checks it. |
| Number of outputs (one or two) | Public | Shape of the circuit. |
| Value of each output | Hidden with two outputs; with one output it equals entered amount minus fee | The split is a private witness; one output has nothing to split. |
| Recipient of each output (registry record, ML-KEM key, owner) | Hidden | Proven by registry membership in zero knowledge; only the capsule, encrypted to the recipient, is published. |
| Which output returns to the sender | Hidden | Outputs have no role label. |
| Note secrets, blindings, encapsulation seeds | Hidden | Witness only. |
| Note commitments and capsules | Public, opaque | Needed to append the notes; reveal nothing without the recipient's key. |

Inherently visible through the transparent side: that the owners of the inputs moved this total into
the private pool at this time.

### EXIT

| Value | Visibility | Reason |
| --- | --- | --- |
| Nullifiers | Public | Double-spend protection; unlinkable to the notes. |
| Destination lock and amount | Public | Transparent side: the created UTXO. |
| Fee | Public | Paid and accounted publicly. |
| Number of sources (one or two) | Public | Shape of the circuit; equals the number of nullifiers. |
| Which notes are spent | Hidden | Membership is proven against the whole note log at the anchor. |
| Value of each source | Hidden with two sources; with one source it equals amount plus fee | Only the sum is public. |
| Owner, owner record and keys | Hidden | Ownership is proven in zero knowledge. |

Inherently visible through the transparent side: who received how much from the private pool, and
when. An observer can try to link an EXIT to an earlier ENTER by amount or timing; wallets therefore
exit from fresh notes made by a TRANSFER and avoid exiting the exact amount of a recent ENTER.

## Authorization of the transparent inputs

An ENTER carries, next to its statement, capsules and proof, one signed transparent transaction of
the type `PrivateEnter`. Its body names the inputs, has no outputs, and carries the ENTER statement
digest as its operation; its validity window equals the statement's. The witnesses sign the body as
for every transparent transaction, so every lock profile works and the signatures cover the
statement digest. The statement's inputs digest is the SHA-384 domain hash
`TRAI_TSP2_ENTER_INPUTS_V1` over the inputs in body order, each as transaction ID and output index
(52 bytes). A `PrivateEnter` transaction is valid only inside the private lane; a block that contains
one is invalid.

An EXIT needs no transparent signature: its proof authorizes the spend. The UTXO it creates has the
outpoint (EXIT statement digest, 0); statement digests and transaction IDs have different domains.

## Frames

An ENTER travels as: frame version 1 (2 bytes), statement length (2) and statement, length (4) and
canonical bytes of the signed `PrivateEnter` transaction, one 1,420-byte capsule per output, proof
length (4) and proof. An EXIT: frame version 1, statement length and statement, proof length and
proof. A frame parses only in exactly this encoding; each capsule must be the one whose digest its
output states under the statement's creation namespace.

The mainnet resource schedule allows up to 1,100,000 proof bytes and
1,103,546 bytes for the entire frame. An ENTER includes the signed funding
transaction and capsules in that frame. The fee uses the schedule's
resource limits (`Tsp2Profile::transfer_fee_atoms`).

## Prover inputs

The wallet's local prover (`tenrai-tsp2-prove`) reads one JSON record on standard input and writes
the proof: `tenrai-tsp2-prover-input-1` for a transfer, `tenrai-tsp2-enter-input-1` for an ENTER,
`tenrai-tsp2-exit-input-1` for an EXIT. An ENTER record holds the anchor's note-log and registry
state with its note-tree root, every statement field, the resource schedule, and per output its
value, blinding, encapsulation seed, capsule nonce and recipient record with its path. An EXIT
record holds the owner-authorization secret, the account's record with its path, the opened source
notes with their paths, every statement field, the amount and the destination. The prover rebuilds
the statement from the record and refuses any record whose statement, digest, note IDs or capsules
differ, before any proof work. `protocol/test-vectors/tsp2-node-{enter-1,enter-2,exit-1,exit-2}.json`
are records the node's wallet wrote; the circuit crate proves them in `node_class_proofs`.

## Node rules

- Admission of ENTER: the `PrivateEnter` transaction is authorized as usual and spends unspent
  outputs whose values sum to the entered amount, the inputs digest and the statement digest match,
  the fee meets the schedule, the anchor is a finalized cut of this chain, the proof verifies under
  the ENTER key of its output count. No two pooled ENTERs spend one output.
- Admission of EXIT: the anchor is a finalized cut of this chain, the nullifiers are new in the
  finalized set and among pooled statements, the destination is a canonical lock, the proof verifies
  under the EXIT key of its source count.
- Cheap checks come before the proof: a known statement, a pooled or final nullifier, a pooled input
  and the pool's budget are refused without proof work.
- One cut executes at most four private statements of all classes together (their verifier work
  under the schedule's cut limits) and at most 16 recipient registrations.
- Execution order: registrations by registration ID, then transfers, ENTERs, EXITs, each class by
  statement digest. See [admission and execution](tsp2-zk-v1.md#admission-and-execution). No two
  statements of one cut share a nullifier, a note commitment or a capsule digest; the cut fails
  otherwise, so a proposer never
  includes such a pair. ENTER consumes its UTXOs and appends its notes; EXIT inserts its nullifiers
  on top of the transfers' nullifier update and creates one UTXO at (statement digest, 0) with the
  UTXO source `PrivateExit` (4), or burns the amount if the destination is the burn lock. The private
  stage runs after the transparent transactions of the cut: a proposal whose ENTER spends an output
  that is no longer unspent at that point is invalid, so a proposer selects an ENTER only while every
  input is still unspent after the cut's transparent work. The private value total grows by the notes
  of an ENTER and shrinks by amount plus fee of an EXIT and by the fee of a transfer; every fee is
  split like a transfer fee (half burned, half to the stake pool). Every effect enters the supply
  check of the cut.
- Every executed proof must be the one of exactly its statement, verified under the key of the
  circuit of its shape and charged under the cut's schedule.
- A proposal names the items of its cut, registration IDs and statement IDs in execution order, in
  a section of its envelope that only cuts with items have. Voters and followers run exactly those
  items, each verified by themselves; what they lack they fetch from their peers (P2P wire version
  10: private inventory, fetch and items), a proposal or certified cut waiting until then. Only a
  malformed item, one that is not what it was sent as, or a failed proof or signature counts against
  a peer; a stale item says nothing about the peer that still held it.
- Items bind the rules they were made under. A cut whose rules differ from its predecessor's runs no
  private item, nodes refuse items of other rules than the next cut runs, and a pool drops them when
  the rules change.

## Storage

A cut writes, in the same write as its state: the TSP-2 state values (extension, note log, registry,
lane), the nodes of the nullifier set and the registry index, one row per appended note (entry and
capsule, the capsule masked at rest), per registered record (owner and record) and per inserted
nullifier (by height), the list of the items it ran and each item's canonical bytes (frames and signed
registrations). After a restart the node reads its TSP-2 state back from the committed values and
serves the rows; wallets scan the note log from them and rebuild record paths, checked against the
anchor they use.

When it opens, a store checks that its head carries the disabled compute root unless its rules run
private transfers at the head's height; it takes a TSP-2 compute root only from the first height whose
rules run them. A store opened without such rules keeps refusing any other compute root.

What each node keeps:

| | Archive | Full | Pruned | Started from a snapshot |
| --- | --- | --- | --- | --- |
| Private state of the head: values, nullifier set, registry index | yes | yes | yes | yes |
| Private state of older cuts | every cut | map nodes of the last 10 minutes, values of the last 1,800 cuts | as full | as full |
| Note, record and nullifier rows | all | all | all | from the snapshot on, all once its checked history is in use |
| Items of executed cuts (frames, signed registrations) | all | all | within its body history | from the snapshot on |

A statement may anchor to any of the last 1,800 cuts (its validity window ends at most 1,800 cuts after
its anchor), so every node keeps the private values of those cuts; older values leave nodes that keep
recent history, but for the private total, whose value can come back. The nodes of the nullifier set
and of the registry index that a later state no longer holds leave like those of the UTXO map, one cut
later. The nodes only the nullifier set between the transfers and the EXITs of one cut held are never
written.

A snapshot carries the private state: the four values in its compute namespace, checked against the
compute root, and the nodes of both maps among its state nodes, walked in full. Its continuation brings
the cuts of the anchor window below the snapshot without their certificates, each authenticated by the
parent links from the snapshot's own cut, with the private values they commit; any other record or a
missing one makes the package fail. A node started from a snapshot follows the chain at once and
verifies statements anchored below its snapshot. Non-validators with full or archive storage replay the
history from genesis in the background, fetching the items of every private cut from their peers over
the sync protocol, and use the replayed store from their next start; from then on they serve every row.

Items are not state: a cut's state root commits their effects, so a node needs them only to replay the
cut. A pruned node drops them with the bodies below its body-history floor.

## API

| Route | Response |
| --- | --- |
| `GET /v1/private/status` | Active or not, the protocol with every circuit's key digest, limits (proof and wire bytes, statements and registrations per cut), the fee rule with one component per resource, the capacity (statements per minute at the cut interval, what the last 100 cuts ran), the private state (notes, records, private value) and the pool (statements, registrations, bytes) |
| `GET /v1/private/anchor` | The head as an anchor: head record, state commitment, TSP-2 state record, registry state, counts |
| `GET /v1/private/notes?from=&limit=` | Note rows from leaf `from`, at most 512; `next` follows the last row |
| `GET /v1/private/records?from=&limit=` | Record rows with their owners, the same way |
| `GET /v1/private/nullifiers?from_height=&limit=` | Nullifier rows of whole cuts from `from_height`, at most 512; `next_height` follows |
| `GET /v1/private/nullifier-updates?from_height=&at_height=&root=` | The nullifiers of whole cuts from `from_height` up to `at_height`, at most 504 and the rest of their last cut, with the nodes of the set at `root` along their paths; 404 when the node no longer holds that set and the gap is more than one page |
| `GET /v1/finality/bridge?after=` | The stored certified bridge that continues from that epoch end's head record |
| `GET /v1/finality/cuts/{height}` | The candidate, its certificate and the committee witness of its epoch, for a client to verify from the last epoch end |
| `GET /v1/private/statements?before=&limit=` | Statements newest first: the pooled ones on the first page, then whole executed cuts; class, digest, height, confirmations, time; `next_before` continues |
| `GET /v1/private/statements/{digest}` | A pooled or executed statement: class, height and cut, confirmations and time, and its public content (bytes, proof bytes, fee, anchor, validity, nullifiers, notes as commitment and capsule digest, an ENTER's spent outputs and entered value, an EXIT's output, address and paid value); `details` is null where the node no longer keeps the bytes |
| `GET /v1/private/cuts/{height}` | Registration IDs and statements (class, digest) a finalized cut ran, in execution order |
| `POST /v1/private/{registrations,transfers,enters,exits}` | `{ "bytes": hex }`; verified before the receipt, which names the statement digest or the owner |

A node that lacks rows a request asks for answers 404 "this node does not hold the private rows from
there", never an empty page or one that starts later: a node started from a snapshot lacks the
leaves, records and heights before it until its checked history is in use. A wallet then asks another
node instead of missing notes. The cut items answer 404 above the head and at or below the node's
history floor (the snapshot it started from, a pruned node's body floor). The submission routes take
bodies of up to 3 MiB, including the limit of the JSON extractor; every other route keeps its 128 KiB
limit. The status reports no count of spent notes: the state has none, and rows can be incomplete.

Each fee component is one resource at the schedule's limits: the units the mass counts, the mass per
unit and the fee in atoms (units times mass per unit times the minimum fee per mass times the
multiplier); the components add up to `transfer_fee`. A statement's page shows no amount moved between
notes, no owner of a note, no note opening and no link between sender and recipient: the commitments,
capsule digests and nullifiers it lists are what the chain itself holds.
