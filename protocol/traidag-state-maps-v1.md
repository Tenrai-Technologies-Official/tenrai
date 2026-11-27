# Authenticated state maps

Each consensus map in `tenrai-traidag` is a path-compressed binary Patricia
tree over 384-bit keys with a 48-byte root. The UTXO set, block statuses,
key and validator registries, stake positions, epoch state and settlement
anchors use this layout.

## What a root binds

A map is empty when its root is `H(domain, ["_EMPTY"])`. Otherwise the root is
the hash of one node, and every node commits its children by hash *and* by the
subtotal that child carries:

```text
Leaf   = H(domain, ["_LEAF",   key, u64_be(len(value)), value, u128_be(subtotal)])
Branch = H(domain, ["_BRANCH", u16_be(depth),
                               left_hash,  u128_be(left_subtotal),
                               right_hash, u128_be(right_subtotal)])
Ext    = H(domain, ["_EXT",    u16_be(start), u16_be(length), masked_path,
                               child_hash, u128_be(child_subtotal)])
```

`H` is `sha384_domain_hash` from [traidag-commitments-v1.md](traidag-commitments-v1.md),
with `PATRICIA_SCHEMA_VERSION` prepended to the field list before the node tag.
The fixed prefix separates node hashes by schema version.

The subtotal makes the UTXO root a supply commitment as well. A leaf declares its
own subtotal, a branch's is the checked sum of its two children, and an
extension's is its child's. `StateMap::total` therefore reads one node, and a
single membership proof proves the total the root commits, because a path binds
both children of every branch on the path. The map rejects subtotal overflow.

An extension node spans a run of bits that every key beneath it shares. It
commits `start`, `length` and the path masked to exactly that span, so bits
outside the span cannot change the hash: a decoder rejects a path with any bit
set outside `[start, start+length)`. Zero length is rejected, and so is an
extension whose child is another extension, because the canonical form merges
them. Both children of a branch are always present. Delete collapses a branch
back into the surrounding span, so removing a record reproduces the root the map
would have had if that record had never been written.

## What each map may hold

A map's domain and its widest canonical record travel together in one
`PatriciaConfig`, enumerated once in `patricia/maps.rs`:

| Map | Domain | Record bytes |
| --- | --- | --- |
| UTXO | `TRAI_UTXO_MAP_V1` | 118 |
| Block status | `TRAI_BLOCK_STATUS_MAP_V1` | 145 |
| Key registry | `TRAI_KEY_REGISTRY_MAP_V1` | 1,952 |
| Validator registry | `TRAI_VALIDATOR_MAP_V1` | 4,081 |
| Stake positions | `TRAI_STAKE_MAP_V1` | 230 |
| Epoch state | `TRAI_EPOCH_STATE_MAP_V1` | 367 |
| Settlement anchors | `TRAI_SETTLEMENT_ANCHORS_V1` | 263 |

These widths are asserted at compile time, so no decoder takes its bound from
whoever sent the bytes: `Proof::decode` and `Node::decode` both take the config
and bound themselves from it. The proof bound follows from the record width and
is per map; the validator registry's widest proof is about thirty times the UTXO
map's.

The epoch-state record carries only the committee descriptor and a
`committee_members_root`; the membership itself is a separate content-addressed
object. Extending an epoch rewrites 367 bytes and leaves the membership object
untouched.

## Storage format

The logical node definition above is consensus. The byte layout a node is stored
under is not, in the sense that a node's identity is always re-derived from its
fields and never trusted because of the key it sat under. `Node::decode` checks
two things beyond the field layout: the bytes must be the canonical encoding of
what they decode to, and the node must hash to the requested id. A node that
fails either is rejected, whether it came from the local database or from a peer.

Node bytes are transmitted by genesis bootstrap and by state sync, so Tenrai pins
one canonical byte layout. That is an interoperability rule, not a consensus
one: two implementations that disagreed on the encoding but agreed on the field
layout would agree on every root and could not exchange nodes. The
canonical-encoding check makes the pinned layout enforceable.

## Conformance

`patricia/tests/conformance.rs` checks every production map's empty root and two
canonical fixtures against a reference implementation written directly against
the SHA-384 framing, sharing no code with the map itself. The map's own golden
vectors are checked the same way. Roots are compared across maps to confirm that
the same records never collide between two domains, and the reader-backed map is
checked against an independent in-memory implementation over a mixed
insert-and-delete workload.

## State retention

Body pruning and state retention are separate policies. Full and pruned
stores may retire compact cut records below their history floor and release
superseded state nodes that no retained root needs. The floors account for
retained snapshots, pending work and the address index. See
[history serving](traidag-history-serving-v1.md) for the ranges a node can
offer peers.

The epoch record commits the membership object by `committee_members_root`.
If that object is missing and its source state is retained, the node can
reconstruct it from the validator and stake maps at the scheduled source
height. It accepts the result only when the root matches. The genesis state
provides the source for reconstructing genesis membership.

## Crash and reopen

Cut installation commits the finalized head, state and execution records in
one synchronous RocksDB batch. Committee membership can be stored before
that batch. An unreferenced membership object has no effect on the active
committee.

The node prepares checked cuts against a specific finalized head.
`install_checked_cut` checks that head again under the install lock before
committing. A moved head goes through the replay, stale tip and
conflicting finality checks.

Peer snapshot import checks each node's canonical encoding and recomputes
its ID under the map's `PatriciaConfig`. A full state import admits only
nodes reached from the verified roots. Ordinary cut installation writes the
state nodes produced by local execution. Store readers recheck node
identities before returning data.
