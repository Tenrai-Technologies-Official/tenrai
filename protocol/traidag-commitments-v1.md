# Commitments and signing contexts

V1 fixes the byte framing for consensus commitments and the FIPS 204
context for each signing purpose.

## Hash framing

Every commitment in `tenrai-traidag` goes through `sha384_domain_hash`. It takes
one literal ASCII domain and an ordered list of fields, and hashes them under a
fixed framing:

```text
SHA-384(
    u16_be(len(domain)) || domain ||
    u64_be(field_count) ||
    u64_be(len(field_0)) || field_0 ||
    u64_be(len(field_1)) || field_1 || ...
)
```

The length fields fix the boundaries between the domain and each field.
The field count distinguishes an empty list from a list with one empty field.

The [wallet fingerprint](wallet-derivation-v1.md#wallet-fingerprint)
uses its own encoding, `SHA-384(domain || pk)`.

## Signing contexts

FIPS 204 gives every signature a context string of up to 255 bytes and binds it
into both signing and verification. Each purpose gets its own, so a signature
made for one role can never be presented in another, whatever the hashed message
happens to be:

| Context | Signed object |
| --- | --- |
| `TRAI/UTXO/SPEND/1` | One transparent input authorization |
| `TRAI/POS/OPERATION/1` | A native operation's owner authority |
| `TRAI/POS/POSSESSION/1` | Proof of possession for a consensus key |
| `TRAI/CUT/VOTE/1` | A committee vote, and therefore a cut certificate |
| `TRAI/SNAPSHOT/BRIDGE/1` | A bounded scheduled finality link from one trusted snapshot anchor to the next epoch anchor |
| `TRAI/P2P/NODE-AUTH/1` | Transport node authentication |
| `TRAI/API/RESPONSE/1` | A signed node or archive response |
| `TRAI/RELEASE/MLDSA65/1` | A release manifest |
| `TRAI/ADDRESS/PROOF/1` | An [address ownership proof](address-ownership-proof-v1.md); never part of a transaction |

The contexts cost no bytes on the wire: both sides know which one applies from
the position in the validation path.

A certificate carries no signature of its own. It bundles votes over one
`VoteBody`, so it verifies under the vote context.

## Certified snapshot bridges

A V1 snapshot-bridge body is fixed-width and commits the exact source finalized
head, exact target finalized head, target epoch, and attesting validator-set ID.
Its body commitment uses `TRAI_SNAPSHOT_BRIDGE_BODY_V1`; its weighted ML-DSA
signatures use `TRAI/SNAPSHOT/BRIDGE/1`. It is therefore neither a cut vote nor
a bootstrap-bundle signature and cannot be replayed as either.

A receiver begins at a compiled checkpoint or a previously verified bridge
anchor. The supplied source state commitment must hash to that exact source
head. For each link, the receiver proves an epoch-snapshot record and canonical
committee membership against the source state's `epoch_state_root`, resolves
that committee, and requires both its ordinary target precommit QC and its
bridge certificate to reach that committee's eligible-weight quorum.

The only accepted target is the first last-old-epoch height strictly after the
source: `k * cuts_per_epoch - 1`. The body target epoch and target committee
must match that scheduled cut; skipped anchors, disconnected sources,
alternative branches, non-ordinary anchor transitions, and conflicting heads
are rejected. A signer must emit this statement only after its local finality
state establishes that exact scheduled source-to-target range.

A bridge segment carries at most 64 links and 64 MiB. The client saves the
verified anchor before requesting the next segment. Each link covers an epoch
boundary, so verification scales with bridge links.

## Backend determinism

`MlDsa65PublicKey::verify` calls libcrux's portable verifier for consensus
checks on every node.

`MlDsa65SigningKey::sign` uses libcrux's runtime dispatch. The workspace
enables AVX2 on x86-64 and NEON on AArch64 where available. Every resulting
signature is subject to the same portable verification rule.

Differential tests in `tenrai-auth` compare verification verdicts and check
byte equality for signatures made with the same key, message, context and
signing randomness.
