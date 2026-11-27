# TRAIDAG history serving and retention

A node replays certified cuts from its durable head and checks the resulting
commitments. A new node needs either complete history from genesis or a
verified snapshot followed by a certified tail.

## Replay requirements

| Data | Storage |
| --- | --- |
| Candidate and certificate | `CF_CUT`, keyed by cut ID |
| Work registered by the cut, in committed order | `CF_WORK_REGISTRATION`, keyed by cut ID |
| Header and body of each registered block | `CF_WORK_HEADER` and `CF_WORK_BODY`, keyed by block ID |

Private cuts also require the committed recipient registrations and statement
frames. Cut installation writes the new head and its replay data in a
synchronous RocksDB batch. A restarted node serves retained `GetCuts` and
`GetWork` data from disk.

## Validating served data

- Rebuild a decoded registration batch in canonical order and check its
  `registration_root`.
- Check the registration record's height, cut ID and predecessor against the cut.
- Derive the work ID from its canonical header and check it against the database key.
- Validate each work body against its header before serving it.

## Retention

Archive nodes keep canonical history from the start of their store. Full and
pruned nodes retain bodies and compact records for the configured horizons.
Consensus validation uses the same rules in every mode. Snapshot transfers
and outstanding consensus reads can retain data beyond those horizons.
See [storage roles](../docs/operations/node-configuration.md#storage-roles).

`historical_cut` and `retained_work` report missing data when a record has
been pruned. `retained_horizon` reports the lowest height with complete
replay data. Range replies stop at a missing cut, and consumers can inspect the
node's advertised floors at `/v1/storage`.

## Bootstrapping

Direct replay requires a peer with all records above the local finalized head.
A peer can serve a replay from genesis only if it retains that range.

Snapshot recovery verifies the package against a locally trusted checkpoint,
restores it in an inactive database slot and verifies the required tail
before activation. The recovered node advertises its retained floor. To
advertise earlier archive coverage, it must independently replay and verify
the missing history.

History is exchanged over the authenticated
[P2P transports](../docs/operations/networking-readiness.md#p2p-transport).
