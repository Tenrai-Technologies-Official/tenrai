# Work registration and execution

Work blocks name a finalized anchor and enter the ledger in three stages.

1. The availability round certifies the work bodies that the validators hold.
2. The cut registers eligible work from that outcome and the predecessor's
   availability queue. Work can be admitted and registered in the same cut.
3. A subsequent cut executes a bounded prefix of its predecessor's
   registration queue. Its certificate finalizes the resulting state.

## Registration

Candidates are the union of newly admitted work and eligible predecessor
entries. Evaluate candidates in canonical registration priority, derived
from the anchor, predecessor cut and block ID. Each entry must fit the
anchor's remaining capacity and the registration and execution-queue limits.
Unselected eligible entries remain in the availability queue. A cut removes
the work it registers and any entries that have become ineligible.

Each work header binds the parent set, payload, mass, reward lock and work
anchor. The node validates TenQ and the canonical transaction and witness
encodings before accepting work. Parent references provide relay hints
without imposing an ancestry fetch dependency.

The 96-cut anchor window and the per-anchor capacity bound influence
registration. The registered work counts toward that anchor's difficulty and
reward settlement.

## Execution and storage

The executable prefix comes from the predecessor's registration queue. The
node bounds it by block count, encoded bytes, mass and authorizations. This
lets it prepare the prefix while the next availability round is running.
The cut appends new registrations for later execution.

Both queues and the work status changes are committed together with the cut.
A node that lacks a required body waits to validate the cut until it obtains
the authenticated bytes. Nodes can retrieve a body once when the proposal
admits and registers it together. Installation updates both queues atomically.

See [capacity](traidag-capacity-v1.md), [difficulty](difficulty-requirements.md)
and [history serving](traidag-history-serving-v1.md).
