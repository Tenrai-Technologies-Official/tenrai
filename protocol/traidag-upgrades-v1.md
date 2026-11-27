# Protocol upgrades

The genesis rule set fixes the network identity. A scheduled upgrade changes
validation from a specified cut height. Existing cuts, the chain ID and
the genesis ID stay valid.

## Rule sets and the schedule

A rule set is a consensus profile with its protocol version. It is named by its `RuleSetId`, the
protocol version and the parameter hash. Every cut commitment, state commitment and finalized head
carries the `RuleSetId` of its height.

A network's `RuleSchedule` is its genesis rule set followed by upgrades, each an activation height
and a rule set. The cut at height h follows the last rule set whose activation height is at most h.

```
genesis rule set     heights 0 to H1 - 1
upgrade 1            from H1
upgrade 2            from H2 > H1
```

- The schedule of each public network is compiled into the release (`MAINNET_UPGRADES`,
  `TESTNET_UPGRADES`, `TESTNET_100_UPGRADES` in `primitives::params::consensus`), each upgrade naming
  a known parameter set and a protocol version. A development genesis manifest may add upgrades in
  its `upgrades` field; public networks refuse those.
- Activation heights are above zero and increase. The network, the chain ID, the work profile ID and
  the base registration and controller identifiers never change. The protocol version strictly
  increases.
- An upgrade cannot lower a block, transaction, registration, execution, queue or snapshot limit,
  nor the number of stake positions one validator may hold (positions over validator records).
  Work admitted under the rules before has to fit the new ones as it is, and history stays readable
  with the bounds of the last rule set. An upgrade that wants a lower limit has to bring a rule for
  what no longer fits.
- Each upgrade gets its own difficulty controller segment and registration profile identifier:
  the hash of the identifier before it and the activation height.
- Every node of a network holds the same schedule, so none of this depends on a node's clock, its
  peers or its local settings.

The schedule digest binds the genesis ID and, in order, the height, protocol version and parameter
hash of every upgrade. `tenraid genesis` prints it with the upgrades.

## Days, epochs and intervals

Epochs, emission intervals and the accounting interval are days of the chain. A `DayCalendar`
holds where each rule set's days begin. An upgrade may activate at any height. The day in progress
ends where the rules before it put its end, and from there the new day length counts. Epoch numbers,
emission intervals and stored heights such as unbonding ends therefore carry on unchanged.

A committee stays in office under the rules that froze it: those of the cut after its snapshot
source height.

## Checking a cut

Every check that compared a cut with its parent or with a single profile compares with the schedule
at the height of what it checks:

- A cut follows its parent in chain, predecessor, height and pacing slot, and names the rules of its
  own height. The cut that activates an upgrade names other rules than its parent.
- The certificate of a cut is a quorum of precommits on the protocol version of its height.
- Heads, state commitments, journals, certified cut records and checkpoints in storage are checked
  against the rules of their height.
- Consensus, availability and handoff messages are accepted for the rules of the height they are
  for, so messages for H - 1 and H pass around the boundary.

## The activation cut

The cut at H is produced by the new rules from the state the old rules left at H - 1. There is no
conversion step. What carries over:

| Part | At the activation cut |
| --- | --- |
| Difficulty | The controller moves to the upgrade's segment with H - 1 as its origin. The target carries over; the controller error is rescaled by the ratio of the half-lives, or reset when the initial target or the target limit differ. Anchors before H - 1 take no more work; their open buckets close on time and count zero. |
| Settlement | The settlement state is bound to the new limits. |
| Emission | The accounting is bound to the new manifest; the interval in progress ends on its day as described above. |
| Epochs and committees | Continue on the calendar; a new committee size applies from the epoch that freezes under it. |
| Blocks, transactions, fees | Checked under the rules of the cut that takes them. |
| Proof of work | Work mined on an anchor follows the rules of the cut after that anchor. |

Changes that need more, such as shrinking a limit or converting state, are written as a rule of the
upgrade that needs them.

## Blocks and transactions across the boundary

- A block is checked by the rules of the cut that registers it, and keeps those rules when a later
  cut executes it. A cut runs transactions registered under its own rule set or an earlier one of
  the chain, so a block registered at H - 1 runs in the cut at H. Work anchored before H - 1 can no
  longer register after H, so no block straddles the change.
- A rule set lists the transaction versions it still takes, each with the ledger rules hash it was
  signed for. A transaction signed before the upgrade stays valid after it unless an upgrade leaves
  its version out.
- When the next cut reaches H, the mempool weighs every waiting transaction under the new rules and
  checks its fee again. What the new rules refuse, or what no longer fits a block, leaves the pool.
- Templates follow the rules of the cut after their anchor.

## Unsupported upgrades

A node whose release does not know an upgrade keeps following the chain up to H - 1. When it
receives the cut at H, the cut names a protocol version later than its schedule has for that height.
The node then verifies the cut's certificate against the committee it computed itself. If validators
holding a quorum of the stake signed it, the network has moved to rules of a later release:

- the node stops following, refuses later cuts without replaying them, and never blames the peer;
- a validator stops voting;
- the log and `update_required` in `/v1/status` name the height and protocol version.

A cut with a certificate that does not verify is invalid peer data, as before. Only the committee can
stop a node this way, and only with a cut that continues the node's own head.

## Network

Each peer advertises its schedule digest and the activation height and
protocol version of its last rule set.

| Peer schedule | Node behavior |
| --- | --- |
| Same | Accept the schedule. |
| Behind | Keep the peer if its schedule ends at a rule set reached through the same activations. It falls behind after the first upgrade it lacks. |
| Ahead | Keep the peer, log the need to update once and expose the claim as `update_announced`. The local schedule stays in force. |
| Conflicting | Refuse a peer with a different rule history for the chain. |

Decoders size their bounds by the widest rule set of the schedule, and traffic allowances by the
largest of all of them; the exact limits of a height are checked after decoding.

## Local timing

Finality waits, the development validator's cadence, the pruned retention horizon and the TenQ
datasets a node prepares follow the rules of the height they serve. None of them is consensus.

## Storage, snapshots and bootstrap

- Recovery journals, recovered snapshots and compiled checkpoints are checked against the rules of
  their height, so a snapshot or checkpoint may lie after an upgrade.
- A snapshot bridge may cross upgrades; every link is verified with the rules of its height. The
  protocol version never decreases from its source to its target.

## API

- `/v1/status`: `protocol_version` and `params_hash` are those of the next cut; `next_upgrade` is the
  next change this release schedules (height, protocol version, parameter hash); `update_required`
  and `update_announced` as above. The fields are left out when they do not apply.
- `/v1/transactions/manifest` and `/v1/fees/quote` describe the rules of the next cut.

## Conformance

Check cuts and certificates on both sides of every activation. Tests cover
anchor retention, history and snapshot sync, the protocol calendar and the
halt at an unsupported rule-set boundary.
