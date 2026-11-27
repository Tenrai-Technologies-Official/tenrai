# Difficulty control

Tenrai derives proof-of-work targets from finalized TRAIDAG state. Work headers
carry no consensus timestamp, and a node's wall clock, time zone, locale, or
hardware cannot change a target or state transition.

Genesis commits the starting profile. The controller state and its target
are committed by every certified cut. A miner receives the target from the
finalized anchor it builds on; peers independently derive and verify it before
accepting work.

## Operating profiles

| Profile | Work rate | Cut cadence | Expected work/cut | DAA half-life |
| --- | ---: | ---: | ---: | ---: |
| Mainnet and Testnet | 50 BPS | 2.5 s | 125 | 22,500 work blocks / 450 s |
| Testnet100 | 100 BPS | 1.5 s | 150 | 45,000 work blocks / 450 s |

The cadence supplies the profile's expected work count; it is not a consensus
clock. A delayed cut does not make a node use its local time to retarget. BFT
cut cadence is therefore a separate network and operations requirement.

## Finalized-cut DAA

The controller retains 96 finalized anchor buckets. Registered work is charged
to the anchor declared by the work block. Every bucket counts once, in anchor
order after its registration window has passed. A bucket without registered
work contributes nothing, so cuts without miners leave the target where it is.

A long cut can fill an anchor without a change in hashrate. One full bucket
therefore counts at close. Two consecutive full buckets trigger the
saturation rule: the second adds three times its surplus immediately and
still contributes its count at close.

Each anchor has one fixed aggregate registration limit: 250 blocks for the
release profile, twice the expected work of a cut, and 256 for Testnet100, the
most one settlement index page holds. Reusing an older valid anchor across
many cuts cannot multiply registered work in the controller. A later release
of withheld work is still charged to that same cap. Capacity saturation
suppresses only a positive shortfall contribution; it cannot make the target
easier. One saturated registration batch can be the backlog of a single long
cut, so it marks only the newest bucket; when the next batch is saturated too,
work is waiting and every open bucket is marked. The accumulated error stops where the target reaches the maximum
target or 1, so time at a limit is never owed back. These are finalized-work
bounds, not a claim to measure raw arrival rate with consensus time.

Target updates use fixed-width integer arithmetic, explicit floor division,
and a pinned fixed-point exponential approximation. Floating point and host
time are not inputs. The normative implementation is
`crates/traidag/src/daa/`; serialized controller state is checked before it is
installed or replayed.

## Genesis calibration

`tenrai-release difficulty-target` derives the initial target from the
declared TenQ hashrate, starting work-block rate and proof-of-work limit.
The manifest carries these integer inputs. The node recomputes the target
during genesis validation and rejects a mismatch.
