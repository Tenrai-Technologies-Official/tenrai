# Committee and stake

The public profiles allow up to 64 active validators. At an epoch boundary,
TRAIDAG selects eligible validators by descending stake, then validator ID.
Weight is the self-bond plus eligible delegations. The committee is fixed by
the finalized snapshot two cuts before the epoch begins.

Let `E` be total eligible weight and `S` the selected committee weight. The
committee must cover at least 80% of `E`. A quorum requires
`floor(2 × E / 3) + 1` weight. This same threshold applies when some members
are offline. If there is insufficient weight for a quorum, finalization
waits for the eligible signers.

## Rotation and withdrawals

A successor that falls short of coverage or quorum capacity extends the
sitting committee. The protocol retries at the next epoch boundary.
Other invalid successor states fail validation.

An exit request stays bonded while the position contributes to the committee
in office. Release begins after an eligible successor's snapshot accounts for
the request. Withdrawal waits for the later of the ten-day request delay
and the evidence window measured from the effective exit.

Accepted equivocation evidence burns the validator's self-bond and 10% of the
affected delegated principal under the release rules. Exiting and unbonding
positions remain subject to evidence covering their signing period. The
evidence window and withdrawal checks keep the same principal from being both
withdrawn and slashed.

## Coverage monitoring

```sh
python3 scripts/committee_coverage.py http://127.0.0.1:28701
```

The script summarizes public validator state for operators. It reports
coverage of the largest 64 eligible validators and returns an exit status of
0 (OK), 1 (warning), 2 (critical) or 3 (unavailable). Check coverage before
taking a validator offline or requesting stake exits. Only the certified
epoch snapshot determines the consensus committee.
