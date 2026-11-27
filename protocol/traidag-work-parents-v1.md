# TRAIDAG work parents

A TRAIDAG work block declares a parent set in its body. The header's
`parents_root` commits to that set in the TenQ proof of work.

Ordering and finality come from registration, deterministic ordering and
certified cuts:

```text
parallel work production
  -> registration
  -> deterministic ordering / queue
  -> execution
  -> committee-certified cut
  -> finality
```

## What parents must never affect

A node applies the same rules before and after it receives the declared
parents. Those rules cover the following.

- registration eligibility
- queue ordering or execution order
- rewards or emission
- the DAA or the target
- TenQ validity
- transaction execution
- cut selection
- certificate validity
- finality

`RegisteredWork::admit` validates the body, the header binding, TenQ and the
registration window without a parent lookup.

## Fetch budget

Nodes resolve parent references within a local fetch budget.

`ParentSet` keeps its structural limits (at most `MAX_PARENTS` entries,
canonical order, no duplicates) because they make the encoding and
`parents_root` deterministic.

## What parents are for

Use parent references for local topology, propagation hints, monitoring and
explorer graphs.
