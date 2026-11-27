# Transaction and work-body resource limits

Every limit below is part of block validity unless marked as local policy.

## Consensus limits

| Resource | Limit |
| --- | ---: |
| Work body | 46 KiB (47,104 bytes) |
| Transaction wire encoding, including witnesses | 46 KiB (47,104 bytes) |
| Inputs per transaction | 8 |
| Outputs per transaction | 8 |
| Witnesses per transaction | 10 |
| Operation bytes per transaction | 10,000 |
| Transactions per work body | 10 |
| Authorizations per work body | 10 |
| Transparent payload across a work body | 1 KiB (1,024 bytes) |
| Work payload mass | 96,000 units |

The work-body byte limit is authoritative. Length fields are checked before
memory allocation or payload decoding.

## Deterministic mass

Byte limits alone do not price signature verification and UTXO state changes.
Tenrai therefore applies a second consensus limit:

```text
transaction_mass = serialized_transaction_bytes
                 + 2 * input_count
                 + 3 * output_count
                 + 4 * witness_count
                 + 5 * operation_bytes
                 + 6 * transparent_payload_bytes

work_payload_mass = 1 + 2 * parent_count + sum(transaction_mass)
```

The formula uses unsigned checked integer arithmetic and includes witness
bytes. A work body must satisfy both its byte limit and its mass limit.
Transaction fees are compared to mass without floating-point rounding.

## Transaction payloads

An individual opaque payload is capped at 1,024 bytes by the canonical
transaction encoding. The sum of transparent payload bytes in a work body is
capped at 1,024 bytes. Payload data is canonical transaction-body data, affects
the transaction ID, and is committed by the work payload root. Nodes store it
as bytes and never parse, render, load, or execute it.

The field is suited to compact public metadata or application commitments. It
is not a file store. Models, datasets, media, traces, private records, and
programs belong off-chain behind content hashes or in a separately specified
typed protocol object.

An empty payload has one canonical zero-length encoding.

## Local admission policy

Consensus bounds do not replace node resource policy. Public nodes require a
byte-bounded mempool, minimum relay feerate, fee-density template selection,
replacement and expiry rules, and per-peer relay quotas. Local policy may
decline relay or mining work; it cannot make a consensus-valid block invalid.

## Extension boundary

Executable transaction forms, compute commitments, and proof lanes require
their own typed encoding, exact resource meter, fee model, and activation rule.
They do not reinterpret the opaque payload field.
