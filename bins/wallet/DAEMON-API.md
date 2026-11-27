# Wallet daemon API

The daemon serves JSON-RPC 2.0 on `POST /v1/rpc` and WebSocket events on `/v1/ws`.
Use `Authorization: Bearer <token>` for both.
See [Daemon](README.md#daemon) for startup options and the token file.

## Calls

```json
{"jsonrpc":"2.0","id":1,"method":"send","params":{"to":"trai1...","amount":"1.25","request_id":"withdrawal-8812"}}
{"jsonrpc":"2.0","id":1,"result":{"kind":"payment","to":"trai1...","amount":"1.25000000","fee":"0.00012340","fee_per_mass":"2","transaction":"<96 hex>","submitted":true}}
```

Use TRAI amounts as strings with up to eight decimal places. Send an object
for `params`. The daemon rejects unrecognized fields.

| Method | Params | Result |
| --- | --- | --- |
| `status` | | Network, service, account, `live`, heights, `node_synced` and `node_behind_by` (null when the service cannot tell), address and output counts, `pending_sends` and `pending_compounds`, automatic settings |
| `balance` | `funded`, `addresses` | Totals as in `balance`; `funded` adds funded addresses, `addresses` reads any addresses into `queried` |
| `addresses` | `branch`, `funded` | Tracked addresses with branch, index, label, balance, outputs, `used` |
| `new_address` | `label` | A receive address no earlier call returned |
| `receive` | | The first unused receive address |
| `set_label` | `address`, `label` | Sets or, with `null`, removes a receive address label |
| `validate_address` | `address` | `valid`, canonical address, `verification_words`, `mine`, branch, index, label |
| `outputs` | `address`, `largest` (1 to 10,000) | Spendable outputs; `largest` keeps that many of the largest no pending send holds, largest first |
| `history` | `limit` (50, at most 1,000) | As `history` |
| `received` | `since_height`, `change` | Outputs paid after `since_height` with [details](README.md#payment-details); `indexed_height` is the next `since_height` |
| `incoming` | | Unconfirmed incoming payments |
| `pending` | | Pending sends with kind, amount, fee, validity |
| `transaction` | `transaction` | Lifecycle, both confirmation counts, outputs and [details](README.md#payment-details); for own pending sends also kind, amount and fee |
| `send` | `to`, `amount`, `fee`, `payload_hex` or `payload_text`, `dry_run`, `request_id`, `subtract_fee`, `compound_first` | The reviewed transaction with `transaction`, `fee` and `submitted`; with `compound_first` the call returns after the compounds are final and the payment is sent |
| `send_many` | `recipients` (objects with `address`, `amount` and optional `payload_text`), `fee`, `max_fee`, `payload_hex` or `payload_text`, `dry_run`, `request_id`, `subtract_fee`, `compound_first` | As `send` |
| `quote_send_many` | `recipients`, `fee`, `payload_hex` or `payload_text`, `subtract_fee` | Unsigned `amount`, `fee`, `mass`, `inputs`, `valid_until`, `unsigned: true`, `submitted: false`; creates no transaction or input reservation |
| `sweep` | `to`, `fee`, `dry_run`, `request_id` | `transactions` |
| `burn` | `amount`, `fee`, `dry_run`, `request_id` | As `send`; the amount goes to the burn address and leaves the supply for good |
| `compound` | `fee`, `dry_run` | `transactions` |
| `positions` | | Stake positions |
| `validators` | | The validator set with state, stake and commission, and the minimum stake |
| `stake` | `validator`, `amount`, `fee`, `dry_run` | As `send` |
| `unstake`, `withdraw` | `position`, `fee`, `dry_run` | As `send` |
| `rescan` | `depth` (1,000 when left out, at most 10,000) | `depth`, `added`, `addresses` |
| `proof_request` | `address`, `valid_for` (600 seconds when left out) | A [proof request](README.md#verification-words-and-ownership-proofs) with a fresh challenge |
| `prove_address` | `request` | The proof; the address must be one the wallet tracks |
| `verify_address_proof` | `proof`, `request` | `valid`, address, network, `verification_words`, challenge, `expires_at`; or `valid: false` with `reason` |
| `subscribe` | `events` (all when left out) | `subscription`; WebSocket only |
| `unsubscribe` | `subscription` | `unsubscribed` |

For `send_many`, `max_fee` sets an exact TRAI ceiling before signing and
binds the ceiling to `request_id`. It is incompatible with
`compound_first`. A recorded fee-cap rejection returns
`outcome: never_signed` with the request ID, scope and cap. That ID cannot
produce a signed transaction on retry.

A retry of an ID with recorded transactions returns those transactions
with `"duplicate": true`. See [request IDs](README.md#request-ids).

| Code | Meaning | Retry |
| --- | --- | --- |
| -32700, -32600 | Not a JSON-RPC 2.0 call with a string or number id | no |
| -32601 | Unknown method | no |
| -32602 | Invalid params, address, amount, fee, label or request id | no |
| -32000 | Refused by the wallet, such as insufficient funds | no |
| -32001 | Service unreachable or busy, or its node is not synchronized | yes |
| -32002 | Submission outcome unknown; the outputs stay reserved and the wallet sends the transaction again while the node does not know it. Retry only with the same `request_id` | no |
| -32003 | Another operation holds the vault | yes |
| -32004 | The service refused this submission attempt; a prior uncertain attempt still needs reconciliation. The request id keeps its original signed transactions | no |

`error.data.retryable` carries the last column.

## Events

```json
{"jsonrpc":"2.0","id":1,"method":"subscribe","params":{"events":["unconfirmed","finalized","balance"]}}
{"jsonrpc":"2.0","method":"event","params":{"subscription":1,"type":"finalized","data":{"address":"trai1...","label":"customer-17","height":8812,"received":"1.25000000","payments":[{"transaction":"<96 hex>","output":0,"amount":"1.25000000","source":"regular","own":false,"payload_hex":"6f72646572","payload_text":"order","senders":["trai1..."],"payload_read":true}],"spent_outputs":0,"balance":"1.25000000","outputs":1}}}
```

| Type | When | Data |
| --- | --- | --- |
| `unconfirmed` | A payment to the wallet reached the mempool | `transaction`, `address`, `label`, `amount` and the [details](README.md#payment-details) |
| `removed` | It left the mempool unconfirmed | `transaction`, `reason` |
| `finalized` | An address of the wallet changed in a finalized cut | `address`, `label`, `height`, `received`, `payments` with details, `spent_outputs`, `balance`, `outputs` |
| `confirmed` | An unconfirmed payment became final | `transaction` |
| `confirmations` | A payment reached `--confirmations` cut confirmations | `address`, `label`, `height`, `confirmations` and the payment as in `finalized` |
| `balance` | Balance, available or unconfirmed total changed | `balance`, `available`, `unconfirmed_incoming`, `outputs`, `pending_sends`, `finalized_height` |
| `sent` | The daemon submitted a transaction | As the `send` result |
| `status` | A pending send changed lifecycle | `transaction`, `lifecycle`, `block`, `registered_cut`, `finalized_cut`, `failure` |
| `settled` | A pending send became final or expired | `transaction`, `kind`, `outcome`, `amount`, `fee` |
| `address` | `new_address` handed out an address | As `new_address` |
| `live`, `reconnecting`, `resync`, `watching` | Socket state towards the service | Service, address count, delay, reason |
| `resync_required` | This client fell behind and missed events | `missed`; read `balance` and `received` again |

After `resync_required` or a restart, call `received` with `since_height`
set to the last `indexed_height` to collect missed payments.
