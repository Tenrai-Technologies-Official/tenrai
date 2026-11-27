# Atomic swaps with native HTLCs

Mainnet supports native HTLCs under protocol 2. A swap client coordinates
orders off-chain and independently verifies settlement on each chain.

## What expiry does

Expiry enables the refund owner's authorization path. It does not create a
transaction, pay a miner, or move a UTXO to another address by itself. The
refund owner can then sign and broadcast a refund transaction. This remains
possible after the deadline; there is no final deadline on the refund branch.
A client must create a fresh, bounded transaction validity interval when needed.

The wallet daemon provides an opt-in refund watcher. Register the specific funded
outpoint and an absolute fee cap, then run the daemon with `--auto-refund`:

```sh
tenrai-wallet native refund-watch register --file wallet.vault \
  --descriptor swap.json --outpoint TXID:VOUT --max-fee 0.001
tenrai-wallet daemon --file wallet.vault --auto-refund
```

Set `--max-fee` to the amount in TRAI the refund may spend on fees.
Registration requires the owned refund key and an authenticated proof of that
HTLC output. The refund consumes that output alone and pays only its committed
refund owner; the fee is deducted from it. The watcher never adds other wallet
inputs to meet its cap. An insufficient cap leaves the job waiting for attention.

The daemon must remain running, connected and unlocked. `--start-locked` and
`--unlock-for-seconds` control signing; polling never renews an unlock lease.
Startup still opens the encrypted vault with its normal credentials before an
optional signing lock. Bearer-authenticated RPC provides `wallet_lock`,
`wallet_unlock`, `wallet_state` and `refund_watch_register/list/status/cancel/forget`.
The CLI exposes the same job management under `native refund-watch`.

Signed jobs and the exact prepared transaction survive restart. The watcher
checkpoints before submission and reserves the input against other wallet
operations. It retries the same bytes after an ambiguous acknowledgement. New
automatic attempts use at most 200 inclusive cuts, additionally bounded by the
network's signed limits; this is wallet policy, not a consensus timeout. A
replacement requires the old interval to have ended and an authenticated proof
that the exact original output remains unspent. Missing or unavailable status
alone never releases the reservation. Cancelling stops future watcher actions;
it cannot retract bytes already delivered to a node.

A closed browser cannot provide this service. Preserve the descriptor, refund
key's wallet recovery data and watcher sidecar even when automation is enabled.
Restoring the ordinary key-address scan alone does not rediscover every native
lock. See [native UTXO conditions](native-utxo-locks-v1.md) for the lock and witness rules.

## Two-party SHA-256 HTLC protocol

1. The initiator generates a fresh, cryptographically random 32-byte secret `s`
   and computes ordinary `SHA256(s)`. Never reuse a swap secret. Exchange only
   its hash while negotiating the contracts.
2. The initiator funds the first HTLC with the participant as claim owner and
   the initiator as refund owner. Its deadline is the later of the two deadlines.
3. Before funding the second chain, the participant verifies the first funding
   output, amount, hash, claim/refund identities, deadline, chain/network and
   required finality. The participant then funds the opposite HTLC with the same
   hash, reversed roles and an earlier deadline.
4. The initiator independently verifies that second funding and finality before
   redeeming it with `s`. Broadcasting the redemption makes `s` public, including
   to mempool observers. Do not disclose it before the counter-contract is safe.
5. The participant extracts the revealed bytes, checks `SHA256(s)` itself, and
   redeems the first HTLC with its own signature before the later deadline.
6. If the exchange does not proceed, each party broadcasts the refund transaction
   for its own funded HTLC after that HTLC's deadline.

The claim branch requires both the secret and the designated recipient's
signature. Knowledge of a mempool preimage cannot redirect that output to a
different recipient. On Tenrai, a claim's entire signed validity interval ends
strictly before the refund height, and a refund interval starts at or after it.
The branches cannot both authorize the same transaction validity interval.

## Choosing deadlines and monitoring

Tenrai deadlines are finalized-cut heights, not Unix timestamps. Other chains
may measure block heights, median chain time or another consensus clock. Numeric
heights on two chains must never be compared directly. Nominal cut intervals are
planning estimates, not guarantees of elapsed time.

The time between the second contract's expiry and the first one's expiry must
cover the relevant chains' finality, observation, signing, broadcast, inclusion,
fee congestion and realistic outages. Reject negotiations with insufficient
margin. Choose confirmation requirements and timing for the actual pair and
deployment conditions; this document does not prescribe one universal timeout.

Keep the claim/refund destinations and descriptor visible in the review, reserve
pending inputs, retain and retry the exact signed wire after an ambiguous submit,
and refresh from authenticated finalized state before creating a replacement.
Maintain the ability to pay an adequate fee. Tenrai transaction validity is
bounded: a saved presigned refund is not valid indefinitely. If its interval
expires, the owner can create a new refund using the same descriptor and key.

The client should monitor both chains independently, persist public recovery
data durably, and recheck pending outcomes after restart. A monitoring outage
does not extend the counterparty's deadline. A refund remaining recoverable
does not mean an offline client has already broadcast it.

## Interoperability and tests

Native HTLC claims enforce exactly 32 raw preimage bytes, matching common
SHA-256 atomic-swap contracts. Both legs must enforce compatible preimage
predicates: a hash alone does not reveal the secret's length. Allowing a longer
secret on just one leg can permit a one-sided redemption and a refund on the
other leg. Standalone native hashlocks permit 1 through 64 bytes and have no
refund branch; they are not the swap HTLC primitive. Tenrai signatures are ML-DSA-65;
the other chain can use its own signature scheme. Tenrai does not execute
Bitcoin Script, provide an adaptor-signature swap protocol, or implement a
counterparty chain adapter merely by sharing the SHA-256 secret.

Qualify a complete pair with success, either party aborting, wrong amounts or
identities, mismatched hashes, insufficient deadline separation, premature
refunds, expired claims, delayed finality, replay, ambiguous submissions,
insufficient fees, restart/recovery and changed counterparty-chain history.
Local HTLC tests and golden vectors cover the Tenrai leg; a real two-chain
swap test remains necessary for each external-chain adapter.

Primary protocol references:

- [Decred's atomic-swap tools](https://github.com/decred/atomicswap) describe
  contract auditing, staggered deadlines, secret extraction and refund transactions.
- [DCRDEX atomic settlement](https://github.com/decred/dcrdex/blob/master/spec/atomic.mediawiki)
  describes the two-contract sequence and recipient authorization.
- [BIP 199](https://github.com/bitcoin/bips/blob/master/bip-0199.mediawiki) discusses
  HTLC construction; Tenrai's own canonical encoding and height rules are in
  `native-utxo-locks-v1.md`.
