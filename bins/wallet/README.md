# Tenrai CLI Wallet

`tenrai-wallet` is Tenrai's non-custodial CLI wallet. Keys, recovery words and
passwords stay on the machine. It connects to a Tenrai node or a Tenrai API
endpoint and uses the same transaction rules as the web wallet.

## Quick start

```
tenrai-wallet
```

On first launch, choose a password to create the vault and record the 24
recovery words it displays. Unlock the vault to open the wallet menu.

Use `tenrai-wallet <command> --help` to list options for a command.

| What | Default | Change it with |
| --- | --- | --- |
| Network | `mainnet` | `--network testnet`, `testnet100` or `development` |
| Custom genesis | Built-in network trust root | `--genesis-manifest FILE` on test networks |
| Wallet file | `%LOCALAPPDATA%\Tenrai\wallet\<network>\wallet.vault` on Windows, `~/.tenrai/wallet/<network>/wallet.vault` elsewhere | `--file` |
| Password | Typed at the prompt | `--password-file`, `--password` or `TENRAI_WALLET_PASSWORD`, or a `<wallet file>.pass` beside the wallet |
| Service | This machine's node, and the public Tenrai API while no node answers here | `--service`, `--fallback`, or the menu under Tools, "Node or API" |
| Settings | `<wallet file>.settings.json`, written on first use | Edit the file; the command line wins |
| Output | Lines for reading on a terminal, `key=value` lines when a program reads them | `--output human`, `text` or `json` |

Use the same vault from the menu, individual commands or the daemon.

```
tenrai-wallet balance
tenrai-wallet receive
tenrai-wallet send --to '<address>' --amount 1.25 --wait
tenrai-wallet history
tenrai-wallet daemon
```

Run `tenrai-wallet init` to create a vault from the command line. Use `--wait` to
follow a payment through finalization.

## Coin inventory cache

Native commands and the daemon keep a private coin inventory across runs. The
cache is keyed by the canonical vault path, full wallet identity, trusted chain
and genesis, and account. On open, the wallet validates the metadata and streams
the local rows. It reports a complete balance after a forward refresh. Missing
history or invalid cache data triggers a rebuild.

`rescan` rediscovers addresses and reloads the coin inventory. One process can
open each account cache at a time. Use the daemon RPC while the daemon owns it.

`TENRAI_WALLET_COIN_CACHE_DIRECTORY` selects an existing absolute cache directory. Otherwise the
wallet uses the operating system's local cache location. `TENRAI_WALLET_COIN_CACHE_MAX_BYTES` caps
the database together with its conservative rollback-journal allowance (at most 128 GiB by default,
subject to free space). `TENRAI_WALLET_COIN_CACHE_RESERVE_BYTES` preserves volume headroom, and
`TENRAI_WALLET_MAX_CACHED_OUTPUTS` optionally limits the output count. A reached limit leaves the
inventory incomplete. This rebuildable cache is separate from operational journals and payment receipts.

## Vault

| Item | Value |
| --- | --- |
| Recovery phrase | English BIP-39, 24 words |
| Vault encryption | Argon2id and XChaCha20-Poly1305 |
| Key derivation | `TENRAI-HD-v1`, hardened ML-DSA-65 paths per account, branch and index |
| Recovery passphrase | Optional second secret, read from `--passphrase-file`, never stored |
| Password | At least 12 bytes when typed. Read from `--password-file`, then `--password` or `TENRAI_WALLET_PASSWORD`, then `<wallet file>.pass`, and asked for on a terminal otherwise |
| Wallet file | 103 bytes, `TRAISEED1`, holds only the encrypted seed; the web wallet stores and exports the same file ([format](../../protocol/wallet-file-v1.md)) |

A different recovery passphrase derives a different wallet. `init` and `import`
print and store the expected `recovery_fingerprint`. Later opens check that
fingerprint. The menu prompts for a recovery passphrase only if the wallet uses one.

```
tenrai-wallet init
tenrai-wallet init --generate-password
tenrai-wallet init --file second.vault --password-file second.pass
tenrai-wallet export-vault --out backup.vault
tenrai-wallet import --from-vault tenrai-wallet.vault
```

`init` asks for the new password twice. `--generate-password` writes a random one to
`<wallet file>.pass`, readable by this user only, for a wallet that has to open unattended, such
as a daemon's. A wallet file is never replaced: `init` and `import` refuse a file that exists.
`--password` on the command line is visible to other programs on the machine and stays in the
shell history; prefer the prompt or a password file.

`import --from-vault` opens a file saved by the web wallet or by `export-vault` with the password in
`--password-file` and writes a private copy with that password. The menu has both as "Restore a
wallet from a wallet file" and Tools, "Export the wallet file"; there the export gets a new
password.

## Connecting

```
tenrai-wallet info
tenrai-wallet info --service public
tenrai-wallet balance --fallback none
tenrai-wallet info --service https://api.example.org --identity '<64-hex>'
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--service` | the wallet's settings, else `node` | `node` is this machine's node at `127.0.0.1:28701` (with `--network testnet` 28706, `development` 28711), `public` the public Tenrai API at `https://api.tenrai-technologies.org`, anything else a host, `HOST:PORT` or a URL |
| `--fallback` | the wallet's settings, else `public`; none for the daemon | Used while the service cannot be reached or stays busy, never after a failed check: `public`, `node`, a URL, or `none` to switch it off |
| `--ignore-payloads` | the wallet's settings, else off | Payments arrive in full, but no payload is decoded or shown; rows carry `"payload_ignored": true` |
| `--send-when-not-synced` | the wallet's settings, else off | Send while the node is not synchronized with its peers, as on a new chain or a lone test node |

The CLI falls back to the public API when it cannot reach the local node. The
public API sees the queried addresses. The daemon retries its configured service
unless you set a fallback.

By default, sends require a synchronized node. CLI sends wait up to
30 seconds for synchronization. The daemon returns `-32001` immediately
so callers can retry.

`<wallet file>.settings.json` keeps the choice of one wallet; the command line wins over it. It is
written with every entry when the wallet is first used, the menu saves a service chosen there, and
Tools, "Node or API" switches an open wallet to another service of the same chain. Commands that
need no wallet, such as `info`, `status` and `validators`, follow the settings and the pinned
identities of the usual wallet when there is one.

```json
{
  "service": "node",
  "fallback": null,
  "ignore_payloads": false,
  "send_when_not_synced": false,
  "fingerprint": "TRAI-1667-C382"
}
```

On first contact the wallet reads the service key, checks that it hashes to the identity the
service names and pins it in `<wallet file>.nodes.json` (or `--trust-file`). Every later request
carries a fresh nonce, and every answer must be signed by that key over the chain id, method, path,
request and response. A changed key is refused until its entry is removed by hand. `--identity`
pins the key before the first contact. A service on another network than `--network` is refused
with the option to pass.

Plain HTTP to another machine keeps answers signed, but the queried addresses are visible on the
path; the wallet prints a note when it connects that way.

## Modes

| Mode | Start |
| --- | --- |
| Menu | `tenrai-wallet` or `tenrai-wallet interactive`, for people: everything is asked for, and every transaction is shown for approval |
| Commands | `tenrai-wallet <command> ...`, one action per run, for people and scripts |
| Daemon | `tenrai-wallet daemon`, JSON-RPC over HTTP and WebSocket for exchanges, shops and pools, see [Daemon](#daemon) |

| Task | Menu | Command | Daemon method |
| --- | --- | --- | --- |
| Create or restore a wallet | First start, or the start menu | `init`, `import` | |
| Balance, receive address, new address | 1, 2, 3 | `balance`, `receive`, `new-address` | `balance`, `receive`, `new_address` |
| Send, send to several, sweep, compound | 4, 5, 7, 8 | `send`, `send-many`, `sweep`, `compound` | `send`, `send_many`, `sweep`, `compound` |
| Transactions, payments since a height | 6, Tools 4 | `history`, `received` | `history`, `received`, `incoming`, `pending` |
| Transaction status | 9 | `status` | `transaction` |
| Live payments | 10 | `watch` | WebSocket events |
| Stake, unstake, withdraw, positions | Staking 1 to 6 | `stake`, `unstake`, `withdraw`, `positions`, `validators`, `reward-address` | `stake`, `unstake`, `withdraw`, `positions`, `validators` |
| Run a validator | Staking 7 to 11 | `validator-register`, `validator-exit`, `validator-rotate`, `validator-commission`, `validator-key-export`, `validator-heartbeat` (manual recovery) | |
| Addresses, labels, outputs, rescan | Tools 1, 2, 3, 5 | `addresses`, `outputs`, `address-mode` | `addresses`, `set_label`, `validate_address`, `outputs`, `rescan` |
| Verification words, ownership proofs | Tools 12, 13, 14 | `address-words`, `proof-request`, `prove-address`, `verify-address-proof` | `proof_request`, `prove_address`, `verify_address_proof` |
| Burn | Tools 15 | `burn` | `burn` |
| Recovery phrase, wallet file copy | Tools 8, 9 | `export-recovery`, `export-vault` | |
| Multisig | | `multisig-*` | |

## Commands

Every command works without options on the usual wallet. The online ones also take `--file`,
`--password-file`, `--passphrase-file`, `--service`, `--fallback` and `--account`; `--network` and
`--output` go before or after the command.

| `--output` | Prints |
| --- | --- |
| `human` | Aligned lines for reading, the default on a terminal. A payment shows its type, recipient, verification words, amount, fee, total and transaction ID |
| `text` | `key=value` lines with every field, the default when the output goes to a file or another program |
| `json` | One JSON document with every field; `watch` prints one object per line |

| Command | What it does |
| --- | --- |
| `init`, `import` | Create a wallet, or restore one from its 24 words (`--mnemonic-file`) or a wallet file (`--from-vault`) |
| `export-vault` | Write a copy of the wallet file to `--out`, for the web wallet or another machine |
| `address`, `addresses` | Derive addresses offline for a network, account, branch and index |
| `address-words` | The six [verification words](#verification-words-and-ownership-proofs) of an address or payment URI |
| `proof-request` | Write a request that asks the owner of `--address` to prove it, answerable for `--valid-for` seconds (600) |
| `prove-address` | Answer `--request` with the key of the requested address and write the proof to `--proof` |
| `verify-address-proof` | Check `--proof`, with `--request` also that it answers that request; exits with 1 when it does not hold |
| `receive` | The main address; with `address-mode fresh`, the first receive address that is unused, unpaid and not handed out by `new-address`; `--qr` prints it as a QR code |
| `new-address` | A receive address no earlier call returned, with an optional `--label` and `--qr` |
| `balance` | Finalized balance, outputs held back by pending sends, change on its way back and unconfirmed incoming payments; `--funded` lists funded addresses, `--address` (repeatable) reads any address |
| `outputs` | Spendable outputs with amount, source, height and whether a pending send holds them; `--address` filters, `--largest N` keeps the N largest no pending send holds |
| `history` | Unconfirmed incoming payments and pending sends first, then finalized transactions with confirmations; payments in carry their [details](#payment-details) |
| `received` | Every output paid to the wallet after `--since HEIGHT`, oldest first, with confirmations and [details](#payment-details); `--change` adds returning change |
| `send` | Pay an address or payment URI, with an optional `--payload-hex` or `--payload-text`; `--subtract-fee` takes the fee out of the amount |
| `send-many` | Pay several recipients atomically with repeated `--recipient ADDRESS=AMOUNT`, or `ADDRESS=AMOUNT=PAYLOAD` for a recipient's own payload text; `--subtract-fee` takes the fee out of the amounts in equal shares |
| `multisig-member`, `multisig-create`, `multisig-inspect` | Export a derived public member key, then create or inspect a 2-of-3 or 3-of-5 descriptor |
| `multisig-build`, `multisig-consolidate-build`, `multisig-package-inspect`, `multisig-sign`, `multisig-combine`, `multisig-submit` | Build a threshold payment or self-paying consolidation package; review, sign, combine and submit it |
| `sweep` | Send everything spendable, from every address, to one address |
| `burn` | Pay `--amount` to the burn address, which no key can spend; the coins leave the supply for good. Asks first; `--yes` skips the question and is required without a terminal |
| `compound` | Merge the outputs of each address that holds more than one into a single output of that address |
| `address-mode` | `single` keeps payments and change on the main address, `fresh` uses a new address for each |
| `stake`, `unstake`, `withdraw` | Bond with an eligible validator, start unbonding, return the principal once withdrawable |
| `positions`, `validators` | Stake positions of the wallet, and the validator set |
| `validator-register`, `validator-exit`, `validator-rotate`, `reward-address` | Register and manage a validator, rotate its consensus key, and change a position's reward address; unbond the reported self-bond with `unstake` after an exit |
| `validator-key-export` | Encrypt the reserved consensus key for `tenraid`; use the account and key index from registration or rotation |
| `validator-heartbeat` | Publish a heartbeat manually for recovery or diagnosis. A configured `tenraid` validator submits routine heartbeats itself |
| `status` | One transaction: lifecycle, cut and work confirmations, outputs and [details](#payment-details); `--wait` follows it until final or failed |
| `watch` | Live payments, finalized changes, balance changes and pending sends |
| `daemon` | Run as a service with a JSON-RPC and WebSocket API |
| `interactive` | The menu; every transaction is shown for approval before it is submitted |
| `export-recovery` | Print the recovery phrase, only with `--i-understand-this-exposes-my-recovery-phrase` |

Options of `send`, `send-many`, `sweep`, `burn`, `compound`, `stake`, `unstake`, `withdraw` and the validator commands:

| Option | Default | Meaning |
| --- | --- | --- |
| `--fee` | `normal` | `minimum`, `normal`, `priority` from the live estimate, or a total in TRAI |
| `--dry-run` | off | Show the transaction and its fee without submitting; no signed bytes leave the wallet and nothing is reserved |
| `--wait` | off | Follow the transaction until it is final or failed |
| `--request-id ID` | none | `send`, `send-many`, `sweep`, `burn`: repeating an id returns the first result instead of paying again |
| `--compound-first` | off | `send`, `send-many`: when the amount needs more outputs than one transaction spends, compound them first, each address into outputs of its own, and pay once cuts finalized that; the interactive menu asks |

Every submission prints the transaction ID and the fee; `text` and `json` add the fee per mass,
mass, inputs and outputs.

```
tenrai-wallet --network testnet init
tenrai-wallet balance --service 127.0.0.1
tenrai-wallet send --to '<address>' --amount 1.25 --fee normal --wait
tenrai-wallet send-many --recipient '<address1>=1.25' --recipient '<address2>=2.50' --fee normal
tenrai-wallet new-address --label customer-17
tenrai-wallet watch --output json
tenrai-wallet balance --file other.vault --password-file other.pass
```

## Logging

| Option | Meaning |
| --- | --- |
| `-d`, `--debug` | Debug lines: every service request with status and time, scans, API calls |
| `--log-file FILE` | Also append the log to FILE |
| `--no-color` | Plain log lines |
| `RUST_LOG` | Replaces the filter, for example `RUST_LOG=tenrai_wallet=debug` |

Commands and the menu log to stderr and only with `-d` or `--log-file`. The daemon logs at info
level to stdout: start, scan result, socket state, incoming payments, finalized changes, balance
changes, sends, settlements and automatic sweeps.

## Addresses

| Mode | Receiving | Change |
| --- | --- | --- |
| `single` (default) | The main address, receive index 0; more with `new-address` | Back to the main address |
| `fresh` | A new receive address once the last one was paid | A new change address per payment |

```
tenrai-wallet address-mode fresh
```

One address keeps fees lower: after its first payment its key is in the chain's key registry, and
every later input from it carries a 3,310-byte referenced witness instead of 5,262 bytes. `fresh`
trades that for privacy.

Each account has a receive and a change branch. The first scan of an account, for example after
`import`, walks both until 100 addresses in a row have neither history nor funds. Later scans start
past the highest index found or handed out, which `<wallet file>.addresses.json` keeps together
with the labels of `new-address`, and look 20 further. A rescan, from the menu or the daemon, looks
1,000 further, or as far as asked up to 10,000; however deep it looks, the account then follows its
used addresses and the next 20.
One account tracks up to 10,000 addresses; use further accounts beyond that. Live watching takes
one socket per 512 addresses and the public API allows 4 per client, so larger accounts need a
node of their own.

## Verification words and ownership proofs

```
tenrai-wallet address-words '<address>'
tenrai-wallet proof-request --address '<address>' --request request.json
tenrai-wallet prove-address --request request.json --proof proof.json
tenrai-wallet verify-address-proof --proof proof.json --request request.json
```

Verification words are public and are not your recovery phrase. `init`, `import`, `address`,
`receive`, `new-address` and the send review show them as `verification_words`.
[address-verification-words-v1.md](../../protocol/address-verification-words-v1.md) and
[address-ownership-proof-v1.md](../../protocol/address-ownership-proof-v1.md) define both.

| Field | Request | Proof |
| --- | --- | --- |
| `type` | `tenrai-address-proof-request` | `tenrai-address-proof` |
| `version` | `1` | `1` |
| `address` | Address to prove | Same |
| `challenge` | 32 random bytes, lower-case hex | Same |
| `expires_at` | Unix seconds | Same |
| `public_key` | | ML-DSA-65 public key of the address, lower-case hex |
| `signature` | | ML-DSA-65 signature, lower-case hex |

`prove-address` looks through the first 10,000 receive and change addresses of `--account`.
Multisig addresses have no single key and cannot be proven this way.

## Sending

Coins are selected locally, the same way in the web wallet:

| Rule | Why |
| --- | --- |
| Pay from one address when any address can, and mix addresses only when none can alone | Inputs of one transaction link their addresses |
| Fewest inputs: the largest outputs until the amount is covered | Every input adds a witness, the bulk of the mass and the fee |
| The last input is the smallest one that still covers the amount | Less change, or none |
| Addresses whose key is already registered first, when that costs no extra input | Their witnesses are 3,310 instead of 5,262 bytes |
| Equal choices by outpoint | The same outputs give the same selection |

A payment that needs more inputs than one transaction may carry asks for `compound` or `--compound-first`. The fee
is `minimum`, `normal` or `priority` from the service's live estimate, or a total in TRAI; a fee
below the node minimum is refused before signing.

`send-many` uses the same payment transaction and sends every listed recipient atomically. Repeat
`--recipient ADDRESS=AMOUNT`; the wallet reserves one output for change, so the current
network limit of eight outputs allows up to seven distinct recipients. It validates every address,
amount, fee, input, output and mass limit before signing.

`--recipient ADDRESS=AMOUNT=PAYLOAD` gives that recipient its own payload text (everything after the
second `=`). The transaction then carries the recipients' payloads packed by
[recipient-payloads-v1](../../protocol/recipient-payloads-v1.md), each for its output: recipient `i`
is output `i`. They share the 1,024 bytes, and one payload for all (`--payload-text`,
`--payload-hex`) cannot be given as well.

The wallet verifies each signed input before submission. `--dry-run` prints the
review and stops before reserving inputs or returning the signed bytes.

After submission, `<wallet file>.pending.json` reserves the inputs until the
transaction finalizes, fails or expires after 1,800 cuts. A refused submission
releases them immediately. If the node has no record of the transaction, the
wallet retries the same signed bytes from the file every 30 seconds.

### Request IDs

Before submission the wallet stores the request ID, receipts and signed
transactions in the owner-only `.requests.json.sqlite3` database. Retrying
the ID restores the same signed transactions and any pending reservations.
The wallet resubmits only unexpired transactions unknown to the node. An
ID stays bound to its original payment after refusal or expiry. Use a new ID
only for a new, explicitly authorized payment.

The `.requests.json` file binds the database to this wallet and journal
generation. A missing, corrupt or mismatched database prevents processing
those request IDs. To back up or move a wallet, stop the daemon and other wallet
commands first. Copy the vault and its sidecars together, including
`.pending.json`, `.pending/`, `.requests.json`, `.requests.json.sqlite3`
and any SQLite rollback journal. Keep owner-only access controls. After
restoring an older backup, reconcile later withdrawals before restarting
automation.

The request archive keeps completed receipts for safe retries. By default it
can grow while the wallet volume has free space above its write reserve.
Set `TENRAI_PRIVATE_JOURNAL_MAX_BYTES` to enforce an explicit database quota.

Require `durable_request_ids: true` in the daemon's `status` before
automating `send`, `send_many`, `sweep` or `burn`. Private operations
identify retries by statement digest.

Payloads are opaque bytes up to the network limit (1,024 bytes). They are shown as text only when
they are clean UTF-8 without control, direction-changing, invisible, unassigned or piled-up
combining characters, the web wallet's rule, otherwise as hexadecimal. Nothing the service returns
reaches the terminal with control characters in it.

`--subtract-fee` spends exactly the given amounts: the recipients carry the fee in equal shares, the
first ones also the remainder, and the review shows what arrives.

## Multisig

Transparent multisig supports only 2-of-3 and 3-of-5 ML-DSA-65 member sets. A descriptor is a
canonical binary file containing sorted public keys; a payment package contains the descriptor,
the canonical transaction body, finalized input amounts and public partial signatures. It never
contains a recovery phrase, password or private key.

This example uses testnet. Use vaults and a service for that network.

```sh
tenrai-wallet --network testnet multisig-member --file member-a.vault --password-file member-a.pass --output json
tenrai-wallet --network testnet multisig-create --threshold 2 --member-public-key '<key-a>' --member-public-key '<key-b>' --member-public-key '<key-c>' --descriptor team.trmsig
tenrai-wallet --network testnet multisig-build --service https://api.example.org --descriptor team.trmsig --package unsigned.trmpkg --recipient '<recipient-address-1>=1.25' --recipient '<recipient-address-2>=2.50' --change '<change-address>'
tenrai-wallet --network testnet multisig-sign --file member-a.vault --password-file member-a.pass --package unsigned.trmpkg --signed-package a.trmpkg --account 0 --branch receive --index 0
tenrai-wallet --network testnet multisig-sign --file member-b.vault --password-file member-b.pass --package unsigned.trmpkg --signed-package b.trmpkg --account 0 --branch receive --index 0
tenrai-wallet --network testnet multisig-combine --package a.trmpkg --package b.trmpkg --combined-package complete.trmpkg
tenrai-wallet --network testnet multisig-submit --service https://api.example.org --package complete.trmpkg
```

Use `multisig-consolidate-build --descriptor team.trmsig --package consolidation.trmpkg` when
the address has too many outputs for a payment. It uses only finalized UTXOs and emits one normal
threshold output back to the same multisig address, less its fee. Sign, combine and submit the
package as above, then wait for the new output to finalize before spending it. `--max-inputs`
chooses the cap from 2 through 16 (16 by default).

Repeat `--recipient ADDRESS=AMOUNT` for each payment. Every signer reviews the package digest,
every output, the total, fee and validity height before signing.
For unattended signing, first run `multisig-package-inspect`, then pass that exact package digest
with `--approve-template`; the wallet writes the same review to stderr before it adds a signature.
`multisig-combine` accepts only byte-identical templates and rejects duplicate member signatures.
`multisig-submit` refuses incomplete packages before it contacts the service. The package review
shows its witness profile: the builders use a referenced threshold witness only when every member
key is registered at the same finalized snapshot as the selected UTXOs; otherwise they use inline
witnesses. `multisig-build` requires an explicit change address.

## Pending payments

Payments to the wallet that are still in the mempool are listed as unconfirmed. They never count
toward the balance and are never spent. `watch` reports them as `unconfirmed` when the service's
signed mempool snapshot shows them, `confirmed` once the finalized change arrives, and `removed`
with the reason (`expired`, `evicted`, `conflict`, `rejected`) when they leave the mempool
unconfirmed. Socket notifications are only prompts: every balance, change and pending payment the
wallet prints comes from a signed read. After a reconnect the wallet reads the changes it missed
and the current snapshot before it continues.

## Payment details

Incoming payments in `received`, `history`, `status`, `transaction` and the daemon events carry:

| Field | Content |
| --- | --- |
| `payload_hex` | The payload, or `null` when there is none |
| `payload_text` | The payload as text, only when it passes the rule under [Sending](#sending) |
| `senders` | Addresses whose outputs the transaction spent, while the node still knows them |
| `recipient_payloads` | For a payload that gives each recipient its own: `output`, `address`, `payload_hex` and `payload_text` per entry; a payment to this wallet is in the entry whose `output` is its own |
| `payload_read` | `false` when the transaction could not be read; ask `transaction` again later |
| `confirmations` | Finalized cuts since and including the one that executed it; one is already final |
| `work_confirmations` | Work blocks registered since then, up to 100,000; `null` when not read |

A payload comes from the sender: escape `payload_text` before it goes into HTML and give it to a
database only as a parameter.

## Daemon

```
tenrai-wallet daemon
tenrai-wallet daemon --file service.vault --password-file service.pass
```

JSON-RPC 2.0 on `POST /v1/rpc` and a WebSocket on `/v1/ws`; `GET /health` needs no token.
Without options the daemon serves the usual wallet on `127.0.0.1`. It runs unattended, so the
password comes from `--password-file`, `TENRAI_WALLET_PASSWORD` or `<wallet file>.pass`
(`tenrai-wallet init --generate-password` writes that file); on a terminal it is asked for.

| Option | Default | Meaning |
| --- | --- | --- |
| `--listen <IP[:PORT]>` | `127.0.0.1:28703`, testnet 28708, development 28713 | API address |
| `--token-file` | `<wallet file>.token` | Bearer token; created with a random 64-hex token when missing |
| `--allow-remote` | off | Required for a listen address outside this machine; put TLS in front of it |
| `--auto-compound N` | off | Compound every address that holds more than N spendable outputs; runs overlap until 128 compound transactions are open |
| `--auto-sweep-to ADDRESS` | off | Forward every finalized payment to ADDRESS, which must be outside this wallet |
| `--auto-sweep-min TRAI` | `0` | Forward only once this much is spendable |
| `--auto-fee` | `normal` | Fee of automatic compounds and sweeps |
| `--auto-refund` | off | Run registered, signed HTLC refunds while the wallet is unlocked |
| `--start-locked` | off | Start with signing disabled |
| `--unlock-for-seconds N` | | Signing lease, 1 to 86,400 seconds, incompatible with `--start-locked` |
| `--prover FILE` | `TENRAI_TSP2_PROVER` or the prover next to the wallet | Native TSP-2 prover |
| `--accept-unreviewed` | off | Permit unreviewed TSP-2 profiles on non-mainnet networks |
| `--confirmations N` | off | Report every payment again as `confirmations` once it has N cut confirmations |

Every call carries `Authorization: Bearer <token>`. When the service is not reachable at start,
the daemon uses the fallback if `--fallback` or the settings name one, and otherwise waits for it
and tries again every 10 seconds. It ends when the service's signing key changes.

| File | Content |
| --- | --- |
| `<wallet file>.token` | API token |
| `<wallet file>.pass` | The password, when `init --generate-password` wrote it or the operator put it there |
| `<wallet file>.addresses.json` | Handed-out receive addresses and labels |
| `<wallet file>.requests.json` | Identity and generation fence for the request archive |
| `<wallet file>.requests.json.sqlite3` | Durable request ids, receipts and original signed transactions |
| `<wallet file>.pending.json` | Pending sends and the outputs they hold |
| `<wallet file>.pending/` | The signed transaction of each pending send, one `.tx` file each |
| `<wallet file>.nodes.json` | Pinned service identities |
| `<wallet file>.settings.json` | Service, fallback, `ignore_payloads`, `send_when_not_synced` and the wallet's fingerprint, see [Connecting](#connecting) |
| `<wallet file>.operation.lock` | Serializes spends between the daemon and commands on one vault |

### Calls

See [RPC methods and errors](DAEMON-API.md#calls).

### Events

See [WebSocket subscriptions and events](DAEMON-API.md#events).

### Docker daemon

Set `TENRAI_WALLET_PASSWORD_FILE` to a private password file readable by the
container user (`10001:10001`). Compose mounts it read-only. To create a new
wallet in the `wallet-data` volume, run this once from the repository root.

```sh
docker compose -f compose.yaml -f compose.wallet-daemon.yaml run --build --rm wallet-daemon \
  init --file /var/lib/tenrai/wallet.vault --password-file /run/tenrai-wallet/password
```

Start the daemon and its node.

```sh
docker compose -f compose.yaml -f compose.wallet-daemon.yaml up --build -d
```

The daemon starts locked and connects to the node over loopback. The host API
is at `http://127.0.0.1:28703`. The bearer token is in `wallet.vault.token`
beside the vault. Keep the volume when replacing the container. For TSP-2 proof
generation, mount the Linux prover read-only and set `TENRAI_TSP2_PROVER` in the
daemon environment. With a validator, insert `-f compose.validator.yaml` before
`-f compose.wallet-daemon.yaml`.
