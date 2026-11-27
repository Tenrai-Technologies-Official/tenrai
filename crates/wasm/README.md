# Tenrai WASM bindings

`tenrai-wasm` gives browser code the canonical Tenrai rules for transactions, addresses, amounts
and wallet keys. It does not run a node, make network requests, store a wallet or choose coins;
the calling application does that and submits finished transactions to a node or the external API.

All protocol integers are canonical decimal strings. Amounts are never accepted as JavaScript
numbers.

## Build

Install the `wasm32-unknown-unknown` target and `wasm-pack 0.13.1`. Package a
reviewed revision from the repository root.

```
pwsh scripts/package-wasm.ps1 -Revision '<reviewed-git-revision>'
```

The package lands in `crates/wasm/pkg/`. Next to the module and the WASM binary, `release.json`
records their SHA-256 hashes, the binding version (`1`), the protocol profile (`tenrai-wire-v1`)
and the source revision. Copy the package into the web wallet as a release artifact.

The script locates `wasm-pack 0.13.1` in `CARGO_HOME/bin`, the user's Cargo
bin or an absolute path in `TENRAI_WASM_PACK`. It verifies the pinned
Binaryen v117 archive by SHA-256 before using its `wasm-opt`. Set
`TENRAI_TOOL_CACHE` to an absolute path to override the default cache.
With `-OfflineTools`, use the cached tools and set `TENRAI_PYTHON` to an
absolute Python 3 executable path for verification.

## Bindings

Every transaction call takes the node's transaction manifest (`GET /v1/transactions/manifest`) as
JSON and refuses bodies bound to another chain, protocol version or rule set.

| Group | Functions |
| --- | --- |
| Manifest | `validateManifest` |
| Bodies | `encodeTransactionBody`, `inspectTransactionBody`, `transactionId`, `quoteTransaction`, `quoteTransactionWithInputProfiles`, `quoteTransactionWithWitnesses` |
| Authorization | `spendMessage`, `operationMessage`, `possessionMessage`, `encodeWitness`, `encodeWitnessWithProfile`, `encodeMultisigInlineWitness`, `assembleTransaction`, `inspectTransaction`, `verifyTransaction`, `verifyTransactionWithReferencedKeys` |
| Multisig | `createMultisigDescriptor`, `validateMultisigDescriptor`, `multisigAddress`, `createMultisigPackage`, `decodeMultisigPackage`, `reviewMultisigPackage`, `multisigPackageSigningMessages`, `addMultisigPackageSignatures`, `combineMultisigPackages`, `completeMultisigPackage` |
| Text | `addressFromPublicKey`, `parseAddress`, `parsePaymentUri`, `parseAmount`, `formatAmount` |
| Recipient payloads | `encodeRecipientPayloads` (JSON `[{"output","payload_hex"}]` to hex), `decodeRecipientPayloads` (hex to that JSON, or `undefined` for one payload for all); `protocol/recipient-payloads-v1.md` |
| Keys | `mnemonicFromEntropy`, `mnemonicEntropy`, `WalletRoot` (`fingerprint`, `derivePublicKey`, `sign`, `signPossession`, `proveAddress`) |
| Address ownership | `addressVerificationWords`, `addressProofRequest`, `verifyAddressProof` |
| Wallet file | `sealWalletFile`, `openWalletFile` |
| Service answers | `serviceIdentityForPublicKey`, `verifyServiceResponse` |

`network` is `mainnet`, `testnet`, `testnet100` or `development`. Mainnet addresses start with
`trai`, both testnets with `ttrai`, development with `dtrai`.

## Transaction flow

Build a body with `encodeTransactionBody(requestJson, manifestJson)`:

```json
{
  "valid_from_height": "40",
  "valid_until_height": "1840",
  "inputs": [{ "transaction_id": "<96 hex>", "output_index": "0" }],
  "outputs": [{ "address": "ttrai1...", "amount": "100000000" }],
  "payload_hex": "",
  "operation": { "type": "bond", "data": { "validator_id": "<96 hex>", "owner_address": "ttrai1...", "reward_address": "ttrai1...", "amount": "900" } }
}
```

`payload_hex` and `operation` are optional. The fee is implicit: inputs plus released stake,
minus outputs and reserved stake. `quoteTransaction` returns the exact mass, the minimum fee and
the number of signatures the body needs once every signer carries an inline witness.

For each input, `spendMessage(body, index, previousOutputJson, manifest)` returns the 48-byte
message to sign, where the previous output is `{ "address": "...", "amount": "..." }`. Staking
operations add one owner signature over `operationMessage(body, manifest)`. Register and Rotate
add a second witness: the announced consensus key signs `possessionMessage(body, manifest)` with
the `possession` purpose. `WalletRoot.signPossession` derives that message and refuses a key that
does not match the operation. `WalletRoot.sign(account, branch, index, message, purpose)` accepts
`spend`, `operation`, or `possession`. Wrap each signature with `encodeWitness(publicKey,
signature)`, concatenate witnesses with inputs first, then the owner and possession witnesses,
and call `assembleTransaction`.
`verifyTransaction(wire, previousOutputsJson, ownerAddress, manifest)` checks every signature
before the transaction leaves the browser.

For a spending key already present in the finalized key registry, use
`quoteTransactionWithInputProfiles(body, profilesJson, manifest)`. `profilesJson` is an exact
JSON array in canonical input order, for example `["referenced", "inline"]`; native-operation
witnesses remain inline. Encode a referenced input with
`encodeWitnessWithProfile("referenced", null, signature)`. Before submission,
`verifyTransactionWithReferencedKeys` accepts the prior outputs and a JSON array of lowercase
ML-DSA public-key hex strings. It derives each lock itself and rejects missing, extra, duplicate,
or mismatched keys. Select a referenced profile only after a finalized key-registry lookup; a
mempool or registered transaction is not enough.

## Transparent multisig

The browser binding supports 2-of-3 and 3-of-5 ML-DSA-65 input witnesses. Build a descriptor
with `createMultisigDescriptor(threshold, membersJson)`. It sorts the lowercase public-key hex
strings itself and returns the only descriptor form accepted later:

```json
{"threshold":"2","members":["<canonical public key hex>","..."]}
```

`multisigAddress(descriptorJson, network)` derives the output address. For a simple completed
witness, obtain the normal `spendMessage`, have the selected members sign it with the `spend`
purpose, and pass the complete sorted signature list to `encodeMultisigInlineWitness`. Each entry
is `{"member_index":"0","signature":"<lowercase signature hex>"}`.

For an offline signing round, first create the normal payment body, then call
`createMultisigPackage(descriptor, body, inputAmountsJson, manifest)`. Before every signature,
call `reviewMultisigPackage` and show its recipients, amounts, fee, validity range, inputs,
template digest and `witness_profile`. Bind the reviewed digest to
`multisigPackageSigningMessages`; add one member's complete signatures with
`addMultisigPackageSignatures`, combine independently signed packages with
`combineMultisigPackages`, and finish only with `completeMultisigPackage`. The binding rejects
another chain, rules hash, altered template, invalid signature, incomplete threshold or
overweight package. `createMultisigPackage` creates the inline profile. An existing referenced
TRMSIGP2 package can be decoded, reviewed, signed, combined and completed without a network
lookup. It is verified locally against its descriptor keys; that check does not establish that
the keys are finalized in the chain registry. It never sends a transaction.

## Wallet keys

The mnemonic functions take 32 bytes of entropy and produce or restore the 24-word English BIP-39
phrase. `WalletRoot` derives hardened ML-DSA-65 keys from that entropy, an optional passphrase,
`account`, a `receive` or `change` branch and `index`. Signing draws fresh randomness inside the
module; callers pass only the message. The module keeps no key material between calls beyond the
`WalletRoot` object the caller holds and frees.
