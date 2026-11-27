# Messenger

Two wallets chat through the payloads of ordinary payments. Every frame is the whole payload of a
transaction that pays one atom to the other side, so the other wallet finds it among its own
transactions. Consensus does not look inside: the node checks only the payload's size.

## Frames

| Bytes | Field |
| --- | --- |
| 5 | Marker `00 54 52 4D 01`: a zero byte, ASCII `TRM`, version 1 |
| 1 | Kind: 1 request, 2 accept, 3 message |

Request:

| Bytes | Field |
| --- | --- |
| 800 | The requester's ML-KEM-512 public key |
| 0 to 218 | Note, UTF-8, readable by anyone |

Accept:

| Bytes | Field |
| --- | --- |
| 8 | The first 8 bytes of the request's transaction id |
| 768 | ML-KEM-512 ciphertext (capsule) |
| 24 | Nonce |
| 16 to 218 | Sealed text, 0 to 202 bytes of UTF-8 and the 16-byte tag |

Message:

| Bytes | Field |
| --- | --- |
| 8 | Chat id |
| 24 | Nonce |
| 17 to 986 | Sealed text, 1 to 970 bytes of UTF-8 and the 16-byte tag |

Every frame fits the manifest's `max_transparent_payload_bytes` (1,024 bytes) at its longest. No
text payload can be mistaken for a frame: text never starts with a zero byte.

## Keys

Each wallet has one messenger key. Its secret `S` (32 bytes) comes from the wallet root of
[`wallet-derivation-v1.md`](wallet-derivation-v1.md) along the hardened path
`m/0x544D'/0x5452'/0'`, a branch that shares no step with the address keys.

| Value | Derivation |
| --- | --- |
| Key pair | ML-KEM-512 (FIPS 203) from `HMAC-SHA512(S, "TENRAI-MESSENGER-v1/KEY")` as `d ‖ z` |
| Messenger ID | `TRM-` and the first 16 bytes of `SHA-384("TENRAI-MESSENGER-v1/ID" ‖ public key)`, eight groups of four hex digits |
| Accept randomness | First 32 bytes of `HMAC-SHA512(S, "TENRAI-MESSENGER-v1/ACCEPT" ‖ request id)` |
| Capsule, shared secret | Accepter: `Encaps(requester key, accept randomness)`. Requester: `Decaps(private key, capsule)` |
| Context | `SHA-384("TENRAI-MESSENGER-v1/CHAT" ‖ request id ‖ capsule)` |
| Chat id | First 8 bytes of the context |
| Requester key | First 32 bytes of `HMAC-SHA512(shared, "TENRAI-MESSENGER-v1/REQUESTER" ‖ context)` |
| Accepter key | First 32 bytes of `HMAC-SHA512(shared, "TENRAI-MESSENGER-v1/ACCEPTER" ‖ context)` |

Texts are sealed with XChaCha20-Poly1305 under a random nonce; the associated data is the frame up
to the nonce. The accept's text uses the accepter key, a message the key of the side that writes
it. The accept randomness depends only on `S` and the request, so every device of the accepting
wallet makes the same capsule and a restored wallet finds the chat keys again.

## Chats

A request names its chat by its transaction id. The owner of its first input is the requester
address, the address that received the atom is the accepter address. The requester sends its
frames to the accepter address, the accepter to the requester address.

An accept counts only when its transaction spends a coin of the accepter address and its text
opens. The request is public, so without that coin anyone could answer it. A message counts when
it opens with the key of the side that sent it, from whatever address of that side: the wallet's
own key for a transaction it sent, the other side's key for one it received. Both sides hold both
keys, so without that rule one side could write in the other's name. A nonce seen twice in a chat
is the same frame again and counts once.

Wallets rebuild their chats from their history: requests first, then accepts, then messages. Frames
that do not decode or do not open are ignored. A wallet keeps finalized frames apart from the history
it trims, so a chat outlasts it; the frames others sent go when it stops reading incoming payloads.

## Display

Notes and texts are shown under the wallets' safe-text rule, like payloads. Wallets show frames
only in the messenger, never as a payload; the command-line wallet and the daemon mark such
transactions with `messenger`.

Everything about a chat but the sealed texts is public: who writes to whom, when, how long, and the
request's note. The recovery phrase opens every chat of the wallet.

## Vectors

[`crates/wallet/tests/vectors/messenger-v1.json`](../crates/wallet/tests/vectors/messenger-v1.json)
holds two wallets, their Messenger IDs, a request, an accept and a message each way with the texts
they carry. The Rust crates, the WASM, the SDK and the web wallet check against it.
