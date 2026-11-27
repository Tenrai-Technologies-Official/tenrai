# Address ownership proof

The verifier sends a random challenge. The wallet signs it with the
address's ML-DSA-65 key under the ownership-proof context. The proof
authorizes only the challenge response.

## Request

```json
{
  "type": "tenrai-address-proof-request",
  "version": 1,
  "address": "trai1...",
  "challenge": "<64 lower-case hex>",
  "expires_at": 1900000000
}
```

| Field | Rule |
| --- | --- |
| `type` | Exactly `tenrai-address-proof-request` |
| `version` | `1` |
| `address` | Canonical lower-case Bech32m address of a single-key lock (profile `1`) |
| `challenge` | 32 bytes from a cryptographic random source, 64 lower-case hex characters |
| `expires_at` | Unix time in seconds after which the proof no longer counts, at most 2^53 − 1 so JavaScript reads it exactly |

The verifier keeps each challenge until it expires and accepts it once.

## Proof

```json
{
  "type": "tenrai-address-proof",
  "version": 1,
  "address": "trai1...",
  "challenge": "<64 lower-case hex>",
  "expires_at": 1900000000,
  "public_key": "<3904 lower-case hex>",
  "signature": "<6618 lower-case hex>"
}
```

`address`, `challenge` and `expires_at` repeat the request. `public_key` is the
1,952-byte ML-DSA-65 key of the address, `signature` the 3,309-byte signature.
Both documents are JSON objects without further fields; parsers refuse unknown
fields, upper-case hex and other lengths.

## Signed message

```text
message   = sha384_domain_hash("TRAI_ADDRESS_PROOF_V1",
                               [ hrp, address_version, lock,
                                 challenge, u64_be(expires_at) ])

signature = ML-DSA-65.Sign(secret_key, message, context = "TRAI/ADDRESS/PROOF/1")
```

`hrp`, `address_version` and `lock` are those of
[address-verification-words-v1.md](address-verification-words-v1.md);
`sha384_domain_hash` is the framing of
[traidag-commitments-v1.md](traidag-commitments-v1.md). The message is the
48-byte digest. The context belongs to no other signature, so a spend or staking
signature is never a proof, and a proof never authorizes a spend.

## Verification

A verifier checks, in this order:

1. The address is a single-key address (lock profile `1`). Otherwise
   `not-single-key`.
2. `SHAKE256("TRAI_LOCK_V1" || 0x01 || public_key)` read to 40 bytes equals the
   lock commitment. Otherwise `key-mismatch`.
3. The current time in seconds is at most `expires_at`. Otherwise `expired`.
4. The signature verifies under the message and context above. Otherwise
   `bad-signature`.

With the request at hand, the verifier also checks that `address`, `challenge`
and `expires_at` of the proof equal those of the request.

Threshold addresses have no single key and cannot be proven this way.

## Wallets

A wallet answers a request only before `expires_at`, shows the address, its
verification words and the time left, and signs once the user agrees. It looks
the address up among its tracked addresses; the command-line wallet also
searches the first 10,000 receive and change addresses of an account.

## Vectors

`crates/wallet/tests/vectors/address-proof-v1.json` holds requests and proofs
with fixed keys and signing randomness, the 48-byte message, a time and the
expected result: `valid`, `expired`, `key-mismatch`, `bad-signature` or
`not-single-key`. `cargo test -p tenrai-wallet --test address_vectors` checks
them.
