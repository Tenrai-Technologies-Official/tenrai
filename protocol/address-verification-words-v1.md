# Address verification words

Wallets derive six public verification words from a Tenrai address.
Use them to compare the destination with the recipient. The send review
displays them as "Recipient fingerprint".

The words are no secret, no recovery phrase and no proof of ownership. Anyone
who knows the address can compute them. For ownership see
[address-ownership-proof-v1.md](address-ownership-proof-v1.md).

## Word list

The list is `crates/primitives/src/address_words_v1.txt`: 2,048 lower-case
ASCII words, one per line, LF line endings, sorted, the last line also ending in
LF. Its SHA-256 is

```text
55149311582c84d0baafbbbb98ad8329e5c365fba3be78ccb2aaf180a4ddc344
```

Each word has 4 to 8 letters and a unique four-letter prefix. The V1 list
is disjoint from the English BIP-39 list.

## Derivation

```text
digest  = sha384_domain_hash("TRAI_ADDRESS_WORDS_V1",
                             [ hrp, address_version, lock ])

index_i = bits 11*i .. 11*i+10 of digest, most significant bit first,
          for i = 0 .. 5

words   = list[index_0] .. list[index_5]
```

| Field | Content |
| --- | --- |
| `hrp` | ASCII HRP of the address: `trai`, `ttrai` or `dtrai` |
| `address_version` | One byte, `0x01` |
| `lock` | The 41-byte spend lock carried by the address |

`sha384_domain_hash` is the length-framed SHA-384 of
[traidag-commitments-v1.md](traidag-commitments-v1.md). The six indices use the
first 66 bits of the digest; bit 0 is the most significant bit of byte 0.

The HRP is part of the hash, so the same key gives different words on mainnet,
testnet and development. Testnet and testnet100 share `ttrai` and therefore
their words. Threshold addresses have words like any other address.

## Text form

The canonical text is the six words in order, separated by single spaces:
`windmill talc frosty fjord frothy sorghum`. Interfaces may show them as
`windmill · talc · frosty · fjord · frothy · sorghum`. Next to the words every
wallet says: "These words are public and are not your recovery phrase."

## Strength

Finding a key whose address has the same six words as a chosen address takes
about 2^66 key generations.

## Vectors

`crates/wallet/tests/vectors/address-words-v1.json` holds addresses on all three
networks, a threshold address and fixed locks, each with the digest, the six
indices and the words. `cargo test -p tenrai-wallet --test address_vectors`
checks them.
