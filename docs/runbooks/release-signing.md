# Release signing

Every release has an ML-DSA-65 and an SLH-DSA-SHA2-192s signature over the
same canonical manifest. The two private keys belong to separate custodians and
never meet on one system.

## Trust anchor

Each custodian creates only its own key:

```text
tenrai-release keygen-mldsa --key keys/mldsa65.key --public-key keys/mldsa65.pub
tenrai-release keygen-slhdsa --key keys/slhdsa192s.key --public-key keys/slhdsa192s.pub
tenrai-release keyset \
  --mldsa-public-key keys/mldsa65.pub \
  --slhdsa-public-key keys/slhdsa192s.pub \
  --output release-keys.json
```

Record `keyset_fingerprint` through independent channels: the repository,
website, and an official social account. Review `release-keys.json`, replace
`config/release-keyset.json` with it, then rebuild `tenrai-release`. A release
tool with `UNSET` as its compiled anchor refuses to sign or verify. An existing
verified release tool prints its anchor with:

```text
tenrai-release trust-anchor
```

`verify --public-keys release-keys.json` is an optional comparison only. It
cannot select a different trust root.

## Signing

Build one manifest, then pass it to the custodians independently:

```text
tenrai-release manifest \
  --root dist --version 0.1.0 --commit "$(git rev-parse HEAD)" \
  --artifact dist/bin/tenraid \
  --artifact dist/bin/tenrai-wallet \
  --output release.json

tenrai-release sign-mldsa \
  --manifest release.json --key keys/mldsa65.key --output release.mldsa.json

tenrai-release sign-slhdsa \
  --manifest release.json --key keys/slhdsa192s.key --output release.slhdsa.json

tenrai-release combine \
  --manifest release.json \
  --mldsa-partial release.mldsa.json \
  --slhdsa-partial release.slhdsa.json \
  --output release.sig.json
```

Each partial signature binds the canonical manifest SHA-384 digest and the
compiled keyset fingerprint. `combine` verifies both partials before writing
the final signature file; it needs no private key.

An interactive signer sees the version, revision, artifact count, byte total,
and manifest digest before confirming. Automation must add
`--approve-manifest <manifest_sha384>` with the exact digest printed by
`manifest`; a missing or mismatched value refuses to sign.

## Verification

```text
tenrai-release verify \
  --manifest release.json --signatures release.sig.json --root dist
```

Verification uses only the compiled keyset, re-hashes every artifact, and prints
the anchor fingerprint for an out-of-band comparison. A key rotation is a
release procedure: publish the replacement fingerprint through the same
independent channels and ship it in a release signed by the outgoing keyset.
