use super::*;

fn generated_keys() -> (MlDsa65KeygenSeed, SlhSigningKey, ReleasePublicKeys) {
    let mldsa = generate_mldsa_key().unwrap();
    let slhdsa = generate_slhdsa_key().unwrap();
    let public =
        ReleasePublicKeys::new(mldsa_public_key_hex(&mldsa), slhdsa_public_key_hex(&slhdsa))
            .unwrap();
    (mldsa, slhdsa, public)
}

#[test]
fn independent_partials_combine_over_one_canonical_manifest() {
    let (mldsa, slhdsa, public) = generated_keys();
    let manifest = b"canonical release manifest";
    let digest = manifest_digest(manifest);
    let mldsa_partial = sign_mldsa(&mldsa, digest, &public).unwrap();
    let slhdsa_partial = sign_slhdsa(&slhdsa, digest, &public).unwrap();

    let signatures = combine_partials(digest, &public, &mldsa_partial, &slhdsa_partial).unwrap();
    verify(manifest, &signatures, &public).unwrap();
}

#[test]
fn each_partial_is_bound_to_the_manifest_and_keyset() {
    let (mldsa, slhdsa, public) = generated_keys();
    let digest = manifest_digest(b"release one");
    let mldsa_partial = sign_mldsa(&mldsa, digest, &public).unwrap();
    let slhdsa_partial = sign_slhdsa(&slhdsa, digest, &public).unwrap();
    let other_digest = manifest_digest(b"release two");
    assert!(combine_partials(other_digest, &public, &mldsa_partial, &slhdsa_partial).is_err());

    let (_, _, other_public) = generated_keys();
    assert!(combine_partials(digest, &other_public, &mldsa_partial, &slhdsa_partial).is_err());
}

#[test]
fn a_custodian_key_must_match_the_compiled_keyset() {
    let (_, _, public) = generated_keys();
    let (other_mldsa, other_slhdsa, _) = generated_keys();
    let digest = manifest_digest(b"canonical release manifest");

    assert!(sign_mldsa(&other_mldsa, digest, &public).is_err());
    assert!(sign_slhdsa(&other_slhdsa, digest, &public).is_err());
}

#[test]
fn partials_cannot_be_relabelled_or_mixed() {
    let (mldsa, slhdsa, public) = generated_keys();
    let digest = manifest_digest(b"canonical release manifest");
    let mut mldsa_partial = sign_mldsa(&mldsa, digest, &public).unwrap();
    let slhdsa_partial = sign_slhdsa(&slhdsa, digest, &public).unwrap();

    mldsa_partial.algorithm = ReleaseAlgorithm::Slhdsa192s;
    assert!(combine_partials(digest, &public, &mldsa_partial, &slhdsa_partial).is_err());
}

#[test]
fn an_altered_final_binding_fails_verification() {
    let (mldsa, slhdsa, public) = generated_keys();
    let manifest = b"canonical release manifest";
    let digest = manifest_digest(manifest);
    let mldsa_partial = sign_mldsa(&mldsa, digest, &public).unwrap();
    let slhdsa_partial = sign_slhdsa(&slhdsa, digest, &public).unwrap();
    let mut signatures =
        combine_partials(digest, &public, &mldsa_partial, &slhdsa_partial).unwrap();

    signatures.keyset_fingerprint = "00".repeat(RELEASE_DIGEST_BYTES);
    assert!(verify(manifest, &signatures, &public).is_err());
}

#[test]
fn supplied_keysets_must_match_exactly() {
    let (_, _, first) = generated_keys();
    let (_, _, second) = generated_keys();
    assert!(require_matching_keyset(&first, &first).is_ok());
    assert!(require_matching_keyset(&second, &first).is_err());
}

#[test]
fn an_unset_compiled_anchor_fails_closed() {
    assert!(parse_compiled_keyset("UNSET\n").is_err());
}
