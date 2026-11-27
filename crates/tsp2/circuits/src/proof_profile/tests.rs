use super::*;
use circuits::{
    context::{Context, ValuesOnlyContext},
    ivalue::NoValue,
};

#[test]
fn the_generic_profile_names_its_channel_and_blinding() {
    let profile = Tsp2ProofProfileV1::generic();
    assert_eq!(profile.profile_id, TSP2_PROOF_PROFILE_V1_ID);
    assert_eq!(profile.statement_bytes, TSP2_STATEMENT_BYTES);
    assert_eq!(
        profile.generic_channel_suite, SHAKE256_384_CHANNEL_SUITE,
        "the profile names the SHAKE256-384 full-relation channel"
    );
    assert_eq!(
        profile.generic_channel_suite.digest_bytes,
        TSP2_STATEMENT_DIGEST_BYTES
    );
    assert_eq!(profile.generic_blinding_rows, GENERIC_BLINDING_ROWS);
    assert!(
        profile.generic_blinding_rows >= GENERIC_MIN_BLINDING_ROWS,
        "at least query plus non-query blinding rows"
    );
}

#[test]
fn profile_fingerprint_is_stable_and_domain_separated_from_entropy_seed() {
    let profile = Tsp2ProofProfileV1::generic();
    assert_eq!(profile.fingerprint(), profile.fingerprint());

    let mut changed_suite = profile;
    changed_suite.generic_channel_suite.suite_version ^= 1;
    assert_ne!(
        profile.fingerprint(),
        changed_suite.fingerprint(),
        "a different transcript suite must derive a distinct blinding-profile fingerprint"
    );

    let statement_a = [0x41; TSP2_STATEMENT_DIGEST_BYTES];
    let statement_b = [0x42; TSP2_STATEMENT_DIGEST_BYTES];
    let seed_a = GenericCircuitBlindingSeed::from_test_entropy(&profile, &statement_a, [7; 32]);
    let seed_b = GenericCircuitBlindingSeed::from_test_entropy(&profile, &statement_b, [7; 32]);
    assert_ne!(seed_a.test_bytes(), seed_b.test_bytes());
}

#[test]
fn profile_fingerprint_binds_the_merkle_commitment_transition_label() {
    static ALTERED_LABELS: [&[u8]; 10] = [
        b"merkle-leaf",
        b"merkle-node",
        b"hash-u32s",
        b"hash-u32s-digest",
        b"mix-felts",
        b"mix-u32s",
        b"draw-u32s",
        b"another-commitment-transition",
        b"pow-prefix",
        b"pow-nonce",
    ];

    let profile = Tsp2ProofProfileV1::generic();
    assert_eq!(
        profile
            .generic_channel_suite
            .labels
            .iter()
            .filter(|label| **label == b"mix-commitment")
            .count(),
        1,
    );
    let mut altered = profile;
    altered.generic_channel_suite.labels = &ALTERED_LABELS;
    assert_ne!(profile.fingerprint(), altered.fingerprint());
}

#[test]
fn test_entropy_is_deterministic_only_inside_the_test_boundary() {
    let profile = Tsp2ProofProfileV1::generic();
    let statement = [0xA5; TSP2_STATEMENT_DIGEST_BYTES];
    let first = GenericCircuitBlindingSeed::from_test_entropy(&profile, &statement, [9; 32]);
    let second = GenericCircuitBlindingSeed::from_test_entropy(&profile, &statement, [9; 32]);
    assert_eq!(first.test_bytes(), second.test_bytes());
}

#[test]
fn a_blinding_seed_is_consumed_after_one_backend_injection() {
    let profile = Tsp2ProofProfileV1::generic();
    let statement = [0xB6; TSP2_STATEMENT_DIGEST_BYTES];
    let mut seed = GenericCircuitBlindingSeed::from_test_entropy(&profile, &statement, [0x2C; 32]);
    let mut context = Context::<NoValue>::new(0).finalize(false);

    assert_eq!(seed.ensure_fresh(), Ok(()));

    seed.apply_to_context(&mut context, 1)
        .expect("the fresh test seed injects once");
    assert_eq!(seed.test_bytes(), [0; 32]);
    assert_eq!(
        seed.ensure_fresh(),
        Err(GenericCircuitBlindingSeedError::AlreadyConsumed)
    );
    assert_eq!(
        seed.apply_to_context(&mut context, 1),
        Err(GenericCircuitBlindingSeedError::AlreadyConsumed)
    );
}

#[test]
fn a_blinding_seed_is_consumed_after_one_values_only_injection() {
    let profile = Tsp2ProofProfileV1::generic();
    let statement = [0xC7; TSP2_STATEMENT_DIGEST_BYTES];
    let mut seed = GenericCircuitBlindingSeed::from_test_entropy(&profile, &statement, [0x3D; 32]);
    let mut values_only = ValuesOnlyContext::new(N_RESERVED);
    values_only.build(|context| {
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
    });
    let mut finalizing = values_only.finalize_for_cached_topology();

    seed.apply_to_values_only(&mut finalizing, 1)
        .expect("the fresh test seed injects once into values-only assignment");
    assert_eq!(seed.test_bytes(), [0; 32]);
    assert_eq!(
        seed.ensure_fresh(),
        Err(GenericCircuitBlindingSeedError::AlreadyConsumed)
    );
    assert_eq!(
        seed.apply_to_values_only(&mut finalizing, 1),
        Err(GenericCircuitBlindingSeedError::AlreadyConsumed)
    );
}
