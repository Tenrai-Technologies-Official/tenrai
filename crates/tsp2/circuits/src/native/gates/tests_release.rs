use super::{
    GateProfile, GateStatement,
    encoding::{VerifierKey, encode_proof},
    prove_gates,
    proving::GateProverInputs,
    q1_profile,
    release::{prove_private_transfer, verify_private_transfer},
    tests_proof::{Fixture, fixture, quick_fri, quick_hardened},
};
use crate::native::blinding::Blinding;

fn key_of(fixture: &Fixture, profile: GateProfile) -> VerifierKey {
    let statement = GateStatement::with_blinding(&fixture.verifier, profile.blinding)
        .expect("the program lays out");
    let preprocessed_root = statement.expected_preprocessed_root(statement.pcs_config(profile.fri));
    VerifierKey {
        shape: statement.shape().clone(),
        preprocessed_root,
    }
}

fn proof_under(fixture: &Fixture, profile: GateProfile) -> Vec<u8> {
    let statement = GateStatement::with_blinding(&fixture.witnessed, profile.blinding)
        .expect("the program lays out");
    let inputs = GateProverInputs {
        wires: &fixture.wires,
        public: &fixture.public,
        blinding_seed: [3; 32],
        tamper: None,
        unchecked: false,
    };
    let proof = prove_gates(&statement, inputs, profile).expect("the proof is produced");
    encode_proof(&proof, &profile).expect("the proof encodes")
}

fn refusal(key: &VerifierKey, proof: &[u8], public: &[stwo::core::fields::qm31::QM31]) -> String {
    verify_private_transfer(key, proof, public).expect_err("a proof outside the protocol passed")
}

fn production() -> GateProfile {
    quick_fri().into()
}

#[test]
fn a_private_transfer_proof_passes_and_nothing_else() {
    let fixture = fixture(31);
    let key = key_of(&fixture, q1_profile());
    let statement = GateStatement::with_blinding(&fixture.witnessed, Blinding::Q1)
        .expect("the program lays out");
    let proof = prove_private_transfer(&statement, &fixture.wires, &fixture.public)
        .expect("the proof is produced");
    verify_private_transfer(&key, &proof, &fixture.public).expect("the proof verifies");

    let mut other_outputs = fixture.public.clone();
    other_outputs[0] += stwo::core::fields::qm31::QM31::from(1_u32);
    assert!(
        verify_private_transfer(&key, &proof, &other_outputs).is_err(),
        "other public outputs passed"
    );
    let mut trailing = proof.clone();
    trailing.push(0);
    assert!(
        verify_private_transfer(&key, &trailing, &fixture.public).is_err(),
        "a trailing byte passed"
    );
}

/// The profile with the xor leak has no way in, whichever part of it is offered.
#[test]
fn the_unhardened_profile_is_refused_in_every_form() {
    let fixture = fixture(32);
    let q1_key = key_of(&fixture, q1_profile());
    let unhardened = proof_under(&fixture, production());

    let error = refusal(&q1_key, &unhardened, &fixture.public);
    assert!(error.contains("another profile"), "{error}");

    // The same proof bytes under the tag of the one protocol.
    let q1_proof = proof_under(&fixture, q1_profile());
    let header = q1_proof.len() - bincode_body_len(&q1_proof);
    let mut relabelled = q1_proof[..header].to_vec();
    relabelled.extend_from_slice(&unhardened[header..]);
    assert!(
        verify_private_transfer(&q1_key, &relabelled, &fixture.public).is_err(),
        "a relabelled proof passed"
    );

    let unhardened_key = key_of(&fixture, production());
    let error = refusal(&unhardened_key, &q1_proof, &fixture.public);
    assert!(error.contains("cannot hide"), "{error}");
    let error = refusal(&unhardened_key, &unhardened, &fixture.public);
    assert!(error.contains("cannot hide"), "{error}");

    let statement = GateStatement::new(&fixture.witnessed).expect("the program lays out");
    let error = prove_private_transfer(&statement, &fixture.wires, &fixture.public)
        .expect_err("a statement of the unhardened profile was proven");
    assert!(error.contains("cannot hide"), "{error}");
}

fn bincode_body_len(proof: &[u8]) -> usize {
    proof.len() - super::encoding::HEADER_BYTES
}

/// A profile with the rounds of the protocol but less of something else has no way in either.
#[test]
fn a_reduced_profile_is_refused() {
    let fixture = fixture(33);
    let q1_key = key_of(&fixture, q1_profile());
    let reduced = proof_under(&fixture, quick_hardened());
    let error = refusal(&q1_key, &reduced, &fixture.public);
    assert!(error.contains("another profile"), "{error}");

    let mut other = q1_profile();
    other.blinding.xor_running_pairs = 0;
    let key = VerifierKey {
        shape: other_shape(&fixture, other),
        preprocessed_root: q1_key.preprocessed_root,
    };
    let error = refusal(&key, &reduced, &fixture.public);
    assert!(error.contains("cannot hide"), "{error}");
}

fn other_shape(fixture: &Fixture, profile: GateProfile) -> super::statement::GateShape {
    GateStatement::with_blinding(&fixture.verifier, profile.blinding)
        .expect("the program lays out")
        .shape()
        .clone()
}

/// Sizes below what a proof opens never validate, so that no such profile can exist in a transcript.
#[test]
fn the_profile_of_the_protocol_is_the_only_one_with_its_sizes() {
    assert!(q1_profile().validate().is_ok());
    let mut unmasked = q1_profile();
    unmasked.blinding.xor_running_pairs = 0;
    assert!(
        unmasked.validate().is_err(),
        "a last xor batch without randomness"
    );
    let mut ungrouped = q1_profile();
    ungrouped.blinding.range.address_groups = 0;
    assert!(
        ungrouped.validate().is_err(),
        "pairs without address groups"
    );
    let mut single = q1_profile();
    single.second_lookup = false;
    assert!(single.validate().is_err(), "one LogUp instance");
    let mut with_production_rows = q1_profile();
    with_production_rows.blinding = Blinding::PRODUCTION;
    assert!(
        with_production_rows.validate().is_err(),
        "the rows of the unhardened profile"
    );
}
