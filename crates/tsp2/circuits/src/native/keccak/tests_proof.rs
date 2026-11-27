use std::time::Instant;

use stwo::core::{
    fields::{m31::M31, qm31::SecureField},
    fri::FriConfig,
};

use super::{
    ROWS_PER_CALL,
    proving::{KeccakProof, KeccakProverInputs, KeccakWitness, prove_keccak, verify_keccak},
    tests::{Fixture, Tampered, fixture as build_fixture, tamper_cases},
};
use crate::native::sha512::proving::production_fri_config;

fn quick_fri() -> FriConfig {
    FriConfig::new(0, 0, 2, 3, 1)
}

fn prove(
    fixture: &Fixture,
    tampered: Option<Tampered>,
    seed: [u8; 32],
    fri: FriConfig,
) -> Result<KeccakProof, String> {
    let unchecked = tampered.is_some();
    let (columns, provided_values) = match tampered {
        Some(tampered) => (Some(tampered.columns), tampered.provided_values),
        None => (None, fixture.witness.provided_values.clone()),
    };
    let witness = KeccakWitness {
        inputs: fixture.witness.inputs.clone(),
        provided_values,
    };
    prove_keccak(
        &fixture.statement,
        KeccakProverInputs {
            witness: &witness,
            blinding_seed: seed,
            columns,
            unchecked,
        },
        fri,
    )
}

fn verify(fixture: &Fixture, proof: KeccakProof, fri: FriConfig) -> Result<(), String> {
    let root = fixture
        .statement
        .expected_preprocessed_root(fixture.statement.pcs_config(fri));
    verify_keccak(&fixture.statement, proof, fri, root)
}

fn one() -> SecureField {
    SecureField::from(M31::from(1_u32))
}

#[test]
fn honest_proof_verifies_and_every_tampered_witness_is_rejected() {
    let fixture = build_fixture(3);
    let proof = prove(&fixture, None, [3; 32], quick_fri()).expect("honest proof");
    verify(&fixture, proof, quick_fri()).expect("honest proof verifies");
    for (name, tamper, _) in tamper_cases() {
        let proof = prove(&fixture, Some(tamper(&fixture)), [3; 32], quick_fri())
            .unwrap_or_else(|error| panic!("{name}: no proof was produced: {error}"));
        assert!(
            verify(&fixture, proof, quick_fri()).is_err(),
            "{name}: accepted"
        );
    }
}

#[test]
fn manipulated_proof_fields_are_rejected() {
    let fixture = build_fixture(2);
    let fri = FriConfig::new(4, 0, 2, 3, 1);
    let honest = prove(&fixture, None, [5; 32], fri).expect("honest proof");
    verify(&fixture, honest.clone(), fri).expect("honest proof verifies");
    let mutations: Vec<(&str, Box<dyn Fn(&mut KeccakProof)>)> = vec![
        (
            "base commitment",
            Box::new(|p| p.stark_proof.0.commitments[1].0[0] ^= 1),
        ),
        (
            "OODS sample",
            Box::new(|p| p.stark_proof.0.sampled_values[1][60][0] += one()),
        ),
        (
            "composition sample",
            Box::new(|p| p.stark_proof.0.sampled_values[3][5][0] += one()),
        ),
        (
            "queried value",
            Box::new(|p| p.stark_proof.0.queried_values[1][30][0] += M31::from(1_u32)),
        ),
        (
            "Merkle witness",
            Box::new(|p| p.stark_proof.0.decommitments[2].hash_witness[0].0[1] ^= 1),
        ),
        (
            "FRI witness",
            Box::new(|p| p.stark_proof.0.fri_proof.first_layer.fri_witness[0] += one()),
        ),
        (
            "claimed sums shifted against each other",
            Box::new(|p| {
                p.claimed_sums[0] += one();
                p.claimed_sums[1] -= one();
            }),
        ),
    ];
    for (name, mutate) in mutations {
        let mut proof = honest.clone();
        mutate(&mut proof);
        assert!(verify(&fixture, proof, fri).is_err(), "{name}: accepted");
    }
}

#[test]
fn fresh_blinding_changes_private_commitments() {
    let fixture = build_fixture(2);
    let a = prove(&fixture, None, [7; 32], quick_fri()).expect("first proof");
    let b = prove(&fixture, None, [8; 32], quick_fri()).expect("second proof");
    assert_eq!(a.stark_proof.commitments[0], b.stark_proof.commitments[0]);
    assert_ne!(a.stark_proof.commitments[1], b.stark_proof.commitments[1]);
    assert_ne!(a.stark_proof.commitments[2], b.stark_proof.commitments[2]);
    verify(&fixture, a, quick_fri()).expect("first proof verifies");
    verify(&fixture, b, quick_fri()).expect("second proof verifies");
}

#[test]
#[ignore = "release measurement with production FRI parameters"]
fn production_profile_measurement() {
    let calls = std::env::var("TSP2_NATIVE_KECCAK_CALLS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(150);
    let fixture = build_fixture(calls);
    let mut fri = production_fri_config();
    if std::env::var_os("TSP2_NATIVE_KECCAK_NO_QUERY_POW").is_some() {
        fri.pow_bits = 0;
    }
    let start = Instant::now();
    let proof = prove(&fixture, None, std::array::from_fn(|i| i as u8), fri).expect("proof");
    let prove_ms = start.elapsed().as_millis();
    let breakdown = proof.stark_proof.size_breakdown_estimate();
    let estimate = proof.stark_proof.size_estimate();
    let root = fixture
        .statement
        .expected_preprocessed_root(fixture.statement.pcs_config(fri));
    let start = Instant::now();
    verify_keccak(&fixture.statement, proof, fri, root).expect("proof verifies");
    let verify_ms = start.elapsed().as_millis();
    println!(
        "TSP2_NATIVE_KECCAK_JSON {{\"calls\":{calls},\"rows_used\":{},\"log_size\":{},\
         \"pow_bits\":{},\"prove_ms\":{prove_ms},\"verify_ms\":{verify_ms},\"size_estimate\":{estimate},\
         \"oods_samples\":{},\"queries_values\":{},\"fri_samples\":{},\"fri_decommitments\":{},\
         \"trace_decommitments\":{}}}",
        calls * ROWS_PER_CALL,
        fixture.statement.log_size(),
        fri.pow_bits,
        breakdown.oods_samples,
        breakdown.queries_values,
        breakdown.fri_samples,
        breakdown.fri_decommitments,
        breakdown.trace_decommitments,
    );
}
