use std::time::Instant;

use stwo::{
    core::{
        fields::{m31::M31, qm31::SecureField},
        fri::FriConfig,
    },
    tracing::SpanAccumulator,
};
use tracing_subscriber::layer::SubscriberExt;

use super::{
    ROWS_PER_CALL,
    proving::{
        ProverInputs, Sha512Proof, Sha512Witness, production_fri_config, prove_sha512,
        verify_sha512, verify_sha512_with_root,
    },
    tests::{Fixture, Tampered, fixture as build_fixture, messages, quick_fri, tamper_cases},
};

fn prove(
    fixture: &Fixture,
    tampered: Option<Tampered>,
    seed: [u8; 32],
    fri: FriConfig,
) -> Result<Sha512Proof, String> {
    let unchecked = tampered.is_some();
    let (columns, provided_values) = match tampered {
        Some(tampered) => (Some(tampered.columns), tampered.provided_values),
        None => (None, fixture.witness.provided_values.clone()),
    };
    let witness = Sha512Witness {
        calls: fixture.witness.calls.clone(),
        provided_values,
    };
    prove_sha512(
        &fixture.statement,
        ProverInputs {
            witness: &witness,
            blinding_seed: seed,
            columns,
            unchecked,
        },
        fri,
    )
}

fn one() -> SecureField {
    SecureField::from(M31::from(1_u32))
}

#[test]
fn honest_proof_verifies_and_every_tampered_witness_is_rejected() {
    let fixture = build_fixture(&messages(6));
    let proof = prove(&fixture, None, [3; 32], quick_fri()).expect("honest proof");
    verify_sha512(&fixture.statement, proof, quick_fri()).expect("honest proof verifies");
    for (name, tamper, _) in tamper_cases() {
        let proof = prove(&fixture, Some(tamper(&fixture)), [3; 32], quick_fri())
            .unwrap_or_else(|error| panic!("{name}: no proof was produced: {error}"));
        assert!(
            verify_sha512(&fixture.statement, proof, quick_fri()).is_err(),
            "{name}: the verifier accepted a manipulated witness"
        );
    }
}

#[test]
fn manipulated_proof_fields_are_rejected() {
    let fixture = build_fixture(&messages(3));
    let fri = FriConfig::new(4, 0, 2, 3, 1);
    let honest = prove(&fixture, None, [5; 32], fri).expect("honest proof");
    verify_sha512(&fixture.statement, honest.clone(), fri).expect("honest proof verifies");
    let mutations: Vec<(&str, Box<dyn Fn(&mut Sha512Proof)>)> = vec![
        (
            "base commitment",
            Box::new(|p| p.stark_proof.0.commitments[1].0[0] ^= 1),
        ),
        (
            "interaction commitment",
            Box::new(|p| p.stark_proof.0.commitments[2].0[7] ^= 1),
        ),
        (
            "OODS sample",
            Box::new(|p| p.stark_proof.0.sampled_values[1][40][0] += one()),
        ),
        (
            "composition sample",
            Box::new(|p| p.stark_proof.0.sampled_values[3][2][0] += one()),
        ),
        (
            "queried value",
            Box::new(|p| p.stark_proof.0.queried_values[1][7][0] += M31::from(1_u32)),
        ),
        (
            "Merkle witness",
            Box::new(|p| p.stark_proof.0.decommitments[1].hash_witness[0].0[3] ^= 1),
        ),
        (
            "FRI witness",
            Box::new(|p| p.stark_proof.0.fri_proof.first_layer.fri_witness[0] += one()),
        ),
        (
            "FRI last layer",
            Box::new(|p| p.stark_proof.0.fri_proof.last_layer_poly[0] += one()),
        ),
        (
            "OODS proof of work",
            Box::new(|p| p.stark_proof.0.oods_proof_of_work ^= 1),
        ),
        (
            "query proof of work",
            Box::new(|p| p.stark_proof.0.proof_of_work ^= 1),
        ),
        (
            "interaction proof of work",
            Box::new(|p| p.interaction_pow_nonce ^= 1),
        ),
        ("claimed sum", Box::new(|p| p.claimed_sums[0] += one())),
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
        assert!(
            verify_sha512(&fixture.statement, proof, fri).is_err(),
            "{name}: the verifier accepted a manipulated proof"
        );
    }
    let mut other_statement = build_fixture(&messages(3)).statement;
    other_statement.public_outputs[5].1 ^= 1;
    assert!(
        verify_sha512(&other_statement, honest, fri).is_err(),
        "changed public output"
    );
}

#[test]
fn fresh_blinding_changes_private_commitments() {
    let fixture = build_fixture(&messages(3));
    let a = prove(&fixture, None, [7; 32], quick_fri()).expect("first proof");
    let b = prove(&fixture, None, [8; 32], quick_fri()).expect("second proof");
    assert_eq!(a.stark_proof.commitments[0], b.stark_proof.commitments[0]);
    assert_ne!(a.stark_proof.commitments[1], b.stark_proof.commitments[1]);
    assert_ne!(a.stark_proof.commitments[2], b.stark_proof.commitments[2]);
    verify_sha512(&fixture.statement, a, quick_fri()).expect("first proof verifies");
    verify_sha512(&fixture.statement, b, quick_fri()).expect("second proof verifies");
}

fn single_block_messages(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| (0..(i % 112)).map(|j| (i * 13 + j) as u8).collect())
        .collect()
}

fn measure(fixture: &Fixture, fri: FriConfig, label: &str) {
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8 ^ 0x5a);
    let start = Instant::now();
    let accumulator = SpanAccumulator::default();
    let dispatch =
        tracing::Dispatch::new(tracing_subscriber::Registry::default().with(accumulator.clone()));
    let proof = tracing::dispatcher::with_default(&dispatch, || prove(fixture, None, seed, fri))
        .expect("proof");
    let prove_ms = start.elapsed().as_millis();
    println!("TSP2_NATIVE_SHA512_PHASES\n{}", accumulator.export_csv());
    let breakdown = proof.stark_proof.size_breakdown_estimate();
    let estimate = proof.stark_proof.size_estimate();
    let bincode_bytes = bincode::serialize(&proof.stark_proof)
        .expect("encode")
        .len();
    let start = Instant::now();
    let root = fixture
        .statement
        .expected_preprocessed_root(fixture.statement.pcs_config(fri));
    let root_ms = start.elapsed().as_millis();
    let start = Instant::now();
    verify_sha512_with_root(&fixture.statement, proof, fri, root).expect("proof verifies");
    let verify_ms = start.elapsed().as_millis();
    let calls = fixture.statement.topologies.len();
    println!(
        "TSP2_NATIVE_SHA512_JSON {{\"label\":\"{label}\",\"calls\":{calls},\"rows_used\":{},\
         \"sha_log_size\":{},\"provider_log_size\":{},\"lifting_log_size\":{},\
         \"pow_bits\":{},\"log_blowup\":{},\"n_queries\":{},\"fold_step\":{},\
         \"prove_ms\":{prove_ms},\"verify_ms\":{verify_ms},\"root_ms\":{root_ms},\
         \"size_estimate\":{estimate},\
         \"bincode_bytes\":{bincode_bytes},\"oods_samples\":{},\"queries_values\":{},\
         \"fri_samples\":{},\"fri_decommitments\":{},\"trace_decommitments\":{},\
         \"proof_of_work\":{}}}",
        calls * ROWS_PER_CALL,
        fixture.statement.sha_log_size(),
        fixture.statement.provider_log_size(),
        fixture.statement.pcs_config(fri).trace_lifting_log_size,
        fri.pow_bits,
        fri.log_blowup_factor,
        fri.n_queries,
        fri.fold_step,
        breakdown.oods_samples,
        breakdown.queries_values,
        breakdown.fri_samples,
        breakdown.fri_decommitments,
        breakdown.trace_decommitments,
        breakdown.proof_of_work,
    );
}

#[test]
#[ignore = "release measurement with production FRI parameters"]
fn production_profile_measurement() {
    let calls = std::env::var("TSP2_NATIVE_SHA512_CALLS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1000);
    let fixture = build_fixture(&single_block_messages(calls));
    let profile = std::env::var("TSP2_NATIVE_SHA512_PROFILE").unwrap_or_default();
    let (fri, label) = match profile.as_str() {
        "b8" => (FriConfig::new(26, 0, 3, 34, 4), "blowup8-q34-pow26"),
        "b16" => (FriConfig::new(26, 0, 4, 26, 4), "blowup16-q26-pow26"),
        "b2" => (FriConfig::new(26, 0, 1, 104, 4), "blowup2-q104-pow26"),
        _ => (production_fri_config(), "blowup4-q51-pow26"),
    };
    // Measurements of the size and time scaling only: the blinding rows stay sized for production.
    let queries = std::env::var("TSP2_NATIVE_SHA512_QUERIES")
        .ok()
        .and_then(|value| value.parse().ok());
    let fri = queries.map_or(fri, |n_queries| FriConfig { n_queries, ..fri });
    if std::env::var_os("TSP2_NATIVE_SHA512_NO_QUERY_POW").is_some() {
        let compute_only = FriConfig { pow_bits: 0, ..fri };
        measure(
            &fixture,
            compute_only,
            &format!("{label}-without-query-pow"),
        );
        return;
    }
    measure(&fixture, fri, label);
}
