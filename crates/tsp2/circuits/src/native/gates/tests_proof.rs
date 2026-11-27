use circuit_verifier::relations::CommonLookupElements;
use circuits::ivalue::NoValue;
use stwo::core::{
    fields::{
        m31::M31,
        qm31::{QM31, SecureField},
    },
    fri::FriConfig,
    pcs::PcsHardening,
    verifier::ProofHardening,
};

use super::{
    GateProfile, GateProgram, GateProof, GateProverInputs, GateStatement,
    encoding::{MAX_ENCODED_PROOF_BYTES, decode_proof, encode_proof},
    fresh_blinding_seed, lower, prove_gates,
    proving::HARDENED_PROTOCOL_VERSION,
    statement::{BaseColumns, N_COMPONENTS},
    tests::{finalized, values_of},
    verify_gates,
};
use crate::{native::blinding::Blinding, native::sha512::trace_storage_index};

pub(super) fn quick_fri() -> FriConfig {
    FriConfig::new(8, 0, 2, 20, 4)
}

pub(super) struct Fixture {
    pub(super) witnessed: GateProgram,
    pub(super) verifier: GateProgram,
    pub(super) wires: Vec<M31>,
    pub(super) public: Vec<QM31>,
}

pub(super) fn fixture(seed: u8) -> Fixture {
    let context = finalized::<QM31>(seed);
    let witnessed = lower(&context).expect("the fixture lowers");
    let verifier = lower(&finalized::<NoValue>(seed)).expect("the fixture lowers");
    let values = values_of(&context);
    let wires = witnessed.wire_values(&values);
    let public = context
        .circuit()
        .output
        .iter()
        .filter(|gate| gate.in0 != circuits::context::U_VAR_IDX)
        .map(|gate| values[gate.in0])
        .collect();
    Fixture {
        witnessed,
        verifier,
        wires,
        public,
    }
}

fn prove(
    fixture: &Fixture,
    wires: &[M31],
    tamper: Option<&dyn Fn(&mut BaseColumns)>,
    seed: [u8; 32],
) -> GateProof {
    let statement = GateStatement::new(&fixture.witnessed).expect("the program lays out");
    let public = &fixture.public;
    let inputs = GateProverInputs {
        wires,
        public,
        blinding_seed: seed,
        tamper,
        unchecked: true,
    };
    prove_gates(&statement, inputs, quick_fri()).expect("the proof object is produced")
}

fn verify(fixture: &Fixture, proof: GateProof, public: &[QM31]) -> Result<(), String> {
    let statement = GateStatement::new(&fixture.verifier).expect("the program lays out");
    let root = statement.expected_preprocessed_root(statement.pcs_config(quick_fri()));
    verify_gates(&statement, proof, public, quick_fri(), root)
}

fn one() -> SecureField {
    SecureField::from(M31::from(1_u32))
}

#[test]
fn honest_scalar_proof_verifies_against_a_topology_without_values() {
    let fixture = fixture(21);
    let started = std::time::Instant::now();
    let proof = prove(&fixture, &fixture.wires, None, [9; 32]);
    println!("proved in {:?}", started.elapsed());
    let size = proof.stark_proof.size_breakdown_estimate();
    println!("{size:?}");
    let sampled = &proof.stark_proof.sampled_values;
    let columns: Vec<usize> = sampled.iter().map(|tree| tree.len()).collect();
    let samples: Vec<usize> = sampled
        .iter()
        .map(|tree| tree.iter().map(Vec::len).sum())
        .collect();
    let statement = GateStatement::new(&fixture.verifier).expect("the program lays out");
    let zero = SecureField::from(M31::from(0_u32));
    let components = statement.components(&CommonLookupElements::dummy(), [zero; N_COMPONENTS]);
    let constraints: Vec<usize> = components
        .verifiers()
        .iter()
        .map(|c| c.n_constraints())
        .collect();
    let periodic = sampled
        .iter()
        .map(|tree| tree.iter().filter(|column| column.len() >= 2).count())
        .sum::<usize>();
    println!(
        "columns {columns:?}, samples {samples:?}, constraints {constraints:?}, periodicity samples {periodic}"
    );
    assert_eq!(columns, [94, 330, 76, 36]);
    assert_eq!(samples, [94, 1383, 104, 36]);
    assert_eq!(constraints.iter().sum::<usize>(), 402);
    assert_eq!(periodic, 305);
    verify(&fixture, proof, &fixture.public).expect("the honest proof verifies");
}

#[test]
fn the_prover_checks_its_own_hiding_proof() {
    let fixture = fixture(26);
    let statement = GateStatement::new(&fixture.witnessed).expect("the program lays out");
    let public = &fixture.public;
    let wires = &fixture.wires;
    let inputs = GateProverInputs {
        wires,
        public,
        blinding_seed: [9; 32],
        tamper: None,
        unchecked: false,
    };
    let proof = prove_gates(&statement, inputs, quick_fri()).expect("the prover's own check holds");
    verify(&fixture, proof, &fixture.public).expect("the checked proof verifies");
}

#[test]
fn every_manipulated_value_is_rejected() {
    let fixture = fixture(22);
    let flipped = |wire: usize| {
        let mut wires = fixture.wires.clone();
        wires[wire] += M31::from(1_u32);
        wires
    };
    let live = fixture.witnessed.n_live as usize;
    for wire in [live / 7, live / 3, live / 2, 2 * live / 3, live - 1] {
        let proof = prove(&fixture, &flipped(wire), None, [9; 32]);
        assert!(
            verify(&fixture, proof, &fixture.public).is_err(),
            "changed wire {wire} was accepted"
        );
    }
}

#[test]
fn every_manipulated_component_is_rejected() {
    let fixture = fixture(23);
    let statement = GateStatement::new(&fixture.witnessed).expect("the program lays out");
    let gate_log = statement.layout.gate_log();
    let range_log = statement.layout.range_log();
    let xor_log = statement.layout.xor_log();
    let table_log = statement.layout.table_log();
    let bump =
        |column: &mut Vec<u32>, index: usize| column[index] = (column[index] + 1) % 0x7fff_ffff;
    let sink_log = crate::native::gates::claims::sink_log_size(&Blinding::PRODUCTION);
    let gate_pair = (1 << gate_log) - Blinding::PRODUCTION.gate.pairs - 1;
    let cases: [(&str, Box<dyn Fn(&mut BaseColumns)>); 9] = [
        (
            "sink numerator",
            Box::new(move |base| bump(&mut base.sink[1], trace_storage_index(0, sink_log))),
        ),
        (
            "sink value",
            Box::new(move |base| bump(&mut base.sink[0], trace_storage_index(40, sink_log))),
        ),
        (
            "converted pair",
            Box::new(move |base| bump(&mut base.gate[1], trace_storage_index(gate_pair, gate_log))),
        ),
        (
            "gate cell",
            Box::new(move |base| bump(&mut base.gate[0], trace_storage_index(3, gate_log))),
        ),
        (
            "range byte",
            Box::new(move |base| bump(&mut base.range[0], trace_storage_index(0, range_log))),
        ),
        (
            "oversized byte",
            Box::new(move |base| {
                let index = trace_storage_index(1, range_log);
                base.range[0][index] += 256;
                base.range[1][index] = (base.range[1][index] + 0x7fff_ffff - 1) % 0x7fff_ffff;
            }),
        ),
        (
            "xor byte",
            Box::new(move |base| bump(&mut base.xor[4], trace_storage_index(0, xor_log))),
        ),
        (
            "table count",
            Box::new(move |base| bump(&mut base.table[0], trace_storage_index(0, table_log))),
        ),
        (
            "blinding pair",
            Box::new(move |base| {
                let last = (1 << table_log) - 1;
                bump(&mut base.table[0], trace_storage_index(last - 7, table_log));
            }),
        ),
    ];
    for (label, tamper) in cases {
        let proof = prove(&fixture, &fixture.wires, Some(&*tamper), [9; 32]);
        assert!(
            verify(&fixture, proof, &fixture.public).is_err(),
            "{label} was accepted"
        );
    }
}

#[test]
fn every_manipulated_claim_is_rejected() {
    let fixture = fixture(24);
    let proof = prove(&fixture, &fixture.wires, None, [9; 32]);

    let mut public = fixture.public.clone();
    public[0] += one();
    assert!(
        verify(&fixture, proof.clone(), &public).is_err(),
        "output accepted"
    );

    let mut moved = proof.clone();
    moved.claimed_sums[0] += one();
    moved.claimed_sums[1] -= one();
    assert!(
        verify(&fixture, moved, &fixture.public).is_err(),
        "moved sum accepted"
    );

    let mut moved = proof.clone();
    moved.claimed_sums[3] += one();
    moved.claimed_sums[4] -= one();
    assert!(
        verify(&fixture, moved, &fixture.public).is_err(),
        "moved sum accepted"
    );

    let mut changed = proof.clone();
    changed.claimed_sums[5] += one();
    assert!(
        verify(&fixture, changed, &fixture.public).is_err(),
        "sum change accepted"
    );

    let mut changed = proof.clone();
    changed.interaction_pow_nonce ^= 1;
    assert!(
        verify(&fixture, changed, &fixture.public).is_err(),
        "nonce accepted"
    );

    verify(&fixture, proof, &fixture.public).expect("the unchanged proof still verifies");
}

#[test]
fn another_topology_is_rejected_and_blinding_is_fresh() {
    let fixture = fixture(25);
    let first = prove(&fixture, &fixture.wires, None, [9; 32]);
    let second = prove(&fixture, &fixture.wires, None, [10; 32]);
    assert_ne!(
        first.stark_proof.commitments[1],
        second.stark_proof.commitments[1]
    );
    verify(&fixture, second, &fixture.public).expect("the second proof verifies");

    let mut rewired = lower(&finalized::<NoValue>(25)).expect("the fixture lowers");
    rewired.sha.swap(0, 1);
    let statement = GateStatement::new(&rewired).expect("the program lays out");
    let root = statement.expected_preprocessed_root(statement.pcs_config(quick_fri()));
    let result = verify_gates(&statement, first, &fixture.public, quick_fri(), root);
    assert!(result.is_err(), "another wiring was accepted");
}

/// Every round of Q1, with proof of work small enough for a test.
pub(super) fn quick_hardened() -> GateProfile {
    GateProfile {
        protocol_version: HARDENED_PROTOCOL_VERSION,
        fri: quick_fri(),
        hardening: ProofHardening {
            composition_pow_bits: 4,
            oods_points: 2,
            pcs: PcsHardening {
                batching_pow_bits: 5,
                independent_batching: true,
                fold_pow_bits: [6, 5, 4, 3, 2, 1, 0, 0],
                ..PcsHardening::default()
            },
        },
        second_lookup: true,
        blinding: Blinding::Q1,
    }
}

fn prove_with(fixture: &Fixture, profile: GateProfile, seed: [u8; 32]) -> GateProof {
    let statement = GateStatement::with_blinding(&fixture.witnessed, profile.blinding)
        .expect("the program lays out");
    let public = &fixture.public;
    let inputs = GateProverInputs {
        wires: &fixture.wires,
        public,
        blinding_seed: seed,
        tamper: None,
        unchecked: false,
    };
    prove_gates(&statement, inputs, profile).expect("the hardened proof is produced")
}

fn verify_with(fixture: &Fixture, proof: GateProof, profile: GateProfile) -> Result<(), String> {
    let statement = GateStatement::with_blinding(&fixture.verifier, profile.blinding)
        .expect("the program lays out");
    let root = statement.expected_preprocessed_root(statement.pcs_config(profile.fri));
    verify_gates(&statement, proof, &fixture.public, profile, root)
}

#[test]
fn a_hardened_proof_verifies_only_under_its_profile() {
    let fixture = fixture(21);
    let hardened = quick_hardened();
    let proof = prove_with(&fixture, hardened, [5; 32]);
    assert_eq!(
        proof.second_claimed_sums.map(|sums| sums.len()),
        Some(N_COMPONENTS)
    );
    assert!(!proof.hardening_nonces.pcs.folds.is_empty());
    let sampled = &proof.stark_proof.sampled_values;
    let masks = stwo::core::verifier::HIDING_MASK_COLUMNS;
    let (trace, composition) = sampled.split_at(3);
    let (parts, mask) = composition[0].split_at(composition[0].len() - masks);
    assert!(
        trace
            .iter()
            .flatten()
            .chain(parts)
            .all(|column| column.len() % 2 == 0),
        "two OODS points"
    );
    assert!(
        mask.iter().all(|column| column.len() == 1),
        "the mask is sampled at the first point only"
    );
    verify_with(&fixture, proof.clone(), hardened).expect("the hardened proof verifies");
    assert!(
        verify_with(&fixture, proof, quick_fri().into()).is_err(),
        "accepted without its rounds"
    );
    let plain = prove(&fixture, &fixture.wires, None, [5; 32]);
    assert!(
        verify_with(&fixture, plain, hardened).is_err(),
        "a plain proof passed as hardened"
    );
}

#[test]
fn every_manipulated_hardened_round_is_rejected() {
    let fixture = fixture(21);
    let hardened = quick_hardened();
    let proof = prove_with(&fixture, hardened, [6; 32]);
    let cases: Vec<(&str, Box<dyn Fn(&mut GateProof)>)> = vec![
        (
            "composition nonce",
            Box::new(|p| p.hardening_nonces.composition ^= 1 << 40),
        ),
        (
            "batching nonce",
            Box::new(|p| p.hardening_nonces.pcs.batching ^= 1 << 40),
        ),
        (
            "first fold nonce",
            Box::new(|p| p.hardening_nonces.pcs.folds[0] ^= 1 << 40),
        ),
        (
            "missing fold nonce",
            Box::new(|p| {
                p.hardening_nonces.pcs.folds.pop();
            }),
        ),
        (
            "extra fold nonce",
            Box::new(|p| p.hardening_nonces.pcs.folds.push(7)),
        ),
        (
            "second claimed sum",
            Box::new(|p| p.second_claimed_sums.as_mut().expect("hardened")[0] += one()),
        ),
        (
            "second claimed sums moved",
            Box::new(|p| {
                let sums = p.second_claimed_sums.as_mut().expect("hardened");
                sums[0] += one();
                sums[1] -= one();
            }),
        ),
        (
            "missing second instance",
            Box::new(|p| p.second_claimed_sums = None),
        ),
        (
            "value at the second point",
            Box::new(|p| {
                let column = &mut p.stark_proof.0.sampled_values[1][0];
                let last = column.len() - 1;
                column[last] += one();
            }),
        ),
    ];
    for (name, manipulate) in cases {
        let mut manipulated = proof.clone();
        manipulate(&mut manipulated);
        assert!(
            verify_with(&fixture, manipulated, hardened).is_err(),
            "{name} was accepted"
        );
    }
    verify_with(&fixture, proof, hardened).expect("the unchanged proof still verifies");
}

#[test]
fn profiles_that_cannot_hide_their_openings_are_refused() {
    let fixture = fixture(21);
    let verify = |profile: GateProfile| {
        let statement = GateStatement::with_blinding(&fixture.verifier, profile.blinding)
            .expect("the program lays out");
        let root = statement.expected_preprocessed_root(statement.pcs_config(profile.fri));
        let proof = prove_with(&fixture, quick_hardened(), [8; 32]);
        verify_gates(&statement, proof, &fixture.public, profile, root)
            .expect_err("the profile was accepted")
    };
    let q1 = quick_hardened();
    let too_many_queries = GateProfile {
        fri: FriConfig::new(8, 0, 2, 400, 4),
        ..q1
    };
    assert!(verify(too_many_queries).contains("do not hide"));
    let no_running_mask = GateProfile {
        blinding: Blinding {
            xor_running_pairs: 0,
            ..q1.blinding
        },
        ..q1
    };
    assert!(verify(no_running_mask).contains("do not hide"));
    let other_version = GateProfile {
        protocol_version: HARDENED_PROTOCOL_VERSION + 1,
        ..q1
    };
    assert!(verify(other_version).contains("unsupported protocol version"));
    let unversioned = GateProfile {
        protocol_version: 0,
        ..q1
    };
    assert!(verify(unversioned).contains("unsupported protocol version"));
    let mut one_point = q1;
    one_point.hardening.oods_points = 1;
    assert!(verify(one_point).contains("two points"));
    let production_rows = GateProfile {
        blinding: Blinding::PRODUCTION,
        ..q1
    };
    assert!(verify(production_rows).contains("do not hide"));
}

#[test]
fn the_transcript_binds_version_rounds_and_blinding() {
    let q1 = quick_hardened();
    let label = q1.label();
    let mut other_round = q1;
    other_round.hardening.pcs.fold_pow_bits[0] += 1;
    let mut other_rows = q1;
    other_rows.blinding.gate.pairs += 1;
    let others = [
        GateProfile {
            protocol_version: q1.protocol_version + 1,
            ..q1
        },
        other_round,
        other_rows,
    ];
    for other in others {
        assert_ne!(other.label(), label);
    }
    assert!(
        GateProfile::from(quick_fri()).label().is_empty(),
        "production keeps its transcript"
    );
}

#[test]
fn the_encoding_round_trips_and_refuses_every_other_form() {
    let fixture = fixture(21);
    let hardened = quick_hardened();
    let proof = prove_with(&fixture, hardened, [9; 32]);
    let bytes = encode_proof(&proof, &hardened).expect("the proof encodes");
    let decoded = decode_proof(&bytes, &hardened).expect("the proof decodes");
    assert_eq!(
        encode_proof(&decoded, &hardened).expect("the proof encodes"),
        bytes,
        "one encoding per proof"
    );
    verify_with(&fixture, decoded, hardened).expect("the decoded proof verifies");

    let refuses = |bytes: &[u8], reason: &str| {
        let error = decode_proof(bytes, &hardened).expect_err("the bytes were accepted");
        assert!(error.contains(reason), "{error}");
    };
    refuses(&[], "no header");
    refuses(&bytes[..10], "no header");
    refuses(&bytes[..bytes.len() - 1], "malformed");
    refuses(&bytes[..22], "malformed");
    let mut trailing = bytes.clone();
    trailing.push(0);
    refuses(&trailing, "malformed");
    let mut other = bytes.clone();
    other[0] ^= 1;
    refuses(&other, "not a proof");
    let mut other = bytes.clone();
    other[4] ^= 1;
    refuses(&other, "format version");
    let mut other = bytes.clone();
    other[6] ^= 1;
    refuses(&other, "another profile");
    let oversized = vec![0_u8; 22 + MAX_ENCODED_PROOF_BYTES as usize + 1];
    refuses(&oversized, "too long");
    let error =
        decode_proof(&bytes, &quick_fri().into()).expect_err("another profile was accepted");
    assert!(error.contains("another profile"), "{error}");
    let error = decode_proof(
        &bytes,
        &GateProfile {
            protocol_version: 2,
            ..hardened
        },
    )
    .expect_err("another version was accepted");
    assert!(error.contains("another profile"), "{error}");
}

/// Field elements at their canonical limit in every position of the encoding: all are refused or
/// fail verification, none panics or passes.
#[test]
fn no_flipped_bit_of_an_encoded_proof_passes_or_panics() {
    let fixture = fixture(21);
    let hardened = quick_hardened();
    let proof = prove_with(&fixture, hardened, [10; 32]);
    let bytes = encode_proof(&proof, &hardened).expect("the proof encodes");
    let statement = GateStatement::with_blinding(&fixture.verifier, hardened.blinding)
        .expect("the program lays out");
    let root = statement.expected_preprocessed_root(statement.pcs_config(hardened.fri));
    let positions = (0..bytes.len()).step_by(bytes.len() / 400 + 1);
    for (case, position) in positions.enumerate() {
        let mut changed = bytes.clone();
        changed[position] ^= 1 << (case % 8);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let proof = decode_proof(&changed, &hardened)?;
            verify_gates(&statement, proof, &fixture.public, hardened, root)
        }));
        match result {
            Ok(outcome) => assert!(outcome.is_err(), "the flip at byte {position} was accepted"),
            Err(_) => panic!("the flip at byte {position} panicked"),
        }
    }
}

/// Every list of the proof one element shorter, one longer or empty. A verifier reads these before
/// it knows anything about the prover, so that each must end in a plain rejection.
#[test]
fn no_malformed_shape_passes_or_panics() {
    let fixture = fixture(21);
    let hardened = quick_hardened();
    let proof = prove_with(&fixture, hardened, [11; 32]);
    let statement = GateStatement::with_blinding(&fixture.verifier, hardened.blinding)
        .expect("the program lays out");
    let root = statement.expected_preprocessed_root(statement.pcs_config(hardened.fri));
    type Shape = (&'static str, Box<dyn Fn(&mut GateProof)>);
    let mut shapes: Vec<Shape> = Vec::new();
    macro_rules! shape {
        ($name:literal, |$proof:ident| $list:expr) => {
            shapes.push((
                concat!($name, " shorter"),
                Box::new(|$proof| {
                    $list.pop();
                }),
            ));
            shapes.push((
                concat!($name, " longer"),
                Box::new(|$proof| {
                    let copy = $list.last().cloned();
                    $list.extend(copy);
                }),
            ));
            shapes.push((concat!($name, " empty"), Box::new(|$proof| $list.clear())));
        };
    }
    shape!("commitments", |p| p.stark_proof.0.commitments.0);
    shape!("sampled trees", |p| p.stark_proof.0.sampled_values.0);
    shape!("sampled base columns", |p| p.stark_proof.0.sampled_values.0
        [1]);
    shape!("samples of a column", |p| p.stark_proof.0.sampled_values.0
        [1][0]);
    shape!("composition columns", |p| p.stark_proof.0.sampled_values.0
        [3]);
    shape!("samples of the mask", |p| p.stark_proof.0.sampled_values.0
        [3]
    .last_mut()
    .expect("a mask column"));
    shape!("decommitment trees", |p| p.stark_proof.0.decommitments.0);
    shape!("trace witness", |p| p.stark_proof.0.decommitments.0[1]
        .hash_witness);
    shape!("leaf salts", |p| p.stark_proof.0.decommitments.0[2]
        .leaf_salts);
    shape!("queried trees", |p| p.stark_proof.0.queried_values.0);
    shape!("queried base columns", |p| p.stark_proof.0.queried_values.0
        [1]);
    shape!("queries of a column", |p| p.stark_proof.0.queried_values.0
        [1][0]);
    shape!("first FRI witness", |p| p
        .stark_proof
        .0
        .fri_proof
        .first_layer
        .fri_witness);
    shape!("first FRI decommitment", |p| p
        .stark_proof
        .0
        .fri_proof
        .first_layer
        .decommitment
        .hash_witness);
    shape!("FRI layers", |p| p.stark_proof.0.fri_proof.inner_layers);
    shape!("inner FRI witness", |p| p
        .stark_proof
        .0
        .fri_proof
        .inner_layers[0]
        .fri_witness);
    shape!("inner FRI decommitment", |p| p
        .stark_proof
        .0
        .fri_proof
        .inner_layers[0]
        .decommitment
        .hash_witness);
    shape!("fold nonces", |p| p.hardening_nonces.pcs.folds);
    shapes.push(("no second sums", Box::new(|p| p.second_claimed_sums = None)));
    for (name, reshape) in &shapes {
        let mut changed = proof.clone();
        reshape(&mut changed);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            verify_gates(&statement, changed, &fixture.public, hardened, root)
        }));
        match result {
            Ok(outcome) => assert!(outcome.is_err(), "{name} was accepted"),
            Err(_) => panic!("{name} panicked"),
        }
    }
}

#[test]
fn fresh_seeds_give_independent_proofs_of_one_witness() {
    let fixture = fixture(21);
    let hardened = quick_hardened();
    let seeds = [
        fresh_blinding_seed().expect("the system has entropy"),
        fresh_blinding_seed().expect("the system has entropy"),
    ];
    assert_ne!(*seeds[0], *seeds[1]);
    let proofs = seeds.map(|seed| prove_with(&fixture, hardened, *seed));
    let [first, second] = &proofs;
    assert_eq!(
        first.stark_proof.commitments[0], second.stark_proof.commitments[0],
        "the public tree is one"
    );
    for tree in 1..4 {
        assert_ne!(
            first.stark_proof.commitments[tree], second.stark_proof.commitments[tree],
            "tree {tree}"
        );
    }
    assert_ne!(first.claimed_sums, second.claimed_sums);
    assert_ne!(first.second_claimed_sums, second.second_claimed_sums);
    for tree in 1..4 {
        for (one, other) in first.stark_proof.queried_values[tree]
            .iter()
            .zip(&second.stark_proof.queried_values[tree])
        {
            assert_ne!(one, other, "a column of tree {tree} kept its opened values");
        }
        for (one, other) in first.stark_proof.sampled_values[tree]
            .iter()
            .zip(&second.stark_proof.sampled_values[tree])
        {
            assert_ne!(one, other, "a column of tree {tree} kept its samples");
        }
    }
    let [first, second] = proofs;
    verify_with(&fixture, first, hardened).expect("the first proof verifies");
    verify_with(&fixture, second, hardened).expect("the second proof verifies");
}
