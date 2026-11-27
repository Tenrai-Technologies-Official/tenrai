//! Qualification of ENTER and EXIT: the four circuits with one and two notes, each on its own.
//!
//! The fixtures reuse the notes, records and anchor of the transfer fixture, so every circuit is
//! satisfied by real ML-KEM capsules, real membership paths and a real anchor.

use super::*;
use crate::{
    balance::balance_carry_codes,
    capsule::witness::TSP2_CAPSULE_NONCE_BYTES,
    hash::sha384::note_membership_root_reference,
    prover::class_statement::{DESTINATION_LOCK_BYTES, EnterStatement, ExitStatement},
    relation::enter::{EnterWitness, enter_assignment, enter_topology},
    relation::exit::{ExitWitness, exit_assignment, exit_topology},
    relation::full::{
        output_capsule_digest_reference, output_note_commitment_reference, output_note_id_reference,
    },
    relation::segmented::{source_witness, transfer_fixture_for_test, witness::seal_output},
    relation::source_leaf::{SourceSpendWitness, source_nullifier_reference},
};

#[path = "class_fixtures.rs"]
mod fixtures;
use fixtures::*;

#[test]
#[ignore = "qualification-only: lowers and audits the four ENTER and EXIT circuits"]
fn class_circuits_lower_to_audited_rows_that_their_topology_decides() {
    worker("tsp2-class-lowering", || {
        for circuit in CIRCUITS {
            let honest = circuit.honest();
            honest.assignment.circuit().check_yields();
            assert!(
                honest.assignment.is_circuit_valid(),
                "{circuit:?}: the honest assignment fails"
            );
            let program = lower(&honest.assignment).expect("the circuit lowers");
            let report =
                audit(&honest.assignment, &program).expect("every gate follows from the program");
            let values = values_of(&honest.assignment);
            let wires = program.wire_values(&values);
            assert_eq!(program.first_violation(&wires), None);
            assert_eq!(program.first_mismatch(&wires, &values), None);
            assert!(component_violations(&program, &wires).is_empty());
            let topology = circuit.topology();
            assert_eq!(
                topology.rows, program.rows,
                "{circuit:?}: the topology alone decides the rows"
            );
            assert_eq!(topology.ranges, program.ranges);
            assert_eq!(topology.xors, program.xors);
            assert_eq!(topology.multisets, program.multisets);
            assert_eq!(topology.public, program.public);
            println!(
                "{circuit:?}: {} rows, {} ranges, {} xors, {} SHA-512, {} Keccak, {} live wires; {report:?}",
                program.rows.len(),
                program.ranges.len(),
                program.xors.len(),
                program.sha.len(),
                program.keccak.len(),
                program.n_live,
            );
        }
    });
}

#[test]
#[ignore = "qualification-only: audits the lookup relations of the four ENTER and EXIT circuits"]
fn class_circuits_keep_free_choices_apart() {
    worker("tsp2-class-lookup-audit", || {
        for circuit in CIRCUITS {
            let program = circuit.topology();
            let statement = GateStatement::with_blinding(&program, q1_profile().blinding)
                .expect("the program lays out");
            assert_eq!(
                lookup_violations(&statement),
                Vec::<String>::new(),
                "{circuit:?}"
            );
            println!(
                "{circuit:?}: wires={} multisets={} logs={:?}",
                program.n_live,
                program.multisets.len(),
                statement.logs()
            );
        }
    });
}

#[test]
#[ignore = "qualification-only: builds every manipulated ENTER and EXIT"]
fn every_manipulated_class_witness_violates_its_relation() {
    worker("tsp2-class-manipulations", || {
        for circuit in CIRCUITS {
            let topology = circuit.topology();
            for instance in circuit.invalid() {
                let name = instance.name.clone();
                let (witnessed, holds) = holds(instance);
                assert_eq!(
                    witnessed.program.rows, topology.rows,
                    "{circuit:?} {name} changed the circuit shape"
                );
                println!(
                    "{circuit:?} {name}: first violated row {:?}, {} component violations",
                    witnessed.row_violation,
                    witnessed.component_violations.len(),
                );
                assert!(!holds, "{circuit:?} {name} still satisfies the relation");
            }
            let (_, honest) = holds(circuit.honest());
            assert!(honest, "{circuit:?}: the honest witness fails");
            let (_, other) = holds(circuit.other());
            assert!(other, "{circuit:?}: the second honest witness fails");
        }
    });
}

#[test]
#[ignore = "qualification-only: proves every ENTER and EXIT circuit and writes their keys"]
fn class_proofs_verify_only_their_statement_under_their_key() {
    worker("tsp2-class-proofs", || {
        let fri = fri_profile();
        let verifiers: Vec<Verifier> = CIRCUITS
            .iter()
            .map(|circuit| Verifier::with_program(circuit.topology(), fri))
            .collect();
        for (index, circuit) in CIRCUITS.into_iter().enumerate() {
            let verifier = &verifiers[index];
            let honest = circuit.honest();
            let other = circuit.other();
            assert_ne!(
                honest.public, other.public,
                "{circuit:?}: the two statements differ"
            );
            let (public, statement, statement_digest) = (
                honest.public.clone(),
                honest.statement.clone(),
                honest.digest,
            );
            let witnessed = witnessed_from(honest.assignment);
            assert_eq!(witnessed.program.rows, verifier.program.rows);
            let started = std::time::Instant::now();
            let proof = prove(witnessed, [index as u8 + 1; 32], false, fri);
            let prove_ms = started.elapsed().as_millis();
            let bytes = encode_proof(&proof, &fri).expect("the proof encodes");
            let started = std::time::Instant::now();
            verifier
                .verify(proof.clone(), &public)
                .expect("the honest proof verifies");
            let verify_ms = started.elapsed().as_millis();
            let key = verifier.key();
            let digest: String = key
                .digest()
                .expect("the key encodes")
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            println!(
                "{circuit:?}: proved in {prove_ms} ms, {} bytes, verified in {verify_ms} ms, key {digest}",
                bytes.len()
            );
            if fri == q1_profile() {
                verify_private_transfer(&key, &bytes, &public)
                    .expect("the release entry point verifies it");
            }

            assert!(
                verifier.verify(proof.clone(), &other.public).is_err(),
                "{circuit:?}: a proof verified for another statement"
            );
            for (other_index, other_verifier) in verifiers.iter().enumerate() {
                if other_index != index {
                    let result = other_verifier.verify(proof.clone(), &public);
                    assert!(
                        result.is_err(),
                        "{circuit:?}: the proof verified under the key of {:?}",
                        CIRCUITS[other_index]
                    );
                }
            }
            let transfer = Verifier::new(fri);
            assert!(
                transfer.verify(proof, &public).is_err(),
                "{circuit:?}: the proof verified under the transfer key"
            );

            if let Some(directory) = std::env::var_os("TSP2_SCALAR_ARTIFACTS") {
                let directory = std::path::Path::new(&directory);
                let write = |suffix: &str, bytes: &[u8]| {
                    std::fs::write(
                        directory.join(format!("{}-{suffix}", circuit.file())),
                        bytes,
                    )
                    .expect("write an artifact");
                };
                write(
                    "verifier-key.bin",
                    &key.to_bytes().expect("the key encodes"),
                );
                write("proof.bin", &bytes);
                write("statement.bin", &statement);
                let hex: String = statement_digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                write("statement-digest.hex", hex.as_bytes());
            }
        }
    });
}

/// The key digests the node's verifier pins (`crates/tsp2/verifier`), as the qualification wrote them.
const PINNED_KEY_DIGESTS: [(&str, &str); 5] = [
    (
        "transfer",
        "6f5671c87149a0c9bdb10f59db80259b1b84c617e8f1cdb80f0b78ba2990eed9f88e4aa9c484a0d073699d69e5f4ddb1",
    ),
    (
        "enter-1",
        "9e14d74ce8df52aea6b43c369522ea298cc89170416ba5bab68a3aac741035c59cdd3d0d54d7d90216129f6db4f6adc9",
    ),
    (
        "enter-2",
        "dcedff47dc277fda46747fc0fe156b9a4db4ec1911876cd44ec981f2ce281b7add3a0eb55ba2d666f6bbac18b7675391",
    ),
    (
        "exit-1",
        "44dc7a7aa08a630dd96ed57dca8b22aa883a16c07ee7a254f946bb5b6c30e8d94755b9bf15ae51f024755ef4f9b90dc8",
    ),
    (
        "exit-2",
        "a2b0d9aed41f3b12aaddf5cce7fe0b7c709b41ec6122c840d4f146ef5ca1c720361f4b25e9025e27a48ea5720de08a2d",
    ),
];

fn pinned_digest(file: &str) -> &'static str {
    PINNED_KEY_DIGESTS
        .iter()
        .find(|(name, _)| *name == file)
        .map(|(_, digest)| *digest)
        .expect("a pinned circuit")
}

fn key_digest(verifier: &Verifier) -> String {
    verifier
        .key()
        .digest()
        .expect("the key encodes")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The production prover on the ENTERs and EXITs the node built (`tsp2-node-<class>.json`): each proof
/// verifies under the release entry point and the key the code's topology gives, and every key is the
/// one the node pins. With `TSP2_SCALAR_ARTIFACTS` set it writes the proofs there.
#[test]
#[ignore = "qualification-only: proves the ENTERs and EXITs the node built"]
fn node_class_proofs() {
    worker("tsp2-node-classes", || {
        let fri = fri_profile();
        assert_eq!(
            key_digest(&Verifier::new(fri)),
            pinned_digest("transfer"),
            "the transfer circuit changed"
        );
        for circuit in CIRCUITS {
            let verifier = Verifier::with_program(circuit.topology(), fri);
            assert_eq!(
                key_digest(&verifier),
                pinned_digest(circuit.file()),
                "{circuit:?}: the circuit changed"
            );
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                "../../../protocol/test-vectors/tsp2-node-{}.json",
                circuit.file()
            ));
            let input = std::fs::read(path).expect("the node's prover input");
            let started = std::time::Instant::now();
            let bytes = crate::prover::prove(&input)
                .expect("the production prover proves the node's statement");
            let prove_ms = started.elapsed().as_millis();
            let record: serde_json::Value = serde_json::from_slice(&input).expect("JSON");
            let class = if matches!(circuit, Circuit::Enter1 | Circuit::Enter2) {
                &record["enter"]
            } else {
                &record["exit"]
            };
            let hex = |text: &str| -> Vec<u8> {
                (0..text.len() / 2)
                    .map(|index| {
                        u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hex")
                    })
                    .collect()
            };
            let digest: [u8; SHA384_DIGEST_BYTES] =
                hex(class["statement_digest"].as_str().expect("digest"))
                    .try_into()
                    .expect("48 bytes");
            let public = Tsp2StatementDigestBinding::from_sha384_digest(digest)
                .words()
                .to_vec();
            let started = std::time::Instant::now();
            verify_private_transfer(&verifier.key(), &bytes, &public)
                .expect("the proof of the node's statement verifies");
            println!(
                "{circuit:?}: proved in {prove_ms} ms, {} bytes, verified in {} ms",
                bytes.len(),
                started.elapsed().as_millis()
            );
            let mut other = public.clone();
            other[0] += QM31::from(M31::from(1_u32));
            assert!(
                verify_private_transfer(&verifier.key(), &bytes, &other).is_err(),
                "{circuit:?}: another statement"
            );
            if let Some(directory) = std::env::var_os("TSP2_SCALAR_ARTIFACTS") {
                let directory = std::path::Path::new(&directory);
                std::fs::write(
                    directory.join(format!("node-{}-proof.bin", circuit.file())),
                    &bytes,
                )
                .expect("write the proof");
                std::fs::write(
                    directory.join(format!("node-{}-statement.bin", circuit.file())),
                    hex(class["statement"].as_str().expect("statement")),
                )
                .expect("write the statement");
            }
        }
    });
}

#[test]
#[ignore = "qualification-only: proves every manipulated ENTER and EXIT with a dishonest prover"]
fn every_invalid_class_witness_is_rejected_at_verification() {
    worker("tsp2-class-rejections", || {
        let fri = fri_profile();
        for circuit in CIRCUITS {
            let verifier = Verifier::with_program(circuit.topology(), fri);
            for (ordinal, instance) in circuit.invalid().into_iter().enumerate() {
                let (name, public, digest) = (
                    instance.name.clone(),
                    instance.public.clone(),
                    instance.digest,
                );
                let started = std::time::Instant::now();
                let proof = prove(witnessed_from(instance.assignment), [0x33; 32], true, fri);
                export_unchecked_case(circuit.file(), ordinal, &name, &digest, &proof, fri);
                let result = verifier.verify(proof, &public);
                println!(
                    "{circuit:?} {name}: proved in {:?}, verifier said {result:?}",
                    started.elapsed()
                );
                assert!(
                    result.is_err(),
                    "{circuit:?}: a proof of the invalid {name} was accepted"
                );
            }
        }
    });
}

#[test]
#[ignore = "qualification-only: proves every ENTER and EXIT twice with fresh randomness"]
fn fresh_class_proofs_share_no_private_opening() {
    worker("tsp2-class-fresh-proofs", || {
        let fri = fri_profile();
        for circuit in CIRCUITS {
            let verifier = Verifier::with_program(circuit.topology(), fri);
            let mut proofs = Vec::new();
            for _ in 0..2 {
                let honest = circuit.honest();
                let public = honest.public.clone();
                let seed = fresh_blinding_seed().expect("the system has entropy");
                let proof = prove(witnessed_from(honest.assignment), *seed, false, fri);
                verifier
                    .verify(proof.clone(), &public)
                    .expect("a fresh proof verifies");
                proofs.push(proof);
            }
            let (first, second) = (&proofs[0], &proofs[1]);
            assert_eq!(
                first.stark_proof.commitments[0], second.stark_proof.commitments[0],
                "{circuit:?}: the public tree is one"
            );
            for tree in 1..4 {
                assert_ne!(
                    first.stark_proof.commitments[tree], second.stark_proof.commitments[tree],
                    "{circuit:?} tree {tree}"
                );
                let (one, other) = (
                    &first.stark_proof.queried_values[tree],
                    &second.stark_proof.queried_values[tree],
                );
                let kept = one
                    .iter()
                    .zip(other)
                    .filter(|(one, other)| one == other)
                    .count();
                println!(
                    "{circuit:?} tree {tree}: {kept} of {} columns kept their opened values",
                    one.len()
                );
                assert_eq!(
                    kept, 0,
                    "{circuit:?}: a column of tree {tree} kept its opened values"
                );
            }
            assert_ne!(
                first.claimed_sums, second.claimed_sums,
                "{circuit:?}: the claimed sums are fresh"
            );
            if first.second_claimed_sums.is_some() {
                assert_ne!(
                    first.second_claimed_sums, second.second_claimed_sums,
                    "{circuit:?}: the second claimed sums are fresh"
                );
            }
        }
    });
}
