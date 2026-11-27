use super::*;
use crate::{
    native::gates::encoding::{decode_proof, encode_proof},
    relation::public_boundary::{
        FullRelationDirectPublicBoundaryFields, with_recomputed_statement_digest_for_test,
    },
};

type Transfer = (
    SegmentedFullRelationWitness,
    FullRelationDirectPublicBoundary,
);
type Manipulation = (&'static str, fn(&mut SegmentedFullRelationWitness));
type StatementChange = (
    &'static str,
    fn(&mut FullRelationDirectPublicBoundaryFields),
);

/// Each changes one private input that the statement depends on. Fee in the statement breaks only
/// the balance: everything else stays coherent, and the verifier sees the rebuilt statement.
fn manipulations() -> Vec<Manipulation> {
    vec![
        ("balance: input value", |w| {
            w.relation.sources[0].value_atoms[0] ^= 1
        }),
        ("balance: output value", |w| {
            w.relation.outputs[1].value_atoms[0] ^= 1
        }),
        ("balance: fee in the statement", |w| w.relation.fee[0] ^= 1),
        ("commitment: output blinding", |w| {
            w.relation.outputs[0].note_blinding[3] ^= 1
        }),
        ("commitment: input note blinding", |w| {
            w.relation.sources[1].note_blinding[0] ^= 1
        }),
        ("ownership: authorization secret", |w| {
            w.relation.sources[0].owner_authorization_secret[0] ^= 1
        }),
        ("ownership: spend lock", |w| {
            w.relation.sources[1].owner_spend_lock[2] ^= 1
        }),
        ("ML-KEM: public key", |w| {
            w.relation.sources[0].ml_kem768_public_key[100] ^= 1
        }),
        ("ML-KEM: encapsulation seed", |w| {
            w.output_encapsulation_seeds[0][0] ^= 1
        }),
        ("capsule: nonce", |w| {
            w.relation.outputs[1].capsule_bytes[TSP2_CAPSULE_NONCE_OFFSET] ^= 1
        }),
        ("capsule: tag", |w| {
            w.relation.outputs[0].capsule_bytes[TSP2_CAPSULE_BYTES - 1] ^= 1
        }),
        ("membership: note path sibling", |w| {
            w.relation.sources[0].membership.siblings[7][0] ^= 1
        }),
        ("recipient: path sibling", |w| {
            w.relation.anchor.output_recipients[0].siblings[0][0] ^= 1
        }),
    ]
}

/// The statement is rebuilt from the changed witness for these, so that the
/// verifier sees another, consistent public statement.
const REBUILT_STATEMENTS: [&str; 1] = ["balance: fee in the statement"];

/// Each gives the honest witness a public statement that does not belong to it; the digest of the
/// statement is correct, so that only the circuit can notice.
fn statement_changes() -> Vec<StatementChange> {
    vec![
        ("nullifier: first", |f| f.ordered_nullifiers[0][47] ^= 1),
        ("nullifier: second", |f| f.ordered_nullifiers[1][47] ^= 1),
        ("output commitment", |f| {
            f.output_note_commitments[0][5] ^= 1
        }),
        ("capsule digest", |f| f.output_capsule_digests[1][7] ^= 1),
        ("anchor root", |f| {
            f.historic_anchor.private_state_root[3] ^= 1
        }),
        ("chain id", |f| f.chain_id[0] ^= 1),
    ]
}

fn with_statement_change(change: fn(&mut FullRelationDirectPublicBoundaryFields)) -> Transfer {
    let (witness, _) = core_two_recipient_encrypted_fixture();
    let mut fields = boundary_fields_from_relation(witness.relation);
    change(&mut fields);
    let fields = with_recomputed_statement_digest_for_test(fields);
    let boundary = FullRelationDirectPublicBoundary::from_verifier_fields(fields)
        .expect("the statement is well formed");
    (witness, boundary)
}

fn with_manipulation(name: &str, manipulate: fn(&mut SegmentedFullRelationWitness)) -> Transfer {
    let (mut witness, mut boundary) = core_two_recipient_encrypted_fixture();
    manipulate(&mut witness);
    if REBUILT_STATEMENTS.contains(&name) {
        boundary = boundary_from_relation(witness.relation);
    }
    (witness, boundary)
}

fn invalid_transfers() -> impl Iterator<Item = (&'static str, Transfer)> {
    let witnesses = manipulations()
        .into_iter()
        .map(|(name, manipulate)| (name, with_manipulation(name, manipulate)));
    witnesses.chain(
        statement_changes()
            .into_iter()
            .map(|(name, change)| (name, with_statement_change(change))),
    )
}

#[test]
#[ignore = "qualification-only: builds the complete circuit once per manipulation"]
fn every_manipulated_witness_violates_the_scalar_relation() {
    worker("tsp2-manipulations", || {
        let topology = verifier_topology();
        for (name, (witness, boundary)) in invalid_transfers() {
            let public = expected_public(&boundary);
            let result = witnessed(witness, boundary);
            assert_eq!(
                result.program.rows, topology.rows,
                "{name} changed the circuit shape"
            );
            let rejected = result.row_violation.is_some()
                || !result.component_violations.is_empty()
                || result.public != public;
            println!(
                "{name}: first violated row {:?}, {} component violations, outputs {}",
                result.row_violation,
                result.component_violations.len(),
                if result.public == public {
                    "unchanged"
                } else {
                    "changed"
                },
            );
            assert!(rejected, "{name} still satisfies the relation");
        }
    });
}

#[test]
#[ignore = "qualification-only: proves two valid complete transfers"]
fn different_valid_transfers_prove_and_verify() {
    worker("tsp2-valid-transfers", || {
        let fri = fri_profile();
        let verifier = Verifier::new(fri);
        let fixtures = [
            core_two_recipient_encrypted_fixture(),
            core_two_recipient_encrypted_fixture_with_encapsulation_seeds([[0x5a; 32], [0xc3; 32]]),
        ];
        let mut statements = Vec::new();
        for (index, (witness, boundary)) in fixtures.into_iter().enumerate() {
            let public = expected_public(&boundary);
            let witnessed = witnessed(witness, boundary);
            assert_eq!(
                witnessed.program.rows, verifier.program.rows,
                "witness {index} has another shape"
            );
            assert_eq!(
                witnessed.public, public,
                "witness {index} has other outputs"
            );
            assert_eq!(witnessed.row_violation, None);
            assert!(witnessed.component_violations.is_empty());
            let started = std::time::Instant::now();
            let proof = prove(witnessed, [index as u8 + 1; 32], false, fri);
            println!("witness {index} proved in {:?}", started.elapsed());
            verifier
                .verify(proof.clone(), &public)
                .expect("a valid transfer verifies");
            statements.push((proof, public));
        }
        let (first, first_public) = &statements[0];
        let (_, second_public) = &statements[1];
        assert_ne!(first_public, second_public, "the two statements differ");
        assert!(
            verifier.verify(first.clone(), second_public).is_err(),
            "a proof verified for another statement"
        );
    });
}

#[test]
#[ignore = "qualification-only: proves one complete transfer twice with fresh randomness"]
fn fresh_proofs_of_one_transfer_are_independent() {
    worker("tsp2-fresh-proofs", || {
        let fri = fri_profile();
        let verifier = Verifier::new(fri);
        let mut proofs = Vec::new();
        for _ in 0..2 {
            let (witness, boundary) = core_two_recipient_encrypted_fixture();
            let public = expected_public(&boundary);
            let seed = fresh_blinding_seed().expect("the system has entropy");
            let proof = prove(witnessed(witness, boundary), *seed, false, fri);
            verifier
                .verify(proof.clone(), &public)
                .expect("a fresh proof verifies");
            proofs.push(proof);
        }
        let (first, second) = (&proofs[0], &proofs[1]);
        assert_eq!(
            first.stark_proof.commitments[0], second.stark_proof.commitments[0],
            "the public tree is one"
        );
        for tree in 1..4 {
            assert_ne!(
                first.stark_proof.commitments[tree], second.stark_proof.commitments[tree],
                "tree {tree}"
            );
            let private = |proof: &GateProof| proof.stark_proof.queried_values[tree].clone();
            let (one, other) = (private(first), private(second));
            let kept = one
                .iter()
                .zip(&other)
                .filter(|(one, other)| one == other)
                .count();
            println!(
                "tree {tree}: {kept} of {} columns kept their opened values",
                one.len()
            );
            assert_eq!(kept, 0, "a column of tree {tree} kept its opened values");
        }
        assert_ne!(
            first.claimed_sums, second.claimed_sums,
            "the claimed sums are fresh"
        );
        if first.second_claimed_sums.is_some() {
            assert_ne!(
                first.second_claimed_sums, second.second_claimed_sums,
                "the second claimed sums are fresh"
            );
        }
    });
}

#[test]
#[ignore = "qualification-only: proves every invalid transfer with a dishonest prover"]
fn every_invalid_transfer_is_rejected_at_verification() {
    worker("tsp2-rejected-transfers", || {
        let fri = fri_profile();
        let verifier = Verifier::new(fri);
        for (ordinal, (name, (witness, boundary))) in invalid_transfers().enumerate() {
            let public = expected_public(&boundary);
            let digest = *boundary.statement_digest();
            let started = std::time::Instant::now();
            let proof = prove(witnessed(witness, boundary), [0x33; 32], true, fri);
            export_unchecked_case("transfer", ordinal, name, &digest, &proof, fri);
            let result = verifier.verify(proof, &public);
            println!(
                "{name}: proved in {:?}, verifier said {:?}",
                started.elapsed(),
                result
            );
            assert!(
                result.is_err(),
                "a proof of the invalid transfer {name} was accepted"
            );
        }
    });
}

#[test]
#[ignore = "qualification-only: proves one invalid transfer twice"]
fn a_rejection_reproduces_exactly() {
    worker("tsp2-reproduced-rejection", || {
        let fri = fri_profile();
        let verifier = Verifier::new(fri);
        let (name, manipulate) = manipulations().remove(0);
        let run = || {
            let (witness, boundary) = with_manipulation(name, manipulate);
            let public = expected_public(&boundary);
            let proof = prove(witnessed(witness, boundary), [0x55; 32], true, fri);
            let bytes = encode_proof(&proof, &fri).expect("the proof encodes");
            (
                bytes,
                verifier
                    .verify(proof, &public)
                    .expect_err("the invalid transfer was accepted"),
            )
        };
        let (first_bytes, first_error) = run();
        let (second_bytes, second_error) = run();
        println!(
            "{name}: {} bytes, verifier said {first_error}",
            first_bytes.len()
        );
        assert_eq!(
            first_bytes, second_bytes,
            "the same inputs gave another proof"
        );
        assert_eq!(
            first_error, second_error,
            "the same proof failed for another reason"
        );
    });
}

fn one() -> SecureField {
    SecureField::from(M31::from(1_u32))
}

type Tamper = (&'static str, Box<dyn Fn(&mut GateProof)>);

/// Each changes one field of a proof or one value the transcript absorbs.
fn proof_tampers() -> Vec<Tamper> {
    vec![
        ("claimed sum", Box::new(|p| p.claimed_sums[2] += one())),
        (
            "moved claimed sum",
            Box::new(|p| {
                p.claimed_sums[0] += one();
                p.claimed_sums[6] -= one();
            }),
        ),
        (
            "interaction nonce",
            Box::new(|p| p.interaction_pow_nonce ^= 1),
        ),
        (
            "oods nonce",
            Box::new(|p| p.stark_proof.0.oods_proof_of_work ^= 1),
        ),
        (
            "query nonce",
            Box::new(|p| p.stark_proof.0.proof_of_work ^= 1),
        ),
        (
            "preprocessed root",
            Box::new(|p| p.stark_proof.0.commitments[0].0[0] ^= 1),
        ),
        (
            "base root",
            Box::new(|p| p.stark_proof.0.commitments[1].0[0] ^= 1),
        ),
        (
            "interaction root",
            Box::new(|p| p.stark_proof.0.commitments[2].0[9] ^= 1),
        ),
        (
            "composition root",
            Box::new(|p| p.stark_proof.0.commitments[3].0[5] ^= 1),
        ),
        (
            "trace sample",
            Box::new(|p| p.stark_proof.0.sampled_values[1][0][0] += one()),
        ),
        (
            "interaction sample",
            Box::new(|p| p.stark_proof.0.sampled_values[2][0][0] += one()),
        ),
        (
            "composition sample",
            Box::new(|p| p.stark_proof.0.sampled_values[3][2][0] += one()),
        ),
        (
            "mask sample",
            Box::new(|p| {
                let last = p.stark_proof.0.sampled_values[3].len() - 1;
                p.stark_proof.0.sampled_values[3][last][0] += one();
            }),
        ),
        (
            "queried value",
            Box::new(|p| p.stark_proof.0.queried_values[2][1][3] += BaseField::from(1_u32)),
        ),
        (
            "merkle sibling",
            Box::new(|p| p.stark_proof.0.decommitments[1].hash_witness[4].0[0] ^= 1),
        ),
        (
            "leaf salt",
            Box::new(|p| p.stark_proof.0.decommitments[3].leaf_salts[0] += BaseField::from(1_u32)),
        ),
        (
            "missing salt",
            Box::new(|p| {
                p.stark_proof.0.decommitments[2].leaf_salts.pop();
            }),
        ),
        (
            "fri last layer",
            Box::new(|p| {
                let coefficients = &mut p.stark_proof.0.fri_proof.last_layer_poly;
                let mut values = coefficients.clone().into_ordered_coefficients();
                values[0] += one();
                *coefficients = stwo::core::poly::line::LinePoly::from_ordered_coefficients(values);
            }),
        ),
        (
            "fri witness",
            Box::new(|p| p.stark_proof.0.fri_proof.first_layer.fri_witness[0] += one()),
        ),
        (
            "inner fri root",
            Box::new(|p| p.stark_proof.0.fri_proof.inner_layers[0].commitment.0[0] ^= 1),
        ),
    ]
}

/// The rounds only a hardened profile has.
fn hardened_tampers() -> Vec<Tamper> {
    vec![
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
            "last fold nonce",
            Box::new(|p| {
                let last = p.hardening_nonces.pcs.folds.len() - 1;
                p.hardening_nonces.pcs.folds[last] ^= 1 << 40;
            }),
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
            "moved second claimed sum",
            Box::new(|p| {
                let sums = p.second_claimed_sums.as_mut().expect("hardened");
                sums[0] += one();
                sums[1] -= one();
            }),
        ),
        (
            "no second instance",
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
        (
            "composition at the second point",
            Box::new(|p| {
                let column = &mut p.stark_proof.0.sampled_values[3][0];
                let last = column.len() - 1;
                column[last] += one();
            }),
        ),
    ]
}

#[test]
#[ignore = "qualification-only: proves one complete transfer and tampers with it"]
fn manipulated_statements_and_proof_data_are_rejected() {
    worker("tsp2-proof-tampering", || {
        let fri = fri_profile();
        let verifier = Verifier::new(fri);
        let (witness, boundary) = core_two_recipient_encrypted_fixture();
        let public = expected_public(&boundary);
        let proof = prove(witnessed(witness, boundary), [0x44; 32], false, fri);
        verifier
            .verify(proof.clone(), &public)
            .expect("the honest proof verifies");

        let mut digest = *boundary.statement_digest();
        digest[17] ^= 0x10;
        let other: Vec<QM31> = Tsp2StatementDigestBinding::from_sha384_digest(digest)
            .words()
            .to_vec();
        assert!(
            verifier.verify(proof.clone(), &other).is_err(),
            "another statement digest was accepted"
        );
        for (name, changed) in [("short", &public[1..]), ("empty", &public[..0])] {
            assert!(
                verifier.verify(proof.clone(), changed).is_err(),
                "{name} public inputs were accepted"
            );
        }
        let mut cases = proof_tampers();
        if fri.second_lookup {
            cases.extend(hardened_tampers());
        }
        for (name, tamper) in cases {
            let mut changed = proof.clone();
            tamper(&mut changed);
            let result = verifier.verify(changed, &public);
            assert!(result.is_err(), "a tampered {name} was accepted");
            println!("{name}: {}", result.err().unwrap_or_default());
        }
        verifier
            .verify(proof, &public)
            .expect("the untouched proof still verifies");
    });
}

#[test]
#[ignore = "qualification-only: proves one complete transfer under both protocols"]
fn other_profiles_and_versions_reject_the_proof() {
    worker("tsp2-cross-profile", || {
        let hardened = fri_profile_with("q1");
        let production = fri_profile_with("production");
        let hardened_verifier = Verifier::new(hardened);
        let production_verifier = Verifier::new(production);
        let (witness, boundary) = core_two_recipient_encrypted_fixture();
        let public = expected_public(&boundary);
        let hardened_proof = prove(witnessed(witness, boundary), [0x66; 32], false, hardened);
        let (witness, boundary) = core_two_recipient_encrypted_fixture();
        let production_proof = prove(witnessed(witness, boundary), [0x66; 32], false, production);
        hardened_verifier
            .verify(hardened_proof.clone(), &public)
            .expect("the hardened proof verifies");
        production_verifier
            .verify(production_proof.clone(), &public)
            .expect("the production proof verifies");

        let mut reasons = vec![
            (
                "hardened proof, production verifier",
                production_verifier.verify(hardened_proof.clone(), &public),
            ),
            (
                "production proof, hardened verifier",
                hardened_verifier.verify(production_proof.clone(), &public),
            ),
        ];
        let mut stripped = hardened_proof.clone();
        stripped.second_claimed_sums = None;
        stripped.hardening_nonces = Default::default();
        reasons.push((
            "stripped proof, production verifier",
            production_verifier.verify(stripped, &public),
        ));

        let variants = [
            (
                "other protocol version",
                GateProfile {
                    protocol_version: hardened.protocol_version + 1,
                    ..hardened
                },
            ),
            (
                "unversioned hardened profile",
                GateProfile {
                    protocol_version: 0,
                    ..hardened
                },
            ),
            (
                "other query count",
                GateProfile {
                    fri: FriConfig::new(hardened.fri.pow_bits, 0, 2, hardened.fri.n_queries - 1, 4),
                    ..hardened
                },
            ),
            (
                "other query proof of work",
                GateProfile {
                    fri: FriConfig::new(hardened.fri.pow_bits + 1, 0, 2, hardened.fri.n_queries, 4),
                    ..hardened
                },
            ),
            ("other fold proof of work", {
                let mut profile = hardened;
                profile.hardening.pcs.fold_pow_bits[1] += 1;
                profile
            }),
            ("other composition proof of work", {
                let mut profile = hardened;
                profile.hardening.composition_pow_bits += 1;
                profile
            }),
            ("other blinding rows", {
                let mut profile = hardened;
                profile.blinding.gate.pairs += 1;
                profile
            }),
        ];
        for (name, profile) in variants {
            let statement =
                GateStatement::with_blinding(&hardened_verifier.program, profile.blinding)
                    .expect("the program lays out");
            let result = verify_gates(
                &statement,
                hardened_proof.clone(),
                &public,
                profile,
                hardened_verifier.root,
            );
            reasons.push((name, result));
        }
        for (name, result) in reasons {
            println!("{name}: {result:?}");
            assert!(result.is_err(), "{name} was accepted");
        }

        let hardened_bytes = encode_proof(&hardened_proof, &hardened).expect("the proof encodes");
        let production_bytes =
            encode_proof(&production_proof, &production).expect("the proof encodes");
        assert!(
            decode_proof(&hardened_bytes, &production).is_err(),
            "hardened bytes decoded as production"
        );
        assert!(
            decode_proof(&production_bytes, &hardened).is_err(),
            "production bytes decoded as hardened"
        );
    });
}

#[test]
#[ignore = "qualification-only: proves one complete transfer and damages its encoding"]
fn encodings_round_trip_and_malformed_bytes_are_rejected() {
    worker("tsp2-encoding", || {
        let fri = fri_profile();
        let verifier = Verifier::new(fri);
        let (witness, boundary) = core_two_recipient_encrypted_fixture();
        let public = expected_public(&boundary);
        let proof = prove(witnessed(witness, boundary), [0x77; 32], false, fri);
        let bytes = encode_proof(&proof, &fri).expect("the proof encodes");
        println!("encoded proof: {} bytes", bytes.len());
        let decoded = decode_proof(&bytes, &fri).expect("the proof decodes");
        assert_eq!(
            encode_proof(&decoded, &fri).expect("the proof encodes"),
            bytes,
            "one encoding per proof"
        );
        verifier
            .verify(decoded, &public)
            .expect("the decoded proof verifies");

        assert!(
            decode_proof(&bytes[..bytes.len() - 1], &fri).is_err(),
            "a truncated proof decoded"
        );
        assert!(
            decode_proof(&bytes[..bytes.len() / 2], &fri).is_err(),
            "half a proof decoded"
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(
            decode_proof(&trailing, &fri).is_err(),
            "trailing bytes decoded"
        );

        let (mut at_decoding, mut at_verification) = (0_usize, 0_usize);
        for (case, position) in (0..bytes.len()).step_by(bytes.len() / 300 + 1).enumerate() {
            let mut changed = bytes.clone();
            changed[position] ^= 1 << (case % 8);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                match decode_proof(&changed, &fri) {
                    Err(_) => Ok(false),
                    Ok(proof) => verifier.verify(proof, &public).map(|()| true),
                }
            }));
            match outcome {
                Err(_) => panic!("the flip at byte {position} panicked"),
                Ok(Ok(true)) => panic!("the flip at byte {position} was accepted"),
                Ok(Ok(false)) => at_decoding += 1,
                Ok(Err(_)) => at_verification += 1,
            }
        }
        println!(
            "flipped bits: {at_decoding} refused at decoding, {at_verification} rejected at verification"
        );
    });
}
