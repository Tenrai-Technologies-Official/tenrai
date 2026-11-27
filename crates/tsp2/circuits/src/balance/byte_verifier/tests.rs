use super::*;
use circuit_common::N_RESERVED;

#[test]
fn verifier_rejects_an_unrecognized_envelope_before_decoding() {
    let envelope = BalanceProof::with_parts_for_test(
        BALANCE_ENVELOPE_VERSION + 1,
        BACKEND_REVISION,
        Vec::new(),
    );
    assert!(verify_balance(&envelope, [0; N_RESERVED], 1).is_err());

    assert!(verify_balance_bytes(&[0_u8; 3], [0; N_RESERVED], 3).is_err());

    let envelope = BalanceProof::with_parts_for_test(
        BALANCE_ENVELOPE_VERSION,
        "unrecognized-candidate",
        Vec::new(),
    );
    assert!(verify_balance(&envelope, [0; N_RESERVED], 1).is_err());
}

#[test]
#[ignore = "manual candidate-backend qualification measurement"]
fn byte_level_verifier_binds_the_statement_and_rejects_trailing_bytes() {
    let binding = [0x5453_5032; N_RESERVED];
    let proof = prove_balance(BalanceWitness::fixture(), binding, [0x91; 32])
        .expect("candidate backend proves the valid balance fixture");
    verify_balance(&proof, binding, proof.proof_body().len())
        .expect("candidate backend verifies the matching binding");

    let mut wrong_binding = binding;
    wrong_binding[0] ^= 1;
    assert!(verify_balance(&proof, wrong_binding, proof.proof_body().len()).is_err());

    let mut trailing = proof.clone();
    trailing.proof_body.push(0);
    assert!(verify_balance(&trailing, binding, trailing.proof_body().len()).is_err());
    assert!(verify_balance(&proof, binding, proof.proof_body().len() - 1).is_err());
}

#[test]
#[ignore = "manual candidate-backend qualification: full two-source 64-level relation"]
fn full_relation_byte_verifier_binds_the_exact_digest_topology_and_root() {
    let witness = crate::relation::full::qualification_fixture();
    let public_inputs = crate::relation::full::public_inputs_reference(witness);

    // Label each phase so an allocation failure identifies the phase that ran.
    // Limit the topology and assignment to that phase's scope
    // to measure the later verifier separately.
    let proof_body = {
        eprintln!("[tsp2-full-relation] prove: build topology");
        let preprocessed = {
            let mut topology = crate::relation::full::build_topology();
            eprintln!(
                "[tsp2-full-relation] prove: topology built; raw components: {}; padded components: {}",
                circuit_common::finalize::raw_component_sizes(&topology),
                circuit_common::finalize::compute_padded_sizes(&topology),
            );
            eprintln!("[tsp2-full-relation] prove: preprocess topology");
            PreprocessedCircuit::preprocess_circuit(&mut topology)
        };
        eprintln!("[tsp2-full-relation] prove: build and validate assignment");
        let proof = {
            let assignment =
                crate::relation::full::build_assignment(witness, public_inputs, [0x6a; 32]);
            assert!(assignment.is_circuit_valid());

            eprintln!("[tsp2-full-relation] prove: upstream prover");
            prove_circuit_assignment(
                assignment.values(),
                &preprocessed,
                &BaseColumnPool::<SimdBackend>::new(),
                nominal_fri_config(preprocessed.trace_log_size()),
            )
            .expect("candidate backend proves the full relation fixture")
        };
        eprintln!("[tsp2-full-relation] prove: prepare and serialize proof");
        let (proof, _) = prepare_circuit_proof_for_circuit_verifier(proof);
        let mut proof_body = Vec::new();
        proof.serialize(&mut proof_body);
        proof_body
    };

    eprintln!("[tsp2-full-relation] verify: matching digest");
    verify_full_relation_bytes(
        &proof_body,
        public_inputs.statement_digest,
        proof_body.len(),
    )
    .expect("full relation proof verifies with its exact public digest");

    let mut wrong_digest = public_inputs.statement_digest;
    wrong_digest[0] ^= 1;
    eprintln!("[tsp2-full-relation] verify: wrong digest");
    assert!(verify_full_relation_bytes(&proof_body, wrong_digest, proof_body.len(),).is_err());

    let binding = crate::balance::Tsp2StatementDigestBinding::from_sha384_digest(
        public_inputs.statement_digest,
    );
    let expected_public_output = HashValue(binding.words().map(U32Wrapper::new_unsafe));

    {
        eprintln!("[tsp2-full-relation] verify: unrelated topology");
        let other_preprocessed = {
            let mut other_topology = crate::balance::build_topology([0; N_RESERVED]);
            PreprocessedCircuit::preprocess_circuit(&mut other_topology)
        };
        assert!(
            verify_proof_body(
                &proof_body,
                proof_body.len(),
                &other_preprocessed,
                expected_public_output.clone(),
            )
            .is_err()
        );
    }

    {
        eprintln!("[tsp2-full-relation] verify: wrong preprocessed root");
        let preprocessed = {
            let mut topology = crate::relation::full::build_topology();
            PreprocessedCircuit::preprocess_circuit(&mut topology)
        };
        let mut wrong_root = expected_preprocessed_root(&preprocessed);
        let coordinates = wrong_root.0[0].raw().to_m31_array();
        let first_word = coordinates[0].0 | (coordinates[1].0 << 16);
        wrong_root.0[0] = U32Wrapper::from(first_word ^ 1);
        assert!(
            verify_proof_body_with_root(
                &proof_body,
                proof_body.len(),
                &preprocessed,
                wrong_root,
                expected_public_output,
            )
            .is_err()
        );
    }
}
