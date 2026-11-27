//! Regression for owned preprocessing and the STARK verifier's handling of malformed proofs.
//!
//! It uses a small non-private circuit and a weak test profile, so it says nothing about the
//! security of TSP-2 proofs.

use circuit_common::{N_RESERVED, preprocessed::PreprocessedCircuit};
use circuit_prover::{
    circuit_air::circuit_components::CircuitComponents,
    circuit_hash::compute_circuit_hash,
    prover::{BaseColumnPool, SimdBackend, prove_circuit_assignment},
};
use circuit_verifier::{
    circuit_claim::{CircuitInteractionElements, column_log_sizes_per_tree, lookup_sum},
    statement::{INTERACTION_POW_BITS, all_circuit_components, circuit_component_log_sizes},
};
use circuits::{
    blake::triple_xor,
    context::{Context, Var},
    ivalue::NoValue,
    ops::Guess,
    wrappers::U32Wrapper,
};
use stwo::core::{
    channel::{Blake2sM31Channel, Channel, MerkleChannel},
    fields::qm31::QM31,
    fri::FriConfig,
    pcs::{CommitmentSchemeVerifier, PcsConfig},
    proof::StarkProof,
    vcs_lifted::blake2_merkle::{Blake2sM31MerkleChannel, Blake2sMerkleHasher},
    verifier::VerificationError,
};

fn triple_xor_context() -> Context<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let a = U32Wrapper::from(42).guess(&mut context);
    let b = U32Wrapper::from(17).guess(&mut context);
    let c = U32Wrapper::from(55).guess(&mut context);
    let output = triple_xor(&mut context, a, b, c);
    let outputs: Vec<Var> = std::iter::repeat_n(*output.raw(), N_RESERVED).collect();
    context.set_outputs(&outputs);
    context
}

#[test]
fn stark_verifier_rejects_missing_commitments_and_sample_shapes() {
    let mut context = triple_xor_context().finalize(false);
    context.validate_circuit();
    let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut context);
    let owned = PreprocessedCircuit::preprocess_circuit_owned(triple_xor_context().finalize(false));
    let config =
        PcsConfig::from_fri_and_trace_size(FriConfig::default(), preprocessed.trace_log_size());
    let circuit_proof = prove_circuit_assignment(
        context.values(),
        &owned,
        &BaseColumnPool::<SimdBackend>::new(),
        config,
    )
    .expect("the valid test circuit must prove");
    assert_eq!(
        circuit_proof.stark_proof.proof.commitments[0],
        preprocessed.preprocessed_root(config.fri_config.log_blowup_factor),
        "the owned prover and borrowed verifier must commit to the same circuit"
    );

    let preprocessed_sizes = preprocessed.preprocessed_trace.log_sizes();
    let log_sizes =
        circuit_component_log_sizes(&all_circuit_components::<NoValue>(), &preprocessed_sizes);
    let [trace_sizes, interaction_sizes] = column_log_sizes_per_tree(&log_sizes);
    let original = &circuit_proof.stark_proof.proof;
    let roots = [
        original.commitments[0],
        original.commitments[1],
        original.commitments[2],
    ];
    let circuit_hash = compute_circuit_hash::<Blake2sMerkleHasher>(
        &log_sizes,
        config.fri_config.log_blowup_factor,
        roots[0],
    );

    // Reconstruct the transcript from the honest circuit, not from the proof
    // fields mutated below, so each case reaches the STARK verifier boundary.
    let verify = |proof: StarkProof<Blake2sMerkleHasher>| {
        let mut channel = Blake2sM31Channel::default();
        channel.mix_felts(&[circuit_proof.channel_salt.into()]);
        config.fri_config.mix_into(&mut channel);
        let mut verifier = CommitmentSchemeVerifier::<Blake2sM31MerkleChannel>::new(config);
        verifier.commit(
            roots[0],
            &preprocessed_sizes.values().copied().collect::<Vec<_>>(),
            &mut channel,
        );
        Blake2sM31MerkleChannel::mix_hash(&mut channel, circuit_hash);
        circuit_proof.claim.mix_into(&mut channel);
        verifier.commit(roots[1], &trace_sizes, &mut channel);
        assert!(
            channel.verify_pow_nonce(INTERACTION_POW_BITS, circuit_proof.interaction_pow_nonce)
        );
        channel.mix_u64(circuit_proof.interaction_pow_nonce);
        let interaction_elements = CircuitInteractionElements::draw(&mut channel);
        assert_eq!(
            lookup_sum(
                &circuit_proof.claim,
                &circuit_proof.interaction_claim,
                &interaction_elements
            ),
            QM31::from(0_u32)
        );
        circuit_proof.interaction_claim.mix_into(&mut channel);
        verifier.commit(roots[2], &interaction_sizes, &mut channel);
        let components = CircuitComponents::new(
            &interaction_elements,
            &circuit_proof.interaction_claim,
            &log_sizes,
            &preprocessed.preprocessed_trace.ids(),
        );
        stwo::core::verifier::verify_ex(
            &components.components(),
            &mut channel,
            &mut verifier,
            proof,
            true,
        )
    };

    assert!(verify(original.clone()).is_ok());
    for (tree_index, tree) in original.sampled_values.iter().enumerate() {
        let mut missing_tree = original.clone();
        missing_tree.0.sampled_values.remove(tree_index);
        assert!(matches!(
            verify(missing_tree),
            Err(VerificationError::InvalidStructure(message))
                if message == "Unexpected sampled_values structure"
        ));

        if !tree.is_empty() {
            let mut missing_column = original.clone();
            missing_column.0.sampled_values[tree_index].remove(0);
            assert!(matches!(
                verify(missing_column),
                Err(VerificationError::InvalidStructure(message))
                    if message == "Unexpected sampled_values structure"
            ));
        }
        if let Some(column_index) = tree.iter().position(|column| !column.is_empty()) {
            let mut missing_sample = original.clone();
            assert!(
                missing_sample.0.sampled_values[tree_index][column_index]
                    .pop()
                    .is_some()
            );
            assert!(matches!(
                verify(missing_sample),
                Err(VerificationError::InvalidStructure(message))
                    if message == "Unexpected sampled_values structure"
            ));
        }
    }

    let mut missing_commitments = original.clone();
    missing_commitments.0.commitments.clear();
    assert!(matches!(
        verify(missing_commitments),
        Err(VerificationError::InvalidStructure(message))
            if message == "Unexpected commitment layout"
    ));
}
