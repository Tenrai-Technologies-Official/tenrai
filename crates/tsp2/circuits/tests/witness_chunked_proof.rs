//! Regression for both witness storage forms in the existing circuit prover.
//!
//! It uses a small non-private circuit and the default test FRI profile.

use circuit_common::preprocessed::PreprocessedCircuit;
use circuit_prover::{
    circuit_air::circuit_components::CircuitComponents,
    circuit_hash::compute_circuit_hash,
    prover::{
        BaseColumnPool, CircuitProof, SimdBackend, prove_circuit_assignment,
        prove_circuit_assignment_with_local_preprocessed_root,
    },
};
use circuit_verifier::{
    circuit_claim::{CircuitInteractionElements, column_log_sizes_per_tree, lookup_sum},
    statement::{INTERACTION_POW_BITS, all_circuit_components, circuit_component_log_sizes},
};
use circuits::{
    context::{Context, VALUES_PER_CHUNK},
    eval,
    ivalue::NoValue,
    ops::guess,
};
use stwo::core::{
    channel::{Blake2sM31Channel, Channel, MerkleChannel},
    fields::qm31::QM31,
    fri::FriConfig,
    pcs::{CommitmentSchemeVerifier, PcsConfig},
    vcs_lifted::blake2_merkle::{Blake2sM31MerkleChannel, Blake2sMerkleHasher},
};

#[test]
#[ignore = "targeted prover regression; run explicitly when test-build resources are available"]
fn slice_and_chunked_witness_proofs_verify_across_chunk_boundary() {
    let mut context = Context::<QM31>::default();
    // Filler witnesses make the constrained inputs cross a storage boundary
    // without making the test circuit itself artificially large.
    while context.values().len() < VALUES_PER_CHUNK - 1 {
        context.new_var(QM31::from(0_u32));
    }
    let left = guess(&mut context, QM31::from(11_u32));
    let right = guess(&mut context, QM31::from(7_u32));
    assert_eq!(left.idx, VALUES_PER_CHUNK - 1);
    assert_eq!(right.idx, VALUES_PER_CHUNK);
    let sum = eval!(&mut context, (left) + (right));
    assert_eq!(context.get(sum), QM31::from(18_u32));
    let difference = eval!(&mut context, (left) - (right));
    assert_eq!(context.get(difference), QM31::from(4_u32));

    let mut assignment = context.finalize(false);
    assignment.validate_circuit();
    let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut assignment);
    let contiguous: Vec<QM31> = assignment.values().iter().copied().collect();
    assert!(contiguous.len() > VALUES_PER_CHUNK);
    assert!(assignment.circuit().check(contiguous.as_slice()).is_ok());
    assert!(assignment.circuit().check(assignment.values()).is_ok());

    let mut changed_slice = contiguous.clone();
    let mut changed_chunks = assignment.values().clone();
    changed_slice[right.idx] += QM31::from(1_u32);
    changed_chunks[right.idx] += QM31::from(1_u32);
    assert!(
        assignment
            .circuit()
            .check(changed_slice.as_slice())
            .is_err()
    );
    assert!(assignment.circuit().check(&changed_chunks).is_err());

    let pcs =
        PcsConfig::from_fri_and_trace_size(FriConfig::default(), preprocessed.trace_log_size());
    let expected_root = preprocessed.preprocessed_root(pcs.fri_config.log_blowup_factor);
    let preprocessed_sizes = preprocessed.preprocessed_trace.log_sizes();
    let log_sizes =
        circuit_component_log_sizes(&all_circuit_components::<NoValue>(), &preprocessed_sizes);
    let [trace_sizes, interaction_sizes] = column_log_sizes_per_tree(&log_sizes);
    let circuit_hash = compute_circuit_hash::<Blake2sMerkleHasher>(
        &log_sizes,
        pcs.fri_config.log_blowup_factor,
        expected_root,
    );
    let verify = |proof: CircuitProof<Blake2sMerkleHasher>| {
        assert_eq!(proof.pcs_config, pcs);
        let roots = &proof.stark_proof.proof.commitments;
        // The STARK includes the composition commitment in addition to the
        // three trace commitments consumed below (see `verify_ex`).
        assert_eq!(roots.len(), 4);
        assert_eq!(roots[0], expected_root);

        let mut channel = Blake2sM31Channel::default();
        channel.mix_felts(&[proof.channel_salt.into()]);
        pcs.fri_config.mix_into(&mut channel);
        let mut verifier = CommitmentSchemeVerifier::<Blake2sM31MerkleChannel>::new(pcs);
        verifier.commit(
            expected_root,
            &preprocessed_sizes.values().copied().collect::<Vec<_>>(),
            &mut channel,
        );
        Blake2sM31MerkleChannel::mix_hash(&mut channel, circuit_hash);
        proof.claim.mix_into(&mut channel);
        verifier.commit(roots[1], &trace_sizes, &mut channel);
        assert!(channel.verify_pow_nonce(INTERACTION_POW_BITS, proof.interaction_pow_nonce));
        channel.mix_u64(proof.interaction_pow_nonce);
        let interaction_elements = CircuitInteractionElements::draw(&mut channel);
        assert_eq!(
            lookup_sum(
                &proof.claim,
                &proof.interaction_claim,
                &interaction_elements
            ),
            QM31::from(0_u32),
        );
        proof.interaction_claim.mix_into(&mut channel);
        verifier.commit(roots[2], &interaction_sizes, &mut channel);
        let components = CircuitComponents::new(
            &interaction_elements,
            &proof.interaction_claim,
            &log_sizes,
            &preprocessed.preprocessed_trace.ids(),
        );
        stwo::core::verifier::verify_ex(
            &components.components(),
            &mut channel,
            &mut verifier,
            proof.stark_proof.proof,
            true,
        )
        .expect("the proof must verify against the independently constructed circuit root");
    };

    let pool = BaseColumnPool::<SimdBackend>::new();
    let (slice_proof, local_root) = prove_circuit_assignment_with_local_preprocessed_root::<
        Blake2sM31MerkleChannel,
    >(contiguous.as_slice(), &preprocessed, &pool, pcs)
    .expect("the slice assignment must prove");
    assert_eq!(local_root.root_for(&preprocessed, pcs), Some(expected_root));
    let mut wrong_config = pcs;
    wrong_config.preprocessed_lifting_log_size += 1;
    assert!(local_root.root_for(&preprocessed, wrong_config).is_none());
    let wrong_metadata = PreprocessedCircuit {
        preprocessed_trace: std::sync::Arc::clone(&preprocessed.preprocessed_trace),
        n_vars: preprocessed.n_vars,
        first_permutation_row: preprocessed.first_permutation_row + 1,
        n_outputs: preprocessed.n_outputs,
    };
    assert!(local_root.root_for(&wrong_metadata, pcs).is_none());
    let different_trace = PreprocessedCircuit {
        preprocessed_trace: std::sync::Arc::new((*preprocessed.preprocessed_trace).clone()),
        n_vars: preprocessed.n_vars,
        first_permutation_row: preprocessed.first_permutation_row,
        n_outputs: preprocessed.n_outputs,
    };
    assert!(local_root.root_for(&different_trace, pcs).is_none());
    drop(different_trace);
    verify(slice_proof);
    let chunked_proof = prove_circuit_assignment(assignment.values(), &preprocessed, &pool, pcs)
        .expect("the chunked assignment must prove");
    verify(chunked_proof);
}
