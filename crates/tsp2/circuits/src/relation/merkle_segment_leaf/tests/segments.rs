use super::*;

#[test]
fn fixed_eight_level_segment_accepts_the_canonical_ordered_path() {
    let (witness, public) = fixture();
    assert_eq!(SEGMENT_LEVELS * usize::from(SEGMENT_COUNT), 64);
    assert_eq!(validate_merkle_segment_witness(witness, public), Ok(()));
}

#[test]
fn mutations_of_path_coordinate_or_public_binding_are_rejected() {
    let (witness, public) = fixture();

    let mut changed_sibling = witness;
    changed_sibling.siblings[3][0] ^= 1;
    assert_eq!(
        validate_merkle_segment_witness(changed_sibling, public),
        Err(MerkleSegmentWitnessError::OutputLinkCommitmentMismatch)
    );

    let mut reordered = witness;
    reordered.siblings.swap(0, SEGMENT_LEVELS - 1);
    assert_eq!(
        validate_merkle_segment_witness(reordered, public),
        Err(MerkleSegmentWitnessError::OutputLinkCommitmentMismatch)
    );

    let mut changed_coordinate = witness;
    changed_coordinate.leaf_index ^= 1_u64 << 17;
    assert_eq!(
        validate_merkle_segment_witness(changed_coordinate, public),
        Err(MerkleSegmentWitnessError::InputLinkCommitmentMismatch)
    );

    let mut changed_k = public;
    changed_k.shared_opaque_k[0] ^= 1;
    assert_eq!(
        validate_merkle_segment_witness(witness, changed_k),
        Err(MerkleSegmentWitnessError::InputLinkCommitmentMismatch)
    );
}

#[test]
fn public_claim_and_link_edges_bind_every_public_field() {
    let (witness, public) = fixture();
    let _assignment_builder = build_blinded_merkle_segment_assignment;
    let claim = MerkleSegmentPublicClaim::from_inputs(public);
    assert_ne!(
        public.input_link_commitment, public.output_link_commitment,
        "edge indices and independent blinds domain-separate adjacent links"
    );

    let mut changed = public;
    changed.transfer_statement_digest[0] ^= 1;
    assert_ne!(claim, MerkleSegmentPublicClaim::from_inputs(changed));
    changed = public;
    changed.segment_index += 1;
    assert_ne!(claim, MerkleSegmentPublicClaim::from_inputs(changed));
    changed = public;
    changed.shared_opaque_k[0] ^= 1;
    assert_ne!(claim, MerkleSegmentPublicClaim::from_inputs(changed));
    changed = public;
    changed.input_link_commitment[0] ^= 1;
    assert_ne!(claim, MerkleSegmentPublicClaim::from_inputs(changed));
    changed = public;
    changed.output_link_commitment[0] ^= 1;
    assert_ne!(claim, MerkleSegmentPublicClaim::from_inputs(changed));

    let different_edge = link_commitment_reference(
        public,
        segment_output_edge(public.segment_index).unwrap(),
        witness.leaf_index,
        witness.input_node,
        witness.input_link_blinding,
    );
    assert_ne!(public.input_link_commitment, different_edge);
}

#[test]
fn note_and_recipient_record_segments_are_domain_separated() {
    let (witness, note_public) = fixture();
    let mut record_public = note_public;
    record_public.tree = MerkleSegmentTree::RecipientRecordLog;
    record_public.input_link_commitment = link_commitment_reference(
        record_public,
        segment_input_edge(record_public.segment_index).unwrap(),
        witness.leaf_index,
        witness.input_node,
        witness.input_link_blinding,
    );
    let record_output =
        segment_output_node_reference(witness, record_public.segment_index, record_public.tree)
            .unwrap();
    record_public.output_link_commitment = link_commitment_reference(
        record_public,
        segment_output_edge(record_public.segment_index).unwrap(),
        witness.leaf_index,
        record_output,
        witness.output_link_blinding,
    );

    assert_eq!(
        validate_merkle_segment_witness(witness, record_public),
        Ok(())
    );
    assert_ne!(
        MerkleSegmentPublicClaim::from_inputs(note_public),
        MerkleSegmentPublicClaim::from_inputs(record_public)
    );
    assert_ne!(
        note_public.input_link_commitment,
        record_public.input_link_commitment
    );

    let mut cross_tree = record_public;
    cross_tree.tree = MerkleSegmentTree::Note;
    assert_eq!(
        validate_merkle_segment_witness(witness, cross_tree),
        Err(MerkleSegmentWitnessError::InputLinkCommitmentMismatch)
    );
}

#[test]
fn rejects_a_ninth_segment_before_any_membership_work() {
    let (witness, mut public) = fixture();
    public.segment_index = SEGMENT_COUNT;
    assert_eq!(
        validate_merkle_segment_witness(witness, public),
        Err(MerkleSegmentWitnessError::SegmentIndexOutOfRange {
            segment_index: SEGMENT_COUNT,
        })
    );
}

#[test]
fn fixed_chain_covers_all_64_levels_with_one_continuous_private_coordinate() {
    let (chain, root) = chain_fixture(MerkleSegmentTree::Note);
    assert_eq!(SEGMENT_LEVELS * SEGMENT_COUNT_USIZE, 64);
    assert_eq!(validate_merkle_segment_chain(chain, root), Ok(()));
    for index in 1..SEGMENT_COUNT_USIZE {
        assert_eq!(
            chain.public_inputs[index - 1].output_link_commitment,
            chain.public_inputs[index].input_link_commitment
        );
        assert_eq!(
            chain.witnesses[0].leaf_index,
            chain.witnesses[index].leaf_index
        );
    }
}

#[test]
fn chain_rejects_a_valid_second_segment_spliced_with_a_different_edge_blind() {
    let (mut chain, root) = chain_fixture(MerkleSegmentTree::Note);
    let second = 1;
    chain.witnesses[second].input_link_blinding[0] ^= 1;
    let public = chain.public_inputs[second];
    chain.public_inputs[second].input_link_commitment = link_commitment_reference(
        public,
        segment_input_edge(public.segment_index).unwrap(),
        chain.witnesses[second].leaf_index,
        chain.witnesses[second].input_node,
        chain.witnesses[second].input_link_blinding,
    );
    assert_eq!(
        validate_merkle_segment_chain(chain, root),
        Err(MerkleSegmentChainError::AdjacentLinkMismatch {
            segment_index: second as u8,
        })
    );
}

#[test]
fn chain_rejects_cross_tree_substitution_and_wrong_final_anchor() {
    let (mut chain, root) = chain_fixture(MerkleSegmentTree::Note);
    let third = 2;
    chain.public_inputs[third].tree = MerkleSegmentTree::RecipientRecordLog;
    assert_eq!(
        validate_merkle_segment_chain(chain, root),
        Err(MerkleSegmentChainError::TreeMismatch {
            segment_index: third as u8,
        })
    );

    let (chain, mut wrong_root) = chain_fixture(MerkleSegmentTree::RecipientRecordLog);
    wrong_root[0] ^= 1;
    assert_eq!(
        validate_merkle_segment_chain(chain, wrong_root),
        Err(MerkleSegmentChainError::FinalRootMismatch)
    );
}

#[test]
fn terminal_anchor_binds_the_eighth_segment_to_the_expected_root() {
    let (chain, root) = chain_fixture(MerkleSegmentTree::Note);
    let last = SEGMENT_COUNT_USIZE - 1;
    let witness = MerkleSegmentTerminalAnchorWitness {
        leaf_index: chain.witnesses[last].leaf_index,
        final_link_blinding: chain.witnesses[last].output_link_blinding,
    };
    let public = MerkleSegmentTerminalAnchorPublicInputs {
        tree: MerkleSegmentTree::Note,
        transfer_statement_digest: chain.public_inputs[last].transfer_statement_digest,
        shared_opaque_k: chain.public_inputs[last].shared_opaque_k,
        root,
        final_link_commitment: chain.public_inputs[last].output_link_commitment,
    };
    assert_eq!(
        validate_merkle_segment_terminal_anchor(witness, public),
        Ok(())
    );

    let _assignment_builder = build_blinded_merkle_segment_terminal_anchor_assignment;
    let _topology_builder = build_blinded_merkle_segment_terminal_anchor_topology;
    let claim = MerkleSegmentTerminalAnchorClaim::from_inputs(public);
    let mut changed = public;
    changed.final_link_commitment[0] ^= 1;
    assert_eq!(
        validate_merkle_segment_terminal_anchor(witness, changed),
        Err(MerkleSegmentTerminalAnchorError::FinalLinkCommitmentMismatch)
    );
    assert_ne!(
        claim,
        MerkleSegmentTerminalAnchorClaim::from_inputs(changed)
    );
    changed = public;
    changed.root[0] ^= 1;
    assert_ne!(
        claim,
        MerkleSegmentTerminalAnchorClaim::from_inputs(changed)
    );
    changed = public;
    changed.transfer_statement_digest[0] ^= 1;
    assert_ne!(
        claim,
        MerkleSegmentTerminalAnchorClaim::from_inputs(changed)
    );
    changed = public;
    changed.shared_opaque_k[0] ^= 1;
    assert_ne!(
        claim,
        MerkleSegmentTerminalAnchorClaim::from_inputs(changed)
    );
}

#[test]
fn terminal_link_public_midstate_preserves_the_canonical_sha384_bytes() {
    let (witness, public) = terminal_anchor_fixture(MerkleSegmentTree::RecipientRecordLog);
    let blocks = terminal_link_padded_blocks(
        public,
        witness.leaf_index.to_be_bytes(),
        witness.final_link_blinding,
    );
    let midstate = sha384_midstate_after_public_block(&blocks[0]);
    assert_eq!(
        sha384_digest_from_public_prefix_midstate_reference(midstate, &blocks[1..]),
        public.final_link_commitment,
        "the public-prefix route must exactly reproduce the canonical full-link SHA-384"
    );

    // The index is private but begins in suffix block one.  Its mutation
    // must not alter the verifier-derived public prefix, while it must
    // alter the canonical remaining block.
    let changed_index = terminal_link_padded_blocks(
        public,
        (witness.leaf_index ^ 1).to_be_bytes(),
        witness.final_link_blinding,
    );
    assert_eq!(blocks[0], changed_index[0]);
    assert_ne!(blocks[1], changed_index[1]);
    assert_eq!(blocks[2], changed_index[2]);

    // The 32-byte private blind starts in suffix block two, after its
    // fixed public field header and the canonical SHA-512 padding shape.
    let mut changed_blinding = witness.final_link_blinding;
    changed_blinding[0] ^= 1;
    let changed_blinding =
        terminal_link_padded_blocks(public, witness.leaf_index.to_be_bytes(), changed_blinding);
    assert_eq!(blocks[0], changed_blinding[0]);
    assert_eq!(blocks[1], changed_blinding[1]);
    assert_ne!(blocks[2], changed_blinding[2]);
}

#[test]
fn terminal_link_golden_layout_binds_the_public_prefix_midstate() {
    let (witness, public) = terminal_anchor_fixture(MerkleSegmentTree::RecipientRecordLog);
    let golden = terminal_link_golden_preimage(
        public,
        witness.leaf_index.to_be_bytes(),
        witness.final_link_blinding,
    );

    // These literal offsets are independently fixed by the documented
    // framed grammar, rather than derived from the implementation's
    // private-range constants.
    assert_eq!(TERMINAL_LINK_LEAF_INDEX_OFFSET, 190);
    assert_eq!(TERMINAL_LINK_LEAF_INDEX_END, 198);
    assert_eq!(TERMINAL_LINK_BLINDING_OFFSET, 262);
    assert_eq!(TERMINAL_LINK_BLINDING_END, 294);
    assert_eq!(
        golden,
        terminal_link_preimage(
            public,
            witness.leaf_index.to_be_bytes(),
            witness.final_link_blinding,
        ),
        "the optimized path must retain the independently encoded canonical framing"
    );

    let blocks = golden_terminal_link_padded_blocks(golden);
    let midstate = sha384_midstate_after_public_block(&blocks[0]);
    let full_digest = sha384_digest_of_golden_terminal_link(golden);
    assert_eq!(full_digest, public.final_link_commitment);
    assert_eq!(
        sha384_digest_from_public_prefix_midstate_reference(midstate, &blocks[1..]),
        full_digest,
        "the public-prefix path must preserve the full canonical SHA-384 digest"
    );

    // Changing a public statement byte must change block zero
    // and its native midstate. The two canonical suffix blocks
    // must stay byte-for-byte identical.
    // Compare the result with an independent full SHA-384 digest.
    let mut changed_public = public;
    changed_public.transfer_statement_digest[0] ^= 1;
    let changed_golden = terminal_link_golden_preimage(
        changed_public,
        witness.leaf_index.to_be_bytes(),
        witness.final_link_blinding,
    );
    assert_ne!(
        &golden[..SHA512_BLOCK_BYTES],
        &changed_golden[..SHA512_BLOCK_BYTES]
    );
    assert_eq!(
        &golden[SHA512_BLOCK_BYTES..],
        &changed_golden[SHA512_BLOCK_BYTES..]
    );

    let changed_blocks = golden_terminal_link_padded_blocks(changed_golden);
    let changed_midstate = sha384_midstate_after_public_block(&changed_blocks[0]);
    let changed_full_digest = sha384_digest_of_golden_terminal_link(changed_golden);
    assert_ne!(blocks[0], changed_blocks[0]);
    assert_eq!(blocks[1], changed_blocks[1]);
    assert_eq!(blocks[2], changed_blocks[2]);
    assert_ne!(midstate, changed_midstate);
    assert_ne!(full_digest, changed_full_digest);
    assert_eq!(
        sha384_digest_from_public_prefix_midstate_reference(changed_midstate, &changed_blocks[1..],),
        changed_full_digest,
        "a changed public prefix must still use the exact full-message padding and digest"
    );
}

fn terminal_link_constraint_is_valid(
    witness: MerkleSegmentTerminalAnchorWitness,
    public: MerkleSegmentTerminalAnchorPublicInputs,
) -> bool {
    let mut context = Context::<QM31>::new(0);
    let leaf_index = private_bytes(&mut context, &witness.leaf_index.to_be_bytes());
    let blinding = private_bytes(&mut context, &witness.final_link_blinding);
    let constrained =
        constrain_terminal_final_segment_link(&mut context, public, &leaf_index, &blinding);
    let expected = constant_bytes(&mut context, &public.final_link_commitment);
    require_equal_bytes(&mut context, &constrained, &expected);
    context.finalize(false).is_circuit_valid()
}

#[test]
#[ignore = "qualification-only: evaluates the two-block generic terminal-link relation and its tamper cases"]
fn terminal_link_midstate_circuit_matches_and_rejects_tampering() {
    let (witness, public) = terminal_anchor_fixture(MerkleSegmentTree::RecipientRecordLog);

    // Decode the two-block circuit output independently from the native
    // full SHA-384 oracle.  This catches an accidental suffix padding or
    // byte-offset change even if the native midstate helper is correct.
    let mut context = Context::<QM31>::new(0);
    let leaf_index = private_bytes(&mut context, &witness.leaf_index.to_be_bytes());
    let blinding = private_bytes(&mut context, &witness.final_link_blinding);
    let constrained =
        constrain_terminal_final_segment_link(&mut context, public, &leaf_index, &blinding);
    let context = context.finalize(false);
    assert!(context.is_circuit_valid());
    let actual: [u8; SHA384_DIGEST_BYTES] = decode_circuit_bytes(&context, &constrained)
        .try_into()
        .expect("the SHA-384 terminal link has the fixed digest width");
    assert_eq!(actual, public.final_link_commitment);

    assert!(terminal_link_constraint_is_valid(witness, public));

    // `shared_opaque_k[3]` lies in suffix block one.  A mismatch here
    // proves that the remaining public bytes are constrained rather than
    // being omitted with the first public block.
    let mut changed_public = public;
    changed_public.shared_opaque_k[3] ^= 1;
    assert!(!terminal_link_constraint_is_valid(witness, changed_public));

    // Likewise, the private blind is inserted into suffix block two and
    // cannot be changed while retaining the old public commitment.
    let mut changed_witness = witness;
    changed_witness.final_link_blinding[0] ^= 1;
    assert!(!terminal_link_constraint_is_valid(changed_witness, public));
}

#[test]
#[ignore = "qualification-only: builds and compares the blinded terminal membership anchor"]
fn merkle_segment_terminal_anchor_generic_zk_topology_is_explicitly_bounded() {
    let (chain, root) = chain_fixture(MerkleSegmentTree::RecipientRecordLog);
    let last = SEGMENT_COUNT_USIZE - 1;
    let witness = MerkleSegmentTerminalAnchorWitness {
        leaf_index: chain.witnesses[last].leaf_index,
        final_link_blinding: chain.witnesses[last].output_link_blinding,
    };
    let public = MerkleSegmentTerminalAnchorPublicInputs {
        tree: MerkleSegmentTree::RecipientRecordLog,
        transfer_statement_digest: chain.public_inputs[last].transfer_statement_digest,
        shared_opaque_k: chain.public_inputs[last].shared_opaque_k,
        root,
        final_link_commitment: chain.public_inputs[last].output_link_commitment,
    };
    let assignment =
        build_blinded_merkle_segment_terminal_anchor_assignment(witness, public, [0xC7; 32]).0;
    let mut topology = build_blinded_merkle_segment_terminal_anchor_topology(public);
    assert_eq!(assignment.circuit(), topology.circuit());
    eprintln!(
        "bounded terminal anchor shape: raw_components={}, padded_components={}",
        circuit_common::finalize::raw_component_sizes(&topology),
        circuit_common::finalize::compute_padded_sizes(&topology),
    );
    let preprocessed = PreprocessedCircuit::preprocess_circuit(&mut topology);
    assert_eq!(
        preprocessed.trace_log_size(),
        21,
        "the public first SHA-512 block must keep this fixed terminal relation below the former 2^22 trace"
    );
    eprintln!(
        "bounded terminal anchor trace_log_size={}",
        preprocessed.trace_log_size(),
    );
}

#[test]
#[ignore = "qualification-only: proves, serializes, decodes, and verifies one bounded terminal membership anchor"]
fn merkle_segment_terminal_anchor_proof_binds_its_exact_public_claim() {
    let (chain, root) = chain_fixture(MerkleSegmentTree::RecipientRecordLog);
    let last = SEGMENT_COUNT_USIZE - 1;
    let witness = MerkleSegmentTerminalAnchorWitness {
        leaf_index: chain.witnesses[last].leaf_index,
        final_link_blinding: chain.witnesses[last].output_link_blinding,
    };
    let public = MerkleSegmentTerminalAnchorPublicInputs {
        tree: MerkleSegmentTree::RecipientRecordLog,
        transfer_statement_digest: chain.public_inputs[last].transfer_statement_digest,
        shared_opaque_k: chain.public_inputs[last].shared_opaque_k,
        root,
        final_link_commitment: chain.public_inputs[last].output_link_commitment,
    };

    let preprocessed = {
        let mut topology = build_blinded_merkle_segment_terminal_anchor_topology(public);
        PreprocessedCircuit::preprocess_circuit(&mut topology)
    };
    let (assignment, output_values) =
        build_blinded_merkle_segment_terminal_anchor_assignment(witness, public, [0xC7; 32]);
    assert!(assignment.is_circuit_valid());
    let expected_public_output = terminal_anchor_public_claim_words(public);
    assert_eq!(output_values, expected_public_output);
    for word in expected_public_output[4..].iter() {
        assert!(
            word.to_m31_array()
                .into_iter()
                .all(|coordinate| coordinate.0 == 0)
        );
    }
    for word in expected_public_output[..4].iter() {
        assert!(
            word.to_m31_array()
                .into_iter()
                .all(|coordinate| coordinate.0 <= 0x00ff_ffff)
        );
    }
    let config = nominal_fri_config(preprocessed.trace_log_size());

    let prove_started = Instant::now();
    let proof = prove_circuit_assignment(
        assignment.values(),
        &preprocessed,
        &BaseColumnPool::<SimdBackend>::new(),
        config,
    )
    .expect("candidate backend proves the valid bounded terminal anchor");
    let prove_time = prove_started.elapsed();
    let (proof, _) = prepare_circuit_proof_for_circuit_verifier(proof);
    let mut proof_body = Vec::new();
    proof.serialize(&mut proof_body);

    let verify_started = Instant::now();
    verify_terminal_anchor_bytes(&proof_body, public, proof_body.len())
        .expect("decoded terminal-anchor proof verifies against its local claim");
    let verify_time = verify_started.elapsed();

    let mut changed = public;
    changed.tree = MerkleSegmentTree::Note;
    assert!(verify_terminal_anchor_bytes(&proof_body, changed, proof_body.len()).is_err());
    changed = public;
    changed.transfer_statement_digest[0] ^= 1;
    assert!(verify_terminal_anchor_bytes(&proof_body, changed, proof_body.len()).is_err());
    changed = public;
    changed.shared_opaque_k[0] ^= 1;
    assert!(verify_terminal_anchor_bytes(&proof_body, changed, proof_body.len()).is_err());
    changed = public;
    changed.root[0] ^= 1;
    assert!(verify_terminal_anchor_bytes(&proof_body, changed, proof_body.len()).is_err());
    changed = public;
    changed.final_link_commitment[0] ^= 1;
    assert!(verify_terminal_anchor_bytes(&proof_body, changed, proof_body.len()).is_err());

    let mut changed_witness = witness;
    changed_witness.leaf_index ^= 1;
    assert!(
        !build_blinded_merkle_segment_terminal_anchor_assignment(
            changed_witness,
            public,
            [0xC7; 32],
        )
        .0
        .is_circuit_valid()
    );
    changed_witness = witness;
    changed_witness.final_link_blinding[0] ^= 1;
    assert!(
        !build_blinded_merkle_segment_terminal_anchor_assignment(
            changed_witness,
            public,
            [0xC7; 32],
        )
        .0
        .is_circuit_valid()
    );

    let mut corrupted = proof_body.clone();
    let corrupted_offset = corrupted.len() / 2;
    corrupted[corrupted_offset] ^= 1;
    assert!(verify_terminal_anchor_bytes(&corrupted, public, corrupted.len()).is_err());

    let mut trailing = proof_body.clone();
    trailing.push(0);
    assert!(verify_terminal_anchor_bytes(&trailing, public, trailing.len()).is_err());
    assert!(verify_terminal_anchor_bytes(&proof_body, public, proof_body.len() - 1).is_err());

    eprintln!(
        "bounded terminal membership anchor candidate qualification: proof_bytes={}, prove={prove_time:?}, decoded_verify={verify_time:?}",
        proof_body.len(),
    );
}

#[test]
#[ignore = "qualification-only: builds and compares the generic blinded eight-level Merkle segment"]
fn merkle_segment_generic_zk_topology_is_explicitly_bounded() {
    let (witness, public) = fixture();
    let assignment = build_blinded_merkle_segment_assignment(witness, public, [0xC7; 32]).0;
    let topology = build_blinded_merkle_segment_topology(public);
    assert_eq!(assignment.circuit(), topology.circuit());
}
