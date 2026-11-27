use super::*;

/// Checks that all eight fixed segments represent one uninterrupted, tree-specific 64-level path
/// ending at `expected_root`.
///
/// The source-opening role must bind the first public link commitment to its own private leaf hash,
/// and the anchor role must bind the final output to the known root. That division avoids
/// accidentally treating a host-side path check as a stand-alone membership proof.
pub(crate) fn validate_merkle_segment_chain(
    chain: MerkleSegmentChain,
    expected_root: [u8; SHA384_DIGEST_BYTES],
) -> Result<(), MerkleSegmentChainError> {
    let first_public = chain.public_inputs[0];
    let first_leaf_index = chain.witnesses[0].leaf_index;

    for index in 0..SEGMENT_COUNT_USIZE {
        let segment_index = u8::try_from(index).expect("the fixed segment index fits u8");
        let public = chain.public_inputs[index];
        let witness = chain.witnesses[index];
        if public.segment_index != segment_index {
            return Err(MerkleSegmentChainError::SegmentIndexMismatch {
                expected: segment_index,
                actual: public.segment_index,
            });
        }
        if public.tree != first_public.tree {
            return Err(MerkleSegmentChainError::TreeMismatch { segment_index });
        }
        if public.transfer_statement_digest != first_public.transfer_statement_digest {
            return Err(MerkleSegmentChainError::TransferStatementMismatch { segment_index });
        }
        if public.shared_opaque_k != first_public.shared_opaque_k {
            return Err(MerkleSegmentChainError::SharedOpaqueKMismatch { segment_index });
        }
        if witness.leaf_index != first_leaf_index {
            return Err(MerkleSegmentChainError::LeafIndexMismatch { segment_index });
        }
        validate_merkle_segment_witness(witness, public).map_err(|source| {
            MerkleSegmentChainError::SegmentInvalid {
                segment_index,
                source,
            }
        })?;
        if index > 0
            && chain.public_inputs[index - 1].output_link_commitment != public.input_link_commitment
        {
            return Err(MerkleSegmentChainError::AdjacentLinkMismatch { segment_index });
        }
    }

    let last_index = SEGMENT_COUNT - 1;
    let final_node = segment_output_node_reference(
        chain.witnesses[SEGMENT_COUNT_USIZE - 1],
        last_index,
        first_public.tree,
    )
    .expect("the final fixed segment is within the TSP-2 path");
    if final_node != expected_root {
        return Err(MerkleSegmentChainError::FinalRootMismatch);
    }
    Ok(())
}

/// Validates the final-link opening against the completed tree root.
///
/// The root is supplied as a public anchor input rather than a caller-chosen private value. In the
/// complete relation a TSP-2 anchor proof still has to derive that root from the certified state
/// selected by the transfer statement. This endpoint only prevents the final membership segment
/// from being detached from that anchor proof.
pub(crate) fn validate_merkle_segment_terminal_anchor(
    witness: MerkleSegmentTerminalAnchorWitness,
    public: MerkleSegmentTerminalAnchorPublicInputs,
) -> Result<(), MerkleSegmentTerminalAnchorError> {
    let expected = final_segment_link_reference(
        public.tree,
        public.transfer_statement_digest,
        public.shared_opaque_k,
        witness.leaf_index,
        public.root,
        witness.final_link_blinding,
    );
    if expected != public.final_link_commitment {
        return Err(MerkleSegmentTerminalAnchorError::FinalLinkCommitmentMismatch);
    }
    Ok(())
}

/// Constrain one level of a direct Merkle path using the caller's existing
/// index and node handles. The chain builder supplies the same branch version
/// for every level and carries this result into the next call.
pub(super) fn constrain_direct_merkle_step<Value: IValue>(
    context: &mut Context<Value>,
    tree: MerkleSegmentTree,
    branch_version: &[Byte],
    leaf_index: &[Byte],
    current: &[Byte],
    sibling: &[u8; SHA384_DIGEST_BYTES],
    height: u8,
) -> Vec<Byte> {
    #[cfg(test)]
    let level = height;
    #[cfg(test)]
    let mut cost_reporter = gate_cost_model_enabled().then(|| GateCostReporter::new(context));
    let sibling = private_bytes(context, sibling);
    let direction = u64_be_direction_bit(leaf_index, height);
    #[cfg(test)]
    if let Some(reporter) = &mut cost_reporter {
        reporter.mark(
            &format!("merkle/{tree:?}/level-{height:02}/sibling-and-direction"),
            context,
        );
    }
    let (left, right) = select_branch_children(context, direction, current, &sibling);
    #[cfg(test)]
    if let Some(reporter) = &mut cost_reporter {
        reporter.mark(
            &format!("merkle/{tree:?}/level-{height:02}/private-selector"),
            context,
        );
    }
    let height = constant_bytes(context, &[height]);
    let parent = constrained_domain_hash_bytes(
        context,
        tree.branch_domain(),
        &[branch_version, &height, &left, &right],
    );
    #[cfg(test)]
    if let Some(reporter) = &mut cost_reporter {
        reporter.mark(
            &format!("merkle/{tree:?}/level-{level:02}/sha384-branch"),
            context,
        );
    }
    parent
}

/// Reuse the source-opening handles for the index, leaf and initial link.
/// Carry the node handles through all eight segments. The caller binds the
/// returned root to the anchor in the same context.
pub(crate) fn constrain_merkle_segment_chain_from_initial<Value: IValue>(
    context: &mut Context<Value>,
    tree: MerkleSegmentTree,
    transfer_statement_digest: &[Byte],
    shared_opaque_k: &[Byte],
    leaf_index: &[Byte],
    input_node: &[Byte],
    initial_link_commitment: &[Byte],
    siblings: &[[u8; SHA384_DIGEST_BYTES]; 64],
    _output_link_blindings: &MerkleSegmentContinuationBlindings,
) -> ConstrainedMerkleSegmentChain {
    assert_eq!(transfer_statement_digest.len(), SHA384_DIGEST_BYTES);
    assert_eq!(shared_opaque_k.len(), SHA384_DIGEST_BYTES);
    assert_eq!(leaf_index.len(), 8);
    assert_eq!(input_node.len(), SHA384_DIGEST_BYTES);
    assert_eq!(initial_link_commitment.len(), SHA384_DIGEST_BYTES);
    if merkle_gadget() == MerkleGadget::Limbs {
        return ConstrainedMerkleSegmentChain {
            initial_link_commitment: initial_link_commitment.to_vec(),
            root: constrain_limb_merkle_path(context, tree, leaf_index, input_node, siblings),
        };
    }

    // Cloning these vectors duplicates handles to the caller's circuit variables, never their
    // witness allocation.
    let initial_link_commitment = initial_link_commitment.to_vec();
    let mut current = input_node.to_vec();
    let branch_version = constant_bytes(context, &tree.branch_version().to_be_bytes());
    #[cfg(test)]
    let report_counts = std::env::var_os("TSP2_TEST_TRACE_COUNTS").is_some();
    for segment_index in 0..SEGMENT_COUNT_USIZE {
        let segment_index =
            u8::try_from(segment_index).expect("the fixed segment index fits in one byte");
        let start_height = segment_start_height(segment_index)
            .expect("the direct chain has exactly the fixed TSP-2 segment indices");
        let sibling_offset = usize::from(segment_index) * SEGMENT_LEVELS;

        for offset in 0..SEGMENT_LEVELS {
            let height = u8::try_from(usize::from(start_height) + offset)
                .expect("the fixed TSP-2 path height fits in one byte");
            current = constrain_direct_merkle_step(
                context,
                tree,
                &branch_version,
                leaf_index,
                &current,
                &siblings[sibling_offset + offset],
                height,
            );
        }
        #[cfg(test)]
        if report_counts {
            eprintln!(
                "TSP2_MERKLE_SEGMENT tree={tree:?} segment={segment_index} values={} add={} sub={} mul={} pointwise_mul={} eq={}",
                context.values().len(),
                context.circuit.add.len(),
                context.circuit.sub.len(),
                context.circuit.mul.len(),
                context.circuit.pointwise_mul.len(),
                context.circuit.eq.len(),
            );
        }
    }

    ConstrainedMerkleSegmentChain {
        initial_link_commitment,
        root: current,
    }
}

pub(super) fn constrain_merkle_step_four<Value: IValue>(
    context: &mut Context<Value>,
    inputs: &[MerkleChainInput<'_>; 4],
    current: &[Vec<Byte>; 4],
    height: u8,
) -> [Vec<Byte>; 4] {
    assert!((1..=64).contains(&height));
    let preimages: [Vec<Byte>; 4] = std::array::from_fn(|lane| {
        let input = &inputs[lane];
        let sibling = private_bytes(context, &input.siblings[usize::from(height - 1)]);
        let direction = u64_be_direction_bit(input.leaf_index, height);
        let (left, right) = select_branch_children(context, direction, &current[lane], &sibling);
        let version = constant_bytes(context, &input.tree.branch_version().to_be_bytes());
        let level = constant_bytes(context, &[height]);
        let domain = input.tree.branch_domain();
        let mut message = constant_bytes(
            context,
            &u16::try_from(domain.len())
                .expect("fixed branch domain fits u16")
                .to_be_bytes(),
        );
        message.extend(constant_bytes(context, domain));
        message.extend(constant_bytes(context, &4_u64.to_be_bytes()));
        for part in [&version[..], &level[..], &left[..], &right[..]] {
            message.extend(constant_bytes(
                context,
                &u64::try_from(part.len())
                    .expect("fixed branch part fits u64")
                    .to_be_bytes(),
            ));
            message.extend_from_slice(part);
        }
        message
    });
    constrained_sha384_four_from_canonical_preimages(
        context,
        std::array::from_fn(|lane| preimages[lane].as_slice()),
    )
}

/// Carries four independent fixed-depth paths through the existing pointwise
/// M31 arithmetic. Every lane retains its own tree grammar, index and root.
pub(crate) fn constrain_merkle_chains_four_from_initial<Value: IValue>(
    context: &mut Context<Value>,
    inputs: [MerkleChainInput<'_>; 4],
) -> [ConstrainedMerkleSegmentChain; 4] {
    for input in &inputs {
        assert_eq!(input.leaf_index.len(), 8);
        assert_eq!(input.input_node.len(), SHA384_DIGEST_BYTES);
        assert_eq!(input.initial_link_commitment.len(), SHA384_DIGEST_BYTES);
        crate::hash::sha384::require_boolean_bytes(context, input.leaf_index);
        crate::hash::sha384::require_boolean_bytes(context, input.input_node);
        crate::hash::sha384::require_boolean_bytes(context, input.initial_link_commitment);
    }
    if merkle_gadget() == MerkleGadget::Limbs {
        return inputs.map(|input| ConstrainedMerkleSegmentChain {
            initial_link_commitment: input.initial_link_commitment.to_vec(),
            root: constrain_limb_merkle_path(
                context,
                input.tree,
                input.leaf_index,
                input.input_node,
                input.siblings,
            ),
        });
    }
    let mut current = std::array::from_fn(|lane| inputs[lane].input_node.to_vec());
    #[cfg(test)]
    let mut reporter = gate_cost_model_enabled().then(|| GateCostReporter::new(context));
    for height in 1..=64 {
        current = constrain_merkle_step_four(context, &inputs, &current, height);
        #[cfg(test)]
        if let Some(reporter) = &mut reporter {
            reporter.mark(&format!("merkle-four/level-{height:02}"), context);
        }
    }
    let mut roots = current.into_iter();
    inputs.map(|input| ConstrainedMerkleSegmentChain {
        initial_link_commitment: input.initial_link_commitment.to_vec(),
        root: roots.next().expect("four roots for four fixed paths"),
    })
}

/// Unlike [`constrain_merkle_segment_chain_from_initial`], this helper does not carry an in-context
/// source or root boundary. It binds every one of the nine fixed edge commitments to the
/// caller-owned public handles instead.
///
/// All nodes, sibling hashes, full leaf index, and link blinds remain private. The source-core role
/// consumes edge zero, the anchor/state role must consume edge eight, and adjacent segments share
/// their constrained current node and one private blind within this context. Therefore neither a
/// shortened path nor a tree/edge substitution can satisfy this helper.
pub(crate) fn constrain_merkle_segment_chain_from_public_links_into<Value: IValue>(
    context: &mut Context<Value>,
    tree: MerkleSegmentTree,
    transfer_statement_digest: &[Byte],
    shared_opaque_k: &[Byte],
    edge_link_commitments: &[[Byte; SHA384_DIGEST_BYTES]],
    witness: MerkleSegmentChainWitness,
) {
    #[cfg(test)]
    let mut cost_reporter = gate_cost_model_enabled().then(|| GateCostReporter::new(context));
    assert_eq!(transfer_statement_digest.len(), SHA384_DIGEST_BYTES);
    assert_eq!(shared_opaque_k.len(), SHA384_DIGEST_BYTES);
    assert_eq!(edge_link_commitments.len(), SEGMENT_EDGE_COUNT);

    let link_version = constant_bytes(context, &MERKLE_SEGMENT_LINK_VERSION.to_be_bytes());
    let tree_tag = constant_bytes(context, &[tree.tag()]);
    let branch_version = constant_bytes(context, &tree.branch_version().to_be_bytes());
    let leaf_index = private_bytes(context, &witness.leaf_index.to_be_bytes());
    let edge_blindings = witness
        .edge_link_blindings
        .map(|blinding| private_bytes(context, &blinding));
    let mut current = private_bytes(context, &witness.input_node);
    #[cfg(test)]
    if let Some(reporter) = &mut cost_reporter {
        reporter.mark(&format!("merkle-public-links/{tree:?}/setup"), context);
    }

    for segment in 0..SEGMENT_COUNT_USIZE {
        let segment_index =
            u8::try_from(segment).expect("the fixed segment index fits in one byte");
        let input_edge = segment_input_edge(segment_index)
            .expect("the fixed segment index is within the TSP-2 path");
        let output_edge = segment_output_edge(segment_index)
            .expect("the fixed segment index is within the TSP-2 path");
        let input_edge = constant_bytes(context, &[input_edge]);
        let output_edge = constant_bytes(context, &[output_edge]);

        let constrained_input_link = constrained_link_commitment(
            context,
            &link_version,
            &tree_tag,
            transfer_statement_digest,
            shared_opaque_k,
            &input_edge,
            &leaf_index,
            &current,
            &edge_blindings[segment],
        );
        #[cfg(test)]
        if let Some(reporter) = &mut cost_reporter {
            reporter.mark(
                &format!("merkle-public-links/{tree:?}/segment-{segment_index}/input-link-sha384"),
                context,
            );
        }
        require_equal_bytes(
            context,
            &constrained_input_link,
            &edge_link_commitments[segment],
        );
        #[cfg(test)]
        if let Some(reporter) = &mut cost_reporter {
            reporter.mark(
                &format!(
                    "merkle-public-links/{tree:?}/segment-{segment_index}/input-link-equality"
                ),
                context,
            );
        }

        let sibling_offset = segment * SEGMENT_LEVELS;
        for offset in 0..SEGMENT_LEVELS {
            let height = u8::try_from(
                usize::from(
                    segment_start_height(segment_index)
                        .expect("the fixed segment index is within the TSP-2 path"),
                ) + offset,
            )
            .expect("the fixed TSP-2 path height fits in one byte");
            current = constrain_direct_merkle_step(
                context,
                tree,
                &branch_version,
                &leaf_index,
                &current,
                &witness.siblings[sibling_offset + offset],
                height,
            );
        }
        #[cfg(test)]
        if let Some(reporter) = &mut cost_reporter {
            // Every branch step emitted its own disjoint three-way cost
            // record. Do not fold those 8 child records into a parent delta.
            reporter.reset(context);
        }

        let constrained_output_link = constrained_link_commitment(
            context,
            &link_version,
            &tree_tag,
            transfer_statement_digest,
            shared_opaque_k,
            &output_edge,
            &leaf_index,
            &current,
            &edge_blindings[segment + 1],
        );
        #[cfg(test)]
        if let Some(reporter) = &mut cost_reporter {
            reporter.mark(
                &format!("merkle-public-links/{tree:?}/segment-{segment_index}/output-link-sha384"),
                context,
            );
        }
        require_equal_bytes(
            context,
            &constrained_output_link,
            &edge_link_commitments[segment + 1],
        );
        #[cfg(test)]
        if let Some(reporter) = &mut cost_reporter {
            reporter.mark(
                &format!(
                    "merkle-public-links/{tree:?}/segment-{segment_index}/output-link-equality"
                ),
                context,
            );
        }
    }
}
