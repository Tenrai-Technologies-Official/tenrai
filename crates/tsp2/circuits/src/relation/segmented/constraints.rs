use super::*;

/// Emits the complete currently-modelled transfer relation in one generic context, using segmented
/// source paths and a typed verifier-owned statement boundary.
///
/// No caller may finalize a subset of this relation.
pub(super) fn constrain_segmented_full_relation<Value: IValue>(
    context: &mut Context<Value>,
    witness: SegmentedFullRelationWitness,
    public_boundary: &FullRelationDirectPublicBoundary,
) -> [Var; N_RESERVED] {
    #[cfg(test)]
    let mut cost_reporter = CostReporter::new(context);
    let public = constrain_full_relation_direct_public_boundary_into(context, public_boundary);

    require_bytes_strictly_ascending(
        context,
        &public.ordered_nullifiers[0],
        &public.ordered_nullifiers[1],
    );
    let shared_opaque_k = constrained_domain_hash_bytes(
        context,
        SEGMENTED_FULL_RELATION_SHARED_K_DOMAIN,
        &[&public.statement_digest],
    );
    #[cfg(test)]
    cost_reporter.mark("full-relation/public-boundary-and-shared-sha384", context);

    let first_source_witness = source_witness(witness, 0);
    let second_source_witness = source_witness(witness, 1);
    let first_core = constrain_source_spend_core_into(
        context,
        first_source_witness,
        &public.statement_digest,
        &shared_opaque_k,
    );
    #[cfg(test)]
    cost_reporter.mark("full-relation/first-source-core", context);
    let second_core = constrain_source_spend_core_into(
        context,
        second_source_witness,
        &public.statement_digest,
        &shared_opaque_k,
    );
    #[cfg(test)]
    cost_reporter.mark("full-relation/second-source-core", context);
    require_equal_bytes(context, &first_core.creation_chain_id, &public.chain_id);
    require_equal_bytes(context, &second_core.creation_chain_id, &public.chain_id);
    require_equal_bytes(
        context,
        &first_core.nullifier,
        &public.ordered_nullifiers[0],
    );
    require_equal_bytes(
        context,
        &second_core.nullifier,
        &public.ordered_nullifiers[1],
    );
    require_u64_distinct(
        context,
        &first_core.note_leaf_index,
        &second_core.note_leaf_index,
    );
    #[cfg(test)]
    cost_reporter.mark("full-relation/source-cross-bindings", context);

    let [
        first_note_path,
        second_note_path,
        first_recipient_path,
        second_recipient_path,
    ] = constrain_merkle_chains_four_from_initial(
        context,
        [
            MerkleChainInput {
                tree: MerkleSegmentTree::Note,
                leaf_index: &first_core.note_leaf_index,
                input_node: &first_core.note_leaf,
                initial_link_commitment: &first_core.note_segment_input_link,
                siblings: &first_source_witness.membership.siblings,
            },
            MerkleChainInput {
                tree: MerkleSegmentTree::Note,
                leaf_index: &second_core.note_leaf_index,
                input_node: &second_core.note_leaf,
                initial_link_commitment: &second_core.note_segment_input_link,
                siblings: &second_source_witness.membership.siblings,
            },
            MerkleChainInput {
                tree: MerkleSegmentTree::RecipientRecordLog,
                leaf_index: &first_core.recipient_record_index,
                input_node: &first_core.recipient_record_leaf,
                initial_link_commitment: &first_core.recipient_segment_input_link,
                siblings: &first_source_witness.recipient_membership.siblings,
            },
            MerkleChainInput {
                tree: MerkleSegmentTree::RecipientRecordLog,
                leaf_index: &second_core.recipient_record_index,
                input_node: &second_core.recipient_record_leaf,
                initial_link_commitment: &second_core.recipient_segment_input_link,
                siblings: &second_source_witness.recipient_membership.siblings,
            },
        ],
    );
    #[cfg(test)]
    cost_reporter.mark("full-relation/four-source-membership-paths", context);

    require_initial_link_equal(
        context,
        &first_note_path.initial_link_commitment,
        &first_core.note_segment_input_link,
    );
    require_initial_link_equal(
        context,
        &second_note_path.initial_link_commitment,
        &second_core.note_segment_input_link,
    );
    require_initial_link_equal(
        context,
        &first_recipient_path.initial_link_commitment,
        &first_core.recipient_segment_input_link,
    );
    require_initial_link_equal(
        context,
        &second_recipient_path.initial_link_commitment,
        &second_core.recipient_segment_input_link,
    );
    require_equal_bytes(context, &first_note_path.root, &second_note_path.root);
    require_equal_bytes(
        context,
        &first_recipient_path.root,
        &second_recipient_path.root,
    );

    let zero_fee = constant_bytes(context, &[0; LIMBS * 2]);
    require_bytes_distinct(context, &public.fee_atoms_be, &zero_fee);
    let intent_id = constrain_transfer_intent_from_parts(
        context,
        &public.protocol_version,
        &public.chain_id,
        &public.rules_hash,
        &public.suite_binding_digest,
        &public.valid_from_height,
        &public.valid_until_height,
        &public.fee_atoms_be,
        &public.intent_nonce,
        &public.ordered_nullifiers,
    );
    let minimum_note_value_atoms = constrain_resource_schedule_into(
        context,
        witness.relation.resource_schedule,
        &public.resource_schedule_digest,
    );
    let first_output = constrain_output_into(
        context,
        witness.relation.outputs[0],
        0,
        &public.chain_id,
        &public.suite_binding_digest,
        &intent_id,
        &minimum_note_value_atoms,
    );
    let second_output = constrain_output_into(
        context,
        witness.relation.outputs[1],
        1,
        &public.chain_id,
        &public.suite_binding_digest,
        &intent_id,
        &minimum_note_value_atoms,
    );
    require_equal_bytes(
        context,
        &first_output.note_commitment,
        &public.output_note_commitments[0],
    );
    require_equal_bytes(
        context,
        &second_output.note_commitment,
        &public.output_note_commitments[1],
    );
    require_equal_bytes(
        context,
        &first_output.capsule_digest,
        &public.output_capsule_digests[0],
    );
    require_equal_bytes(
        context,
        &second_output.capsule_digest,
        &public.output_capsule_digests[1],
    );
    require_bytes_distinct(
        context,
        &first_output.note_commitment,
        &second_output.note_commitment,
    );
    require_bytes_distinct(
        context,
        &first_output.capsule_digest,
        &second_output.capsule_digest,
    );
    #[cfg(test)]
    cost_reporter.mark(
        "full-relation/intent-resource-schedule-and-output-notes",
        context,
    );

    let first_output_recipient = constrain_output_capsule(
        context,
        &first_output,
        &witness,
        0,
        &public.chain_id,
        &public.statement_digest,
        &shared_opaque_k,
    )
    .recipient_membership;
    #[cfg(test)]
    cost_reporter.mark(
        "full-relation/first-output-capsule-and-recipient-membership",
        context,
    );
    let second_output_recipient = constrain_output_capsule(
        context,
        &second_output,
        &witness,
        1,
        &public.chain_id,
        &public.statement_digest,
        &shared_opaque_k,
    )
    .recipient_membership;
    #[cfg(test)]
    cost_reporter.mark(
        "full-relation/second-output-capsule-and-recipient-membership",
        context,
    );
    require_equal_bytes(
        context,
        &first_recipient_path.root,
        &first_output_recipient.membership_path.root,
    );
    require_equal_bytes(
        context,
        &first_recipient_path.root,
        &second_output_recipient.membership_path.root,
    );

    let carry_codes = witness
        .relation
        .carry_codes
        .map(|code| private_u16_be(context, code).0);
    build_balance_constraints(
        context,
        [first_core.input_limbs, second_core.input_limbs],
        [first_output.value_limbs, second_output.value_limbs],
        public.fee_atoms,
        carry_codes,
    );

    let note_leaf_indices = [
        &first_core.note_leaf_index[..],
        &second_core.note_leaf_index[..],
    ];
    let recipient_record_indices = [
        &first_core.recipient_record_index[..],
        &second_core.recipient_record_index[..],
        &first_output_recipient.record_index[..],
        &second_output_recipient.record_index[..],
    ];
    // Copy the height, cut ID and state root to the public boundary.
    // Admission authenticates that historical tuple.
    // The relation binds the anonymous paths to its TSP-2 extension root.
    constrain_anchor_from_roots(
        context,
        witness.relation.anchor,
        &first_note_path.root,
        &note_leaf_indices,
        &first_recipient_path.root,
        &recipient_record_indices,
        &public.historic_anchor_private_state_root,
    );

    let statement_version = constant_bytes(
        context,
        &TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes(),
    );
    let statement = ConstrainedStatement {
        chain_id: public.chain_id.clone(),
        suite_binding_digest: public.suite_binding_digest.clone(),
        statement_version,
        protocol_version: public.protocol_version.clone(),
        rules_hash: public.rules_hash.clone(),
        resource_schedule_digest: public.resource_schedule_digest.clone(),
        valid_from_height: public.valid_from_height.clone(),
        valid_until_height: public.valid_until_height.clone(),
        intent_nonce: public.intent_nonce.clone(),
        historic_anchor_height: public.historic_anchor_height.clone(),
        historic_anchor_cut_id: public.historic_anchor_cut_id.clone(),
        historic_anchor_state_root: public.historic_anchor_state_root.clone(),
        historic_anchor_private_state_root: public.historic_anchor_private_state_root.clone(),
        intent_id,
    };
    let canonical_statement = canonical_statement_bytes(
        &statement,
        &public.fee_atoms_be,
        &public.ordered_nullifiers,
        [&first_output, &second_output],
    );
    require_equal_bytes(context, &canonical_statement, &public.canonical_statement);
    #[cfg(test)]
    cost_reporter.mark(
        "full-relation/balance-anchor-and-canonical-statement",
        context,
    );
    // Record the final gate and storage counts before returning the claim.
    // The capped builder test reads this record after a chunked run.
    // Only counters are emitted.
    // The circuit is already built at this point.
    #[cfg(test)]
    report_contiguous_gate_storage("full-relation/pre-final-claim", context);
    // The canonical reconstruction above is equal to the bytes hashed by the
    // boundary. Expose that same digest; the verifier must independently
    // derive and check the public claim from its authenticated statement.
    digest_bytes_to_claim(context, &public.statement_digest)
}

/// Test-only assignment builder of the generic relation. Its memory and hiding are not those of
/// the Q1 proof, which the native gates carry.
pub(super) fn build_blinded_segmented_full_relation_assignment(
    witness: SegmentedFullRelationWitness,
    public_boundary: FullRelationDirectPublicBoundary,
    blinding_seed: &mut GenericCircuitBlindingSeed,
) -> Result<FinalizedContext<QM31>, GenericCircuitBlindingSeedError> {
    build_blinded_segmented_full_relation_assignment_in_context(
        Context::<QM31>::new(N_RESERVED),
        witness,
        public_boundary,
        blinding_seed,
    )
}

pub(super) fn build_blinded_segmented_full_relation_assignment_in_context(
    context: Context<QM31>,
    witness: SegmentedFullRelationWitness,
    public_boundary: FullRelationDirectPublicBoundary,
    blinding_seed: &mut GenericCircuitBlindingSeed,
) -> Result<FinalizedContext<QM31>, GenericCircuitBlindingSeedError> {
    let mut context = build_segmented_full_relation_assignment_without_blinding_in_context(
        context,
        witness,
        public_boundary,
    );
    // Apply hiding here, once per assignment.
    // Draw a fresh seed internally so assignments cannot share
    // a caller-provided masking seed.
    blinding_seed.apply_to_context(&mut context, BLINDING_ROWS)?;
    pad_context(&mut context);
    Ok(context)
}

pub(super) fn build_segmented_full_relation_assignment_without_blinding(
    witness: SegmentedFullRelationWitness,
    public_boundary: FullRelationDirectPublicBoundary,
) -> FinalizedContext<QM31> {
    build_segmented_full_relation_assignment_without_blinding_in_context(
        Context::<QM31>::new(N_RESERVED),
        witness,
        public_boundary,
    )
}

pub(crate) fn build_segmented_full_relation_assignment_without_blinding_in_context(
    mut context: Context<QM31>,
    witness: SegmentedFullRelationWitness,
    public_boundary: FullRelationDirectPublicBoundary,
) -> FinalizedContext<QM31> {
    let claim = constrain_segmented_full_relation(&mut context, witness, &public_boundary);
    let public_output =
        Tsp2StatementDigestBinding::from_sha384_digest(*public_boundary.statement_digest())
            .words()
            .guess(&mut context);
    for (derived, expected) in claim.into_iter().zip(public_output.iter().copied()) {
        eq(&mut context, derived, expected);
    }
    context.set_outputs(&public_output);
    context.finalize(false)
}

/// Builds a private witness against the separately verified persistent V2 topology.
pub(super) fn build_blinded_segmented_full_relation_values_only_assignment(
    witness: SegmentedFullRelationWitness,
    public_boundary: FullRelationDirectPublicBoundary,
    blinding_seed: &mut GenericCircuitBlindingSeed,
) -> Result<FinalizedValuesOnlyContext, GenericCircuitBlindingSeedError> {
    let mut context =
        build_segmented_full_relation_values_only_before_blinding(witness, public_boundary);
    blinding_seed.apply_to_values_only(&mut context, BLINDING_ROWS)?;
    pad_values_only_context(&mut context);
    Ok(context.finish())
}

/// Runs the existing complete constraint builder and public statement-claim
/// binding through a values-only context. Constraint functions continue to
/// receive their ordinary `&mut Context<QM31>` callback, so no relation,
/// padding, or blinding arithmetic is reimplemented here.
fn build_segmented_full_relation_values_only_before_blinding(
    witness: SegmentedFullRelationWitness,
    public_boundary: FullRelationDirectPublicBoundary,
) -> ValuesOnlyFinalizingContext {
    let mut values_only = ValuesOnlyContext::new(N_RESERVED);
    values_only.build(|context| {
        let claim = constrain_segmented_full_relation(context, witness, &public_boundary);
        let public_output =
            Tsp2StatementDigestBinding::from_sha384_digest(*public_boundary.statement_digest())
                .words()
                .guess(context);
        for (derived, expected) in claim.into_iter().zip(public_output.iter().copied()) {
            eq(context, derived, expected);
        }
        context.set_outputs(&public_output);
    });
    values_only.finalize_for_cached_topology()
}

/// Test-only topology builder for the same one-context relation.
pub(super) fn build_blinded_segmented_full_relation_topology(
    witness: SegmentedFullRelationWitness,
    public_boundary: FullRelationDirectPublicBoundary,
) -> FinalizedContext<NoValue> {
    build_blinded_segmented_full_relation_topology_in_context(
        Context::<NoValue>::new(N_RESERVED),
        witness,
        public_boundary,
    )
}

/// Builds the finalized public topology through fresh ZK blinding, but leaves
/// deterministic component padding to the caller.  The persistent cache
/// producer owns that final padding step so it can encode only its known
/// public suffixes rather than materializing them as literal columns.
pub(super) fn build_blinded_segmented_full_relation_topology_before_padding_in_context(
    mut context: Context<NoValue>,
    witness: SegmentedFullRelationWitness,
    public_boundary: FullRelationDirectPublicBoundary,
) -> FinalizedContext<NoValue> {
    let claim = constrain_segmented_full_relation(&mut context, witness, &public_boundary);
    let public_output = [NoValue; N_RESERVED].guess(&mut context);
    for (derived, expected) in claim.into_iter().zip(public_output.iter().copied()) {
        eq(&mut context, derived, expected);
    }
    context.set_outputs(&public_output);
    let mut context = context.finalize(false);
    // Report component sizes before `pad_context` allocates the padding.
    // This read-only test probe measures the actual targets
    // without adding constraints.
    #[cfg(test)]
    report_padding("full-relation/pre-blinding", &context);
    add_zk_blinding(&mut context, [0; 32], BLINDING_ROWS);
    #[cfg(test)]
    report_padding("full-relation/post-blinding-pre-padding", &context);
    context
}

fn build_blinded_segmented_full_relation_topology_in_context(
    context: Context<NoValue>,
    witness: SegmentedFullRelationWitness,
    public_boundary: FullRelationDirectPublicBoundary,
) -> FinalizedContext<NoValue> {
    let mut context = build_blinded_segmented_full_relation_topology_before_padding_in_context(
        context,
        witness,
        public_boundary,
    );
    pad_context(&mut context);
    context
}

/// Locally selected verification identity for the complete one-context TSP-2 the relation. The
/// proof body is decoded only after callers construct this identity from the locally rebuilt
/// topology.
///
/// This is not a Tenrai wire verifier or a consensus acceptance boundary.
#[derive(Clone)]
pub(crate) struct SegmentedFullRelationVerifier {
    pub(super) identity: DirectVerifierIdentity,
}

impl SegmentedFullRelationVerifier {
    /// Reuses an identity that was just derived from this process's local
    /// preprocessed topology (for example while proving and immediately
    /// self-verifying).  This avoids recomputing the large preprocessing
    /// commitment solely to exercise the strict byte boundary.
    pub(crate) fn from_local_identity(identity: DirectVerifierIdentity) -> Self {
        Self { identity }
    }

    /// No value parsed from the envelope selects the circuit, public statement, or resource cap.
    pub(crate) fn verify_envelope_bytes(
        &self,
        proof_body: &[u8],
        public_boundary: &FullRelationDirectPublicBoundary,
        max_proof_bytes: usize,
    ) -> Result<(), String> {
        if max_proof_bytes == 0 || proof_body.len() > max_proof_bytes {
            return Err("segmented TSP-2 candidate proof exceeds the local byte limit".to_owned());
        }
        let proof = decode_envelope(proof_body, max_proof_bytes)?.into_proof()?;
        let expected_claim = CircuitClaim {
            output_values: Tsp2StatementDigestBinding::from_sha384_digest(
                *public_boundary.statement_digest(),
            )
            .words()
            .to_vec(),
        };
        verify_direct_proof(proof, &self.identity, expected_claim)
    }
}
