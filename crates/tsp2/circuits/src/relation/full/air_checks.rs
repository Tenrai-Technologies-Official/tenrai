use super::*;

/// One coherent direct-AIR input for sibling test-only layout modules.
#[cfg(test)]
pub(crate) fn direct_air_layout_fixture() -> FullRelationDirectAirInput {
    let relation = tests::fixture();
    let public_inputs = public_inputs_reference(relation);
    FullRelationDirectAirInput::from_relation(relation, public_inputs)
        .expect("the fixed full-relation fixture builds a canonical direct-AIR input")
}

/// Returns a host-side splice whose SHA-512 trace is individually valid but
/// belongs to a separately rehashed call stream.  It exists solely to prove
/// that direct-AIR layout construction refuses detached inputs before it
/// exposes any row metadata.
#[cfg(test)]
pub(crate) fn direct_air_layout_detached_trace_fixture() -> FullRelationDirectAirInput {
    let relation = tests::fixture();
    let public_inputs = public_inputs_reference(relation);
    let mut input = FullRelationDirectAirInput::from_relation(relation, public_inputs)
        .expect("the fixed full-relation fixture builds a canonical direct-AIR input");
    let mut parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let output_ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == Sha384BatchCallKind::OutputOpening { output: 1 })
        .expect("the fixed plan contains output one opening");
    parts[output_ordinal][7][0] ^= 1;
    let detached_batch = Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), parts)
        .expect("the changed call remains individually well-formed and rehashes");
    input.sha512_trace = Sha512AirWitness::from_batch(&detached_batch)
        .expect("the detached call stream still has an internally valid SHA-512 trace");
    input
}

/// Replaying SHA-384 calls alone is insufficient: without these equalities, an attacker could use
/// individually valid hashes for unrelated notes, roots, values, or nullifiers. The graph below is
/// fixed by the two-input, two-output TSP-2 plan; there is no caller-selected list of links.
pub(super) fn validate_direct_air_copy_constraints(
    non_hash: &FullRelationNonHashWitness,
    public_inputs: FullRelationPublicInputs,
    batch: &Sha384BatchWitness,
) -> Result<(), FullRelationDirectAirInputError> {
    // `fixed_batch_call` finds each call by its role.
    // The relation fixes the domain, call order, part widths
    // and SHA-512 row layout. Check the fixed plan before
    // using role lookups for the copy constraints.
    let expected_plan =
        full_relation_sha384_batch_plan().map_err(FullRelationHashBatchError::Batch)?;
    if batch.plan() != &expected_plan {
        return Err(FullRelationDirectAirInputError::UnexpectedHashBatchPlan);
    }

    let resource_schedule = Sha384BatchCallKind::ResourceSchedule;
    let transfer_intent = Sha384BatchCallKind::TransferIntent;
    let public_statement = Sha384BatchCallKind::PublicStatement;
    let note_tree_state = Sha384BatchCallKind::AnchorNoteTreeState;
    let recipient_record_log_state = Sha384BatchCallKind::AnchorRecipientRecordLogState;

    // This is the direct verifier boundary: the statement hash carried by the fixed call stream has
    // to be the public instance digest.
    if fixed_batch_call(batch, public_statement)?.digest != public_inputs.statement_digest {
        return Err(FullRelationDirectAirInputError::PublicStatementDigestMismatch);
    }

    // Hash the fixed schedule preimage and bind its digest to the statement.
    // Fee arithmetic uses that floor.
    require_fixed_bytes(
        batch,
        resource_schedule,
        0,
        0,
        &TSP2_RESOURCE_SCHEDULE_VERSION.to_be_bytes(),
    )?;
    require_nonzero_part(
        batch,
        resource_schedule,
        0,
        TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_OFFSET,
        LIMBS * 2,
        FullRelationDirectAirInputError::ZeroScheduleMinimumNoteValue,
    )?;
    require_non_hash_bytes(
        batch,
        resource_schedule,
        0,
        TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_OFFSET,
        &value_bytes(non_hash.minimum_note_value_atoms),
    )?;
    require_resource_schedule_invariants(batch, resource_schedule)?;
    require_digest_copy(batch, resource_schedule, public_statement, 0, 148)?;

    // Tree depth alone does not bind the leaf, branch, record or anchor format.
    require_fixed_part(
        batch,
        note_tree_state,
        0,
        &TSP2_NOTE_TREE_STATE_VERSION.to_be_bytes(),
    )?;
    require_fixed_part(batch, note_tree_state, 1, &note_tree_descriptor_digest())?;
    require_fixed_part(batch, note_tree_state, 2, &[TREE_DEPTH as u8])?;
    require_fixed_part(batch, note_tree_state, 3, &[TREE_DEPTH as u8])?;
    require_fixed_part(
        batch,
        Sha384BatchCallKind::AnchorPrivateNoteLogState,
        0,
        &TSP2_PRIVATE_NOTE_LOG_STATE_VERSION.to_be_bytes(),
    )?;
    require_fixed_part(
        batch,
        Sha384BatchCallKind::AnchorPrivateNoteLogState,
        1,
        &private_note_log_descriptor_digest(),
    )?;
    require_fixed_bytes(
        batch,
        recipient_record_log_state,
        0,
        0,
        &TSP2_RECIPIENT_RECORD_LOG_STATE_VERSION.to_be_bytes(),
    )?;
    require_fixed_bytes(
        batch,
        recipient_record_log_state,
        0,
        2,
        &recipient_record_log_descriptor_digest(),
    )?;
    require_fixed_bytes(
        batch,
        recipient_record_log_state,
        0,
        50,
        &[TREE_DEPTH as u8],
    )?;
    require_fixed_bytes(
        batch,
        recipient_record_log_state,
        0,
        51,
        &[TREE_DEPTH as u8],
    )?;
    require_fixed_part(
        batch,
        Sha384BatchCallKind::AnchorRecipientRegistryBundle,
        0,
        &TSP2_RECIPIENT_REGISTRY_BUNDLE_VERSION.to_be_bytes(),
    )?;
    require_fixed_part(
        batch,
        Sha384BatchCallKind::AnchorRecipientRegistryBundle,
        1,
        &recipient_registry_descriptor_digest(),
    )?;
    require_fixed_bytes(
        batch,
        Sha384BatchCallKind::AnchorExtensionRoot,
        0,
        0,
        &TSP2_STATE_EXTENSION_FORMAT_VERSION.to_be_bytes(),
    )?;

    // Bind the private intent that derives both outputs to the public statement.
    // Copy the chain, rules hash, validity window and fee
    // between the two inputs so both output derivations
    // use the same values as the statement.
    require_fixed_part(
        batch,
        transfer_intent,
        0,
        &TSP2_TRANSFER_INTENT_VERSION.to_be_bytes(),
    )?;
    require_fixed_part(
        batch,
        transfer_intent,
        1,
        &TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes(),
    )?;
    require_fixed_bytes(
        batch,
        public_statement,
        0,
        0,
        &TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes(),
    )?;
    require_part_copy(batch, transfer_intent, 1, 0, public_statement, 0, 0, 2)?;
    require_part_copy(batch, transfer_intent, 2, 0, public_statement, 0, 2, 2)?;
    require_part_copy(
        batch,
        transfer_intent,
        3,
        0,
        public_statement,
        0,
        4,
        SHA384_DIGEST_BYTES,
    )?;
    require_part_copy(
        batch,
        transfer_intent,
        4,
        0,
        public_statement,
        0,
        52,
        SHA384_DIGEST_BYTES,
    )?;
    require_part_copy(
        batch,
        transfer_intent,
        5,
        0,
        public_statement,
        0,
        100,
        SHA384_DIGEST_BYTES,
    )?;
    require_part_copy(batch, transfer_intent, 6, 0, public_statement, 0, 196, 8)?;
    require_part_copy(batch, transfer_intent, 7, 0, public_statement, 0, 204, 8)?;
    require_part_copy(
        batch,
        transfer_intent,
        8,
        0,
        public_statement,
        0,
        212,
        LIMBS * 2,
    )?;
    require_part_copy(batch, transfer_intent, 9, 0, public_statement, 0, 228, 32)?;
    require_nonzero_part(
        batch,
        public_statement,
        0,
        228,
        32,
        FullRelationDirectAirInputError::ZeroIntentNonce,
    )?;

    for source in 0_u8..2 {
        let source_index = usize::from(source);
        let opening = Sha384BatchCallKind::SourceOpening { source };
        let lineage = Sha384BatchCallKind::SourceLineage { source };
        let leaf = Sha384BatchCallKind::SourceLeaf { source };
        let owner_authorization = Sha384BatchCallKind::SourceOwnerAuthorization { source };
        let nullifier = Sha384BatchCallKind::SourceNullifier { source };
        let record_map_key = Sha384BatchCallKind::SourceRecipientMapKey { source };
        let record_digest = Sha384BatchCallKind::SourceRecipientRecordDigest { source };
        let record_leaf = Sha384BatchCallKind::SourceRecipientLeaf { source };

        require_fixed_part(batch, opening, 0, &TSP2_NOTE_OPENING_VERSION.to_be_bytes())?;
        require_fixed_part(
            batch,
            owner_authorization,
            0,
            &TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION.to_be_bytes(),
        )?;
        require_fixed_part(
            batch,
            nullifier,
            0,
            &TSP2_NOTE_NULLIFIER_VERSION.to_be_bytes(),
        )?;
        require_fixed_bytes(
            batch,
            lineage,
            0,
            0,
            &TSP2_CREATION_LINEAGE_VERSION.to_be_bytes(),
        )?;
        require_fixed_part(batch, leaf, 0, &TSP2_NOTE_TREE_LEAF_VERSION.to_be_bytes())?;

        let source_value = value_bytes(non_hash.source_values[source_index]);
        require_non_hash_part(batch, opening, 4, &source_value)?;

        let leaf_index = non_hash.source_leaf_indices[source_index].to_be_bytes();
        require_non_hash_part(batch, leaf, 1, &leaf_index)?;
        require_non_hash_part(batch, nullifier, 3, &leaf_index)?;

        // Bind every source's creation chain to the public chain
        // before checking the note graph.
        // Rehashing an opening cannot change the chain it belongs to.
        require_part_copy(
            batch,
            opening,
            1,
            0,
            transfer_intent,
            3,
            0,
            SHA384_DIGEST_BYTES,
        )?;

        // Bind the source note opening, lineage, owner proof and nullifier
        // to the same note.
        // Their individual hashes are insufficient on their own.
        require_digest_copy(batch, opening, leaf, 2, 0)?;
        require_digest_copy(batch, opening, nullifier, 5, 0)?;
        require_digest_copy(batch, lineage, leaf, 4, 0)?;
        require_part_copy(batch, opening, 1, 0, nullifier, 1, 0, SHA384_DIGEST_BYTES)?;
        require_part_copy(batch, opening, 2, 0, nullifier, 2, 0, SHA384_DIGEST_BYTES)?;
        require_part_copy(batch, opening, 3, 0, nullifier, 4, 0, SHA384_DIGEST_BYTES)?;
        require_part_copy(batch, opening, 5, 0, nullifier, 6, 0, SHA384_DIGEST_BYTES)?;
        require_part_copy(batch, lineage, 0, 58, opening, 2, 0, SHA384_DIGEST_BYTES)?;
        require_digest_copy(batch, owner_authorization, opening, 6, 0)?;
        require_digest_copy(batch, owner_authorization, nullifier, 7, 0)?;
        // The secret which opens the immutable owner authorization must be the secret that feeds
        // the nullifier.
        require_part_copy(
            batch,
            owner_authorization,
            1,
            0,
            nullifier,
            8,
            0,
            OWNER_AUTHORIZATION_SECRET_BYTES,
        )?;
        require_digest_copy(batch, nullifier, transfer_intent, 10 + source_index, 0)?;
        require_digest_copy(
            batch,
            nullifier,
            public_statement,
            0,
            412 + source_index * SHA384_DIGEST_BYTES,
        )?;

        // Bind owner authorization to the immutable recipient record.
        // Both its ID and spend lock must be the ones
        // committed when the note was created.
        require_part_copy(
            batch,
            owner_authorization,
            2,
            0,
            record_map_key,
            0,
            0,
            OWNER_SPEND_LOCK_BYTES,
        )?;
        require_part_copy(
            batch,
            owner_authorization,
            2,
            0,
            record_digest,
            0,
            0,
            OWNER_SPEND_LOCK_BYTES,
        )?;
        require_part_copy(
            batch,
            owner_authorization,
            2,
            0,
            record_leaf,
            2,
            0,
            OWNER_SPEND_LOCK_BYTES,
        )?;
        require_part_copy(
            batch,
            owner_authorization,
            3,
            0,
            record_digest,
            2,
            2,
            ML_KEM768_PUBLIC_KEY_BYTES,
        )?;
        require_part_copy(
            batch,
            owner_authorization,
            3,
            0,
            record_leaf,
            3,
            2,
            ML_KEM768_PUBLIC_KEY_BYTES,
        )?;
        require_digest_copy(
            batch,
            owner_authorization,
            record_digest,
            2,
            2 + ML_KEM768_PUBLIC_KEY_BYTES,
        )?;
        require_digest_copy(
            batch,
            owner_authorization,
            record_leaf,
            3,
            2 + ML_KEM768_PUBLIC_KEY_BYTES,
        )?;

        let record_index = non_hash.recipient_record_indices[source_index].to_be_bytes();
        require_non_hash_part(batch, record_leaf, 1, &record_index)?;
        require_digest_copy(batch, record_map_key, record_digest, 1, 0)?;
        require_digest_copy(batch, record_digest, opening, 5, 0)?;
        require_part_copy(
            batch,
            record_digest,
            0,
            0,
            record_leaf,
            2,
            0,
            OWNER_SPEND_LOCK_BYTES,
        )?;
        require_part_copy(
            batch,
            record_digest,
            2,
            0,
            record_leaf,
            3,
            0,
            RECIPIENT_RECORD_BYTES,
        )?;
        require_fixed_bytes(
            batch,
            record_digest,
            2,
            0,
            &TSP2_RECIPIENT_RECORD_VERSION.to_be_bytes(),
        )?;
        require_fixed_part(
            batch,
            record_leaf,
            0,
            &TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes(),
        )?;
        require_fixed_bytes(
            batch,
            record_leaf,
            3,
            0,
            &TSP2_RECIPIENT_RECORD_VERSION.to_be_bytes(),
        )?;

        require_merkle_path_copy_constraints(
            batch,
            leaf,
            |height| Sha384BatchCallKind::SourceBranch { source, height },
            non_hash.source_leaf_indices[source_index],
            note_tree_state,
            4,
            0,
            TSP2_NOTE_TREE_BRANCH_VERSION,
        )?;
        require_merkle_path_copy_constraints(
            batch,
            record_leaf,
            |height| Sha384BatchCallKind::SourceRecipientBranch { source, height },
            non_hash.recipient_record_indices[source_index],
            recipient_record_log_state,
            0,
            RECIPIENT_LOG_ROOT_OFFSET,
            TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION,
        )?;
    }

    let fee = value_bytes(non_hash.fee);
    if non_hash.fee == [0; LIMBS] {
        return Err(FullRelationDirectAirInputError::ZeroPublicFee);
    }
    require_non_hash_part(batch, transfer_intent, 8, &fee)?;
    require_non_hash_bytes(batch, public_statement, 0, 212, &fee)?;

    for output in 0_u8..2 {
        let output_index = usize::from(output);
        let note_id = Sha384BatchCallKind::OutputNoteId { output };
        let opening = Sha384BatchCallKind::OutputOpening { output };
        let capsule = Sha384BatchCallKind::OutputCapsule { output };
        let record_map_key = Sha384BatchCallKind::OutputRecipientMapKey { output };
        let record_digest = Sha384BatchCallKind::OutputRecipientRecordDigest { output };
        let record_leaf = Sha384BatchCallKind::OutputRecipientLeaf { output };

        require_fixed_part(batch, note_id, 0, &TSP2_NOTE_ID_VERSION.to_be_bytes())?;
        require_fixed_part(batch, note_id, 2, &[output])?;
        require_fixed_part(batch, opening, 0, &TSP2_NOTE_OPENING_VERSION.to_be_bytes())?;
        require_fixed_part(batch, capsule, 0, &TSP2_CAPSULE_VERSION.to_be_bytes())?;
        require_fixed_part(batch, capsule, 1, &TSP2_CAPSULE_SUITE_ID.to_be_bytes())?;
        require_fixed_bytes(batch, capsule, 5, 0, &TSP2_CAPSULE_VERSION.to_be_bytes())?;
        require_fixed_bytes(batch, capsule, 5, 2, &TSP2_CAPSULE_SUITE_ID.to_be_bytes())?;

        let output_value = value_bytes(non_hash.output_values[output_index]);
        require_non_hash_part(batch, opening, 4, &output_value)?;
        require_digest_copy(batch, transfer_intent, note_id, 1, 0)?;
        require_part_copy(
            batch,
            transfer_intent,
            3,
            0,
            opening,
            1,
            0,
            SHA384_DIGEST_BYTES,
        )?;
        require_part_copy(
            batch,
            transfer_intent,
            5,
            0,
            opening,
            2,
            0,
            SHA384_DIGEST_BYTES,
        )?;
        require_part_copy(batch, opening, 1, 0, capsule, 2, 0, SHA384_DIGEST_BYTES)?;
        require_part_copy(batch, opening, 2, 0, capsule, 3, 0, SHA384_DIGEST_BYTES)?;
        require_part_copy(
            batch,
            opening,
            2,
            0,
            capsule,
            5,
            TSP2_CAPSULE_CREATION_SUITE_OFFSET,
            SHA384_DIGEST_BYTES,
        )?;
        require_digest_copy(batch, note_id, opening, 3, 0)?;
        require_digest_copy(batch, opening, capsule, 4, 0)?;
        require_digest_copy(
            batch,
            opening,
            public_statement,
            0,
            508 + output_index * (2 * SHA384_DIGEST_BYTES),
        )?;
        require_digest_copy(
            batch,
            capsule,
            public_statement,
            0,
            556 + output_index * (2 * SHA384_DIGEST_BYTES),
        )?;

        let record_index = non_hash.recipient_record_indices[2 + output_index].to_be_bytes();
        require_non_hash_part(batch, record_leaf, 1, &record_index)?;
        // Bind the owner's raw spend lock to the registry map key,
        // record digest and append-log leaf.
        // The three hashes then commit to
        // the same registry owner.
        require_part_copy(
            batch,
            record_map_key,
            0,
            0,
            record_digest,
            0,
            0,
            OWNER_SPEND_LOCK_BYTES,
        )?;
        require_part_copy(
            batch,
            record_map_key,
            0,
            0,
            record_leaf,
            2,
            0,
            OWNER_SPEND_LOCK_BYTES,
        )?;
        require_digest_copy(batch, record_map_key, record_digest, 1, 0)?;
        require_digest_copy(batch, record_digest, opening, 5, 0)?;
        require_part_copy(
            batch,
            record_digest,
            0,
            0,
            record_leaf,
            2,
            0,
            OWNER_SPEND_LOCK_BYTES,
        )?;
        require_part_copy(
            batch,
            record_digest,
            2,
            0,
            record_leaf,
            3,
            0,
            RECIPIENT_RECORD_BYTES,
        )?;
        require_part_copy(
            batch,
            opening,
            6,
            0,
            record_digest,
            2,
            2 + ML_KEM768_PUBLIC_KEY_BYTES,
            SHA384_DIGEST_BYTES,
        )?;
        require_part_copy(
            batch,
            opening,
            6,
            0,
            record_leaf,
            3,
            2 + ML_KEM768_PUBLIC_KEY_BYTES,
            SHA384_DIGEST_BYTES,
        )?;
        require_fixed_bytes(
            batch,
            record_digest,
            2,
            0,
            &TSP2_RECIPIENT_RECORD_VERSION.to_be_bytes(),
        )?;
        require_fixed_part(
            batch,
            record_leaf,
            0,
            &TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes(),
        )?;
        require_fixed_bytes(
            batch,
            record_leaf,
            3,
            0,
            &TSP2_RECIPIENT_RECORD_VERSION.to_be_bytes(),
        )?;
        require_merkle_path_copy_constraints(
            batch,
            record_leaf,
            |height| Sha384BatchCallKind::OutputRecipientBranch { output, height },
            non_hash.recipient_record_indices[2 + output_index],
            recipient_record_log_state,
            0,
            RECIPIENT_LOG_ROOT_OFFSET,
            TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION,
        )?;
    }

    // Require distinct output commitments and capsule digests in the direct AIR.
    // The statement decoder enforces the same rule.
    // Valid individual SHA calls can still describe duplicate outputs.
    if fixed_batch_call(batch, Sha384BatchCallKind::OutputOpening { output: 0 })?.digest
        == fixed_batch_call(batch, Sha384BatchCallKind::OutputOpening { output: 1 })?.digest
    {
        return Err(FullRelationDirectAirInputError::DuplicateOutputNoteCommitment);
    }
    if fixed_batch_call(batch, Sha384BatchCallKind::OutputCapsule { output: 0 })?.digest
        == fixed_batch_call(batch, Sha384BatchCallKind::OutputCapsule { output: 1 })?.digest
    {
        return Err(FullRelationDirectAirInputError::DuplicateOutputCapsuleDigest);
    }

    require_non_hash_part(
        batch,
        note_tree_state,
        5,
        &non_hash.note_tree_cursor.to_be_bytes(),
    )?;
    require_non_hash_bytes(
        batch,
        recipient_record_log_state,
        0,
        RECIPIENT_LOG_CURSOR_OFFSET,
        &non_hash.recipient_record_log_cursor.to_be_bytes(),
    )?;
    require_digest_copy(
        batch,
        note_tree_state,
        Sha384BatchCallKind::AnchorPrivateNoteLogState,
        2,
        0,
    )?;
    require_digest_copy(
        batch,
        Sha384BatchCallKind::AnchorPrivateNoteLogState,
        Sha384BatchCallKind::AnchorExtensionRoot,
        0,
        2,
    )?;
    require_digest_copy(
        batch,
        recipient_record_log_state,
        Sha384BatchCallKind::AnchorRecipientRegistryBundle,
        3,
        0,
    )?;
    require_digest_copy(
        batch,
        Sha384BatchCallKind::AnchorRecipientRegistryBundle,
        Sha384BatchCallKind::AnchorExtensionRoot,
        0,
        146,
    )?;
    require_digest_copy(
        batch,
        Sha384BatchCallKind::AnchorExtensionRoot,
        public_statement,
        0,
        364,
    )?;
    Ok(())
}
