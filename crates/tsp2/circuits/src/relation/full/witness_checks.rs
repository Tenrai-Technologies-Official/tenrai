use super::*;

/// Validates the fixed-width non-hash portion of the relation before the SHA-512 trace is built.
/// These are the byte/limb equations that the dedicated AIR must constrain alongside the hash rows;
/// keeping the host reconstruction here means an invalid balance or floor witness never enters the
/// direct-trace boundary because the generic cross-check is too large to run locally.
pub(super) fn validate_non_hash_relation_witness(
    witness: FullRelationWitness,
) -> Result<(), FullRelationHashBatchError> {
    FullRelationNonHashWitness::from_relation(witness).validate()
}

/// Validates statement fields whose well-formedness belongs to the relation
/// itself, rather than to a local policy. Finalized-state, active-profile,
/// schedule-resolution and execution-height checks remain at certified
/// admission.
pub(super) fn validate_statement_context(
    statement: FullRelationStatementContext,
) -> Result<(), FullRelationHashBatchError> {
    if statement.intent_nonce == [0; 32] {
        return Err(FullRelationHashBatchError::ZeroIntentNonce);
    }
    Ok(())
}

pub(super) fn validate_resource_schedule_witness(
    schedule: FullRelationResourceScheduleWitness,
) -> Result<(), FullRelationHashBatchError> {
    if schedule.canonical_bytes[..2] != TSP2_RESOURCE_SCHEDULE_VERSION.to_be_bytes() {
        return Err(FullRelationHashBatchError::ResourceScheduleVersionMismatch);
    }
    if schedule.minimum_note_value_atoms() == [0; LIMBS] {
        return Err(FullRelationHashBatchError::ZeroScheduleMinimumNoteValue);
    }
    if let Some(violation) = resource_schedule_invariant_violation(&schedule.canonical_bytes) {
        return Err(FullRelationHashBatchError::ResourceScheduleInvariantViolation(violation));
    }
    Ok(())
}

/// Checks the fixed-width, non-arithmetic-overflow invariants of the TSP-2 schedule grammar.
pub(super) fn resource_schedule_invariant_violation(
    canonical_bytes: &[u8],
) -> Option<ResourceScheduleInvariantViolation> {
    assert_eq!(canonical_bytes.len(), TSP2_RESOURCE_SCHEDULE_BYTES);
    for resource in 0..TSP2_RESOURCE_FIELD_COUNT {
        if resource_schedule_u64(
            canonical_bytes,
            TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
            resource,
        ) == 0
        {
            return Some(ResourceScheduleInvariantViolation::ZeroTransferLimit {
                resource: u8::try_from(resource).expect("fixed TSP-2 resource index fits u8"),
            });
        }
        if resource_schedule_u64(canonical_bytes, TSP2_RESOURCE_CUT_LIMITS_OFFSET, resource) == 0 {
            return Some(ResourceScheduleInvariantViolation::ZeroCutLimit {
                resource: u8::try_from(resource).expect("fixed TSP-2 resource index fits u8"),
            });
        }
        if resource_schedule_u64(canonical_bytes, TSP2_RESOURCE_MASS_RULES_OFFSET, resource) == 0 {
            return Some(ResourceScheduleInvariantViolation::ZeroMassWeight {
                resource: u8::try_from(resource).expect("fixed TSP-2 resource index fits u8"),
            });
        }
        if resource_schedule_u64(
            canonical_bytes,
            TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
            resource,
        ) > resource_schedule_u64(canonical_bytes, TSP2_RESOURCE_CUT_LIMITS_OFFSET, resource)
        {
            return Some(
                ResourceScheduleInvariantViolation::TransferLimitExceedsCutLimit {
                    resource: u8::try_from(resource).expect("fixed TSP-2 resource index fits u8"),
                },
            );
        }
    }

    let transfer_wire = resource_schedule_u64(
        canonical_bytes,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        TSP2_RESOURCE_WIRE_BYTES_INDEX,
    );
    let transfer_proof = resource_schedule_u64(
        canonical_bytes,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        TSP2_RESOURCE_PROOF_BYTES_INDEX,
    );
    if transfer_proof > transfer_wire {
        return Some(ResourceScheduleInvariantViolation::TransferProofLimitExceedsWireLimit);
    }
    let transfer_queue = resource_schedule_u64(
        canonical_bytes,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        TSP2_RESOURCE_QUEUE_BYTES_INDEX,
    );
    if transfer_queue < transfer_wire {
        return Some(ResourceScheduleInvariantViolation::TransferQueueLimitBelowWireLimit);
    }

    let cut_wire = resource_schedule_u64(
        canonical_bytes,
        TSP2_RESOURCE_CUT_LIMITS_OFFSET,
        TSP2_RESOURCE_WIRE_BYTES_INDEX,
    );
    let cut_proof = resource_schedule_u64(
        canonical_bytes,
        TSP2_RESOURCE_CUT_LIMITS_OFFSET,
        TSP2_RESOURCE_PROOF_BYTES_INDEX,
    );
    if cut_proof > cut_wire {
        return Some(ResourceScheduleInvariantViolation::CutProofLimitExceedsWireLimit);
    }
    let cut_queue = resource_schedule_u64(
        canonical_bytes,
        TSP2_RESOURCE_CUT_LIMITS_OFFSET,
        TSP2_RESOURCE_QUEUE_BYTES_INDEX,
    );
    if cut_queue < cut_wire {
        return Some(ResourceScheduleInvariantViolation::CutQueueLimitBelowWireLimit);
    }

    if canonical_bytes
        [TSP2_RESOURCE_MINIMUM_FEE_PER_MASS_OFFSET..TSP2_RESOURCE_MINIMUM_FEE_PER_MASS_END]
        .iter()
        .all(|byte| *byte == 0)
    {
        return Some(ResourceScheduleInvariantViolation::ZeroMinimumFeePerMass);
    }
    None
}

fn resource_schedule_u64(canonical_bytes: &[u8], section_offset: usize, resource: usize) -> u64 {
    debug_assert_eq!(canonical_bytes.len(), TSP2_RESOURCE_SCHEDULE_BYTES);
    debug_assert!(resource < TSP2_RESOURCE_FIELD_COUNT);
    let offset = section_offset + resource * TSP2_RESOURCE_U64_BYTES;
    u64::from_be_bytes(
        canonical_bytes[offset..offset + TSP2_RESOURCE_U64_BYTES]
            .try_into()
            .expect("fixed TSP-2 resource schedule field has eight bytes"),
    )
}

pub(super) fn floor_witness_is_valid(
    value_atoms: [u16; LIMBS],
    minimum_note_value_atoms: [u16; LIMBS],
    floor_remainder: [u16; LIMBS],
    floor_borrow_bits: [u16; LIMBS],
) -> bool {
    let mut borrow_in = 0_i64;
    for limb in 0..LIMBS {
        let borrow = floor_borrow_bits[limb];
        if borrow > 1 {
            return false;
        }
        let equation =
            i64::from(value_atoms[limb]) - i64::from(minimum_note_value_atoms[limb]) - borrow_in
                + i64::from(borrow) * (1_i64 << 16);
        if equation != i64::from(floor_remainder[limb]) {
            return false;
        }
        borrow_in = i64::from(borrow);
    }
    borrow_in == 0
}

/// Reconstructs the sole fixed TSP-2 SHA-384 call plan used by the direct full-relation the path.
pub(crate) fn full_relation_sha384_batch_plan() -> Result<Sha384BatchPlan, Sha384BatchError> {
    // Two 69-call source groups plus two 67-call recipient paths, one
    // resource-schedule commitment, one intent,
    // two three-call output groups plus two 67-call recipient paths, five TSP-2
    // state-anchor commitments, and the public statement.
    let mut descriptors = Vec::with_capacity(420);
    for source in 0_u8..2 {
        descriptors.push((
            Sha384BatchCallKind::SourceOpening { source },
            TSP2_NOTE_COMMITMENT_DOMAIN,
            vec![
                2,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                LIMBS * 2,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                NOTE_BLINDING_BYTES,
            ],
        ));
        descriptors.push((
            Sha384BatchCallKind::SourceLineage { source },
            TSP2_CREATION_LINEAGE_DOMAIN,
            vec![CREATION_LINEAGE_BYTES],
        ));
        descriptors.push((
            Sha384BatchCallKind::SourceLeaf { source },
            b"TRAI_TSP2_NOTE_TREE_LEAF_V4_LINEAGE_V1",
            vec![
                2,
                8,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
            ],
        ));
        for height in 1_u8..=NOTE_TREE_MEMBERSHIP_LEVELS as u8 {
            descriptors.push((
                Sha384BatchCallKind::SourceBranch { source, height },
                b"TRAI_TSP2_NOTE_TREE_BRANCH_V4_LINEAGE_V1",
                vec![2, 1, SHA384_DIGEST_BYTES, SHA384_DIGEST_BYTES],
            ));
        }
        descriptors.push((
            Sha384BatchCallKind::SourceOwnerAuthorization { source },
            TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
            vec![
                2,
                OWNER_AUTHORIZATION_SECRET_BYTES,
                OWNER_SPEND_LOCK_BYTES,
                ML_KEM768_PUBLIC_KEY_BYTES,
            ],
        ));
        descriptors.push((
            Sha384BatchCallKind::SourceNullifier { source },
            TSP2_NOTE_NULLIFIER_DOMAIN,
            vec![
                2,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                8,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                OWNER_AUTHORIZATION_SECRET_BYTES,
            ],
        ));
        descriptors.push((
            Sha384BatchCallKind::SourceRecipientMapKey { source },
            RECIPIENT_REGISTRY_KEY_DOMAIN,
            vec![OWNER_SPEND_LOCK_BYTES],
        ));
        descriptors.push((
            Sha384BatchCallKind::SourceRecipientRecordDigest { source },
            RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN,
            vec![
                OWNER_SPEND_LOCK_BYTES,
                SHA384_DIGEST_BYTES,
                RECIPIENT_RECORD_BYTES,
            ],
        ));
        descriptors.push((
            Sha384BatchCallKind::SourceRecipientLeaf { source },
            RECIPIENT_RECORD_LOG_LEAF_DOMAIN,
            vec![2, 8, OWNER_SPEND_LOCK_BYTES, RECIPIENT_RECORD_BYTES],
        ));
        for height in 1_u8..=TREE_DEPTH as u8 {
            descriptors.push((
                Sha384BatchCallKind::SourceRecipientBranch { source, height },
                RECIPIENT_RECORD_LOG_BRANCH_DOMAIN,
                vec![2, 1, SHA384_DIGEST_BYTES, SHA384_DIGEST_BYTES],
            ));
        }
    }
    descriptors.push((
        Sha384BatchCallKind::ResourceSchedule,
        TSP2_RESOURCE_SCHEDULE_DIGEST_DOMAIN,
        vec![TSP2_RESOURCE_SCHEDULE_BYTES],
    ));
    descriptors.push((
        Sha384BatchCallKind::TransferIntent,
        TSP2_TRANSFER_INTENT_DOMAIN,
        vec![
            2,
            2,
            2,
            SHA384_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
            8,
            8,
            LIMBS * 2,
            32,
            SHA384_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
        ],
    ));
    for output in 0_u8..2 {
        descriptors.push((
            Sha384BatchCallKind::OutputNoteId { output },
            TSP2_NOTE_ID_DOMAIN,
            vec![2, SHA384_DIGEST_BYTES, 1],
        ));
        descriptors.push((
            Sha384BatchCallKind::OutputOpening { output },
            TSP2_NOTE_COMMITMENT_DOMAIN,
            vec![
                2,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                LIMBS * 2,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                NOTE_BLINDING_BYTES,
            ],
        ));
        descriptors.push((
            Sha384BatchCallKind::OutputCapsule { output },
            TSP2_CAPSULE_DIGEST_DOMAIN,
            vec![
                2,
                2,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                SHA384_DIGEST_BYTES,
                TSP2_CAPSULE_BYTES,
            ],
        ));
        descriptors.push((
            Sha384BatchCallKind::OutputRecipientMapKey { output },
            RECIPIENT_REGISTRY_KEY_DOMAIN,
            vec![OWNER_SPEND_LOCK_BYTES],
        ));
        descriptors.push((
            Sha384BatchCallKind::OutputRecipientRecordDigest { output },
            RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN,
            vec![
                OWNER_SPEND_LOCK_BYTES,
                SHA384_DIGEST_BYTES,
                RECIPIENT_RECORD_BYTES,
            ],
        ));
        descriptors.push((
            Sha384BatchCallKind::OutputRecipientLeaf { output },
            RECIPIENT_RECORD_LOG_LEAF_DOMAIN,
            vec![2, 8, OWNER_SPEND_LOCK_BYTES, RECIPIENT_RECORD_BYTES],
        ));
        for height in 1_u8..=TREE_DEPTH as u8 {
            descriptors.push((
                Sha384BatchCallKind::OutputRecipientBranch { output, height },
                RECIPIENT_RECORD_LOG_BRANCH_DOMAIN,
                vec![2, 1, SHA384_DIGEST_BYTES, SHA384_DIGEST_BYTES],
            ));
        }
    }
    descriptors.push((
        Sha384BatchCallKind::AnchorNoteTreeState,
        NOTE_TREE_STATE_DOMAIN,
        vec![
            2,
            SHA384_DIGEST_BYTES,
            1,
            1,
            SHA384_DIGEST_BYTES,
            16,
            TREE_DEPTH * SHA384_DIGEST_BYTES,
        ],
    ));
    descriptors.push((
        Sha384BatchCallKind::AnchorPrivateNoteLogState,
        PRIVATE_NOTE_LOG_STATE_DOMAIN,
        vec![
            2,
            SHA384_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
        ],
    ));
    descriptors.push((
        Sha384BatchCallKind::AnchorRecipientRecordLogState,
        RECIPIENT_RECORD_LOG_STATE_DOMAIN,
        vec![RECIPIENT_LOG_STATE_BYTES],
    ));
    descriptors.push((
        Sha384BatchCallKind::AnchorRecipientRegistryBundle,
        RECIPIENT_REGISTRY_BUNDLE_DOMAIN,
        vec![
            2,
            SHA384_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
        ],
    ));
    descriptors.push((
        Sha384BatchCallKind::AnchorExtensionRoot,
        STATE_EXTENSION_ROOT_DOMAIN,
        vec![2 + (5 * SHA384_DIGEST_BYTES)],
    ));
    descriptors.push((
        Sha384BatchCallKind::PublicStatement,
        TSP2_PUBLIC_TRANSFER_STATEMENT_DOMAIN,
        vec![TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES],
    ));
    Sha384BatchPlan::new(descriptors)
}

/// Appends the fixed-depth recipient-record proof path.
pub(super) fn append_recipient_membership_calls(
    calls: &mut Vec<Vec<Vec<u8>>>,
    membership: &RecipientMembershipWitness,
) -> ([u8; SHA384_DIGEST_BYTES], [u8; SHA384_DIGEST_BYTES]) {
    let map_key = append_batch_call(
        calls,
        RECIPIENT_REGISTRY_KEY_DOMAIN,
        vec![membership.owner_spend_lock.to_vec()],
    );
    let record = recipient_record_bytes(membership);
    let record_digest = append_batch_call(
        calls,
        RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN,
        vec![
            membership.owner_spend_lock.to_vec(),
            map_key.to_vec(),
            record.to_vec(),
        ],
    );
    debug_assert_eq!(record_digest, recipient_record_digest_reference(membership));

    let leaf = append_batch_call(
        calls,
        RECIPIENT_RECORD_LOG_LEAF_DOMAIN,
        vec![
            1_u16.to_be_bytes().to_vec(),
            membership.record_index.to_be_bytes().to_vec(),
            membership.owner_spend_lock.to_vec(),
            record.to_vec(),
        ],
    );
    debug_assert_eq!(leaf, recipient_record_leaf_reference(membership));

    let mut current = leaf;
    for (level, sibling) in membership.siblings.iter().enumerate() {
        let height = u8::try_from(level + 1).expect("TSP-2 recipient record-log height fits u8");
        let (left, right) = if (membership.record_index >> level) & 1 == 0 {
            (current, *sibling)
        } else {
            (*sibling, current)
        };
        current = append_batch_call(
            calls,
            RECIPIENT_RECORD_LOG_BRANCH_DOMAIN,
            vec![
                1_u16.to_be_bytes().to_vec(),
                vec![height],
                left.to_vec(),
                right.to_vec(),
            ],
        );
    }
    (record_digest, current)
}

pub(super) fn append_batch_call(
    calls: &mut Vec<Vec<Vec<u8>>>,
    domain: &[u8],
    parts: Vec<Vec<u8>>,
) -> [u8; SHA384_DIGEST_BYTES] {
    let part_slices = parts.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let digest = domain_hash_reference(domain, &part_slices);
    calls.push(parts);
    digest
}
