use super::*;

pub(super) fn require_merkle_path_copy_constraints(
    batch: &Sha384BatchWitness,
    leaf: Sha384BatchCallKind,
    branch: impl Fn(u8) -> Sha384BatchCallKind,
    index: u64,
    root_consumer: Sha384BatchCallKind,
    root_part: usize,
    root_offset: usize,
    branch_version: u16,
) -> Result<(), FullRelationDirectAirInputError> {
    let mut producer = leaf;
    for level in 0..TREE_DEPTH {
        let height = u8::try_from(level + 1).expect("TSP-2 tree height fits u8");
        let consumer = branch(height);
        require_fixed_part(batch, consumer, 0, &branch_version.to_be_bytes())?;
        require_fixed_part(batch, consumer, 1, &[height])?;
        let part = if (index >> level) & 1 == 0 { 2 } else { 3 };
        require_digest_copy(batch, producer, consumer, part, 0)?;
        producer = consumer;
    }
    require_digest_copy(batch, producer, root_consumer, root_part, root_offset)
}

pub(super) fn fixed_batch_call(
    batch: &Sha384BatchWitness,
    kind: Sha384BatchCallKind,
) -> Result<&Sha384BatchCallWitness, FullRelationDirectAirInputError> {
    batch
        .plan()
        .calls()
        .iter()
        .zip(batch.calls())
        .find_map(|(descriptor, witness)| (descriptor.kind == kind).then_some(witness))
        .ok_or(FullRelationDirectAirInputError::MissingFixedHashCall {
            selector: kind.selector(),
        })
}

fn fixed_batch_part(
    batch: &Sha384BatchWitness,
    kind: Sha384BatchCallKind,
    part: usize,
    offset: usize,
    length: usize,
    error: FullRelationDirectAirInputError,
) -> Result<&[u8], FullRelationDirectAirInputError> {
    fixed_batch_call(batch, kind)?
        .parts
        .get(part)
        .and_then(|bytes| bytes.get(offset..offset.saturating_add(length)))
        .ok_or(error)
}

/// Rechecks the same schedule shape at the direct-AIR boundary.
pub(super) fn require_resource_schedule_invariants(
    batch: &Sha384BatchWitness,
    resource_schedule: Sha384BatchCallKind,
) -> Result<(), FullRelationDirectAirInputError> {
    let bytes = fixed_batch_part(
        batch,
        resource_schedule,
        0,
        0,
        TSP2_RESOURCE_SCHEDULE_BYTES,
        FullRelationDirectAirInputError::FixedHashConstantMismatch {
            selector: resource_schedule.selector(),
        },
    )?;
    if let Some(violation) = resource_schedule_invariant_violation(bytes) {
        return Err(FullRelationDirectAirInputError::ResourceScheduleInvariantViolation(violation));
    }
    Ok(())
}

pub(super) fn require_non_hash_part(
    batch: &Sha384BatchWitness,
    consumer: Sha384BatchCallKind,
    part: usize,
    expected: &[u8],
) -> Result<(), FullRelationDirectAirInputError> {
    require_non_hash_bytes(batch, consumer, part, 0, expected)
}

pub(super) fn require_fixed_part(
    batch: &Sha384BatchWitness,
    consumer: Sha384BatchCallKind,
    part: usize,
    expected: &[u8],
) -> Result<(), FullRelationDirectAirInputError> {
    require_fixed_bytes(batch, consumer, part, 0, expected)
}

pub(super) fn require_fixed_bytes(
    batch: &Sha384BatchWitness,
    consumer: Sha384BatchCallKind,
    part: usize,
    offset: usize,
    expected: &[u8],
) -> Result<(), FullRelationDirectAirInputError> {
    let error = FullRelationDirectAirInputError::FixedHashConstantMismatch {
        selector: consumer.selector(),
    };
    let actual = fixed_batch_part(batch, consumer, part, offset, expected.len(), error.clone())?;
    if actual == expected {
        Ok(())
    } else {
        Err(error)
    }
}

pub(super) fn require_non_hash_bytes(
    batch: &Sha384BatchWitness,
    consumer: Sha384BatchCallKind,
    part: usize,
    offset: usize,
    expected: &[u8],
) -> Result<(), FullRelationDirectAirInputError> {
    let error = FullRelationDirectAirInputError::NonHashCopyConstraintMismatch {
        consumer_selector: consumer.selector(),
    };
    let actual = fixed_batch_part(batch, consumer, part, offset, expected.len(), error.clone())?;
    if actual == expected {
        Ok(())
    } else {
        Err(error)
    }
}

pub(super) fn require_nonzero_part(
    batch: &Sha384BatchWitness,
    consumer: Sha384BatchCallKind,
    part: usize,
    offset: usize,
    length: usize,
    error: FullRelationDirectAirInputError,
) -> Result<(), FullRelationDirectAirInputError> {
    let actual = fixed_batch_part(batch, consumer, part, offset, length, error.clone())?;
    if actual.iter().any(|byte| *byte != 0) {
        Ok(())
    } else {
        Err(error)
    }
}

pub(super) fn require_digest_copy(
    batch: &Sha384BatchWitness,
    producer: Sha384BatchCallKind,
    consumer: Sha384BatchCallKind,
    consumer_part: usize,
    consumer_offset: usize,
) -> Result<(), FullRelationDirectAirInputError> {
    let expected = fixed_batch_call(batch, producer)?.digest;
    require_part_bytes(
        batch,
        producer,
        consumer,
        consumer_part,
        consumer_offset,
        &expected,
    )
}

pub(super) fn require_part_copy(
    batch: &Sha384BatchWitness,
    producer: Sha384BatchCallKind,
    producer_part: usize,
    producer_offset: usize,
    consumer: Sha384BatchCallKind,
    consumer_part: usize,
    consumer_offset: usize,
    length: usize,
) -> Result<(), FullRelationDirectAirInputError> {
    let error = FullRelationDirectAirInputError::BatchCopyConstraintMismatch {
        producer_selector: producer.selector(),
        consumer_selector: consumer.selector(),
    };
    let expected = fixed_batch_part(
        batch,
        producer,
        producer_part,
        producer_offset,
        length,
        error.clone(),
    )?;
    let actual = fixed_batch_part(
        batch,
        consumer,
        consumer_part,
        consumer_offset,
        length,
        error.clone(),
    )?;
    if actual == expected {
        Ok(())
    } else {
        Err(error)
    }
}

fn require_part_bytes(
    batch: &Sha384BatchWitness,
    producer: Sha384BatchCallKind,
    consumer: Sha384BatchCallKind,
    consumer_part: usize,
    consumer_offset: usize,
    expected: &[u8],
) -> Result<(), FullRelationDirectAirInputError> {
    let error = FullRelationDirectAirInputError::BatchCopyConstraintMismatch {
        producer_selector: producer.selector(),
        consumer_selector: consumer.selector(),
    };
    let actual = fixed_batch_part(
        batch,
        consumer,
        consumer_part,
        consumer_offset,
        expected.len(),
        error.clone(),
    )?;
    if actual == expected {
        Ok(())
    } else {
        Err(error)
    }
}

/// Reconstructs every SHA-384 invocation used by the fixed TSP-2 relation core in one private
/// batch. The order is part of the witness shape: two source note paths and owner bindings, their
/// authenticated recipient-record paths, one intent, two outputs and recipient paths, then the
/// complete historic TSP-2 anchor and final public statement.
///
pub(crate) fn full_relation_sha384_batch_witness(
    witness: FullRelationWitness,
    public_inputs: FullRelationPublicInputs,
) -> Result<Sha384BatchWitness, FullRelationHashBatchError> {
    public_inputs.validate()?;
    validate_statement_context(witness.statement)?;
    validate_resource_schedule_witness(witness.resource_schedule)?;
    validate_non_hash_relation_witness(witness)?;
    let plan = full_relation_sha384_batch_plan()?;
    let mut calls = Vec::with_capacity(plan.calls().len());
    let mut roots = [[0_u8; SHA384_DIGEST_BYTES]; 2];
    let mut recipient_roots = [[0_u8; SHA384_DIGEST_BYTES]; 4];
    let mut nullifiers = [[0_u8; SHA384_DIGEST_BYTES]; 2];

    for (source_index, source) in witness.sources.into_iter().enumerate() {
        let source_index = u8::try_from(source_index).expect("TSP-2 has two source slots");
        if source.owner_authorization_secret == [0; OWNER_AUTHORIZATION_SECRET_BYTES] {
            return Err(FullRelationHashBatchError::ZeroSourceOwnerSecret {
                source: source_index,
            });
        }
        if source.note_blinding == [0; NOTE_BLINDING_BYTES] {
            return Err(FullRelationHashBatchError::ZeroSourceNoteBlinding {
                source: source_index,
            });
        }
        if source.creation_chain_id != witness.statement.chain_id {
            return Err(FullRelationHashBatchError::SourceCreationChainMismatch {
                source: source_index,
            });
        }
        let value = value_bytes(source.value_atoms);
        let opening = append_batch_call(
            &mut calls,
            TSP2_NOTE_COMMITMENT_DOMAIN,
            vec![
                TSP2_NOTE_OPENING_VERSION.to_be_bytes().to_vec(),
                source.creation_chain_id.to_vec(),
                source.creation_suite_binding_digest.to_vec(),
                source.note_id.to_vec(),
                value.to_vec(),
                source.recipient_record_digest.to_vec(),
                source.owner_authorization_commitment.to_vec(),
                source.note_blinding.to_vec(),
            ],
        );
        if opening != source.membership.leaf.note_commitment {
            return Err(FullRelationHashBatchError::SourceOpeningMismatch {
                source: source_index,
            });
        }

        let lineage = append_batch_call(
            &mut calls,
            TSP2_CREATION_LINEAGE_DOMAIN,
            vec![creation_lineage_bytes(source).to_vec()],
        );
        if lineage != source.membership.leaf.creation_lineage_commitment {
            return Err(FullRelationHashBatchError::SourceLineageMismatch {
                source: source_index,
            });
        }

        let leaf = append_batch_call(
            &mut calls,
            b"TRAI_TSP2_NOTE_TREE_LEAF_V4_LINEAGE_V1",
            vec![
                2_u16.to_be_bytes().to_vec(),
                source.membership.leaf.leaf_index.to_be_bytes().to_vec(),
                opening.to_vec(),
                source.membership.leaf.capsule_digest.to_vec(),
                lineage.to_vec(),
            ],
        );
        debug_assert_eq!(leaf, note_leaf_hash_reference(source.membership.leaf));

        let mut current = leaf;
        for (level, sibling) in source.membership.siblings.into_iter().enumerate() {
            let height = u8::try_from(level + 1).expect("TSP-2 note-tree height fits u8");
            let branch = if (source.membership.leaf.leaf_index >> level) & 1 == 0 {
                NoteBranchWitness {
                    height,
                    left: current,
                    right: sibling,
                }
            } else {
                NoteBranchWitness {
                    height,
                    left: sibling,
                    right: current,
                }
            };
            current = append_batch_call(
                &mut calls,
                b"TRAI_TSP2_NOTE_TREE_BRANCH_V4_LINEAGE_V1",
                vec![
                    2_u16.to_be_bytes().to_vec(),
                    vec![height],
                    branch.left.to_vec(),
                    branch.right.to_vec(),
                ],
            );
            debug_assert_eq!(current, note_branch_hash_reference(branch));
        }
        roots[usize::from(source_index)] = current;

        let owner_authorization = append_batch_call(
            &mut calls,
            TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
            vec![
                TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION
                    .to_be_bytes()
                    .to_vec(),
                source.owner_authorization_secret.to_vec(),
                source.owner_spend_lock.to_vec(),
                source.ml_kem768_public_key.to_vec(),
            ],
        );
        if owner_authorization != source.owner_authorization_commitment {
            return Err(
                FullRelationHashBatchError::SourceOwnerAuthorizationMismatch {
                    source: source_index,
                },
            );
        }

        nullifiers[usize::from(source_index)] = append_batch_call(
            &mut calls,
            TSP2_NOTE_NULLIFIER_DOMAIN,
            vec![
                TSP2_NOTE_NULLIFIER_VERSION.to_be_bytes().to_vec(),
                source.creation_chain_id.to_vec(),
                source.creation_suite_binding_digest.to_vec(),
                source.membership.leaf.leaf_index.to_be_bytes().to_vec(),
                source.note_id.to_vec(),
                opening.to_vec(),
                source.recipient_record_digest.to_vec(),
                owner_authorization.to_vec(),
                source.owner_authorization_secret.to_vec(),
            ],
        );
        if nullifiers[usize::from(source_index)]
            != public_inputs.ordered_nullifiers[usize::from(source_index)]
        {
            return Err(FullRelationHashBatchError::PublicNullifierMismatch {
                source: source_index,
            });
        }

        let recipient = &witness.anchor.source_recipients[usize::from(source_index)];
        if source.owner_spend_lock != recipient.owner_spend_lock
            || source.ml_kem768_public_key != recipient.ml_kem768_public_key
            || source.owner_authorization_commitment != recipient.owner_authorization_commitment
        {
            return Err(FullRelationHashBatchError::SourceRecipientWitnessMismatch {
                source: source_index,
            });
        }
        let (record_digest, root) = append_recipient_membership_calls(&mut calls, recipient);
        if record_digest != source.recipient_record_digest {
            return Err(
                FullRelationHashBatchError::SourceRecipientRecordDigestMismatch {
                    source: source_index,
                },
            );
        }
        recipient_roots[usize::from(source_index)] = root;
    }

    if roots[0] != roots[1] {
        return Err(FullRelationHashBatchError::SourceRootMismatch);
    }

    let resource_schedule_digest = append_batch_call(
        &mut calls,
        TSP2_RESOURCE_SCHEDULE_DIGEST_DOMAIN,
        vec![witness.resource_schedule.canonical_bytes.to_vec()],
    );
    if resource_schedule_digest != witness.statement.resource_schedule_digest {
        return Err(FullRelationHashBatchError::ResourceScheduleDigestMismatch);
    }

    let fee = value_bytes(witness.fee);
    let intent = append_batch_call(
        &mut calls,
        TSP2_TRANSFER_INTENT_DOMAIN,
        vec![
            TSP2_TRANSFER_INTENT_VERSION.to_be_bytes().to_vec(),
            TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION
                .to_be_bytes()
                .to_vec(),
            witness.statement.protocol_version.to_be_bytes().to_vec(),
            witness.statement.chain_id.to_vec(),
            witness.statement.rules_hash.to_vec(),
            witness.statement.suite_binding_digest.to_vec(),
            witness.statement.valid_from_height.to_be_bytes().to_vec(),
            witness.statement.valid_until_height.to_be_bytes().to_vec(),
            fee.to_vec(),
            witness.statement.intent_nonce.to_vec(),
            nullifiers[0].to_vec(),
            nullifiers[1].to_vec(),
        ],
    );

    let mut output_note_commitments = [[0_u8; SHA384_DIGEST_BYTES]; 2];
    let mut output_capsule_digests = [[0_u8; SHA384_DIGEST_BYTES]; 2];
    for (output_index, output) in witness.outputs.into_iter().enumerate() {
        let output_index = u8::try_from(output_index).expect("TSP-2 has two output slots");
        if output.note_blinding == [0; NOTE_BLINDING_BYTES] {
            return Err(FullRelationHashBatchError::ZeroOutputNoteBlinding {
                output: output_index,
            });
        }
        let note_id = append_batch_call(
            &mut calls,
            TSP2_NOTE_ID_DOMAIN,
            vec![
                TSP2_NOTE_ID_VERSION.to_be_bytes().to_vec(),
                intent.to_vec(),
                vec![output_index],
            ],
        );
        if note_id != output.note_id {
            return Err(FullRelationHashBatchError::OutputNoteIdMismatch {
                output: output_index,
            });
        }

        let value = value_bytes(output.value_atoms);
        let note_commitment = append_batch_call(
            &mut calls,
            TSP2_NOTE_COMMITMENT_DOMAIN,
            vec![
                TSP2_NOTE_OPENING_VERSION.to_be_bytes().to_vec(),
                witness.statement.chain_id.to_vec(),
                witness.statement.suite_binding_digest.to_vec(),
                note_id.to_vec(),
                value.to_vec(),
                output.recipient_record_digest.to_vec(),
                output.owner_authorization_commitment.to_vec(),
                output.note_blinding.to_vec(),
            ],
        );
        output_note_commitments[usize::from(output_index)] = note_commitment;

        let capsule_digest = append_batch_call(
            &mut calls,
            TSP2_CAPSULE_DIGEST_DOMAIN,
            vec![
                TSP2_CAPSULE_VERSION.to_be_bytes().to_vec(),
                TSP2_CAPSULE_SUITE_ID.to_be_bytes().to_vec(),
                witness.statement.chain_id.to_vec(),
                witness.statement.suite_binding_digest.to_vec(),
                note_commitment.to_vec(),
                output.capsule_bytes.to_vec(),
            ],
        );
        output_capsule_digests[usize::from(output_index)] = capsule_digest;

        let recipient = &witness.anchor.output_recipients[usize::from(output_index)];
        if output.owner_authorization_commitment != recipient.owner_authorization_commitment {
            return Err(FullRelationHashBatchError::OutputRecipientWitnessMismatch {
                output: output_index,
            });
        }
        let (record_digest, root) = append_recipient_membership_calls(&mut calls, recipient);
        if record_digest != output.recipient_record_digest {
            return Err(
                FullRelationHashBatchError::OutputRecipientRecordDigestMismatch {
                    output: output_index,
                },
            );
        }
        recipient_roots[2 + usize::from(output_index)] = root;
    }

    // The statement requires distinct output commitments.
    // Check this in the builder and the constrained relation
    // so both agree with the decoder even if two outputs
    // produce the same commitment.
    if output_note_commitments[0] == output_note_commitments[1] {
        return Err(FullRelationHashBatchError::DuplicateOutputNoteCommitment);
    }
    if output_capsule_digests[0] == output_capsule_digests[1] {
        return Err(FullRelationHashBatchError::DuplicateOutputCapsuleDigest);
    }

    if recipient_roots[1..]
        .iter()
        .any(|root| *root != recipient_roots[0])
    {
        return Err(FullRelationHashBatchError::RecipientRecordRootMismatch);
    }

    let note_tree_state = append_batch_call(
        &mut calls,
        NOTE_TREE_STATE_DOMAIN,
        note_tree_state_parts(roots[0], &witness.anchor),
    );
    let private_note_log_state = append_batch_call(
        &mut calls,
        PRIVATE_NOTE_LOG_STATE_DOMAIN,
        private_note_log_state_parts(note_tree_state, &witness.anchor),
    );
    let recipient_record_log_state = append_batch_call(
        &mut calls,
        RECIPIENT_RECORD_LOG_STATE_DOMAIN,
        recipient_record_log_state_parts(recipient_roots[0], &witness.anchor),
    );
    let recipient_registry_bundle = append_batch_call(
        &mut calls,
        RECIPIENT_REGISTRY_BUNDLE_DOMAIN,
        recipient_registry_bundle_parts(recipient_record_log_state, &witness.anchor),
    );
    let extension_root = append_batch_call(
        &mut calls,
        STATE_EXTENSION_ROOT_DOMAIN,
        state_extension_parts(
            private_note_log_state,
            recipient_registry_bundle,
            &witness.anchor,
        ),
    );
    if extension_root != witness.statement.historic_anchor.private_state_root {
        return Err(FullRelationHashBatchError::HistoricRootMismatch);
    }

    let statement = canonical_statement_bytes_reference(
        witness.statement,
        fee,
        nullifiers,
        output_note_commitments,
        output_capsule_digests,
    );
    let final_statement = append_batch_call(
        &mut calls,
        TSP2_PUBLIC_TRANSFER_STATEMENT_DOMAIN,
        vec![statement.to_vec()],
    );
    if final_statement != public_inputs.statement_digest {
        return Err(FullRelationHashBatchError::PublicStatementMismatch);
    }

    Ok(Sha384BatchWitness::from_parts(plan, calls)?)
}
