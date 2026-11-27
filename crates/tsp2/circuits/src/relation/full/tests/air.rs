use super::*;

#[test]
fn direct_air_input_keeps_the_non_hash_and_sha512_traces_coupled() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let mut input = FullRelationDirectAirInput::from_relation(witness, public_inputs)
        .expect("the coherent fixture builds one canonical direct-AIR input");
    let layout = input.sha512_layout();

    assert_eq!(layout.call_count, 420);
    assert_eq!(
        layout.compression_block_count,
        input.sha384_batch.plan().compression_block_count()
    );
    assert_eq!(
        layout.round_row_count,
        input.sha384_batch.plan().round_count()
    );
    input
        .validate()
        .expect("the complete canonical direct-AIR input validates");

    // The direct AIR must bind the public statement digest
    // even when the altered statement has been rehashed.
    // Use the schedule field to vary public metadata.
    let mut statement_parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let statement_ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == Sha384BatchCallKind::PublicStatement)
        .expect("the fixed plan contains its public statement");
    statement_parts[statement_ordinal][0][148] ^= 1;
    let detached_statement =
        Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), statement_parts)
            .expect("the altered statement remains individually well-formed and rehashes");
    assert_eq!(
        validate_direct_air_copy_constraints(
            &input.non_hash,
            input.public_inputs,
            &detached_statement,
        ),
        Err(FullRelationDirectAirInputError::PublicStatementDigestMismatch)
    );

    // Require the fixed hash domain before looking up copy constraints.
    // Matching roles and part widths alone
    // do not identify a valid batch.
    const ALTERED_TEST_DOMAIN: &[u8] = b"TRAI_TSP2_TEST_ALTERNATE_DOMAIN_V1";
    let altered_plan =
        Sha384BatchPlan::new(input.sha384_batch.plan().calls().iter().enumerate().map(
            |(ordinal, call)| {
                (
                    call.kind,
                    if ordinal == 0 {
                        ALTERED_TEST_DOMAIN
                    } else {
                        call.domain
                    },
                    call.part_lengths.clone(),
                )
            },
        ))
        .expect("a structurally valid but noncanonical test plan builds");
    let altered_plan_batch = Sha384BatchWitness::from_parts(
        altered_plan,
        input
            .sha384_batch
            .calls()
            .iter()
            .map(|call| call.parts.clone())
            .collect(),
    )
    .expect("the alternate plan rehashes its otherwise well-formed calls");
    assert_eq!(
        validate_direct_air_copy_constraints(
            &input.non_hash,
            input.public_inputs,
            &altered_plan_batch,
        ),
        Err(FullRelationDirectAirInputError::UnexpectedHashBatchPlan)
    );

    let mut repeated_public_nullifier =
        FullRelationDirectAirInput::from_relation(witness, public_inputs)
            .expect("the coherent fixture rebuilds its canonical direct-AIR input");
    repeated_public_nullifier.public_inputs.ordered_nullifiers[1] =
        repeated_public_nullifier.public_inputs.ordered_nullifiers[0];
    assert_eq!(
        repeated_public_nullifier.validate(),
        Err(FullRelationDirectAirInputError::Relation(
            FullRelationHashBatchError::PublicNullifiersNotStrictlyAscending
        ))
    );

    // The direct AIR is not allowed to reuse an otherwise valid hash
    // trace for altered arithmetic columns.
    input.non_hash.output_values[0][0] ^= 1;
    assert_eq!(
        input.validate(),
        Err(FullRelationDirectAirInputError::DetachedNonHashWitness)
    );

    // Nor may a rehashed but detached SHA call replace the fixed value
    // bytes.  Rebuilding its digest keeps the individual SHA call valid;
    // the explicit cross-column constraint is what rejects the splice.
    let input = FullRelationDirectAirInput::from_relation(witness, public_inputs)
        .expect("the coherent fixture rebuilds its canonical direct-AIR input");
    let mut parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let opening_ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == Sha384BatchCallKind::SourceOpening { source: 0 })
        .expect("the fixed plan contains source zero opening");
    parts[opening_ordinal][4][0] ^= 1;
    let detached_batch = Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), parts)
        .expect("the changed call is still individually well-formed and rehashed");
    assert_eq!(
        validate_direct_air_copy_constraints(&input.non_hash, input.public_inputs, &detached_batch,),
        Err(
            FullRelationDirectAirInputError::NonHashCopyConstraintMismatch {
                consumer_selector: (Sha384BatchCallKind::SourceOpening { source: 0 }).selector(),
            }
        )
    );

    // Bind the note's creation chain to the intent and public statement.
    // Valid opening and nullifier digests alone
    // cannot authorize a note from another chain.
    let mut parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let opening_ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == Sha384BatchCallKind::SourceOpening { source: 0 })
        .expect("the fixed plan contains source zero opening");
    parts[opening_ordinal][1][0] ^= 1;
    let detached_chain = Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), parts)
        .expect("the changed source opening remains individually well-formed and rehashes");
    assert_eq!(
        validate_direct_air_copy_constraints(&input.non_hash, input.public_inputs, &detached_chain,),
        Err(
            FullRelationDirectAirInputError::BatchCopyConstraintMismatch {
                producer_selector: (Sha384BatchCallKind::SourceOpening { source: 0 }).selector(),
                consumer_selector: Sha384BatchCallKind::TransferIntent.selector(),
            }
        )
    );

    // Owner authorization and the nullifier use the same secret.
    // Change only the nullifier preimage and keep both SHA calls valid.
    // The copy constraint must still reject the witness
    // before the batch is used in the direct AIR.
    let mut parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let nullifier_ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == Sha384BatchCallKind::SourceNullifier { source: 0 })
        .expect("the fixed plan contains source zero nullifier");
    parts[nullifier_ordinal][8][0] ^= 1;
    let detached_nullifier_secret =
        Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), parts)
            .expect("the changed nullifier call remains individually well-formed and rehashes");
    assert_eq!(
        validate_direct_air_copy_constraints(
            &input.non_hash,
            input.public_inputs,
            &detached_nullifier_secret,
        ),
        Err(
            FullRelationDirectAirInputError::BatchCopyConstraintMismatch {
                producer_selector: (Sha384BatchCallKind::SourceOwnerAuthorization { source: 0 })
                    .selector(),
                consumer_selector: (Sha384BatchCallKind::SourceNullifier { source: 0 }).selector(),
            }
        )
    );

    // Likewise, an output registry map key must be derived from the same
    // owner lock that its record digest and append-log leaf carry.
    let mut parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let output_record_ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| {
            call.kind == Sha384BatchCallKind::OutputRecipientRecordDigest { output: 0 }
        })
        .expect("the fixed plan contains output zero recipient record digest");
    parts[output_record_ordinal][0][0] ^= 1;
    let detached_output_owner =
        Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), parts)
            .expect("the changed record call remains individually well-formed and rehashes");
    assert_eq!(
        validate_direct_air_copy_constraints(
            &input.non_hash,
            input.public_inputs,
            &detached_output_owner,
        ),
        Err(
            FullRelationDirectAirInputError::BatchCopyConstraintMismatch {
                producer_selector: (Sha384BatchCallKind::OutputRecipientMapKey { output: 0 })
                    .selector(),
                consumer_selector: (Sha384BatchCallKind::OutputRecipientRecordDigest { output: 0 })
                    .selector(),
            }
        )
    );

    // The same rule applies to public relation metadata: a rehashed
    // transfer intent cannot silently move to a different chain context
    // while retaining a separately valid public-statement call.
    let mut parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let intent_ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == Sha384BatchCallKind::TransferIntent)
        .expect("the fixed plan contains its transfer intent");
    parts[intent_ordinal][3][0] ^= 1;
    let detached_batch = Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), parts)
        .expect("the changed intent is still individually well-formed and rehashed");
    assert_eq!(
        validate_direct_air_copy_constraints(&input.non_hash, input.public_inputs, &detached_batch,),
        Err(
            FullRelationDirectAirInputError::BatchCopyConstraintMismatch {
                producer_selector: Sha384BatchCallKind::TransferIntent.selector(),
                consumer_selector: Sha384BatchCallKind::PublicStatement.selector(),
            }
        )
    );

    // A SHA-512 trace also has to originate from this call stream. Replacing it with an internally
    // valid trace for a separately rehashed call is rejected before relation reconstruction.
    let mut trace_input = FullRelationDirectAirInput::from_relation(witness, public_inputs)
        .expect("the coherent fixture rebuilds one canonical direct-AIR input");
    let mut parts = trace_input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let output_ordinal = trace_input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == Sha384BatchCallKind::OutputOpening { output: 1 })
        .expect("the fixed plan contains output one opening");
    parts[output_ordinal][7][0] ^= 1;
    let detached_batch =
        Sha384BatchWitness::from_parts(trace_input.sha384_batch.plan().clone(), parts)
            .expect("the changed call remains individually well-formed and rehashed");
    trace_input.sha512_trace = Sha512AirWitness::from_batch(&detached_batch)
        .expect("the detached call stream still has an internally valid SHA-512 trace");
    assert_eq!(
        trace_input.validate(),
        Err(FullRelationDirectAirInputError::DetachedSha512Trace)
    );
}

#[test]
fn direct_air_binds_schedule_floor_bytes_and_schedule_digest() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let input = FullRelationDirectAirInput::from_relation(witness, public_inputs)
        .expect("the coherent fixture builds one canonical direct-AIR input");
    let schedule_ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == Sha384BatchCallKind::ResourceSchedule)
        .expect("the fixed plan contains its resource schedule");

    // A different floor in an otherwise valid SHA call must not detach
    // from the arithmetic columns.
    let mut changed_floor_parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    changed_floor_parts[schedule_ordinal][0][TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_END - 1] ^=
        1;
    let changed_floor =
        Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), changed_floor_parts)
            .expect("the changed schedule remains individually well-formed and rehashed");
    assert_eq!(
        validate_direct_air_copy_constraints(&input.non_hash, input.public_inputs, &changed_floor,),
        Err(
            FullRelationDirectAirInputError::NonHashCopyConstraintMismatch {
                consumer_selector: Sha384BatchCallKind::ResourceSchedule.selector(),
            }
        )
    );

    // A SHA-valid schedule call must also obey the TSP-2 resource grammar.
    // The direct boundary cannot defer this to a host-side schedule
    // parser, because an AIR verifier consumes the call stream itself.
    let mut proof_limit_parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let proof_offset = TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET
        + TSP2_RESOURCE_PROOF_BYTES_INDEX * TSP2_RESOURCE_U64_BYTES;
    proof_limit_parts[schedule_ordinal][0][proof_offset..proof_offset + TSP2_RESOURCE_U64_BYTES]
        .copy_from_slice(&101_u64.to_be_bytes());
    let proof_limit_exceeds_wire =
        Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), proof_limit_parts)
            .expect("the changed schedule remains individually well-formed and rehashes");
    assert_eq!(
        validate_direct_air_copy_constraints(
            &input.non_hash,
            input.public_inputs,
            &proof_limit_exceeds_wire,
        ),
        Err(
            FullRelationDirectAirInputError::ResourceScheduleInvariantViolation(
                ResourceScheduleInvariantViolation::TransferProofLimitExceedsWireLimit
            )
        )
    );

    // A change away from the floor still changes the schedule digest and
    // therefore cannot remain paired with the public statement field.
    let mut changed_other_parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    changed_other_parts[schedule_ordinal][0][17] ^= 1;
    let changed_other =
        Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), changed_other_parts)
            .expect("the changed schedule remains individually well-formed and rehashed");
    assert_eq!(
        validate_direct_air_copy_constraints(&input.non_hash, input.public_inputs, &changed_other,),
        Err(
            FullRelationDirectAirInputError::BatchCopyConstraintMismatch {
                producer_selector: Sha384BatchCallKind::ResourceSchedule.selector(),
                consumer_selector: Sha384BatchCallKind::PublicStatement.selector(),
            }
        )
    );
}

#[test]
fn direct_air_copy_constraints_fix_the_tree_and_anchor_grammars() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let input = FullRelationDirectAirInput::from_relation(witness, public_inputs)
        .expect("the coherent fixture builds one canonical direct-AIR input");

    // The rehashed branch still has a valid SHA-384 trace.
    // Reject it if the height disagrees with its call position
    // in the TSP-2 tree.
    let branch = Sha384BatchCallKind::SourceBranch {
        source: 0,
        height: 37,
    };
    let mut parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == branch)
        .expect("the fixed plan contains source zero branch 37");
    parts[ordinal][1][0] ^= 1;
    let changed_branch = Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), parts)
        .expect("the altered branch call stays well-formed and rehashes");
    assert_eq!(
        validate_direct_air_copy_constraints(&input.non_hash, input.public_inputs, &changed_branch,),
        Err(FullRelationDirectAirInputError::FixedHashConstantMismatch {
            selector: branch.selector(),
        })
    );

    // The relation fixes the extension-root version.
    // Reject a version supplied by the witness.
    let extension = Sha384BatchCallKind::AnchorExtensionRoot;
    let mut parts = input
        .sha384_batch
        .calls()
        .iter()
        .map(|call| call.parts.clone())
        .collect::<Vec<_>>();
    let ordinal = input
        .sha384_batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == extension)
        .expect("the fixed plan contains the TSP-2 extension root");
    parts[ordinal][0][0] ^= 1;
    let changed_extension =
        Sha384BatchWitness::from_parts(input.sha384_batch.plan().clone(), parts)
            .expect("the altered extension call stays well-formed and rehashes");
    assert_eq!(
        validate_direct_air_copy_constraints(
            &input.non_hash,
            input.public_inputs,
            &changed_extension,
        ),
        Err(FullRelationDirectAirInputError::FixedHashConstantMismatch {
            selector: extension.selector(),
        })
    );
}
