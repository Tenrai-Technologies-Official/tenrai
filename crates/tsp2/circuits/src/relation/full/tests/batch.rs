use super::*;

/// Builds only the strict finalized-cursor comparison. Keeping this tiny assignment separate from
/// the full generic SHA-384 cross-check lets the cursor safety rule be exercised without allocating
/// the multi-gigabyte the circuit.
fn cursor_order_assignment(cursor: u128, index: u64) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let cursor = private_bytes(&mut context, &cursor.to_be_bytes());
    let index = private_bytes(&mut context, &index.to_be_bytes());
    require_u128_strictly_greater_than_u64(&mut context, &cursor, &index);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

#[test]
fn finalized_cursor_constraint_is_strict_across_the_u64_boundary() {
    assert!(cursor_order_assignment(1, 0).is_circuit_valid());
    assert!(cursor_order_assignment(u128::from(u64::MAX) + 1, u64::MAX).is_circuit_valid());
    assert!(cursor_order_assignment(1_u128 << 64, u64::MAX).is_circuit_valid());

    assert!(!cursor_order_assignment(0, 0).is_circuit_valid());
    assert!(!cursor_order_assignment(41, 41).is_circuit_valid());
    assert!(!cursor_order_assignment(40, 41).is_circuit_valid());
}

/// Isolates the duplicate-note protection from the large SHA-384
/// composition so its circuit constraint is checked without allocating
/// the full multi-gigabyte generic cross-check topology.
fn distinct_source_indices_assignment(
    first_index: u64,
    second_index: u64,
) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let first_index = private_bytes(&mut context, &first_index.to_be_bytes());
    let second_index = private_bytes(&mut context, &second_index.to_be_bytes());
    require_u64_distinct(&mut context, &first_index, &second_index);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

#[test]
fn source_leaf_indices_must_be_distinct_inside_the_relation() {
    assert!(distinct_source_indices_assignment(0, 1).is_circuit_valid());
    assert!(distinct_source_indices_assignment(0, u64::MAX).is_circuit_valid());
    assert!(
        distinct_source_indices_assignment(0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210)
            .is_circuit_valid()
    );
    assert!(!distinct_source_indices_assignment(0, 0).is_circuit_valid());
    assert!(
        !distinct_source_indices_assignment(0xa5c3_7e19_d842_b60e, 0xa5c3_7e19_d842_b60e)
            .is_circuit_valid()
    );
}

/// Exercises the statement-level output uniqueness constraint without allocating the complete
/// generic SHA-384 composition. This is the byte width used by both TSP-2 output commitments and
/// capsule digests.
fn distinct_digest_assignment(
    first: [u8; SHA384_DIGEST_BYTES],
    second: [u8; SHA384_DIGEST_BYTES],
) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let first = private_bytes(&mut context, &first);
    let second = private_bytes(&mut context, &second);
    require_bytes_distinct(&mut context, &first, &second);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

#[test]
fn output_commitments_and_capsule_digests_must_be_distinct_inside_the_relation() {
    assert!(
        distinct_digest_assignment([0; SHA384_DIGEST_BYTES], [1; SHA384_DIGEST_BYTES])
            .is_circuit_valid()
    );
    assert!(
        distinct_digest_assignment(
            [0x2a; SHA384_DIGEST_BYTES],
            std::array::from_fn(|index| u8::try_from(index).expect("digest byte index fits u8"))
        )
        .is_circuit_valid()
    );
    assert!(
        !distinct_digest_assignment([0x5a; SHA384_DIGEST_BYTES], [0x5a; SHA384_DIGEST_BYTES])
            .is_circuit_valid()
    );
}

/// Keeps the canonical public-nullifier ordering in the generic circuit
/// without constructing the multi-gigabyte complete SHA-384 topology.
fn strict_nullifier_order_assignment(
    first: [u8; SHA384_DIGEST_BYTES],
    second: [u8; SHA384_DIGEST_BYTES],
) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let first = private_bytes(&mut context, &first);
    let second = private_bytes(&mut context, &second);
    require_bytes_strictly_ascending(&mut context, &first, &second);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

#[test]
fn public_nullifiers_must_be_strictly_ascending_inside_the_relation() {
    let mut first = [0_u8; SHA384_DIGEST_BYTES];
    let mut second = [0_u8; SHA384_DIGEST_BYTES];
    second[SHA384_DIGEST_BYTES - 1] = 1;
    assert!(strict_nullifier_order_assignment(first, second).is_circuit_valid());

    first[0] = 0x7f;
    second[0] = 0x80;
    assert!(strict_nullifier_order_assignment(first, second).is_circuit_valid());

    assert!(!strict_nullifier_order_assignment(second, first).is_circuit_valid());
    assert!(!strict_nullifier_order_assignment(first, first).is_circuit_valid());
}

/// Exercises the non-strict big-endian resource-cap comparator without
/// allocating the complete SHA-384 relation.  The same gate is used for
/// transfer-vs-cut, proof-vs-wire, and wire-vs-queue schedule fields.
fn resource_cap_order_assignment(first: u64, second: u64) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let first = private_bytes(&mut context, &first.to_be_bytes());
    let second = private_bytes(&mut context, &second.to_be_bytes());
    require_bytes_not_greater(&mut context, &first, &second);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

#[test]
fn resource_schedule_caps_are_non_strictly_ordered_inside_the_relation() {
    assert!(resource_cap_order_assignment(0, 0).is_circuit_valid());
    assert!(resource_cap_order_assignment(100, 100).is_circuit_valid());
    assert!(resource_cap_order_assignment(100, 101).is_circuit_valid());
    assert!(resource_cap_order_assignment(0x7fff_ffff_ffff_ffff, u64::MAX).is_circuit_valid());

    assert!(!resource_cap_order_assignment(1, 0).is_circuit_valid());
    assert!(!resource_cap_order_assignment(101, 100).is_circuit_valid());
    assert!(!resource_cap_order_assignment(u64::MAX, 0x7fff_ffff_ffff_ffff).is_circuit_valid());
}

fn nonzero_fee_assignment(fee: [u16; LIMBS]) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let (_, fee_bytes) = private_value(&mut context, fee);
    let zero_fee = constant_bytes(&mut context, &[0; LIMBS * 2]);
    require_bytes_distinct(&mut context, &fee_bytes, &zero_fee);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

#[test]
fn public_fee_must_be_nonzero_inside_the_relation() {
    assert!(nonzero_fee_assignment(limbs(1)).is_circuit_valid());
    assert!(nonzero_fee_assignment([0, 0, 0, 0, 0, 0, 0, 1]).is_circuit_valid());
    assert!(!nonzero_fee_assignment([0; LIMBS]).is_circuit_valid());
}

#[test]
fn capsule_digest_must_be_nonzero_inside_the_relation() {
    fn valid(digest: [u8; SHA384_DIGEST_BYTES]) -> bool {
        let mut context = Context::<QM31>::new(N_RESERVED);
        let digest = private_bytes(&mut context, &digest);
        constrain_nonzero_capsule_digest(&mut context, &digest);
        let zero = context.zero();
        context.set_outputs(&[zero; N_RESERVED]);
        context.finalize(false).is_circuit_valid()
    }

    let mut first = [0; SHA384_DIGEST_BYTES];
    first[0] = 1;
    let mut last = [0; SHA384_DIGEST_BYTES];
    last[SHA384_DIGEST_BYTES - 1] = 1;
    assert!(valid(first));
    assert!(valid(last));
    assert!(!valid([0; SHA384_DIGEST_BYTES]));
}

fn nonzero_intent_nonce_assignment(intent_nonce: [u8; 32]) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let intent_nonce = private_bytes(&mut context, &intent_nonce);
    let zero_nonce = constant_bytes(&mut context, &[0; 32]);
    require_bytes_distinct(&mut context, &intent_nonce, &zero_nonce);
    let zero = context.zero();
    context.set_outputs(&[zero; N_RESERVED]);
    context.finalize(false)
}

#[test]
fn intent_nonce_must_be_nonzero_inside_the_relation() {
    assert!(nonzero_intent_nonce_assignment([1; 32]).is_circuit_valid());
    assert!(
        nonzero_intent_nonce_assignment(std::array::from_fn(|index| {
            u8::try_from(index + 1).expect("nonce byte index fits u8")
        }))
        .is_circuit_valid()
    );
    assert!(!nonzero_intent_nonce_assignment([0; 32]).is_circuit_valid());
}

fn core_opening_vector_source() -> FullRelationSourceWitness {
    FullRelationSourceWitness {
        membership: NoteMembershipWitness {
            leaf: NoteLeafWitness {
                leaf_index: 0,
                note_commitment: [0; SHA384_DIGEST_BYTES],
                capsule_digest: [0; SHA384_DIGEST_BYTES],
                creation_lineage_commitment: [0; SHA384_DIGEST_BYTES],
            },
            siblings: [[0; SHA384_DIGEST_BYTES]; NOTE_TREE_MEMBERSHIP_LEVELS],
        },
        creation_chain_id: [0x11; SHA384_DIGEST_BYTES],
        creation_suite_binding_digest: [0x12; SHA384_DIGEST_BYTES],
        note_id: [0x21; SHA384_DIGEST_BYTES],
        value_atoms: [0x16ea, 0x4cb0, 0x0002, 0, 0, 0, 0, 0],
        recipient_record_digest: [0x22; SHA384_DIGEST_BYTES],
        owner_authorization_commitment: [0x23; SHA384_DIGEST_BYTES],
        note_blinding: [0x24; NOTE_BLINDING_BYTES],
        owner_authorization_secret: [0; OWNER_AUTHORIZATION_SECRET_BYTES],
        owner_spend_lock: [0; OWNER_SPEND_LOCK_BYTES],
        ml_kem768_public_key: [0; ML_KEM768_PUBLIC_KEY_BYTES],
        creation_admission_anchor_height: 0,
        creation_admission_anchor_digest: [0; SHA384_DIGEST_BYTES],
    }
}

#[test]
fn host_reference_matches_the_core_note_opening_vector() {
    assert_eq!(
        hexadecimal(note_commitment_reference(core_opening_vector_source())),
        "c049fbe5f40c13060442c31b679dcfd4c06094ca6f668b4c9e70305b6ffb5826214e03082d3814f738648569512670fa"
    );
}

#[test]
fn host_reference_matches_the_core_nullifier_vector() {
    let mut source = core_opening_vector_source();
    source.creation_suite_binding_digest = [0x13; SHA384_DIGEST_BYTES];
    source.membership.leaf.leaf_index = 0x2122_2324_2526_2728;
    source.membership.leaf.note_commitment = [0x22; SHA384_DIGEST_BYTES];
    source.recipient_record_digest = [0x23; SHA384_DIGEST_BYTES];
    source.owner_authorization_commitment = [0x24; SHA384_DIGEST_BYTES];
    source.owner_authorization_secret = [0xa5; OWNER_AUTHORIZATION_SECRET_BYTES];
    assert_eq!(
        hexadecimal(nullifier_reference(source)),
        "58d9e21b6c694339726bed61d149fb4b9894e424e25466d419f8282a74ed1fd1c4f5e2b32d58a520e89094b944b1722a"
    );
}

fn set_resource_schedule_minimum(
    schedule: &mut FullRelationResourceScheduleWitness,
    minimum_note_value_atoms: [u16; LIMBS],
) {
    schedule.canonical_bytes[TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_OFFSET
        ..TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_END]
        .copy_from_slice(&value_bytes(minimum_note_value_atoms));
}

fn set_resource_schedule_u64(
    schedule: &mut FullRelationResourceScheduleWitness,
    section_offset: usize,
    resource: usize,
    value: u64,
) {
    assert!(resource < TSP2_RESOURCE_FIELD_COUNT);
    let offset = section_offset + resource * TSP2_RESOURCE_U64_BYTES;
    schedule.canonical_bytes[offset..offset + TSP2_RESOURCE_U64_BYTES]
        .copy_from_slice(&value.to_be_bytes());
}

#[test]
fn fixed_depth_scaffold_composes_openings_owner_commitments_nullifiers_and_balance() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let [first_root, second_root] = membership_roots(witness);
    assert_eq!(first_root, second_root);
    assert_eq!(
        statement_digest_reference(witness),
        public_inputs.statement_digest
    );
    let recipient_roots = [
        recipient_record_membership_root_reference(&witness.anchor.source_recipients[0]),
        recipient_record_membership_root_reference(&witness.anchor.source_recipients[1]),
        recipient_record_membership_root_reference(&witness.anchor.output_recipients[0]),
        recipient_record_membership_root_reference(&witness.anchor.output_recipients[1]),
    ];
    assert!(
        recipient_roots[1..]
            .iter()
            .all(|root| *root == recipient_roots[0])
    );
    assert_eq!(
        state_extension_root_reference(first_root, recipient_roots[0], &witness.anchor),
        witness.statement.historic_anchor.private_state_root
    );
    for source in witness.sources {
        assert_eq!(
            note_commitment_reference(source),
            source.membership.leaf.note_commitment
        );
        assert_eq!(
            creation_lineage_commitment_reference(source),
            source.membership.leaf.creation_lineage_commitment
        );
        assert_eq!(
            owner_authorization_commitment_reference(source),
            source.owner_authorization_commitment
        );
    }
}

#[test]
fn resource_schedule_preimage_binds_the_dynamic_note_floor() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    assert!(full_relation_sha384_batch_witness(witness, public_inputs).is_ok());

    // Altering an unrelated canonical field cannot preserve the schedule
    // digest that the public statement commits.
    let mut changed_non_floor_byte = witness;
    changed_non_floor_byte.resource_schedule.canonical_bytes[17] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(changed_non_floor_byte, public_inputs),
        Err(FullRelationHashBatchError::ResourceScheduleDigestMismatch)
    );

    let mut changed_version = witness;
    changed_version.resource_schedule.canonical_bytes[0] ^= 1;
    assert_eq!(
        full_relation_sha384_batch_witness(changed_version, public_inputs),
        Err(FullRelationHashBatchError::ResourceScheduleVersionMismatch)
    );

    let mut zero_floor = witness;
    set_resource_schedule_minimum(&mut zero_floor.resource_schedule, [0; LIMBS]);
    zero_floor.statement.resource_schedule_digest =
        resource_schedule_digest_reference(zero_floor.resource_schedule);
    assert_eq!(
        full_relation_sha384_batch_witness(zero_floor, public_inputs_reference(zero_floor),),
        Err(FullRelationHashBatchError::ZeroScheduleMinimumNoteValue)
    );

    // Enforce the proof-byte cap even with a correct schedule digest.
    // Rehashing the schedule cannot repair an invalid cap.
    let mut proof_exceeds_wire = witness;
    set_resource_schedule_u64(
        &mut proof_exceeds_wire.resource_schedule,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        TSP2_RESOURCE_PROOF_BYTES_INDEX,
        101,
    );
    proof_exceeds_wire.statement.resource_schedule_digest =
        resource_schedule_digest_reference(proof_exceeds_wire.resource_schedule);
    assert_eq!(
        full_relation_sha384_batch_witness(
            proof_exceeds_wire,
            public_inputs_reference(proof_exceeds_wire),
        ),
        Err(
            FullRelationHashBatchError::ResourceScheduleInvariantViolation(
                ResourceScheduleInvariantViolation::TransferProofLimitExceedsWireLimit
            )
        )
    );

    // Rehashing the statement cannot bypass the schedule-derived floor:
    // the second fixture output is exactly 1,000 atoms.
    let mut increased_floor = witness;
    set_resource_schedule_minimum(&mut increased_floor.resource_schedule, limbs(1_001));
    increased_floor.statement.resource_schedule_digest =
        resource_schedule_digest_reference(increased_floor.resource_schedule);
    increased_floor.outputs[0].floor_remainder = limbs(899);
    assert_eq!(
        full_relation_sha384_batch_witness(
            increased_floor,
            public_inputs_reference(increased_floor),
        ),
        Err(FullRelationHashBatchError::OutputBelowMinimum { output: 1 })
    );

    // Conversely, a different valid committed floor changes the subtraction witnesses rather than
    // retaining the old fixed 1,000 atom policy.
    let mut decreased_floor = witness;
    set_resource_schedule_minimum(&mut decreased_floor.resource_schedule, limbs(900));
    decreased_floor.statement.resource_schedule_digest =
        resource_schedule_digest_reference(decreased_floor.resource_schedule);
    decreased_floor.outputs[0].floor_remainder = limbs(1_000);
    decreased_floor.outputs[1].floor_remainder = limbs(100);
    assert!(
        full_relation_sha384_batch_witness(
            decreased_floor,
            public_inputs_reference(decreased_floor),
        )
        .is_ok()
    );
}

#[test]
fn resource_schedule_fixture_has_a_stable_canonical_digest() {
    let schedule = resource_schedule_fixture(RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_ATOMS);
    assert_eq!(schedule.minimum_note_value_atoms(), limbs(1_000));
    assert_eq!(
        hexadecimal(resource_schedule_digest_reference(schedule)),
        "40defe8b9ec2b24b1bbd015d2d6de72ae5d08eff5052c79cfcc648becb6014e649f7284f8d31c387a8e6298673aaaefb"
    );
}

#[test]
fn resource_schedule_fixed_shape_rejects_every_non_arithmetic_invariant_break() {
    let schedule = resource_schedule_fixture(RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_ATOMS);
    assert_eq!(
        resource_schedule_invariant_violation(&schedule.canonical_bytes),
        None
    );

    let mut zero_transfer = schedule;
    set_resource_schedule_u64(
        &mut zero_transfer,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        3,
        0,
    );
    assert_eq!(
        resource_schedule_invariant_violation(&zero_transfer.canonical_bytes),
        Some(ResourceScheduleInvariantViolation::ZeroTransferLimit { resource: 3 })
    );

    let mut zero_cut = schedule;
    set_resource_schedule_u64(&mut zero_cut, TSP2_RESOURCE_CUT_LIMITS_OFFSET, 6, 0);
    assert_eq!(
        resource_schedule_invariant_violation(&zero_cut.canonical_bytes),
        Some(ResourceScheduleInvariantViolation::ZeroCutLimit { resource: 6 })
    );

    let mut zero_mass = schedule;
    set_resource_schedule_u64(&mut zero_mass, TSP2_RESOURCE_MASS_RULES_OFFSET, 7, 0);
    assert_eq!(
        resource_schedule_invariant_violation(&zero_mass.canonical_bytes),
        Some(ResourceScheduleInvariantViolation::ZeroMassWeight { resource: 7 })
    );

    let mut zero_fee = schedule;
    zero_fee.canonical_bytes
        [TSP2_RESOURCE_MINIMUM_FEE_PER_MASS_OFFSET..TSP2_RESOURCE_MINIMUM_FEE_PER_MASS_END]
        .fill(0);
    assert_eq!(
        resource_schedule_invariant_violation(&zero_fee.canonical_bytes),
        Some(ResourceScheduleInvariantViolation::ZeroMinimumFeePerMass)
    );

    let mut transfer_proof_exceeds_wire = schedule;
    set_resource_schedule_u64(
        &mut transfer_proof_exceeds_wire,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        TSP2_RESOURCE_PROOF_BYTES_INDEX,
        101,
    );
    assert_eq!(
        resource_schedule_invariant_violation(&transfer_proof_exceeds_wire.canonical_bytes),
        Some(ResourceScheduleInvariantViolation::TransferProofLimitExceedsWireLimit)
    );

    let mut cut_proof_exceeds_wire = schedule;
    set_resource_schedule_u64(
        &mut cut_proof_exceeds_wire,
        TSP2_RESOURCE_CUT_LIMITS_OFFSET,
        TSP2_RESOURCE_PROOF_BYTES_INDEX,
        201,
    );
    assert_eq!(
        resource_schedule_invariant_violation(&cut_proof_exceeds_wire.canonical_bytes),
        Some(ResourceScheduleInvariantViolation::CutProofLimitExceedsWireLimit)
    );

    let mut transfer_queue_below_wire = schedule;
    set_resource_schedule_u64(
        &mut transfer_queue_below_wire,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        TSP2_RESOURCE_QUEUE_BYTES_INDEX,
        99,
    );
    assert_eq!(
        resource_schedule_invariant_violation(&transfer_queue_below_wire.canonical_bytes),
        Some(ResourceScheduleInvariantViolation::TransferQueueLimitBelowWireLimit)
    );

    let mut cut_queue_below_wire = schedule;
    set_resource_schedule_u64(
        &mut cut_queue_below_wire,
        TSP2_RESOURCE_CUT_LIMITS_OFFSET,
        TSP2_RESOURCE_QUEUE_BYTES_INDEX,
        199,
    );
    assert_eq!(
        resource_schedule_invariant_violation(&cut_queue_below_wire.canonical_bytes),
        Some(ResourceScheduleInvariantViolation::CutQueueLimitBelowWireLimit)
    );

    let mut transfer_exceeds_cut = schedule;
    set_resource_schedule_u64(
        &mut transfer_exceeds_cut,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        2,
        81,
    );
    assert_eq!(
        resource_schedule_invariant_violation(&transfer_exceeds_cut.canonical_bytes),
        Some(ResourceScheduleInvariantViolation::TransferLimitExceedsCutLimit { resource: 2 })
    );
}

#[test]
fn fixed_sha384_batch_covers_the_current_two_input_two_output_core() {
    let witness = fixture();
    let public_inputs = public_inputs_reference(witness);
    let batch = full_relation_sha384_batch_witness(witness, public_inputs)
        .expect("the coherent TSP-2 fixture must map to one fixed SHA-384 batch");

    // Two source groups plus all four recipient-record paths, one
    // resource-schedule commitment, one intent,
    // two output groups, the five TSP-2 anchor commitments, and the final
    // canonical-statement hash.
    assert_eq!(batch.calls().len(), 420);
    assert_eq!(batch.plan().calls().len(), 420);
    assert_eq!(
        batch.plan().round_count(),
        batch.plan().compression_block_count() * 80
    );
    assert_eq!(
        batch.private_blocks().unwrap().len(),
        batch.plan().compression_block_count()
    );
    let trace = batch
        .private_trace()
        .expect("the fixed SHA-384 witness must produce a matching SHA-512 round trace");
    assert_eq!(trace.rounds().len(), batch.plan().round_count());
    assert_eq!(trace.final_chaining_states().len(), batch.calls().len());
    let air_witness = Sha512AirWitness::from_batch(&batch)
        .expect("the canonical SHA-384 batch must satisfy the fixed SHA-512 AIR witness");
    assert_eq!(air_witness.rows().len(), batch.plan().round_count());
    air_witness.validate().unwrap();
}
