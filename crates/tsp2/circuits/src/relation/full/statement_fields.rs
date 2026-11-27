use super::*;

/// Derive public inputs with private source coordinates. Each source binds
/// the nullifier slot at the same index.
pub(crate) fn public_inputs_reference(witness: FullRelationWitness) -> FullRelationPublicInputs {
    let ordered_nullifiers = witness.sources.map(nullifier_reference);
    let statement_digest = statement_digest_for_nullifiers(witness, ordered_nullifiers);
    FullRelationPublicInputs {
        statement_digest,
        ordered_nullifiers,
    }
}

/// Returns the TSP-2 canonical-statement digest for this fixed-depth topology.
///
/// The ordered nullifier slots are available through [`public_inputs_reference`].
pub(crate) fn statement_digest_reference(
    witness: FullRelationWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    public_inputs_reference(witness).statement_digest
}

fn statement_digest_for_nullifiers(
    witness: FullRelationWitness,
    ordered_nullifiers: [[u8; SHA384_DIGEST_BYTES]; 2],
) -> [u8; SHA384_DIGEST_BYTES] {
    let fee = value_bytes(witness.fee);
    let output_note_commitments = witness.outputs.map(|output| {
        output_note_commitment_reference(
            witness.statement.chain_id,
            witness.statement.suite_binding_digest,
            output,
        )
    });
    let output_capsule_digests = std::array::from_fn(|index| {
        output_capsule_digest_reference(
            witness.statement.chain_id,
            witness.statement.suite_binding_digest,
            output_note_commitments[index],
            witness.outputs[index],
        )
    });
    let statement_bytes = canonical_statement_bytes_reference(
        witness.statement,
        fee,
        ordered_nullifiers,
        output_note_commitments,
        output_capsule_digests,
    );
    domain_hash_reference(TSP2_PUBLIC_TRANSFER_STATEMENT_DOMAIN, &[&statement_bytes])
}

/// The caller supplies the canonical statement digest and ordered nullifier slots a verifier would
/// parse from the same statement. The circuit derives each nullifier from its private opening,
/// checks its fixed position, then rebuilds all 700 canonical statement bytes before it binds the
/// complete TSP-2 digest.
pub(crate) fn build_assignment(
    witness: FullRelationWitness,
    public_inputs: FullRelationPublicInputs,
    blinding_seed: [u8; 32],
) -> FinalizedContext<QM31> {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let claim = constrain_relation(&mut context, witness, public_inputs.ordered_nullifiers);
    let public_output =
        Tsp2StatementDigestBinding::from_sha384_digest(public_inputs.statement_digest)
            .words()
            .guess(&mut context);
    bind_claim_to_public_output(&mut context, claim, public_output);
    context.set_outputs(&public_output);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, blinding_seed, BLINDING_ROWS);
    pad_context(&mut context);
    context
}

/// Builds the same fixed-depth topology without concrete witness values.
pub(crate) fn build_topology() -> FinalizedContext<NoValue> {
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let claim = constrain_relation(
        &mut context,
        FullRelationWitness::topology_fixture(),
        FullRelationPublicInputs::topology_fixture().ordered_nullifiers,
    );
    #[cfg(test)]
    eprintln!(
        "[tsp2-full-relation] topology: relation constrained; circuit stats: {:?}",
        context.stats
    );
    let public_output = [NoValue; N_RESERVED].guess(&mut context);
    bind_claim_to_public_output(&mut context, claim, public_output);
    context.set_outputs(&public_output);
    let mut context = context.finalize(false);
    #[cfg(test)]
    eprintln!(
        "[tsp2-full-relation] topology: finalized; raw components: {}",
        circuit_common::finalize::raw_component_sizes(&context),
    );
    add_zk_blinding(&mut context, [0; 32], BLINDING_ROWS);
    #[cfg(test)]
    eprintln!(
        "[tsp2-full-relation] topology: blinded; raw components: {}",
        circuit_common::finalize::raw_component_sizes(&context),
    );
    pad_context(&mut context);
    #[cfg(test)]
    eprintln!(
        "[tsp2-full-relation] topology: padded; components: {}",
        circuit_common::finalize::raw_component_sizes(&context),
    );
    context
}

pub(super) struct ConstrainedSource {
    pub(super) root: Vec<Byte>,
    pub(super) input_limbs: [U16Wrapper<Var>; LIMBS],
    pub(super) nullifier: Vec<Byte>,
    pub(super) creation_chain_id: Vec<Byte>,
    pub(super) leaf_index: Vec<Byte>,
    pub(super) recipient_record_digest: Vec<Byte>,
    pub(super) owner_authorization_commitment: Vec<Byte>,
    pub(super) owner_spend_lock: Vec<Byte>,
    pub(super) ml_kem768_public_key: Vec<Byte>,
}

pub(crate) struct ConstrainedStatement {
    pub(crate) chain_id: Vec<Byte>,
    pub(crate) suite_binding_digest: Vec<Byte>,
    pub(crate) statement_version: Vec<Byte>,
    pub(crate) protocol_version: Vec<Byte>,
    pub(crate) rules_hash: Vec<Byte>,
    pub(crate) resource_schedule_digest: Vec<Byte>,
    pub(crate) valid_from_height: Vec<Byte>,
    pub(crate) valid_until_height: Vec<Byte>,
    pub(crate) intent_nonce: Vec<Byte>,
    pub(crate) historic_anchor_height: Vec<Byte>,
    pub(crate) historic_anchor_cut_id: Vec<Byte>,
    pub(crate) historic_anchor_state_root: Vec<Byte>,
    pub(crate) historic_anchor_private_state_root: Vec<Byte>,
    pub(crate) intent_id: Vec<Byte>,
}

/// Caller-owned output handles for the one shared TSP-2 relation context.
///
/// A composite must immediately bind all of them to the same typed statement, recipient record and
/// value-conservation relation; separate finalized components would not be atomic.
pub(crate) struct ConstrainedOutput {
    pub(crate) value_limbs: [U16Wrapper<Var>; LIMBS],
    pub(crate) note_commitment: Vec<Byte>,
    pub(crate) capsule_digest: Vec<Byte>,
    pub(crate) recipient_record_digest: Vec<Byte>,
    pub(crate) owner_authorization_commitment: Vec<Byte>,
    /// Handles already consumed by the note commitment and balance. Reused by the enclosing capsule
    /// relation; never a second witness.
    pub(crate) opening_bytes: Vec<Byte>,
    /// Handles hashed into `capsule_digest`.
    pub(crate) capsule_bytes: Vec<Byte>,
}

/// Caller-owned recipient-record membership handles for one shared context.
#[expect(
    dead_code,
    reason = "the fields name what the relation binds, for its review"
)]
pub(crate) struct ConstrainedRecipientMembership {
    pub(crate) root: Vec<Byte>,
    pub(crate) record_index: Vec<Byte>,
    /// The private ML-KEM public-key handles carried by the immutable recipient record. Keeping
    /// these handles on the membership result lets an enclosing capsule relation feed the *same*
    /// key into FIPS ML-KEM rather than allocating an equal-looking key witness. They remain
    /// private and must never be exposed as a transfer output.
    pub(crate) ml_kem768_public_key: Vec<Byte>,
}

fn constrain_relation<Value: IValue>(
    context: &mut Context<Value>,
    witness: FullRelationWitness,
    ordered_public_nullifiers: [[u8; SHA384_DIGEST_BYTES]; 2],
) -> [Var; N_RESERVED] {
    let [first_source, second_source] = witness
        .sources
        .map(|source| constrain_source(context, source));
    for (first, second) in first_source.root.iter().zip(&second_source.root) {
        require_equal_byte(context, first, second);
    }
    require_u64_distinct(context, &first_source.leaf_index, &second_source.leaf_index);

    let expected_nullifiers =
        ordered_public_nullifiers.map(|nullifier| constant_bytes(context, &nullifier));
    // Constrain the two public slots to their canonical order.
    // The proof must enforce that order
    // even when verification bypasses the host parser.
    require_bytes_strictly_ascending(context, &expected_nullifiers[0], &expected_nullifiers[1]);
    require_equal_bytes(context, &first_source.nullifier, &expected_nullifiers[0]);
    require_equal_bytes(context, &second_source.nullifier, &expected_nullifiers[1]);

    let (fee, fee_bytes) = private_value(context, witness.fee);
    let zero_fee = constant_bytes(context, &[0; LIMBS * 2]);
    require_bytes_distinct(context, &fee_bytes, &zero_fee);
    let statement =
        constrain_statement(context, witness.statement, &fee_bytes, &expected_nullifiers);
    let minimum_note_value_atoms = constrain_resource_schedule_into(
        context,
        witness.resource_schedule,
        &statement.resource_schedule_digest,
    );
    require_equal_bytes(
        context,
        &first_source.creation_chain_id,
        &statement.chain_id,
    );
    require_equal_bytes(
        context,
        &second_source.creation_chain_id,
        &statement.chain_id,
    );
    let first_output = constrain_output_into(
        context,
        witness.outputs[0],
        0,
        &statement.chain_id,
        &statement.suite_binding_digest,
        &statement.intent_id,
        &minimum_note_value_atoms,
    );
    let second_output = constrain_output_into(
        context,
        witness.outputs[1],
        1,
        &statement.chain_id,
        &statement.suite_binding_digest,
        &statement.intent_id,
        &minimum_note_value_atoms,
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
    constrain_historic_anchor(
        context,
        witness.anchor,
        [&first_source, &second_source],
        [&first_output, &second_output],
        &statement.historic_anchor_private_state_root,
    );

    let carry_codes = witness
        .carry_codes
        .map(|code| private_u16_be(context, code).0);
    build_balance_constraints(
        context,
        [first_source.input_limbs, second_source.input_limbs],
        [first_output.value_limbs, second_output.value_limbs],
        fee,
        carry_codes,
    );

    let statement_bytes = canonical_statement_bytes(
        &statement,
        &fee_bytes,
        &expected_nullifiers,
        [&first_output, &second_output],
    );
    constrained_domain_hash_claim(
        context,
        TSP2_PUBLIC_TRANSFER_STATEMENT_DOMAIN,
        &[&statement_bytes],
    )
}

fn constrain_statement<Value: IValue>(
    context: &mut Context<Value>,
    statement: FullRelationStatementContext,
    fee_bytes: &[Byte],
    ordered_nullifiers: &[Vec<Byte>; 2],
) -> ConstrainedStatement {
    let statement_version = constant_bytes(
        context,
        &TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes(),
    );
    let chain_id = private_bytes(context, &statement.chain_id);
    let suite_binding_digest = private_bytes(context, &statement.suite_binding_digest);
    let protocol_version = private_bytes(context, &statement.protocol_version.to_be_bytes());
    let rules_hash = private_bytes(context, &statement.rules_hash);
    let resource_schedule_digest = private_bytes(context, &statement.resource_schedule_digest);
    let valid_from_height = private_bytes(context, &statement.valid_from_height.to_be_bytes());
    let valid_until_height = private_bytes(context, &statement.valid_until_height.to_be_bytes());
    let intent_nonce = private_bytes(context, &statement.intent_nonce);
    let historic_anchor_height =
        private_bytes(context, &statement.historic_anchor.height.to_be_bytes());
    let historic_anchor_cut_id = private_bytes(context, &statement.historic_anchor.cut_id);
    let historic_anchor_state_root = private_bytes(context, &statement.historic_anchor.state_root);
    let historic_anchor_private_state_root =
        private_bytes(context, &statement.historic_anchor.private_state_root);
    let intent_id = constrain_transfer_intent_from_parts(
        context,
        &protocol_version,
        &chain_id,
        &rules_hash,
        &suite_binding_digest,
        &valid_from_height,
        &valid_until_height,
        fee_bytes,
        &intent_nonce,
        ordered_nullifiers,
    );
    ConstrainedStatement {
        chain_id,
        suite_binding_digest,
        statement_version,
        protocol_version,
        rules_hash,
        resource_schedule_digest,
        valid_from_height,
        valid_until_height,
        intent_nonce,
        historic_anchor_height,
        historic_anchor_cut_id,
        historic_anchor_state_root,
        historic_anchor_private_state_root,
        intent_id,
    }
}

/// Derives the private transfer intent from canonical-statement field handles in one context.
pub(crate) fn constrain_transfer_intent_from_parts<Value: IValue>(
    context: &mut Context<Value>,
    protocol_version: &[Byte],
    chain_id: &[Byte],
    rules_hash: &[Byte],
    suite_binding_digest: &[Byte],
    valid_from_height: &[Byte],
    valid_until_height: &[Byte],
    fee_bytes: &[Byte],
    intent_nonce: &[Byte],
    ordered_nullifiers: &[Vec<Byte>; 2],
) -> Vec<Byte> {
    assert_eq!(protocol_version.len(), 2);
    assert_eq!(chain_id.len(), SHA384_DIGEST_BYTES);
    assert_eq!(rules_hash.len(), SHA384_DIGEST_BYTES);
    assert_eq!(suite_binding_digest.len(), SHA384_DIGEST_BYTES);
    assert_eq!(valid_from_height.len(), 8);
    assert_eq!(valid_until_height.len(), 8);
    assert_eq!(fee_bytes.len(), LIMBS * 2);
    assert_eq!(intent_nonce.len(), 32);
    assert!(
        ordered_nullifiers
            .iter()
            .all(|nullifier| nullifier.len() == SHA384_DIGEST_BYTES)
    );

    let zero_intent_nonce = constant_bytes(context, &[0; 32]);
    require_bytes_distinct(context, intent_nonce, &zero_intent_nonce);
    let statement_version = constant_bytes(
        context,
        &TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes(),
    );
    let intent_version = constant_bytes(context, &TSP2_TRANSFER_INTENT_VERSION.to_be_bytes());
    constrained_domain_hash_bytes(
        context,
        TSP2_TRANSFER_INTENT_DOMAIN,
        &[
            &intent_version,
            &statement_version,
            protocol_version,
            chain_id,
            rules_hash,
            suite_binding_digest,
            valid_from_height,
            valid_until_height,
            fee_bytes,
            intent_nonce,
            &ordered_nullifiers[0],
            &ordered_nullifiers[1],
        ],
    )
}

/// Bind the note floor to the schedule digest in the public statement context.
/// Admission checks that digest against the active schedule.
pub(crate) fn constrain_resource_schedule_into<Value: IValue>(
    context: &mut Context<Value>,
    schedule: FullRelationResourceScheduleWitness,
    expected_digest: &[Byte],
) -> [U16Wrapper<Var>; LIMBS] {
    assert_eq!(expected_digest.len(), SHA384_DIGEST_BYTES);
    let schedule_bytes = private_bytes(context, &schedule.canonical_bytes);
    let schedule_version = constant_bytes(context, &TSP2_RESOURCE_SCHEDULE_VERSION.to_be_bytes());
    require_equal_bytes(context, &schedule_bytes[..2], &schedule_version);
    constrain_resource_schedule_invariants(context, &schedule_bytes);

    let (minimum_note_value_atoms, minimum_note_value_bytes) =
        private_value(context, schedule.minimum_note_value_atoms());
    require_equal_bytes(
        context,
        &schedule_bytes[TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_OFFSET
            ..TSP2_RESOURCE_SCHEDULE_MINIMUM_NOTE_VALUE_END],
        &minimum_note_value_bytes,
    );
    let zero_minimum_note_value = constant_bytes(context, &[0; LIMBS * 2]);
    require_bytes_distinct(context, &minimum_note_value_bytes, &zero_minimum_note_value);

    let schedule_digest = constrained_domain_hash_bytes(
        context,
        TSP2_RESOURCE_SCHEDULE_DIGEST_DOMAIN,
        &[&schedule_bytes],
    );
    require_equal_bytes(context, &schedule_digest, expected_digest);
    minimum_note_value_atoms
}

/// Constrains the complete fixed-width schedule shape represented by the private preimage. What
/// belongs inside this relation today is the immutable schedule grammar itself.
fn constrain_resource_schedule_invariants<Value: IValue>(
    context: &mut Context<Value>,
    schedule_bytes: &[Byte],
) {
    assert_eq!(schedule_bytes.len(), TSP2_RESOURCE_SCHEDULE_BYTES);
    let zero_u64 = constant_bytes(context, &[0; TSP2_RESOURCE_U64_BYTES]);
    let zero_u128 = constant_bytes(context, &[0; LIMBS * 2]);
    for resource in 0..TSP2_RESOURCE_FIELD_COUNT {
        let transfer = resource_schedule_field_bytes(
            schedule_bytes,
            TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
            resource,
        );
        let cut = resource_schedule_field_bytes(
            schedule_bytes,
            TSP2_RESOURCE_CUT_LIMITS_OFFSET,
            resource,
        );
        let mass = resource_schedule_field_bytes(
            schedule_bytes,
            TSP2_RESOURCE_MASS_RULES_OFFSET,
            resource,
        );
        require_bytes_distinct(context, transfer, &zero_u64);
        require_bytes_distinct(context, cut, &zero_u64);
        require_bytes_distinct(context, mass, &zero_u64);
        require_bytes_not_greater(context, transfer, cut);
    }

    let transfer_wire = resource_schedule_field_bytes(
        schedule_bytes,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        TSP2_RESOURCE_WIRE_BYTES_INDEX,
    );
    let transfer_proof = resource_schedule_field_bytes(
        schedule_bytes,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        TSP2_RESOURCE_PROOF_BYTES_INDEX,
    );
    let transfer_queue = resource_schedule_field_bytes(
        schedule_bytes,
        TSP2_RESOURCE_TRANSFER_LIMITS_OFFSET,
        TSP2_RESOURCE_QUEUE_BYTES_INDEX,
    );
    require_bytes_not_greater(context, transfer_proof, transfer_wire);
    require_bytes_not_greater(context, transfer_wire, transfer_queue);

    let cut_wire = resource_schedule_field_bytes(
        schedule_bytes,
        TSP2_RESOURCE_CUT_LIMITS_OFFSET,
        TSP2_RESOURCE_WIRE_BYTES_INDEX,
    );
    let cut_proof = resource_schedule_field_bytes(
        schedule_bytes,
        TSP2_RESOURCE_CUT_LIMITS_OFFSET,
        TSP2_RESOURCE_PROOF_BYTES_INDEX,
    );
    let cut_queue = resource_schedule_field_bytes(
        schedule_bytes,
        TSP2_RESOURCE_CUT_LIMITS_OFFSET,
        TSP2_RESOURCE_QUEUE_BYTES_INDEX,
    );
    require_bytes_not_greater(context, cut_proof, cut_wire);
    require_bytes_not_greater(context, cut_wire, cut_queue);
    require_bytes_distinct(
        context,
        &schedule_bytes
            [TSP2_RESOURCE_MINIMUM_FEE_PER_MASS_OFFSET..TSP2_RESOURCE_MINIMUM_FEE_PER_MASS_END],
        &zero_u128,
    );
}

fn resource_schedule_field_bytes(
    schedule_bytes: &[Byte],
    section_offset: usize,
    resource: usize,
) -> &[Byte] {
    assert_eq!(schedule_bytes.len(), TSP2_RESOURCE_SCHEDULE_BYTES);
    assert!(resource < TSP2_RESOURCE_FIELD_COUNT);
    let offset = section_offset + resource * TSP2_RESOURCE_U64_BYTES;
    &schedule_bytes[offset..offset + TSP2_RESOURCE_U64_BYTES]
}
