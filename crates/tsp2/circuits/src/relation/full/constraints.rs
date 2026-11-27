use super::*;

/// Reconstructs the fixed TSP-2 statement bytes from handles that already belong to one context.
/// The caller must equality-gate this result to the verifier-owned typed boundary before accepting
/// its hash claim.
pub(crate) fn canonical_statement_bytes(
    statement: &ConstrainedStatement,
    fee: &[Byte],
    ordered_nullifiers: &[Vec<Byte>; 2],
    outputs: [&ConstrainedOutput; 2],
) -> Vec<Byte> {
    let mut bytes = Vec::with_capacity(TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES);
    bytes.extend_from_slice(&statement.statement_version);
    bytes.extend_from_slice(&statement.protocol_version);
    bytes.extend_from_slice(&statement.chain_id);
    bytes.extend_from_slice(&statement.rules_hash);
    bytes.extend_from_slice(&statement.suite_binding_digest);
    bytes.extend_from_slice(&statement.resource_schedule_digest);
    bytes.extend_from_slice(&statement.valid_from_height);
    bytes.extend_from_slice(&statement.valid_until_height);
    bytes.extend_from_slice(fee);
    bytes.extend_from_slice(&statement.intent_nonce);
    bytes.extend_from_slice(&statement.historic_anchor_height);
    bytes.extend_from_slice(&statement.historic_anchor_cut_id);
    bytes.extend_from_slice(&statement.historic_anchor_state_root);
    bytes.extend_from_slice(&statement.historic_anchor_private_state_root);
    for nullifier in ordered_nullifiers {
        bytes.extend_from_slice(nullifier);
    }
    for output in outputs {
        bytes.extend_from_slice(&output.note_commitment);
        bytes.extend_from_slice(&output.capsule_digest);
    }
    assert_eq!(bytes.len(), TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES);
    bytes
}

/// Private output-opening handles for a caller-owned composition.
///
/// The opening is narrower than [`ConstrainedOutput`]: it has no capsule bytes or digest. The fixed
/// balance/resources role uses this shape to tie an output amount to the same note-commitment link
/// as the output capsule role without duplicating capsule cryptography. It is not an independently
/// acceptable transfer component.
pub(crate) struct ConstrainedOutputNoteOpening {
    pub(crate) value_limbs: [U16Wrapper<Var>; LIMBS],
    pub(crate) note_id: Vec<Byte>,
    pub(crate) value_bytes: Vec<Byte>,
    pub(crate) recipient_record_digest: Vec<Byte>,
    pub(crate) owner_authorization_commitment: Vec<Byte>,
    pub(crate) note_blinding: Vec<Byte>,
    pub(crate) note_commitment: Vec<Byte>,
}

/// Emits only the canonical private TSP-2 output note opening into `context`.
///
/// `creation_chain_id`, `creation_suite_binding_digest`, `intent_id` and the
/// floor must be verifier-owned fields from the one canonical statement and
/// schedule.  A caller must bind the returned note commitment to its fixed
/// role link before using its value limbs in another role.
pub(crate) fn constrain_output_note_opening_into<Value: IValue>(
    context: &mut Context<Value>,
    output: FullRelationOutputWitness,
    output_index: u8,
    creation_chain_id: &[Byte],
    creation_suite_binding_digest: &[Byte],
    intent_id: &[Byte],
    minimum_note_value_atoms: &[U16Wrapper<Var>; LIMBS],
) -> ConstrainedOutputNoteOpening {
    let note_id = private_bytes(context, &output.note_id);
    let note_id_version = constant_bytes(context, &TSP2_NOTE_ID_VERSION.to_be_bytes());
    let output_index = constant_bytes(context, &[output_index]);
    let canonical_note_id = constrained_domain_hash_bytes(
        context,
        TSP2_NOTE_ID_DOMAIN,
        &[&note_id_version, intent_id, &output_index],
    );
    require_equal_bytes(context, &note_id, &canonical_note_id);

    let (value_limbs, value_bytes) = private_value(context, output.value_atoms);
    require_value_at_least_floor(
        context,
        value_limbs,
        minimum_note_value_atoms,
        output.floor_remainder,
        output.floor_borrow_bits,
    );
    let recipient_record_digest = private_bytes(context, &output.recipient_record_digest);
    let owner_authorization_commitment =
        private_bytes(context, &output.owner_authorization_commitment);
    let note_blinding = private_bytes(context, &output.note_blinding);
    crate::relation::source_leaf::constrain_nonzero_note_blinding(context, &note_blinding);
    let opening_version = constant_bytes(context, &TSP2_NOTE_OPENING_VERSION.to_be_bytes());
    let note_commitment = constrained_domain_hash_bytes(
        context,
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &opening_version,
            creation_chain_id,
            creation_suite_binding_digest,
            &note_id,
            &value_bytes,
            &recipient_record_digest,
            &owner_authorization_commitment,
            &note_blinding,
        ],
    );
    crate::relation::source_leaf::constrain_nonzero_note_opening_fields(
        context,
        creation_chain_id,
        creation_suite_binding_digest,
        &note_id,
        &recipient_record_digest,
        &owner_authorization_commitment,
        &note_commitment,
    );

    ConstrainedOutputNoteOpening {
        value_limbs,
        note_id,
        value_bytes,
        recipient_record_digest,
        owner_authorization_commitment,
        note_blinding,
        note_commitment,
    }
}

/// Emits one private output opening/capsule-header relation into the caller's
/// existing context.  The returned handles are not independently usable;
/// callers must bind their commitments, recipient record and value limbs in
/// the same atomic transfer relation.
pub(crate) fn constrain_output_into<Value: IValue>(
    context: &mut Context<Value>,
    output: FullRelationOutputWitness,
    output_index: u8,
    creation_chain_id: &[Byte],
    creation_suite_binding_digest: &[Byte],
    intent_id: &[Byte],
    minimum_note_value_atoms: &[U16Wrapper<Var>; LIMBS],
) -> ConstrainedOutput {
    let ConstrainedOutputNoteOpening {
        value_limbs,
        note_id,
        value_bytes,
        recipient_record_digest,
        owner_authorization_commitment,
        note_blinding,
        note_commitment,
    } = constrain_output_note_opening_into(
        context,
        output,
        output_index,
        creation_chain_id,
        creation_suite_binding_digest,
        intent_id,
        minimum_note_value_atoms,
    );

    let capsule_bytes = private_bytes(context, &output.capsule_bytes);
    constrain_capsule_header(context, &capsule_bytes, creation_suite_binding_digest);
    let capsule_version = constant_bytes(context, &TSP2_CAPSULE_VERSION.to_be_bytes());
    let capsule_suite = constant_bytes(context, &TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    let capsule_digest = constrained_domain_hash_bytes(
        context,
        TSP2_CAPSULE_DIGEST_DOMAIN,
        &[
            &capsule_version,
            &capsule_suite,
            creation_chain_id,
            creation_suite_binding_digest,
            &note_commitment,
            &capsule_bytes,
        ],
    );
    constrain_nonzero_capsule_digest(context, &capsule_digest);

    let mut opening_bytes = Vec::with_capacity(crate::capsule::witness::TSP2_NOTE_OPENING_BYTES);
    opening_bytes.extend_from_slice(creation_chain_id);
    opening_bytes.extend_from_slice(&note_id);
    opening_bytes.extend_from_slice(&value_bytes);
    opening_bytes.extend_from_slice(&recipient_record_digest);
    opening_bytes.extend_from_slice(&owner_authorization_commitment);
    opening_bytes.extend_from_slice(&note_blinding);
    assert_eq!(
        opening_bytes.len(),
        crate::capsule::witness::TSP2_NOTE_OPENING_BYTES
    );

    ConstrainedOutput {
        value_limbs,
        note_commitment,
        capsule_digest,
        recipient_record_digest,
        owner_authorization_commitment,
        opening_bytes,
        capsule_bytes,
    }
}

fn constrain_capsule_header<Value: IValue>(
    context: &mut Context<Value>,
    capsule_bytes: &[Byte],
    creation_suite_binding_digest: &[Byte],
) {
    assert_eq!(capsule_bytes.len(), TSP2_CAPSULE_BYTES);
    assert_eq!(creation_suite_binding_digest.len(), SHA384_DIGEST_BYTES);
    let capsule_version = constant_bytes(context, &TSP2_CAPSULE_VERSION.to_be_bytes());
    let capsule_suite = constant_bytes(context, &TSP2_CAPSULE_SUITE_ID.to_be_bytes());
    require_equal_bytes(context, &capsule_bytes[..2], &capsule_version);
    require_equal_bytes(context, &capsule_bytes[2..4], &capsule_suite);
    require_equal_bytes(
        context,
        &capsule_bytes[TSP2_CAPSULE_CREATION_SUITE_OFFSET..TSP2_CAPSULE_CREATION_SUITE_END],
        creation_suite_binding_digest,
    );
}

fn require_value_at_least_floor<Value: IValue>(
    context: &mut Context<Value>,
    value: [U16Wrapper<Var>; LIMBS],
    minimum_note_value_atoms: &[U16Wrapper<Var>; LIMBS],
    remainders: [u16; LIMBS],
    borrow_bits: [u16; LIMBS],
) {
    let zero = M31Wrapper::const_m31(context, M31::from(0));
    let one = M31Wrapper::const_m31(context, M31::from(1));
    let limb_base = M31Wrapper::const_m31(context, M31::from(1_u32 << 16));
    let mut borrow_in = zero;

    for limb in 0..LIMBS {
        let value_limb = M31Wrapper::new_unsafe(*value[limb].raw());
        let floor_limb = M31Wrapper::new_unsafe(*minimum_note_value_atoms[limb].raw());
        let (remainder, _) = private_u16_be(context, remainders[limb]);
        let (borrow, _) = private_u16_be(context, borrow_bits[limb]);
        let remainder = M31Wrapper::new_unsafe(*remainder.raw());
        let borrow = M31Wrapper::new_unsafe(*borrow.raw());
        let valid_borrow = eval!(context, (borrow) * ((borrow) - (one)));
        eq(context, *valid_borrow.raw(), *zero.raw());

        let difference = eval!(
            context,
            (((value_limb) - (floor_limb)) - (borrow_in)) + ((borrow) * (limb_base))
        );
        eq(context, *difference.raw(), *remainder.raw());
        borrow_in = borrow;
    }
    eq(context, *borrow_in.raw(), *zero.raw());
}

pub(super) fn constrain_source<Value: IValue>(
    context: &mut Context<Value>,
    source: FullRelationSourceWitness,
) -> ConstrainedSource {
    let leaf_index = private_bytes(context, &source.membership.leaf.leaf_index.to_be_bytes());
    let leaf_note_commitment = private_bytes(context, &source.membership.leaf.note_commitment);
    let capsule_digest = private_bytes(context, &source.membership.leaf.capsule_digest);
    let leaf_creation_lineage =
        private_bytes(context, &source.membership.leaf.creation_lineage_commitment);

    let creation_chain_id = private_bytes(context, &source.creation_chain_id);
    let creation_suite_binding_digest =
        private_bytes(context, &source.creation_suite_binding_digest);
    let note_id = private_bytes(context, &source.note_id);
    let (input_limbs, input_bytes) = private_value(context, source.value_atoms);
    crate::relation::source_leaf::constrain_nonzero_source_note_value(context, &input_bytes);
    let recipient_record_digest = private_bytes(context, &source.recipient_record_digest);
    let owner_authorization_commitment =
        private_bytes(context, &source.owner_authorization_commitment);
    let note_blinding = private_bytes(context, &source.note_blinding);
    crate::relation::source_leaf::constrain_nonzero_note_blinding(context, &note_blinding);

    let opening_version = constant_bytes(context, &TSP2_NOTE_OPENING_VERSION.to_be_bytes());
    let opening_commitment = constrained_domain_hash_bytes(
        context,
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &opening_version,
            &creation_chain_id,
            &creation_suite_binding_digest,
            &note_id,
            &input_bytes,
            &recipient_record_digest,
            &owner_authorization_commitment,
            &note_blinding,
        ],
    );
    require_equal_bytes(context, &opening_commitment, &leaf_note_commitment);
    crate::relation::source_leaf::constrain_nonzero_note_opening_fields(
        context,
        &creation_chain_id,
        &creation_suite_binding_digest,
        &note_id,
        &recipient_record_digest,
        &owner_authorization_commitment,
        &leaf_note_commitment,
    );

    let lineage_version = constant_bytes(context, &TSP2_CREATION_LINEAGE_VERSION.to_be_bytes());
    let lineage_height = private_bytes(
        context,
        &source.creation_admission_anchor_height.to_be_bytes(),
    );
    let lineage_anchor_digest = private_bytes(context, &source.creation_admission_anchor_digest);
    let mut lineage_bytes = Vec::with_capacity(CREATION_LINEAGE_BYTES);
    lineage_bytes.extend_from_slice(&lineage_version);
    lineage_bytes.extend_from_slice(&lineage_height);
    lineage_bytes.extend_from_slice(&lineage_anchor_digest);
    lineage_bytes.extend_from_slice(&creation_suite_binding_digest);
    debug_assert_eq!(lineage_bytes.len(), CREATION_LINEAGE_BYTES);
    let lineage_commitment =
        constrained_domain_hash_bytes(context, TSP2_CREATION_LINEAGE_DOMAIN, &[&lineage_bytes]);
    require_equal_bytes(context, &lineage_commitment, &leaf_creation_lineage);

    let root = constrain_note_membership_root_from_parts(
        context,
        &leaf_index,
        &leaf_note_commitment,
        &capsule_digest,
        &leaf_creation_lineage,
        &source.membership.siblings,
    );

    let owner_authorization_secret = private_bytes(context, &source.owner_authorization_secret);
    crate::relation::source_leaf::constrain_nonzero_owner_secret(
        context,
        &owner_authorization_secret,
    );
    let owner_spend_lock = private_bytes(context, &source.owner_spend_lock);
    let ml_kem768_public_key = private_bytes(context, &source.ml_kem768_public_key);
    let owner_authorization_version = constant_bytes(
        context,
        &TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION.to_be_bytes(),
    );
    let derived_owner_authorization_commitment = constrained_domain_hash_bytes(
        context,
        TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
        &[
            &owner_authorization_version,
            &owner_authorization_secret,
            &owner_spend_lock,
            &ml_kem768_public_key,
        ],
    );
    require_equal_bytes(
        context,
        &derived_owner_authorization_commitment,
        &owner_authorization_commitment,
    );

    // The same secret which opens the owner commitment feeds the canonical
    // nullifier. The enclosing composed relation binds these same identity
    // bytes to an immutable recipient-record membership proof.
    let nullifier_version = constant_bytes(context, &TSP2_NOTE_NULLIFIER_VERSION.to_be_bytes());
    let nullifier = constrained_domain_hash_bytes(
        context,
        TSP2_NOTE_NULLIFIER_DOMAIN,
        &[
            &nullifier_version,
            &creation_chain_id,
            &creation_suite_binding_digest,
            &leaf_index,
            &note_id,
            &leaf_note_commitment,
            &recipient_record_digest,
            &owner_authorization_commitment,
            &owner_authorization_secret,
        ],
    );
    crate::relation::source_leaf::constrain_nonzero_source_nullifier(context, &nullifier);

    ConstrainedSource {
        root,
        input_limbs,
        nullifier,
        creation_chain_id,
        leaf_index,
        recipient_record_digest,
        owner_authorization_commitment,
        owner_spend_lock,
        ml_kem768_public_key,
    }
}

/// Constrains one private immutable recipient-record membership proof and binds it to the note
/// fields supplied by its caller. Source memberships additionally receive the raw owner lock and
/// ML-KEM key that opened their owner commitment; output memberships keep those two fields private
/// behind their record digest, as a sender must not learn a recipient spend secret. Emits one
/// immutable recipient-record membership relation into the caller's existing context. It returns
/// the record-root and index handles for the shared anchor constraint.
pub(crate) fn constrain_recipient_membership_into<Value: IValue>(
    context: &mut Context<Value>,
    membership: RecipientMembershipWitness,
    expected_owner_spend_lock: Option<&[Byte]>,
    expected_ml_kem768_public_key: Option<&[Byte]>,
    expected_owner_authorization_commitment: &[Byte],
    expected_record_digest: &[Byte],
) -> ConstrainedRecipientMembership {
    let record_index = private_bytes(context, &membership.record_index.to_be_bytes());
    let owner_spend_lock = private_bytes(context, &membership.owner_spend_lock);
    let ml_kem768_public_key = private_bytes(context, &membership.ml_kem768_public_key);
    let owner_authorization_commitment =
        private_bytes(context, &membership.owner_authorization_commitment);
    if let Some(expected_owner_spend_lock) = expected_owner_spend_lock {
        require_equal_bytes(context, &owner_spend_lock, expected_owner_spend_lock);
    }
    if let Some(expected_ml_kem768_public_key) = expected_ml_kem768_public_key {
        require_equal_bytes(
            context,
            &ml_kem768_public_key,
            expected_ml_kem768_public_key,
        );
    }
    require_equal_bytes(
        context,
        &owner_authorization_commitment,
        expected_owner_authorization_commitment,
    );

    let record_version = constant_bytes(context, &TSP2_RECIPIENT_RECORD_VERSION.to_be_bytes());
    let mut record = Vec::with_capacity(RECIPIENT_RECORD_BYTES);
    record.extend_from_slice(&record_version);
    record.extend_from_slice(&ml_kem768_public_key);
    record.extend_from_slice(&owner_authorization_commitment);
    assert_eq!(record.len(), RECIPIENT_RECORD_BYTES);

    let map_key =
        constrained_domain_hash_bytes(context, RECIPIENT_REGISTRY_KEY_DOMAIN, &[&owner_spend_lock]);
    let record_digest = constrained_domain_hash_bytes(
        context,
        RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN,
        &[&owner_spend_lock, &map_key, &record],
    );
    require_equal_bytes(context, &record_digest, expected_record_digest);

    let leaf_version = constant_bytes(
        context,
        &TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes(),
    );
    let mut current = constrained_domain_hash_bytes(
        context,
        RECIPIENT_RECORD_LOG_LEAF_DOMAIN,
        &[&leaf_version, &record_index, &owner_spend_lock, &record],
    );
    for (level, sibling) in membership.siblings.iter().enumerate() {
        let height = u8::try_from(level + 1).expect("fixed TSP-2 record-log height fits u8");
        let sibling = private_bytes(context, sibling);
        let direction = u64_be_direction_bit(&record_index, height);
        let (left, right) = select_branch_children(context, direction, &current, &sibling);
        let height = constant_bytes(context, &[height]);
        current = constrained_domain_hash_bytes(
            context,
            RECIPIENT_RECORD_LOG_BRANCH_DOMAIN,
            &[&leaf_version, &height, &left, &right],
        );
    }

    ConstrainedRecipientMembership {
        root: current,
        record_index,
        ml_kem768_public_key,
    }
}
