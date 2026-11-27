use super::*;

/// Checks the host grammar used by this one source leaf.
///
/// This is useful for deterministic fixtures and mutation tests, but it is never an admission
/// substitute for the constrained proof.
pub(crate) fn validate_source_spend_witness(
    witness: SourceSpendWitness,
    public: SourceSpendPublicInputs,
) -> Result<(), SourceSpendWitnessError> {
    if witness.owner_authorization_secret == [0; OWNER_AUTHORIZATION_SECRET_BYTES] {
        return Err(SourceSpendWitnessError::ZeroOwnerAuthorizationSecret);
    }
    if witness.note_blinding == [0; NOTE_BLINDING_BYTES] {
        return Err(SourceSpendWitnessError::ZeroNoteBlinding);
    }
    if source_note_opening_has_zero_field(&witness) {
        return Err(SourceSpendWitnessError::ZeroNoteOpeningField);
    }
    if public.nullifier == [0; SHA384_DIGEST_BYTES] {
        return Err(SourceSpendWitnessError::ZeroNullifier);
    }
    if source_note_commitment_reference(witness) != witness.membership.leaf.note_commitment {
        return Err(SourceSpendWitnessError::NoteCommitmentMismatch);
    }
    if source_creation_lineage_reference(witness)
        != witness.membership.leaf.creation_lineage_commitment
    {
        return Err(SourceSpendWitnessError::CreationLineageMismatch);
    }
    if crate::hash::sha384::note_membership_root_reference(witness.membership)
        != public.note_tree_root
    {
        return Err(SourceSpendWitnessError::NoteTreeRootMismatch);
    }
    if source_owner_authorization_commitment_reference(witness)
        != witness.owner_authorization_commitment
    {
        return Err(SourceSpendWitnessError::OwnerAuthorizationCommitmentMismatch);
    }
    if witness.recipient_membership.owner_spend_lock != witness.owner_spend_lock {
        return Err(SourceSpendWitnessError::RecipientOwnerSpendLockMismatch);
    }
    if witness.recipient_membership.ml_kem768_public_key != witness.ml_kem768_public_key {
        return Err(SourceSpendWitnessError::RecipientMlKemPublicKeyMismatch);
    }
    if witness.recipient_membership.owner_authorization_commitment
        != witness.owner_authorization_commitment
    {
        return Err(SourceSpendWitnessError::RecipientOwnerAuthorizationCommitmentMismatch);
    }
    if recipient_record_digest_reference(&witness.recipient_membership)
        != witness.recipient_record_digest
    {
        return Err(SourceSpendWitnessError::RecipientRecordDigestMismatch);
    }
    if recipient_record_membership_root_reference(&witness.recipient_membership)
        != public.recipient_record_log_root
    {
        return Err(SourceSpendWitnessError::RecipientRecordLogRootMismatch);
    }
    if source_nullifier_reference(witness) != public.nullifier {
        return Err(SourceSpendWitnessError::NullifierMismatch);
    }
    Ok(())
}

/// Checks the source-opening portion of a segmented source proof before the two 64-level paths are
/// proved as eight fixed segments each.
///
/// In a composite proof the same private leaf values must be constrained together with the two
/// edge-zero link commitments, all segment proofs, and the final anchor bindings. Neither this host
/// helper nor the core leaf alone is sufficient to accept a spend.
pub(crate) fn validate_source_spend_core_witness(
    witness: SourceSpendWitness,
    public: SourceSpendCorePublicInputs,
) -> Result<(), SourceSpendCoreWitnessError> {
    if witness.owner_authorization_secret == [0; OWNER_AUTHORIZATION_SECRET_BYTES] {
        return Err(SourceSpendCoreWitnessError::ZeroOwnerAuthorizationSecret);
    }
    if witness.note_blinding == [0; NOTE_BLINDING_BYTES] {
        return Err(SourceSpendCoreWitnessError::ZeroNoteBlinding);
    }
    if source_note_opening_has_zero_field(&witness) {
        return Err(SourceSpendCoreWitnessError::ZeroNoteOpeningField);
    }
    if public.nullifier == [0; SHA384_DIGEST_BYTES] {
        return Err(SourceSpendCoreWitnessError::ZeroNullifier);
    }
    if source_note_commitment_reference(witness) != witness.membership.leaf.note_commitment {
        return Err(SourceSpendCoreWitnessError::NoteCommitmentMismatch);
    }
    if source_creation_lineage_reference(witness)
        != witness.membership.leaf.creation_lineage_commitment
    {
        return Err(SourceSpendCoreWitnessError::CreationLineageMismatch);
    }
    if source_owner_authorization_commitment_reference(witness)
        != witness.owner_authorization_commitment
    {
        return Err(SourceSpendCoreWitnessError::OwnerAuthorizationCommitmentMismatch);
    }
    if witness.recipient_membership.owner_spend_lock != witness.owner_spend_lock {
        return Err(SourceSpendCoreWitnessError::RecipientOwnerSpendLockMismatch);
    }
    if witness.recipient_membership.ml_kem768_public_key != witness.ml_kem768_public_key {
        return Err(SourceSpendCoreWitnessError::RecipientMlKemPublicKeyMismatch);
    }
    if witness.recipient_membership.owner_authorization_commitment
        != witness.owner_authorization_commitment
    {
        return Err(SourceSpendCoreWitnessError::RecipientOwnerAuthorizationCommitmentMismatch);
    }
    if recipient_record_digest_reference(&witness.recipient_membership)
        != witness.recipient_record_digest
    {
        return Err(SourceSpendCoreWitnessError::RecipientRecordDigestMismatch);
    }
    if source_nullifier_reference(witness) != public.nullifier {
        return Err(SourceSpendCoreWitnessError::NullifierMismatch);
    }

    let expected_note_link = initial_segment_link_reference(
        MerkleSegmentTree::Note,
        public.transfer_statement_digest,
        public.shared_opaque_k,
        witness.membership.leaf.leaf_index,
        note_leaf_hash_reference(witness.membership.leaf),
        witness.note_segment_input_link_blinding,
    );
    if expected_note_link != public.note_segment_input_link_commitment {
        return Err(SourceSpendCoreWitnessError::NoteSegmentInputLinkMismatch);
    }
    let expected_recipient_link = initial_segment_link_reference(
        MerkleSegmentTree::RecipientRecordLog,
        public.transfer_statement_digest,
        public.shared_opaque_k,
        witness.recipient_membership.record_index,
        recipient_record_leaf_reference(&witness.recipient_membership),
        witness.recipient_segment_input_link_blinding,
    );
    if expected_recipient_link != public.recipient_segment_input_link_commitment {
        return Err(SourceSpendCoreWitnessError::RecipientSegmentInputLinkMismatch);
    }
    Ok(())
}

/// Builds a concrete, padded, blinded generic-circuit assignment.
///
/// The caller supplies a fresh, unpredictable blinding seed in a real proof flow. Deterministic
/// seeds are appropriate only for reproducible the tests. This function has no verifier or
/// consensus integration.
pub(crate) fn build_blinded_source_spend_assignment(
    witness: SourceSpendWitness,
    public: SourceSpendPublicInputs,
    blinding_seed: [u8; 32],
) -> (FinalizedContext<QM31>, [QM31; N_RESERVED]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let claim = source_spend_claim(&mut context, witness, public);
    context.set_outputs(&claim);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, blinding_seed, BLINDING_ROWS);
    pad_context(&mut context);
    let claim = claim.map(|raw| context.get(raw));
    (context, claim)
}

/// Builds the matching fixed generic-circuit topology. This is separate from proof generation
/// because the 137 SHA-384 calls require a measured run; it is not a cheap unit-test
/// path.
pub(crate) fn build_blinded_source_spend_topology(
    public: SourceSpendPublicInputs,
) -> FinalizedContext<NoValue> {
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let claim = source_spend_claim(&mut context, SourceSpendWitness::topology_fixture(), public);
    context.set_outputs(&claim);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, [0; 32], BLINDING_ROWS);
    pad_context(&mut context);
    context
}

/// Builds the bounded opening/ownership/nullifier source core which precedes the two segmented
/// membership paths.
pub(crate) fn build_blinded_source_spend_core_assignment(
    witness: SourceSpendWitness,
    public: SourceSpendCorePublicInputs,
    blinding_seed: [u8; 32],
) -> (FinalizedContext<QM31>, [QM31; N_RESERVED]) {
    let mut context = Context::<QM31>::new(N_RESERVED);
    let claim = source_spend_core_claim(&mut context, witness, public);
    context.set_outputs(&claim);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, blinding_seed, BLINDING_ROWS);
    pad_context(&mut context);
    let claim = claim.map(|raw| context.get(raw));
    (context, claim)
}

/// Builds the matching topology for one bounded source core.
pub(crate) fn build_blinded_source_spend_core_topology(
    public: SourceSpendCorePublicInputs,
) -> FinalizedContext<NoValue> {
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let claim =
        source_spend_core_claim(&mut context, SourceSpendWitness::topology_fixture(), public);
    context.set_outputs(&claim);
    let mut context = context.finalize(false);
    add_zk_blinding(&mut context, [0; 32], BLINDING_ROWS);
    pad_context(&mut context);
    context
}

/// Enforce the host secret type's nonzero rule within the actual relation.
/// This excludes one publicly known value; secure generation still belongs
/// to the recipient's wallet and is not proved by this constraint.
pub(crate) fn constrain_nonzero_owner_secret<Value: IValue>(
    context: &mut Context<Value>,
    secret: &[Byte],
) {
    assert_eq!(secret.len(), OWNER_AUTHORIZATION_SECRET_BYTES);
    let zero = constant_bytes(context, &[0; OWNER_AUTHORIZATION_SECRET_BYTES]);
    crate::relation::full::require_bytes_distinct(context, secret, &zero);
}

/// Match the note recovery grammar, which rejects a completely zero blind.
/// Nonzero alone does not prove that the sender generated it unpredictably.
pub(crate) fn constrain_nonzero_note_blinding<Value: IValue>(
    context: &mut Context<Value>,
    blinding: &[Byte],
) {
    assert_eq!(blinding.len(), NOTE_BLINDING_BYTES);
    let zero = constant_bytes(context, &[0; NOTE_BLINDING_BYTES]);
    crate::relation::full::require_bytes_distinct(context, blinding, &zero);
}

/// Enforce the fixed-width nonzero note-opening and commitment fields on the
/// very same handles consumed by the opening hash and membership relation.
/// The amount is handled separately: outputs are already bound to a positive
/// minimum by the encompassing value relation, whereas sources need the
/// explicit check below.
pub(crate) fn constrain_nonzero_note_opening_fields<Value: IValue>(
    context: &mut Context<Value>,
    chain_id: &[Byte],
    suite_digest: &[Byte],
    note_id: &[Byte],
    recipient_record_digest: &[Byte],
    owner_commitment: &[Byte],
    note_commitment: &[Byte],
) {
    let zero = constant_bytes(context, &[0; SHA384_DIGEST_BYTES]);
    for field in [
        chain_id,
        suite_digest,
        note_id,
        recipient_record_digest,
        owner_commitment,
        note_commitment,
    ] {
        assert_eq!(field.len(), SHA384_DIGEST_BYTES);
        crate::relation::full::require_bytes_distinct(context, field, &zero);
    }
}

pub(crate) fn constrain_nonzero_source_note_value<Value: IValue>(
    context: &mut Context<Value>,
    value: &[Byte],
) {
    assert_eq!(value.len(), LIMBS * 2);
    let zero = constant_bytes(context, &[0; LIMBS * 2]);
    crate::relation::full::require_bytes_distinct(context, value, &zero);
}

pub(crate) fn constrain_nonzero_source_nullifier<Value: IValue>(
    context: &mut Context<Value>,
    nullifier: &[Byte],
) {
    assert_eq!(nullifier.len(), SHA384_DIGEST_BYTES);
    let zero = constant_bytes(context, &[0; SHA384_DIGEST_BYTES]);
    crate::relation::full::require_bytes_distinct(context, nullifier, &zero);
}

fn source_spend_claim<Value: IValue>(
    context: &mut Context<Value>,
    witness: SourceSpendWitness,
    public: SourceSpendPublicInputs,
) -> [Var; N_RESERVED] {
    let leaf_index = private_bytes(context, &witness.membership.leaf.leaf_index.to_be_bytes());
    let leaf_note_commitment = private_bytes(context, &witness.membership.leaf.note_commitment);
    let capsule_digest = private_bytes(context, &witness.membership.leaf.capsule_digest);
    let leaf_creation_lineage = private_bytes(
        context,
        &witness.membership.leaf.creation_lineage_commitment,
    );

    let creation_chain_id = private_bytes(context, &witness.creation_chain_id);
    let creation_suite_binding_digest =
        private_bytes(context, &witness.creation_suite_binding_digest);
    let note_id = private_bytes(context, &witness.note_id);
    let (_, value) = private_value(context, witness.value_atoms);
    let recipient_record_digest = private_bytes(context, &witness.recipient_record_digest);
    let owner_authorization_commitment =
        private_bytes(context, &witness.owner_authorization_commitment);
    let note_blinding = private_bytes(context, &witness.note_blinding);
    constrain_nonzero_note_blinding(context, &note_blinding);
    constrain_nonzero_note_opening_fields(
        context,
        &creation_chain_id,
        &creation_suite_binding_digest,
        &note_id,
        &recipient_record_digest,
        &owner_authorization_commitment,
        &leaf_note_commitment,
    );
    constrain_nonzero_source_note_value(context, &value);

    let opening_version = constant_bytes(context, &TSP2_NOTE_OPENING_VERSION.to_be_bytes());
    let opening = constrained_domain_hash_bytes(
        context,
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &opening_version,
            &creation_chain_id,
            &creation_suite_binding_digest,
            &note_id,
            &value,
            &recipient_record_digest,
            &owner_authorization_commitment,
            &note_blinding,
        ],
    );
    require_equal_bytes(context, &opening, &leaf_note_commitment);

    let lineage_version = constant_bytes(context, &TSP2_CREATION_LINEAGE_VERSION.to_be_bytes());
    let lineage_height = private_bytes(
        context,
        &witness.creation_admission_anchor_height.to_be_bytes(),
    );
    let lineage_anchor_digest = private_bytes(context, &witness.creation_admission_anchor_digest);
    let mut lineage = Vec::with_capacity(CREATION_LINEAGE_BYTES);
    lineage.extend_from_slice(&lineage_version);
    lineage.extend_from_slice(&lineage_height);
    lineage.extend_from_slice(&lineage_anchor_digest);
    lineage.extend_from_slice(&creation_suite_binding_digest);
    let lineage_commitment =
        constrained_domain_hash_bytes(context, TSP2_CREATION_LINEAGE_DOMAIN, &[&lineage]);
    require_equal_bytes(context, &lineage_commitment, &leaf_creation_lineage);

    let note_tree_root = constrain_note_membership_root_from_parts(
        context,
        &leaf_index,
        &leaf_note_commitment,
        &capsule_digest,
        &leaf_creation_lineage,
        &witness.membership.siblings,
    );

    let owner_secret = private_bytes(context, &witness.owner_authorization_secret);
    constrain_nonzero_owner_secret(context, &owner_secret);
    let owner_spend_lock = private_bytes(context, &witness.owner_spend_lock);
    let ml_kem768_public_key = private_bytes(context, &witness.ml_kem768_public_key);
    let owner_authorization_version = constant_bytes(
        context,
        &TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION.to_be_bytes(),
    );
    let derived_owner_authorization_commitment = constrained_domain_hash_bytes(
        context,
        TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
        &[
            &owner_authorization_version,
            &owner_secret,
            &owner_spend_lock,
            &ml_kem768_public_key,
        ],
    );
    require_equal_bytes(
        context,
        &derived_owner_authorization_commitment,
        &owner_authorization_commitment,
    );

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
            &owner_secret,
        ],
    );
    constrain_nonzero_source_nullifier(context, &nullifier);

    let recipient_record_log_root = constrain_recipient_record_membership(
        context,
        witness.recipient_membership,
        &owner_spend_lock,
        &ml_kem768_public_key,
        &owner_authorization_commitment,
        &recipient_record_digest,
    );

    let expected_note_tree_root = constant_bytes(context, &public.note_tree_root);
    let expected_recipient_record_log_root =
        constant_bytes(context, &public.recipient_record_log_root);
    let expected_nullifier = constant_bytes(context, &public.nullifier);
    require_equal_bytes(context, &note_tree_root, &expected_note_tree_root);
    require_equal_bytes(
        context,
        &recipient_record_log_root,
        &expected_recipient_record_log_root,
    );
    require_equal_bytes(context, &nullifier, &expected_nullifier);

    let claim_version = constant_bytes(context, &SOURCE_SPEND_CLAIM_VERSION.to_be_bytes());
    let statement_digest = constant_bytes(context, &public.transfer_statement_digest);
    constrained_domain_hash_claim(
        context,
        SOURCE_SPEND_CLAIM_DOMAIN,
        &[
            &claim_version,
            &statement_digest,
            &expected_note_tree_root,
            &expected_recipient_record_log_root,
            &expected_nullifier,
        ],
    )
}
