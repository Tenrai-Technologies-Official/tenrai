use super::*;

/// Private circuit variables emitted by one bounded source-opening core.
///
/// These handles are crate-visible only.
#[derive(Clone)]
pub(crate) struct ConstrainedSourceSpendCore {
    // Bind the source chain ID to the canonical statement.
    // The creation suite is a separate commitment.
    // That lets old notes use their original suite
    // while keeping source openings on their own chain.
    pub(crate) creation_chain_id: Vec<Byte>,
    pub(crate) note_leaf_index: Vec<Byte>,
    pub(crate) note_leaf: Vec<Byte>,
    pub(crate) recipient_record_index: Vec<Byte>,
    pub(crate) recipient_record_leaf: Vec<Byte>,
    pub(crate) nullifier: Vec<Byte>,
    // `input_limbs` and `value_bytes` refer to the same allocation.
    // Pass them to the balance constraints so they use
    // the amount committed in the source opening.
    // Keep these handles for the value and recipient bindings.
    #[allow(dead_code)]
    pub(crate) input_limbs: [U16Wrapper<Var>; LIMBS],
    #[allow(dead_code)]
    pub(crate) value_bytes: Vec<Byte>,
    #[allow(dead_code)]
    pub(crate) recipient_record_digest: Vec<Byte>,
    #[allow(dead_code)]
    pub(crate) owner_spend_lock: Vec<Byte>,
    #[allow(dead_code)]
    pub(crate) ml_kem768_public_key: Vec<Byte>,
    #[allow(dead_code)]
    pub(crate) owner_authorization_commitment: Vec<Byte>,
    pub(crate) note_segment_input_link: Vec<Byte>,
    pub(crate) recipient_segment_input_link: Vec<Byte>,
}

/// Private source-core variables before either segment-zero link is
/// constrained. This keeps the source opening and recipient-record checks
/// complete before a caller supplies the shared public link inputs.
struct SourceSpendCoreBeforeSegmentLinks {
    pub(super) creation_chain_id: Vec<Byte>,
    pub(super) note_leaf_index: Vec<Byte>,
    pub(super) note_leaf: Vec<Byte>,
    pub(super) recipient_record_index: Vec<Byte>,
    pub(super) recipient_record_leaf: Vec<Byte>,
    pub(super) nullifier: Vec<Byte>,
    pub(super) input_limbs: [U16Wrapper<Var>; LIMBS],
    pub(super) value_bytes: Vec<Byte>,
    pub(super) recipient_record_digest: Vec<Byte>,
    pub(super) owner_spend_lock: Vec<Byte>,
    pub(super) ml_kem768_public_key: Vec<Byte>,
    pub(super) owner_authorization_commitment: Vec<Byte>,
    pub(super) note_segment_input_link_blinding: [u8; SEGMENT_LINK_BLINDING_BYTES],
    pub(super) recipient_segment_input_link_blinding: [u8; SEGMENT_LINK_BLINDING_BYTES],
}

/// The bounded source-opening core for the segmented source-spend design.
fn constrain_source_spend_core_before_segment_links<Value: IValue>(
    context: &mut Context<Value>,
    witness: SourceSpendWitness,
) -> SourceSpendCoreBeforeSegmentLinks {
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
    let (input_limbs, value_bytes) = private_value(context, witness.value_atoms);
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
    constrain_nonzero_source_note_value(context, &value_bytes);

    let opening_version = constant_bytes(context, &TSP2_NOTE_OPENING_VERSION.to_be_bytes());
    let opening = constrained_domain_hash_bytes(
        context,
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &opening_version,
            &creation_chain_id,
            &creation_suite_binding_digest,
            &note_id,
            &value_bytes,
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

    let note_leaf = constrain_note_leaf_hash_from_parts(
        context,
        &leaf_index,
        &leaf_note_commitment,
        &capsule_digest,
        &leaf_creation_lineage,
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

    // The source opening already binds the three recipient fields.
    // Build the record from those wires to avoid a second allocation
    // and equality constraints for the same fields.
    // Allocate only `record_index` privately here.
    // It is the remaining input to recipient membership.
    let record_index = private_bytes(
        context,
        &witness.recipient_membership.record_index.to_be_bytes(),
    );
    let (record_index, recipient_record_leaf) = constrain_recipient_record_leaf_from_bound_fields(
        context,
        record_index,
        &owner_spend_lock,
        &ml_kem768_public_key,
        &owner_authorization_commitment,
        &recipient_record_digest,
    );

    SourceSpendCoreBeforeSegmentLinks {
        creation_chain_id,
        note_leaf_index: leaf_index,
        note_leaf,
        recipient_record_index: record_index,
        recipient_record_leaf,
        nullifier,
        input_limbs,
        value_bytes,
        recipient_record_digest,
        owner_spend_lock,
        ml_kem768_public_key,
        owner_authorization_commitment,
        note_segment_input_link_blinding: witness.note_segment_input_link_blinding,
        recipient_segment_input_link_blinding: witness.recipient_segment_input_link_blinding,
    }
}

fn constrain_source_spend_core_segment_links<Value: IValue>(
    context: &mut Context<Value>,
    core: SourceSpendCoreBeforeSegmentLinks,
    transfer_statement_digest: &[Byte],
    shared_opaque_k: &[Byte],
) -> ConstrainedSourceSpendCore {
    let note_link_blinding = private_bytes(context, &core.note_segment_input_link_blinding);
    let note_segment_input_link = constrain_initial_segment_link(
        context,
        MerkleSegmentTree::Note,
        transfer_statement_digest,
        shared_opaque_k,
        &core.note_leaf_index,
        &core.note_leaf,
        &note_link_blinding,
    );

    let recipient_link_blinding =
        private_bytes(context, &core.recipient_segment_input_link_blinding);
    let recipient_segment_input_link = constrain_initial_segment_link(
        context,
        MerkleSegmentTree::RecipientRecordLog,
        transfer_statement_digest,
        shared_opaque_k,
        &core.recipient_record_index,
        &core.recipient_record_leaf,
        &recipient_link_blinding,
    );

    ConstrainedSourceSpendCore {
        creation_chain_id: core.creation_chain_id,
        note_leaf_index: core.note_leaf_index,
        note_leaf: core.note_leaf,
        recipient_record_index: core.recipient_record_index,
        recipient_record_leaf: core.recipient_record_leaf,
        nullifier: core.nullifier,
        input_limbs: core.input_limbs,
        value_bytes: core.value_bytes,
        recipient_record_digest: core.recipient_record_digest,
        owner_spend_lock: core.owner_spend_lock,
        ml_kem768_public_key: core.ml_kem768_public_key,
        owner_authorization_commitment: core.owner_authorization_commitment,
        note_segment_input_link,
        recipient_segment_input_link,
    }
}

/// Emits the bounded source-opening constraints into a caller-owned context.
///
/// `transfer_statement_digest` and `shared_opaque_k` must be variables from that context. The
/// caller must bind the returned nullifier and both initial segment links to its one atomic
/// transfer/anchor relation.
pub(crate) fn constrain_source_spend_core_into<Value: IValue>(
    context: &mut Context<Value>,
    witness: SourceSpendWitness,
    transfer_statement_digest: &[Byte],
    shared_opaque_k: &[Byte],
) -> ConstrainedSourceSpendCore {
    assert_eq!(
        transfer_statement_digest.len(),
        SHA384_DIGEST_BYTES,
        "the shared source-core statement digest has fixed SHA-384 width"
    );
    assert_eq!(
        shared_opaque_k.len(),
        SHA384_DIGEST_BYTES,
        "the shared source-core separator has fixed SHA-384 width"
    );
    let core = constrain_source_spend_core_before_segment_links(context, witness);
    constrain_source_spend_core_segment_links(
        context,
        core,
        transfer_statement_digest,
        shared_opaque_k,
    )
}

/// Standalone source-core claim wrapper retained for the existing bounded component tests.
pub(super) fn source_spend_core_claim<Value: IValue>(
    context: &mut Context<Value>,
    witness: SourceSpendWitness,
    public: SourceSpendCorePublicInputs,
) -> [Var; N_RESERVED] {
    let core = constrain_source_spend_core_before_segment_links(context, witness);
    let statement = constant_bytes(context, &public.transfer_statement_digest);
    let shared_k = constant_bytes(context, &public.shared_opaque_k);
    let constrained =
        constrain_source_spend_core_segment_links(context, core, &statement, &shared_k);

    let expected_nullifier = constant_bytes(context, &public.nullifier);
    require_equal_bytes(context, &constrained.nullifier, &expected_nullifier);
    let expected_note_link = constant_bytes(context, &public.note_segment_input_link_commitment);
    require_equal_bytes(
        context,
        &constrained.note_segment_input_link,
        &expected_note_link,
    );
    let expected_recipient_link =
        constant_bytes(context, &public.recipient_segment_input_link_commitment);
    require_equal_bytes(
        context,
        &constrained.recipient_segment_input_link,
        &expected_recipient_link,
    );

    let claim_version = constant_bytes(context, &SOURCE_SPEND_CORE_CLAIM_VERSION.to_be_bytes());
    constrained_domain_hash_claim(
        context,
        SOURCE_SPEND_CORE_CLAIM_DOMAIN,
        &[
            &claim_version,
            &statement,
            &shared_k,
            &expected_nullifier,
            &expected_note_link,
            &expected_recipient_link,
        ],
    )
}

pub(super) fn constrain_recipient_record_membership<Value: IValue>(
    context: &mut Context<Value>,
    membership: RecipientMembershipWitness,
    expected_owner_spend_lock: &[Byte],
    expected_ml_kem768_public_key: &[Byte],
    expected_owner_authorization_commitment: &[Byte],
    expected_record_digest: &[Byte],
) -> Vec<Byte> {
    let (record_index, mut current) = constrain_recipient_record_leaf(
        context,
        membership,
        expected_owner_spend_lock,
        expected_ml_kem768_public_key,
        expected_owner_authorization_commitment,
        expected_record_digest,
    );
    let leaf_version = constant_bytes(
        context,
        &TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes(),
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
    current
}

/// Allocates and binds one immutable recipient record through its log leaf, but stops before its
/// 64-level membership path. The segmented source core uses this boundary to emit the recipient
/// record's edge-zero membership link.
fn constrain_recipient_record_leaf<Value: IValue>(
    context: &mut Context<Value>,
    membership: RecipientMembershipWitness,
    expected_owner_spend_lock: &[Byte],
    expected_ml_kem768_public_key: &[Byte],
    expected_owner_authorization_commitment: &[Byte],
    expected_record_digest: &[Byte],
) -> (Vec<Byte>, Vec<Byte>) {
    let record_index = private_bytes(context, &membership.record_index.to_be_bytes());
    let owner_spend_lock = private_bytes(context, &membership.owner_spend_lock);
    let ml_kem768_public_key = private_bytes(context, &membership.ml_kem768_public_key);
    let owner_authorization_commitment =
        private_bytes(context, &membership.owner_authorization_commitment);
    require_equal_bytes(context, &owner_spend_lock, expected_owner_spend_lock);
    require_equal_bytes(
        context,
        &ml_kem768_public_key,
        expected_ml_kem768_public_key,
    );
    require_equal_bytes(
        context,
        &owner_authorization_commitment,
        expected_owner_authorization_commitment,
    );

    constrain_recipient_record_leaf_from_bound_fields(
        context,
        record_index,
        &owner_spend_lock,
        &ml_kem768_public_key,
        &owner_authorization_commitment,
        expected_record_digest,
    )
}

/// Hash the canonical recipient record using the handles already bound to
/// the source opening and nullifier.
fn constrain_recipient_record_leaf_from_bound_fields<Value: IValue>(
    context: &mut Context<Value>,
    record_index: Vec<Byte>,
    owner_spend_lock: &[Byte],
    ml_kem768_public_key: &[Byte],
    owner_authorization_commitment: &[Byte],
    expected_record_digest: &[Byte],
) -> (Vec<Byte>, Vec<Byte>) {
    assert_eq!(record_index.len(), 8);
    assert_eq!(owner_spend_lock.len(), OWNER_SPEND_LOCK_BYTES);
    assert_eq!(ml_kem768_public_key.len(), ML_KEM768_PUBLIC_KEY_BYTES);
    assert_eq!(owner_authorization_commitment.len(), SHA384_DIGEST_BYTES);
    assert_eq!(expected_record_digest.len(), SHA384_DIGEST_BYTES);

    let record_version = constant_bytes(context, &TSP2_RECIPIENT_RECORD_VERSION.to_be_bytes());
    let mut record = Vec::with_capacity(RECIPIENT_RECORD_BYTES);
    record.extend_from_slice(&record_version);
    record.extend_from_slice(ml_kem768_public_key);
    record.extend_from_slice(owner_authorization_commitment);
    assert_eq!(record.len(), RECIPIENT_RECORD_BYTES);

    let map_key =
        constrained_domain_hash_bytes(context, RECIPIENT_REGISTRY_KEY_DOMAIN, &[owner_spend_lock]);
    let record_digest = constrained_domain_hash_bytes(
        context,
        RECIPIENT_REGISTRY_RECORD_DIGEST_DOMAIN,
        &[owner_spend_lock, &map_key, &record],
    );
    require_equal_bytes(context, &record_digest, expected_record_digest);

    let leaf_version = constant_bytes(
        context,
        &TSP2_RECIPIENT_RECORD_LOG_LEAF_VERSION.to_be_bytes(),
    );
    let current = constrained_domain_hash_bytes(
        context,
        RECIPIENT_RECORD_LOG_LEAF_DOMAIN,
        &[&leaf_version, &record_index, owner_spend_lock, &record],
    );
    (record_index, current)
}

/// Allocate one `u128` with little-endian arithmetic limbs. Reuse those handles
/// as big-endian bytes in the note commitment.
pub(super) fn private_value<Value: IValue>(
    context: &mut Context<Value>,
    value_atoms: [u16; LIMBS],
) -> ([U16Wrapper<Var>; LIMBS], Vec<Byte>) {
    let mut limbs = Vec::with_capacity(LIMBS);
    let mut encoded = Vec::with_capacity(LIMBS);
    for limb in value_atoms {
        let (limb, bytes) = private_u16_be(context, limb);
        limbs.push(limb);
        encoded.push(bytes);
    }
    let mut bytes = Vec::with_capacity(LIMBS * 2);
    for limb in encoded.into_iter().rev() {
        bytes.extend(limb);
    }
    let limbs = limbs
        .try_into()
        .expect("a fixed u128 source value has exactly eight limbs");
    (limbs, bytes)
}

pub(super) fn require_equal_bytes<Value: IValue>(
    context: &mut Context<Value>,
    left: &[Byte],
    right: &[Byte],
) {
    assert_eq!(left.len(), right.len());
    for (left, right) in left.iter().zip(right) {
        for (left, right) in left.iter().zip(right) {
            eq(context, *left, *right);
        }
    }
}

pub(super) fn source_spend_public_claim_reference(
    public: SourceSpendPublicInputs,
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = SOURCE_SPEND_CLAIM_VERSION.to_be_bytes();
    domain_hash_reference(
        SOURCE_SPEND_CLAIM_DOMAIN,
        &[
            &version,
            &public.transfer_statement_digest,
            &public.note_tree_root,
            &public.recipient_record_log_root,
            &public.nullifier,
        ],
    )
}

pub(super) fn source_spend_core_public_claim_reference(
    public: SourceSpendCorePublicInputs,
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = SOURCE_SPEND_CORE_CLAIM_VERSION.to_be_bytes();
    domain_hash_reference(
        SOURCE_SPEND_CORE_CLAIM_DOMAIN,
        &[
            &version,
            &public.transfer_statement_digest,
            &public.shared_opaque_k,
            &public.nullifier,
            &public.note_segment_input_link_commitment,
            &public.recipient_segment_input_link_commitment,
        ],
    )
}

pub(super) fn source_value_bytes(value_atoms: [u16; LIMBS]) -> [u8; LIMBS * 2] {
    let mut bytes = [0_u8; LIMBS * 2];
    for (offset, limb) in value_atoms.into_iter().rev().enumerate() {
        let start = offset * 2;
        bytes[start..start + 2].copy_from_slice(&limb.to_be_bytes());
    }
    bytes
}

pub(super) fn source_note_commitment_reference(
    witness: SourceSpendWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = TSP2_NOTE_OPENING_VERSION.to_be_bytes();
    let value = source_value_bytes(witness.value_atoms);
    domain_hash_reference(
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &version,
            &witness.creation_chain_id,
            &witness.creation_suite_binding_digest,
            &witness.note_id,
            &value,
            &witness.recipient_record_digest,
            &witness.owner_authorization_commitment,
            &witness.note_blinding,
        ],
    )
}

pub(super) fn source_creation_lineage_reference(
    witness: SourceSpendWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let mut lineage = [0_u8; CREATION_LINEAGE_BYTES];
    lineage[..2].copy_from_slice(&TSP2_CREATION_LINEAGE_VERSION.to_be_bytes());
    lineage[2..10].copy_from_slice(&witness.creation_admission_anchor_height.to_be_bytes());
    lineage[10..58].copy_from_slice(&witness.creation_admission_anchor_digest);
    lineage[58..].copy_from_slice(&witness.creation_suite_binding_digest);
    domain_hash_reference(TSP2_CREATION_LINEAGE_DOMAIN, &[&lineage])
}

pub(super) fn source_owner_authorization_commitment_reference(
    witness: SourceSpendWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let version = TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION.to_be_bytes();
    domain_hash_reference(
        TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
        &[
            &version,
            &witness.owner_authorization_secret,
            &witness.owner_spend_lock,
            &witness.ml_kem768_public_key,
        ],
    )
}

pub(crate) fn source_nullifier_reference(witness: SourceSpendWitness) -> [u8; SHA384_DIGEST_BYTES] {
    let version = TSP2_NOTE_NULLIFIER_VERSION.to_be_bytes();
    let leaf_index = witness.membership.leaf.leaf_index.to_be_bytes();
    domain_hash_reference(
        TSP2_NOTE_NULLIFIER_DOMAIN,
        &[
            &version,
            &witness.creation_chain_id,
            &witness.creation_suite_binding_digest,
            &leaf_index,
            &witness.note_id,
            &witness.membership.leaf.note_commitment,
            &witness.recipient_record_digest,
            &witness.owner_authorization_commitment,
            &witness.owner_authorization_secret,
        ],
    )
}

/// Core-generated synthetic data for the sibling tests. This supplies no network-finality
/// authentication and must never be used with wallet keys.
#[cfg(test)]
pub(crate) fn core_recovery_vector_sources_and_anchor() -> (
    [SourceSpendWitness; 2],
    AnchorWitness,
    [u8; SHA384_DIGEST_BYTES],
    [u8; SHA384_DIGEST_BYTES],
) {
    tests::vectors::recovery_vector_sources()
}

/// Two-recipient Core fixture, test-only and without finality authentication.
#[cfg(test)]
pub(crate) fn core_two_recipient_recovery_vector_sources_and_anchor() -> (
    [SourceSpendWitness; 2],
    AnchorWitness,
    [u8; SHA384_DIGEST_BYTES],
    [u8; SHA384_DIGEST_BYTES],
    RecipientMembershipWitness,
) {
    tests::vectors::two_recipient_vector_sources()
}
