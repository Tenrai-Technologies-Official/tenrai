use super::*;

/// Binds both source paths and both recipient paths to the private TSP-2 extension root already
/// committed by the canonical public statement.
///
/// The surrounding consensus path must still authenticate that statement anchor to a finalized
/// state. Within the relation, however, this prevents a proof from mixing a source from one note
/// tree or a recipient record from another registry snapshot.
pub(super) fn constrain_historic_anchor<Value: IValue>(
    context: &mut Context<Value>,
    anchor: AnchorWitness,
    sources: [&ConstrainedSource; 2],
    outputs: [&ConstrainedOutput; 2],
    expected_private_state_root: &[Byte],
) {
    let source_records = [
        constrain_recipient_membership_into(
            context,
            anchor.source_recipients[0],
            Some(&sources[0].owner_spend_lock),
            Some(&sources[0].ml_kem768_public_key),
            &sources[0].owner_authorization_commitment,
            &sources[0].recipient_record_digest,
        ),
        constrain_recipient_membership_into(
            context,
            anchor.source_recipients[1],
            Some(&sources[1].owner_spend_lock),
            Some(&sources[1].ml_kem768_public_key),
            &sources[1].owner_authorization_commitment,
            &sources[1].recipient_record_digest,
        ),
    ];
    let output_records = [
        constrain_recipient_membership_into(
            context,
            anchor.output_recipients[0],
            None,
            None,
            &outputs[0].owner_authorization_commitment,
            &outputs[0].recipient_record_digest,
        ),
        constrain_recipient_membership_into(
            context,
            anchor.output_recipients[1],
            None,
            None,
            &outputs[1].owner_authorization_commitment,
            &outputs[1].recipient_record_digest,
        ),
    ];
    for record_root in [
        &source_records[1].root,
        &output_records[0].root,
        &output_records[1].root,
    ] {
        require_equal_bytes(context, &source_records[0].root, record_root);
    }

    // Reuse the anchor-root path from the bounded source splice.
    // Pass the root and index wires constrained above
    // to keep the path bound to the same opening.
    let note_leaf_indices = [&sources[0].leaf_index[..], &sources[1].leaf_index[..]];
    let recipient_record_indices = [
        &source_records[0].record_index[..],
        &source_records[1].record_index[..],
        &output_records[0].record_index[..],
        &output_records[1].record_index[..],
    ];
    constrain_anchor_from_roots(
        context,
        anchor,
        &sources[0].root,
        &note_leaf_indices,
        &source_records[0].root,
        &recipient_record_indices,
        expected_private_state_root,
    );
}

/// Constrains the TSP-2 state-extension root from caller-owned constrained note and
/// recipient-record roots.
///
/// The helper does not create, verify, or compose a standalone proof.
pub(crate) fn constrain_anchor_from_roots<Value: IValue>(
    context: &mut Context<Value>,
    anchor: AnchorWitness,
    note_tree_root: &[Byte],
    note_leaf_indices: &[&[Byte]],
    recipient_record_log_root: &[Byte],
    recipient_record_indices: &[&[Byte]],
    expected_private_state_root: &[Byte],
) {
    assert_eq!(note_tree_root.len(), SHA384_DIGEST_BYTES);
    assert_eq!(recipient_record_log_root.len(), SHA384_DIGEST_BYTES);
    assert_eq!(expected_private_state_root.len(), SHA384_DIGEST_BYTES);

    let note_tree_cursor = private_bytes(context, &anchor.note_tree_cursor.to_be_bytes());
    for &leaf_index in note_leaf_indices {
        require_u128_strictly_greater_than_u64(context, &note_tree_cursor, leaf_index);
    }
    let recipient_record_log_cursor =
        private_bytes(context, &anchor.recipient_record_log_cursor.to_be_bytes());
    for &record_index in recipient_record_indices {
        require_u128_strictly_greater_than_u64(context, &recipient_record_log_cursor, record_index);
    }

    let note_tree_state_version =
        constant_bytes(context, &TSP2_NOTE_TREE_STATE_VERSION.to_be_bytes());
    let note_tree_descriptor = constant_bytes(context, &note_tree_descriptor_digest());
    let note_tree_depth = constant_bytes(context, &[TREE_DEPTH as u8]);
    let note_tree_frontier = private_hash_frontier(context, &anchor.note_tree_frontier);
    let note_tree_state = constrained_domain_hash_bytes(
        context,
        NOTE_TREE_STATE_DOMAIN,
        &[
            &note_tree_state_version,
            &note_tree_descriptor,
            &note_tree_depth,
            &note_tree_depth,
            note_tree_root,
            &note_tree_cursor,
            &note_tree_frontier,
        ],
    );
    let private_note_log_state_version =
        constant_bytes(context, &TSP2_PRIVATE_NOTE_LOG_STATE_VERSION.to_be_bytes());
    let private_note_log_descriptor =
        constant_bytes(context, &private_note_log_descriptor_digest());
    let recovery_log_state_commitment =
        private_bytes(context, &anchor.recovery_log_state_commitment);
    let private_note_log_state = constrained_domain_hash_bytes(
        context,
        PRIVATE_NOTE_LOG_STATE_DOMAIN,
        &[
            &private_note_log_state_version,
            &private_note_log_descriptor,
            &note_tree_state,
            &recovery_log_state_commitment,
        ],
    );

    let recipient_record_log_state_version = constant_bytes(
        context,
        &TSP2_RECIPIENT_RECORD_LOG_STATE_VERSION.to_be_bytes(),
    );
    let recipient_record_log_descriptor =
        constant_bytes(context, &recipient_record_log_descriptor_digest());
    let recipient_record_log_depth = constant_bytes(context, &[TREE_DEPTH as u8]);
    let recipient_record_log_frontier =
        private_hash_frontier(context, &anchor.recipient_record_log_frontier);
    let mut recipient_record_log_state_bytes = Vec::with_capacity(RECIPIENT_LOG_STATE_BYTES);
    recipient_record_log_state_bytes.extend_from_slice(&recipient_record_log_state_version);
    recipient_record_log_state_bytes.extend_from_slice(&recipient_record_log_descriptor);
    recipient_record_log_state_bytes.extend_from_slice(&recipient_record_log_depth);
    recipient_record_log_state_bytes.extend_from_slice(&recipient_record_log_depth);
    recipient_record_log_state_bytes.extend_from_slice(recipient_record_log_root);
    recipient_record_log_state_bytes.extend_from_slice(&recipient_record_log_cursor);
    recipient_record_log_state_bytes.extend_from_slice(&recipient_record_log_frontier);
    assert_eq!(
        recipient_record_log_state_bytes.len(),
        RECIPIENT_LOG_STATE_BYTES
    );
    let recipient_record_log_state = constrained_domain_hash_bytes(
        context,
        RECIPIENT_RECORD_LOG_STATE_DOMAIN,
        &[&recipient_record_log_state_bytes],
    );
    let recipient_registry_version = constant_bytes(
        context,
        &TSP2_RECIPIENT_REGISTRY_BUNDLE_VERSION.to_be_bytes(),
    );
    let recipient_registry_descriptor =
        constant_bytes(context, &recipient_registry_descriptor_digest());
    let recipient_registry_index_root =
        private_bytes(context, &anchor.recipient_registry_index_root);
    let recipient_registry_bundle = constrained_domain_hash_bytes(
        context,
        RECIPIENT_REGISTRY_BUNDLE_DOMAIN,
        &[
            &recipient_registry_version,
            &recipient_registry_descriptor,
            &recipient_registry_index_root,
            &recipient_record_log_state,
        ],
    );
    let extension_version =
        constant_bytes(context, &TSP2_STATE_EXTENSION_FORMAT_VERSION.to_be_bytes());
    let permanent_nullifier_root = private_bytes(context, &anchor.permanent_nullifier_root);
    let inbox_root = private_bytes(context, &anchor.inbox_root);
    let compute_root = private_bytes(context, &anchor.compute_root);
    let mut extension_bytes = Vec::with_capacity(2 + (5 * SHA384_DIGEST_BYTES));
    extension_bytes.extend_from_slice(&extension_version);
    extension_bytes.extend_from_slice(&private_note_log_state);
    extension_bytes.extend_from_slice(&permanent_nullifier_root);
    extension_bytes.extend_from_slice(&inbox_root);
    extension_bytes.extend_from_slice(&recipient_registry_bundle);
    extension_bytes.extend_from_slice(&compute_root);
    assert_eq!(extension_bytes.len(), 2 + (5 * SHA384_DIGEST_BYTES));
    let extension_root =
        constrained_domain_hash_bytes(context, STATE_EXTENSION_ROOT_DOMAIN, &[&extension_bytes]);
    require_equal_bytes(context, &extension_root, expected_private_state_root);
}

fn private_hash_frontier<Value: IValue>(
    context: &mut Context<Value>,
    frontier: &[[u8; SHA384_DIGEST_BYTES]; TREE_DEPTH],
) -> Vec<Byte> {
    let mut bytes = Vec::with_capacity(TREE_DEPTH * SHA384_DIGEST_BYTES);
    for hash in frontier {
        bytes.extend(private_bytes(context, hash));
    }
    bytes
}

/// Requires `cursor > index` for a private fixed-width big-endian index.
/// The strict comparison is part of the relation so an otherwise valid path
/// cannot spend a leaf or registry record beyond the committed append cursor.
pub(super) fn require_u128_strictly_greater_than_u64<Value: IValue>(
    context: &mut Context<Value>,
    cursor: &[Byte],
    index: &[Byte],
) {
    assert_eq!(cursor.len(), 16);
    assert_eq!(index.len(), 8);
    let one = context.one();
    let zero = context.zero();
    let mut still_equal = one;
    let mut greater = zero;
    for (byte_index, cursor_byte) in cursor.iter().enumerate() {
        for bit_index in 0..8 {
            let cursor_bit = cursor_byte[bit_index];
            let index_bit = if byte_index < 8 {
                zero
            } else {
                index[byte_index - 8][bit_index]
            };
            let not_index = eval!(context, (one) - (index_bit));
            let cursor_greater_at_bit = eval!(context, (cursor_bit) * (not_index));
            let became_greater = eval!(context, (still_equal) * (cursor_greater_at_bit));
            let overlap = eval!(context, (greater) * (became_greater));
            let greater_sum = eval!(context, (greater) + (became_greater));
            greater = eval!(context, (greater_sum) - (overlap));

            let both_set = eval!(context, (cursor_bit) * (index_bit));
            let twice_both_set = eval!(context, (both_set) + (both_set));
            let bit_sum = eval!(context, (cursor_bit) + (index_bit));
            let differs = eval!(context, (bit_sum) - (twice_both_set));
            let equal_at_bit = eval!(context, (one) - (differs));
            still_equal = eval!(context, (still_equal) * (equal_at_bit));
        }
    }
    eq(context, greater, one);
}

/// Requires two private, fixed-width big-endian note indices to differ.
///
/// A source leaf can only be spent once in a transfer relation. Membership and nullifier hashing
/// already make a different opening at the same leaf infeasible, but this explicit constraint rules
/// out the duplicate-source construction without relying on the outer parser or on collision
/// resistance as an admission check.
pub(crate) fn require_u64_distinct<Value: IValue>(
    context: &mut Context<Value>,
    first: &[Byte],
    second: &[Byte],
) {
    assert_eq!(first.len(), 8);
    assert_eq!(second.len(), 8);
    let one = context.one();
    let zero = context.zero();
    let mut equal = one;
    for (first_byte, second_byte) in first.iter().zip(second) {
        for (first_bit, second_bit) in first_byte.iter().zip(second_byte) {
            let first_bit = *first_bit;
            let second_bit = *second_bit;
            let both_set = eval!(context, (first_bit) * (second_bit));
            let twice_both_set = eval!(context, (both_set) + (both_set));
            let bit_sum = eval!(context, (first_bit) + (second_bit));
            let differs = eval!(context, (bit_sum) - (twice_both_set));
            let equal_at_bit = eval!(context, (one) - (differs));
            equal = eval!(context, (equal) * (equal_at_bit));
        }
    }
    eq(context, equal, zero);
}

/// Requires `first < second` for two same-width big-endian byte strings.
///
/// The two public nullifier slots use this as their canonical ordering rule. It is a relation
/// constraint as well as a parser rule: the proof path must not admit a reverse ordering because
/// the host path happened to reject it before building an assignment.
pub(crate) fn require_bytes_strictly_ascending<Value: IValue>(
    context: &mut Context<Value>,
    first: &[Byte],
    second: &[Byte],
) {
    assert_eq!(first.len(), second.len());
    let one = context.one();
    let zero = context.zero();
    let mut still_equal = one;
    let mut less = zero;
    for (first_byte, second_byte) in first.iter().zip(second) {
        for (first_bit, second_bit) in first_byte.iter().zip(second_byte) {
            let first_bit = *first_bit;
            let second_bit = *second_bit;
            let not_first = eval!(context, (one) - (first_bit));
            let first_less_at_bit = eval!(context, (not_first) * (second_bit));
            let became_less = eval!(context, (still_equal) * (first_less_at_bit));
            let overlap = eval!(context, (less) * (became_less));
            let less_sum = eval!(context, (less) + (became_less));
            less = eval!(context, (less_sum) - (overlap));

            let both_set = eval!(context, (first_bit) * (second_bit));
            let twice_both_set = eval!(context, (both_set) + (both_set));
            let bit_sum = eval!(context, (first_bit) + (second_bit));
            let differs = eval!(context, (bit_sum) - (twice_both_set));
            let equal_at_bit = eval!(context, (one) - (differs));
            still_equal = eval!(context, (still_equal) * (equal_at_bit));
        }
    }
    eq(context, less, one);
}

/// Requires `first <= second` for two same-width big-endian byte strings.
///
/// Resource caps are private schedule fields, so this comparison belongs in
/// the relation rather than in a host-only schedule parser.  In contrast to
/// [`require_bytes_strictly_ascending`], equality is permitted here for a
/// transfer cap and its cut cap, or for a proof/wire pair.
pub(super) fn require_bytes_not_greater<Value: IValue>(
    context: &mut Context<Value>,
    first: &[Byte],
    second: &[Byte],
) {
    assert_eq!(first.len(), second.len());
    let one = context.one();
    let zero = context.zero();
    let mut still_equal = one;
    let mut greater = zero;
    for (first_byte, second_byte) in first.iter().zip(second) {
        for (first_bit, second_bit) in first_byte.iter().zip(second_byte) {
            let first_bit = *first_bit;
            let second_bit = *second_bit;
            let not_second = eval!(context, (one) - (second_bit));
            let first_greater_at_bit = eval!(context, (first_bit) * (not_second));
            let became_greater = eval!(context, (still_equal) * (first_greater_at_bit));
            let overlap = eval!(context, (greater) * (became_greater));
            let greater_sum = eval!(context, (greater) + (became_greater));
            greater = eval!(context, (greater_sum) - (overlap));

            let both_set = eval!(context, (first_bit) * (second_bit));
            let twice_both_set = eval!(context, (both_set) + (both_set));
            let bit_sum = eval!(context, (first_bit) + (second_bit));
            let differs = eval!(context, (bit_sum) - (twice_both_set));
            let equal_at_bit = eval!(context, (one) - (differs));
            still_equal = eval!(context, (still_equal) * (equal_at_bit));
        }
    }
    eq(context, greater, zero);
}

/// Requires two fixed-width byte strings to differ inside the relation.
///
/// The public statement grammar treats duplicate output commitments or capsule digests as
/// malformed. The relation cannot delegate that rule to collision resistance or to an outer
/// statement parser: both output slots are part of the same private transfer, so their inequality
/// is an explicit constraint of the witness itself.
pub(crate) fn require_bytes_distinct<Value: IValue>(
    context: &mut Context<Value>,
    first: &[Byte],
    second: &[Byte],
) {
    assert_eq!(first.len(), second.len());
    let one = context.one();
    let zero = context.zero();
    let mut equal = one;
    for (first_byte, second_byte) in first.iter().zip(second) {
        for (first_bit, second_bit) in first_byte.iter().zip(second_byte) {
            let first_bit = *first_bit;
            let second_bit = *second_bit;
            let both_set = eval!(context, (first_bit) * (second_bit));
            let twice_both_set = eval!(context, (both_set) + (both_set));
            let bit_sum = eval!(context, (first_bit) + (second_bit));
            let differs = eval!(context, (bit_sum) - (twice_both_set));
            let equal_at_bit = eval!(context, (one) - (differs));
            equal = eval!(context, (equal) * (equal_at_bit));
        }
    }
    eq(context, equal, zero);
}

pub(super) fn constrain_nonzero_capsule_digest<Value: IValue>(
    context: &mut Context<Value>,
    digest: &[Byte],
) {
    assert_eq!(digest.len(), SHA384_DIGEST_BYTES);
    let zero = constant_bytes(context, &[0; SHA384_DIGEST_BYTES]);
    require_bytes_distinct(context, digest, &zero);
}

pub(super) fn private_value<Value: circuits::ivalue::IValue>(
    context: &mut Context<Value>,
    value: [u16; LIMBS],
) -> ([U16Wrapper<Var>; LIMBS], Vec<Byte>) {
    let mut limbs = Vec::with_capacity(LIMBS);
    let mut encoded_limbs = Vec::with_capacity(LIMBS);
    for limb in value {
        let (limb, encoded) = private_u16_be(context, limb);
        limbs.push(limb);
        encoded_limbs.push(encoded);
    }

    let mut bytes = Vec::with_capacity(LIMBS * 2);
    for encoded in encoded_limbs.into_iter().rev() {
        bytes.extend(encoded);
    }
    let limbs = limbs
        .try_into()
        .expect("a fixed u128 value has exactly eight limbs");
    (limbs, bytes)
}

pub(super) fn bind_claim_to_public_output<Value: circuits::ivalue::IValue>(
    context: &mut Context<Value>,
    claim: [Var; N_RESERVED],
    public_output: [Var; N_RESERVED],
) {
    for (derived, public) in claim.into_iter().zip(public_output) {
        eq(context, derived, public);
    }
}

pub(crate) fn require_equal_bytes<Value: circuits::ivalue::IValue>(
    context: &mut Context<Value>,
    left: &[Byte],
    right: &[Byte],
) {
    assert_eq!(left.len(), right.len());
    for (left, right) in left.iter().zip(right) {
        require_equal_byte(context, left, right);
    }
}

pub(super) fn require_equal_byte<Value: circuits::ivalue::IValue>(
    context: &mut Context<Value>,
    left: &Byte,
    right: &Byte,
) {
    for (left, right) in left.iter().zip(right) {
        eq(context, *left, *right);
    }
}

/// The canonical big-endian bytes of a `u128` given in little-endian limbs.
pub(crate) fn value_bytes(limbs: [u16; LIMBS]) -> [u8; LIMBS * 2] {
    let mut bytes = [0; LIMBS * 2];
    for (output_index, limb) in limbs.into_iter().rev().enumerate() {
        let offset = output_index * 2;
        bytes[offset..offset + 2].copy_from_slice(&limb.to_be_bytes());
    }
    bytes
}
