use super::*;

pub(super) fn canonical_statement_bytes_reference(
    statement: FullRelationStatementContext,
    fee: [u8; LIMBS * 2],
    ordered_nullifiers: [[u8; SHA384_DIGEST_BYTES]; 2],
    output_note_commitments: [[u8; SHA384_DIGEST_BYTES]; 2],
    output_capsule_digests: [[u8; SHA384_DIGEST_BYTES]; 2],
) -> [u8; TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES] {
    let mut bytes = [0; TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES];
    let mut offset = 0;
    append_canonical_statement_field(
        &mut bytes,
        &mut offset,
        &TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes(),
    );
    append_canonical_statement_field(
        &mut bytes,
        &mut offset,
        &statement.protocol_version.to_be_bytes(),
    );
    append_canonical_statement_field(&mut bytes, &mut offset, &statement.chain_id);
    append_canonical_statement_field(&mut bytes, &mut offset, &statement.rules_hash);
    append_canonical_statement_field(&mut bytes, &mut offset, &statement.suite_binding_digest);
    append_canonical_statement_field(&mut bytes, &mut offset, &statement.resource_schedule_digest);
    append_canonical_statement_field(
        &mut bytes,
        &mut offset,
        &statement.valid_from_height.to_be_bytes(),
    );
    append_canonical_statement_field(
        &mut bytes,
        &mut offset,
        &statement.valid_until_height.to_be_bytes(),
    );
    append_canonical_statement_field(&mut bytes, &mut offset, &fee);
    append_canonical_statement_field(&mut bytes, &mut offset, &statement.intent_nonce);
    append_canonical_statement_field(
        &mut bytes,
        &mut offset,
        &statement.historic_anchor.height.to_be_bytes(),
    );
    append_canonical_statement_field(&mut bytes, &mut offset, &statement.historic_anchor.cut_id);
    append_canonical_statement_field(
        &mut bytes,
        &mut offset,
        &statement.historic_anchor.state_root,
    );
    append_canonical_statement_field(
        &mut bytes,
        &mut offset,
        &statement.historic_anchor.private_state_root,
    );
    for nullifier in ordered_nullifiers {
        append_canonical_statement_field(&mut bytes, &mut offset, &nullifier);
    }
    for (note_commitment, capsule_digest) in output_note_commitments
        .into_iter()
        .zip(output_capsule_digests)
    {
        append_canonical_statement_field(&mut bytes, &mut offset, &note_commitment);
        append_canonical_statement_field(&mut bytes, &mut offset, &capsule_digest);
    }
    assert_eq!(offset, TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES);
    bytes
}

/// Test-only oracle for an independently materialized public-boundary table.
///
/// The boundary table must reconstruct its bytes itself; tests use this only to detect a grammar
/// drift.
#[cfg(test)]
pub(crate) fn canonical_statement_bytes_reference_for_test(
    statement: FullRelationStatementContext,
    fee: [u8; LIMBS * 2],
    ordered_nullifiers: [[u8; SHA384_DIGEST_BYTES]; 2],
    output_note_commitments: [[u8; SHA384_DIGEST_BYTES]; 2],
    output_capsule_digests: [[u8; SHA384_DIGEST_BYTES]; 2],
) -> [u8; TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES] {
    canonical_statement_bytes_reference(
        statement,
        fee,
        ordered_nullifiers,
        output_note_commitments,
        output_capsule_digests,
    )
}

fn append_canonical_statement_field(
    bytes: &mut [u8; TSP2_PUBLIC_TRANSFER_STATEMENT_BYTES],
    offset: &mut usize,
    field: &[u8],
) {
    let end = offset
        .checked_add(field.len())
        .expect("fixed canonical statement offset cannot overflow");
    bytes[*offset..end].copy_from_slice(field);
    *offset = end;
}

/// Reconstructs the one fixed TSP-2 transfer-intent binding used by both the
/// monolithic relation and the test-only fixed-role fixture.
/// Keeping this crate-visible avoids a second host-side digest grammar.
pub(crate) fn transfer_intent_reference(
    statement: FullRelationStatementContext,
    fee: [u8; LIMBS * 2],
    ordered_nullifiers: [[u8; SHA384_DIGEST_BYTES]; 2],
) -> [u8; SHA384_DIGEST_BYTES] {
    transfer_intent_reference_for_statement_version(
        TSP2_PUBLIC_TRANSFER_STATEMENT_VERSION,
        statement,
        fee,
        ordered_nullifiers,
    )
}

pub(super) fn transfer_intent_reference_for_statement_version(
    statement_version: u16,
    statement: FullRelationStatementContext,
    fee: [u8; LIMBS * 2],
    ordered_nullifiers: [[u8; SHA384_DIGEST_BYTES]; 2],
) -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(
        TSP2_TRANSFER_INTENT_DOMAIN,
        &[
            &TSP2_TRANSFER_INTENT_VERSION.to_be_bytes(),
            &statement_version.to_be_bytes(),
            &statement.protocol_version.to_be_bytes(),
            &statement.chain_id,
            &statement.rules_hash,
            &statement.suite_binding_digest,
            &statement.valid_from_height.to_be_bytes(),
            &statement.valid_until_height.to_be_bytes(),
            &fee,
            &statement.intent_nonce,
            &ordered_nullifiers[0],
            &ordered_nullifiers[1],
        ],
    )
}

pub(crate) fn output_note_id_reference(
    intent_id: [u8; SHA384_DIGEST_BYTES],
    output_index: u8,
) -> [u8; SHA384_DIGEST_BYTES] {
    assert!(output_index <= 1, "TSP-2 has exactly two output positions");
    domain_hash_reference(
        TSP2_NOTE_ID_DOMAIN,
        &[
            &TSP2_NOTE_ID_VERSION.to_be_bytes(),
            &intent_id,
            &[output_index],
        ],
    )
}

pub(crate) fn output_note_commitment_reference(
    creation_chain_id: [u8; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    output: FullRelationOutputWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let value = value_bytes(output.value_atoms);
    domain_hash_reference(
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &TSP2_NOTE_OPENING_VERSION.to_be_bytes(),
            &creation_chain_id,
            &creation_suite_binding_digest,
            &output.note_id,
            &value,
            &output.recipient_record_digest,
            &output.owner_authorization_commitment,
            &output.note_blinding,
        ],
    )
}

pub(crate) fn output_capsule_digest_reference(
    creation_chain_id: [u8; SHA384_DIGEST_BYTES],
    creation_suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    note_commitment: [u8; SHA384_DIGEST_BYTES],
    output: FullRelationOutputWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(
        TSP2_CAPSULE_DIGEST_DOMAIN,
        &[
            &TSP2_CAPSULE_VERSION.to_be_bytes(),
            &TSP2_CAPSULE_SUITE_ID.to_be_bytes(),
            &creation_chain_id,
            &creation_suite_binding_digest,
            &note_commitment,
            &output.capsule_bytes,
        ],
    )
}

pub(crate) fn resource_schedule_digest_reference(
    schedule: FullRelationResourceScheduleWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(
        TSP2_RESOURCE_SCHEDULE_DIGEST_DOMAIN,
        &[&schedule.canonical_bytes],
    )
}

pub(super) fn value_at_least_floor_reference(
    value: [u16; LIMBS],
    minimum_note_value_atoms: [u16; LIMBS],
) -> bool {
    for index in (0..LIMBS).rev() {
        if value[index] != minimum_note_value_atoms[index] {
            return value[index] > minimum_note_value_atoms[index];
        }
    }
    true
}

pub(super) fn creation_lineage_bytes(
    source: FullRelationSourceWitness,
) -> [u8; CREATION_LINEAGE_BYTES] {
    let mut bytes = [0; CREATION_LINEAGE_BYTES];
    bytes[..2].copy_from_slice(&TSP2_CREATION_LINEAGE_VERSION.to_be_bytes());
    bytes[2..10].copy_from_slice(&source.creation_admission_anchor_height.to_be_bytes());
    bytes[10..58].copy_from_slice(&source.creation_admission_anchor_digest);
    bytes[58..].copy_from_slice(&source.creation_suite_binding_digest);
    bytes
}

pub(super) fn note_commitment_reference(
    source: FullRelationSourceWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let value = value_bytes(source.value_atoms);
    domain_hash_reference(
        TSP2_NOTE_COMMITMENT_DOMAIN,
        &[
            &TSP2_NOTE_OPENING_VERSION.to_be_bytes(),
            &source.creation_chain_id,
            &source.creation_suite_binding_digest,
            &source.note_id,
            &value,
            &source.recipient_record_digest,
            &source.owner_authorization_commitment,
            &source.note_blinding,
        ],
    )
}

pub(super) fn creation_lineage_commitment_reference(
    source: FullRelationSourceWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    let lineage = creation_lineage_bytes(source);
    domain_hash_reference(TSP2_CREATION_LINEAGE_DOMAIN, &[&lineage])
}

pub(super) fn owner_authorization_commitment_reference(
    source: FullRelationSourceWitness,
) -> [u8; SHA384_DIGEST_BYTES] {
    domain_hash_reference(
        TSP2_OWNER_AUTHORIZATION_COMMITMENT_DOMAIN,
        &[
            &TSP2_OWNER_AUTHORIZATION_COMMITMENT_VERSION.to_be_bytes(),
            &source.owner_authorization_secret,
            &source.owner_spend_lock,
            &source.ml_kem768_public_key,
        ],
    )
}

pub(super) fn nullifier_reference(source: FullRelationSourceWitness) -> [u8; SHA384_DIGEST_BYTES] {
    let leaf_index = source.membership.leaf.leaf_index.to_be_bytes();
    domain_hash_reference(
        TSP2_NOTE_NULLIFIER_DOMAIN,
        &[
            &TSP2_NOTE_NULLIFIER_VERSION.to_be_bytes(),
            &source.creation_chain_id,
            &source.creation_suite_binding_digest,
            &leaf_index,
            &source.note_id,
            &source.membership.leaf.note_commitment,
            &source.recipient_record_digest,
            &source.owner_authorization_commitment,
            &source.owner_authorization_secret,
        ],
    )
}

#[cfg(test)]
pub(crate) fn qualification_fixture() -> FullRelationWitness {
    tests::fixture()
}
