use super::*;
use crate::relation::full::{
    FullRelationHistoricAnchor, FullRelationStatementContext,
    canonical_statement_bytes_reference_for_test, full_relation_sha384_batch_witness,
    public_inputs_reference, qualification_fixture,
};
use crate::{balance::Tsp2StatementDigestBinding, hash::sha384::digest_bytes_to_claim};
use circuits::{context::FinalizedContext, ivalue::NoValue, ops::Guess};

fn patterned<const N: usize>(seed: u8) -> [u8; N] {
    std::array::from_fn(|index| seed.wrapping_add(u8::try_from(index).unwrap()))
}

fn fields_without_digest() -> FullRelationDirectPublicBoundaryFields {
    FullRelationDirectPublicBoundaryFields {
        expected_statement_digest: [0; SHA384_DIGEST_BYTES],
        protocol_version: 0x0204,
        chain_id: patterned(0x01),
        rules_hash: patterned(0x31),
        suite_binding_digest: patterned(0x61),
        resource_schedule_digest: patterned(0x91),
        valid_from_height: 0x0102_0304_0506_0708,
        valid_until_height: 0x1112_1314_1516_1718,
        fee_atoms_be: patterned(0xa1),
        intent_nonce: patterned(0xb1),
        historic_anchor: FullRelationDirectPublicHistoricAnchor {
            height: 0x2122_2324_2526_2728,
            cut_id: patterned(0xc1),
            state_root: patterned(0xd1),
            private_state_root: patterned(0xe1),
        },
        ordered_nullifiers: [patterned(0x01), patterned(0x81)],
        output_note_commitments: [patterned(0x21), patterned(0x51)],
        output_capsule_digests: [patterned(0x41), patterned(0x71)],
    }
}

fn fields() -> FullRelationDirectPublicBoundaryFields {
    let mut fields = fields_without_digest();
    let bytes = canonical_statement_bytes(fields);
    fields.expected_statement_digest =
        domain_hash_reference(PUBLIC_TRANSFER_STATEMENT_DOMAIN, &[&bytes]);
    fields
}

fn decode_test_hex<const N: usize>(text: &str) -> [u8; N] {
    let text = text.trim().as_bytes();
    assert_eq!(text.len(), N * 2);
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => panic!("test vector must use lowercase hexadecimal"),
    };
    std::array::from_fn(|index| (digit(text[2 * index]) << 4) | digit(text[2 * index + 1]))
}

/// Cross-check the separate Core serializer and the existing circuit boundary using a shared,
/// reproducible Core-checked synthetic vector. The patterned anchor and suite digest do not
/// authenticate finality or qualify a proof profile.
#[test]
fn core_statement_vector_binds_the_boundary_and_digest_claim() {
    let core_bytes = decode_test_hex::<PUBLIC_TRANSFER_STATEMENT_BYTES>(include_str!(
        "../../../../../../protocol/test-vectors/tsp2-core-public-statement.hex"
    ));
    let core_digest = decode_test_hex::<SHA384_DIGEST_BYTES>(include_str!(
        "../../../../../../protocol/test-vectors/tsp2-core-public-statement-digest.hex"
    ));
    let mut fields = fields_without_digest();
    fields.valid_until_height = fields.valid_from_height + 11;
    fields.historic_anchor.height = fields.valid_from_height + 3;
    fields.expected_statement_digest = core_digest;
    let boundary = FullRelationDirectPublicBoundary::from_verifier_fields(fields)
        .expect("the typed laboratory fields must reproduce the Core statement digest");
    assert_eq!(boundary.bytes(), &core_bytes);
    assert_eq!(boundary.statement_digest(), &core_digest);

    let mut context = Context::<QM31>::new(N_RESERVED);
    let constrained = constrain_full_relation_direct_public_boundary_into(&mut context, &boundary);
    let claim = digest_bytes_to_claim(&mut context, &constrained.statement_digest);
    let expected = Tsp2StatementDigestBinding::from_sha384_digest(core_digest)
        .words()
        .guess(&mut context);
    for (actual, expected) in claim.into_iter().zip(expected.iter().copied()) {
        eq(&mut context, actual, expected);
    }
    context.set_outputs(&expected);
    assert!(context.finalize(false).is_circuit_valid());

    let mut mutations = [fields; 4];
    mutations[0].chain_id[0] ^= 1;
    mutations[1].resource_schedule_digest[0] ^= 1;
    mutations[2].historic_anchor.private_state_root[0] ^= 1;
    mutations[3].output_capsule_digests[1][0] ^= 1;
    for changed in mutations {
        assert_eq!(
            FullRelationDirectPublicBoundary::from_verifier_fields(changed),
            Err(FullRelationDirectPublicBoundaryError::StatementDigestMismatch)
        );
    }
}

/// Independent append-style reference used only as a test oracle. The
/// constructor itself writes to fixed canonical offsets.
fn reference_bytes(
    fields: FullRelationDirectPublicBoundaryFields,
) -> [u8; PUBLIC_TRANSFER_STATEMENT_BYTES] {
    let mut out = Vec::with_capacity(PUBLIC_TRANSFER_STATEMENT_BYTES);
    out.extend_from_slice(&PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes());
    out.extend_from_slice(&fields.protocol_version.to_be_bytes());
    out.extend_from_slice(&fields.chain_id);
    out.extend_from_slice(&fields.rules_hash);
    out.extend_from_slice(&fields.suite_binding_digest);
    out.extend_from_slice(&fields.resource_schedule_digest);
    out.extend_from_slice(&fields.valid_from_height.to_be_bytes());
    out.extend_from_slice(&fields.valid_until_height.to_be_bytes());
    out.extend_from_slice(&fields.fee_atoms_be);
    out.extend_from_slice(&fields.intent_nonce);
    out.extend_from_slice(&fields.historic_anchor.height.to_be_bytes());
    out.extend_from_slice(&fields.historic_anchor.cut_id);
    out.extend_from_slice(&fields.historic_anchor.state_root);
    out.extend_from_slice(&fields.historic_anchor.private_state_root);
    for nullifier in fields.ordered_nullifiers {
        out.extend_from_slice(&nullifier);
    }
    for (note_commitment, capsule_digest) in fields
        .output_note_commitments
        .into_iter()
        .zip(fields.output_capsule_digests)
    {
        out.extend_from_slice(&note_commitment);
        out.extend_from_slice(&capsule_digest);
    }
    out.try_into()
        .expect("fixed TSP-2 public statement has exactly 700 bytes")
}

fn existing_reference_bytes(
    fields: FullRelationDirectPublicBoundaryFields,
) -> [u8; PUBLIC_TRANSFER_STATEMENT_BYTES] {
    canonical_statement_bytes_reference_for_test(
        FullRelationStatementContext {
            chain_id: fields.chain_id,
            suite_binding_digest: fields.suite_binding_digest,
            protocol_version: fields.protocol_version,
            rules_hash: fields.rules_hash,
            resource_schedule_digest: fields.resource_schedule_digest,
            valid_from_height: fields.valid_from_height,
            valid_until_height: fields.valid_until_height,
            intent_nonce: fields.intent_nonce,
            historic_anchor: FullRelationHistoricAnchor {
                height: fields.historic_anchor.height,
                cut_id: fields.historic_anchor.cut_id,
                state_root: fields.historic_anchor.state_root,
                private_state_root: fields.historic_anchor.private_state_root,
            },
        },
        fields.fee_atoms_be,
        fields.ordered_nullifiers,
        fields.output_note_commitments,
        fields.output_capsule_digests,
    )
}

/// Builds the typed direct-boundary fields from the generic relation's fixture and
/// its canonical SHA-384 batch.
fn qualification_fixture_boundary_fields() -> (
    FullRelationDirectPublicBoundaryFields,
    [u8; PUBLIC_TRANSFER_STATEMENT_BYTES],
    [u8; SHA384_DIGEST_BYTES],
    [[u8; SHA384_DIGEST_BYTES]; NULLIFIER_SLOTS],
) {
    fn fixed<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
        bytes
            .get(offset..offset + N)
            .expect("the generic TSP-2 statement field is in range")
            .try_into()
            .expect("the generic TSP-2 statement field has its declared width")
    }

    let witness = qualification_fixture();
    let generic_public = public_inputs_reference(witness);
    let batch = full_relation_sha384_batch_witness(witness, generic_public)
        .expect("the generic qualification fixture builds its canonical SHA-384 batch");
    let statement_ordinal = batch
        .plan()
        .calls()
        .iter()
        .position(|call| call.kind == Sha384BatchCallKind::PublicStatement)
        .expect("the generic fixed batch has one public statement call");
    let statement = batch
        .calls()
        .get(statement_ordinal)
        .expect("the generic public statement has its fixed ordinal");
    assert_eq!(statement.parts.len(), 1);
    let bytes = statement.parts[0].as_slice();
    assert_eq!(bytes.len(), PUBLIC_TRANSFER_STATEMENT_BYTES);
    assert_eq!(
        u16::from_be_bytes(fixed::<2>(bytes, STATEMENT_VERSION_OFFSET)),
        PUBLIC_TRANSFER_STATEMENT_VERSION
    );
    assert_eq!(statement.digest, generic_public.statement_digest);

    let ordered_nullifiers = [
        fixed::<SHA384_DIGEST_BYTES>(bytes, NULLIFIER_OFFSET),
        fixed::<SHA384_DIGEST_BYTES>(bytes, NULLIFIER_OFFSET + SHA384_DIGEST_BYTES),
    ];
    assert_eq!(ordered_nullifiers, generic_public.ordered_nullifiers);

    let fields = FullRelationDirectPublicBoundaryFields {
        expected_statement_digest: generic_public.statement_digest,
        protocol_version: u16::from_be_bytes(fixed(bytes, PROTOCOL_VERSION_OFFSET)),
        chain_id: fixed(bytes, CHAIN_ID_OFFSET),
        rules_hash: fixed(bytes, RULES_HASH_OFFSET),
        suite_binding_digest: fixed(bytes, SUITE_BINDING_OFFSET),
        resource_schedule_digest: fixed(bytes, RESOURCE_SCHEDULE_DIGEST_OFFSET),
        valid_from_height: u64::from_be_bytes(fixed(bytes, VALID_FROM_HEIGHT_OFFSET)),
        valid_until_height: u64::from_be_bytes(fixed(bytes, VALID_UNTIL_HEIGHT_OFFSET)),
        fee_atoms_be: fixed(bytes, FEE_OFFSET),
        intent_nonce: fixed(bytes, INTENT_NONCE_OFFSET),
        historic_anchor: FullRelationDirectPublicHistoricAnchor {
            height: u64::from_be_bytes(fixed(bytes, HISTORIC_ANCHOR_HEIGHT_OFFSET)),
            cut_id: fixed(bytes, HISTORIC_ANCHOR_CUT_ID_OFFSET),
            state_root: fixed(bytes, HISTORIC_ANCHOR_STATE_ROOT_OFFSET),
            private_state_root: fixed(bytes, HISTORIC_ANCHOR_PRIVATE_STATE_ROOT_OFFSET),
        },
        ordered_nullifiers,
        output_note_commitments: std::array::from_fn(|output| {
            fixed::<SHA384_DIGEST_BYTES>(bytes, OUTPUT_OFFSET + output * OUTPUT_BYTES)
        }),
        output_capsule_digests: std::array::from_fn(|output| {
            fixed::<SHA384_DIGEST_BYTES>(
                bytes,
                OUTPUT_OFFSET + output * OUTPUT_BYTES + SHA384_DIGEST_BYTES,
            )
        }),
    };
    let statement_bytes = bytes
        .try_into()
        .expect("the generic TSP-2 public statement has exactly 700 bytes");
    (
        fields,
        statement_bytes,
        generic_public.statement_digest,
        generic_public.ordered_nullifiers,
    )
}

fn fields_with_recomputed_digest(
    mut fields: FullRelationDirectPublicBoundaryFields,
) -> FullRelationDirectPublicBoundaryFields {
    let bytes = canonical_statement_bytes(fields);
    fields.expected_statement_digest =
        domain_hash_reference(PUBLIC_TRANSFER_STATEMENT_DOMAIN, &[&bytes]);
    fields
}

#[test]
fn reconstructs_the_exact_public_statement_and_digest() {
    let fields = fields();
    let boundary = FullRelationDirectPublicBoundary::from_verifier_fields(fields).unwrap();
    let expected = reference_bytes(fields);
    let existing_reference = existing_reference_bytes(fields);
    assert_eq!(expected, existing_reference);
    assert_eq!(boundary.bytes(), &expected);
    assert_eq!(
        boundary.statement_digest(),
        &domain_hash_reference(PUBLIC_TRANSFER_STATEMENT_DOMAIN, &[&expected])
    );
    assert_eq!(boundary.nullifier(0), Some(&fields.ordered_nullifiers[0]));
    assert_eq!(boundary.nullifier(1), Some(&fields.ordered_nullifiers[1]));
    assert_eq!(boundary.nullifier(2), None);
}

#[test]
fn qualification_fixture_typed_boundary_matches_the_generic_statement_and_digest() {
    let (fields, generic_statement, generic_digest, generic_nullifiers) =
        qualification_fixture_boundary_fields();
    let boundary = FullRelationDirectPublicBoundary::from_verifier_fields(fields)
        .expect("the generic qualification fixture decodes through the typed boundary");

    assert_eq!(existing_reference_bytes(fields), generic_statement);
    assert_eq!(boundary.bytes(), &generic_statement);
    assert_eq!(boundary.statement_digest(), &generic_digest);
    assert_eq!(boundary.nullifier(0), Some(&generic_nullifiers[0]));
    assert_eq!(boundary.nullifier(1), Some(&generic_nullifiers[1]));
}

#[test]
fn qualification_fixture_public_field_mutations_fail_closed_or_change_the_digest() {
    let (fields, generic_statement, generic_digest, _) = qualification_fixture_boundary_fields();

    let mut header_mutation = fields;
    header_mutation.protocol_version ^= 1;
    assert_eq!(
        FullRelationDirectPublicBoundary::from_verifier_fields(header_mutation),
        Err(FullRelationDirectPublicBoundaryError::StatementDigestMismatch)
    );
    let header = FullRelationDirectPublicBoundary::from_verifier_fields(
        fields_with_recomputed_digest(header_mutation),
    )
    .expect("a deliberately different typed statement still has a self-consistent digest");
    assert_ne!(header.bytes(), &generic_statement);
    assert_ne!(header.statement_digest(), &generic_digest);

    let mut anchor_mutation = fields;
    anchor_mutation.historic_anchor.private_state_root[0] ^= 1;
    assert_eq!(
        FullRelationDirectPublicBoundary::from_verifier_fields(anchor_mutation),
        Err(FullRelationDirectPublicBoundaryError::StatementDigestMismatch)
    );
    let anchor = FullRelationDirectPublicBoundary::from_verifier_fields(
        fields_with_recomputed_digest(anchor_mutation),
    )
    .expect("a deliberately different anchor still has a self-consistent digest");
    assert_ne!(anchor.bytes(), &generic_statement);
    assert_ne!(anchor.statement_digest(), &generic_digest);

    let mut output_mutation = fields;
    output_mutation.output_note_commitments[1][0] ^= 1;
    assert_eq!(
        FullRelationDirectPublicBoundary::from_verifier_fields(output_mutation),
        Err(FullRelationDirectPublicBoundaryError::StatementDigestMismatch)
    );
    let output = FullRelationDirectPublicBoundary::from_verifier_fields(
        fields_with_recomputed_digest(output_mutation),
    )
    .expect("a deliberately different output still has a self-consistent digest");
    assert_ne!(output.bytes(), &generic_statement);
    assert_ne!(output.statement_digest(), &generic_digest);
}

#[test]
fn generic_context_binds_the_typed_boundary_digest_and_exact_fee_limbs() {
    let (fields, _, _, _) = qualification_fixture_boundary_fields();
    let boundary = FullRelationDirectPublicBoundary::from_verifier_fields(fields)
        .expect("the generic qualification fixture has a typed public boundary");
    let expected_fee_limbs: [u16; LIMBS] = std::array::from_fn(|limb| {
        let offset = (LIMBS - 1 - limb) * 2;
        u16::from_be_bytes(
            fields.fee_atoms_be[offset..offset + 2]
                .try_into()
                .expect("the fixed fee has two bytes per limb"),
        )
    });

    let mut context = Context::<QM31>::new(N_RESERVED);
    let constrained = constrain_full_relation_direct_public_boundary_into(&mut context, &boundary);
    assert_eq!(
        constrained.canonical_statement.len(),
        PUBLIC_TRANSFER_STATEMENT_BYTES
    );
    assert_eq!(constrained.statement_digest.len(), SHA384_DIGEST_BYTES);
    let fee_raw = constrained.fee_atoms.map(|limb| *limb.raw());
    let claim = digest_bytes_to_claim(&mut context, &constrained.statement_digest);
    let expected = Tsp2StatementDigestBinding::from_sha384_digest(*boundary.statement_digest())
        .words()
        .guess(&mut context);
    for (actual, expected) in claim.into_iter().zip(expected.iter().copied()) {
        eq(&mut context, actual, expected);
    }
    context.set_outputs(&expected);
    let context = context.finalize(false);
    assert!(context.is_circuit_valid());
    for (raw, expected) in fee_raw.into_iter().zip(expected_fee_limbs) {
        assert_eq!(context.get(raw), QM31::from(u32::from(expected)));
    }
}

fn boundary_topology(boundary: &FullRelationDirectPublicBoundary) -> FinalizedContext<NoValue> {
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let constrained = constrain_full_relation_direct_public_boundary_into(&mut context, boundary);
    let claim = digest_bytes_to_claim(&mut context, &constrained.statement_digest);
    let expected = [NoValue; N_RESERVED].guess(&mut context);
    for (actual, expected) in claim.into_iter().zip(expected.iter().copied()) {
        eq(&mut context, actual, expected);
    }
    context.set_outputs(&expected);
    context.finalize(false)
}

#[test]
fn generic_boundary_topology_is_independent_of_statement_values() {
    let original = fields();
    let first = FullRelationDirectPublicBoundary::from_verifier_fields(original).unwrap();
    let mut changed = original;
    changed.chain_id[0] ^= 1;
    changed.intent_nonce[0] ^= 1;
    changed.fee_atoms_be[0] ^= 1;
    changed.ordered_nullifiers[0][1] ^= 1;
    let second = FullRelationDirectPublicBoundary::from_verifier_fields(
        fields_with_recomputed_digest(changed),
    )
    .unwrap();
    assert_ne!(first.statement_digest(), second.statement_digest());
    let first = boundary_topology(&first);
    let second = boundary_topology(&second);
    assert!(first.circuit() == second.circuit());
}

#[test]
fn generic_boundary_rejects_a_different_verifier_digest() {
    let boundary = FullRelationDirectPublicBoundary::from_verifier_fields(fields()).unwrap();
    let mut wrong_digest = *boundary.statement_digest();
    wrong_digest[0] ^= 1;
    let mut context = Context::<QM31>::new(N_RESERVED);
    let constrained = constrain_full_relation_direct_public_boundary_into(&mut context, &boundary);
    let claim = digest_bytes_to_claim(&mut context, &constrained.statement_digest);
    let expected = Tsp2StatementDigestBinding::from_sha384_digest(wrong_digest)
        .words()
        .guess(&mut context);
    for (actual, expected) in claim.into_iter().zip(expected.iter().copied()) {
        eq(&mut context, actual, expected);
    }
    context.set_outputs(&expected);
    assert!(!context.finalize(false).is_circuit_valid());
}

#[test]
fn first_interior_and_last_public_fields_have_fixed_nonoverlapping_offsets() {
    let baseline_fields = fields();
    let baseline = FullRelationDirectPublicBoundary::from_verifier_fields(baseline_fields).unwrap();

    let mut first = baseline_fields;
    first.protocol_version ^= 0x0100;
    let first = FullRelationDirectPublicBoundary::from_verifier_fields(
        fields_with_recomputed_digest(first),
    )
    .unwrap();
    assert_ne!(
        first.bytes()[PROTOCOL_VERSION_OFFSET],
        baseline.bytes()[PROTOCOL_VERSION_OFFSET]
    );
    assert_eq!(
        &first.bytes()[OUTPUT_OFFSET..],
        &baseline.bytes()[OUTPUT_OFFSET..]
    );

    let mut interior = baseline_fields;
    interior.ordered_nullifiers[1][17] ^= 1;
    let interior = FullRelationDirectPublicBoundary::from_verifier_fields(
        fields_with_recomputed_digest(interior),
    )
    .unwrap();
    let interior_offset = NULLIFIER_OFFSET + SHA384_DIGEST_BYTES + 17;
    assert_ne!(
        interior.bytes()[interior_offset],
        baseline.bytes()[interior_offset]
    );
    assert_eq!(
        &interior.bytes()[..interior_offset],
        &baseline.bytes()[..interior_offset]
    );
    assert_eq!(
        &interior.bytes()[interior_offset + 1..],
        &baseline.bytes()[interior_offset + 1..]
    );

    let mut last = baseline_fields;
    last.output_capsule_digests[1][SHA384_DIGEST_BYTES - 1] ^= 1;
    let last =
        FullRelationDirectPublicBoundary::from_verifier_fields(fields_with_recomputed_digest(last))
            .unwrap();
    assert_ne!(
        last.bytes()[PUBLIC_TRANSFER_STATEMENT_BYTES - 1],
        baseline.bytes()[PUBLIC_TRANSFER_STATEMENT_BYTES - 1]
    );
    assert_eq!(
        &last.bytes()[..PUBLIC_TRANSFER_STATEMENT_BYTES - 1],
        &baseline.bytes()[..PUBLIC_TRANSFER_STATEMENT_BYTES - 1]
    );
}

#[test]
fn rejects_zero_public_nullifier_even_if_the_slots_are_sorted() {
    let mut input = fields();
    input.ordered_nullifiers[0] = [0; SHA384_DIGEST_BYTES];
    input = fields_with_recomputed_digest(input);
    assert_eq!(
        FullRelationDirectPublicBoundary::from_verifier_fields(input),
        Err(FullRelationDirectPublicBoundaryError::ZeroPublicNullifier)
    );
}

#[test]
fn rejects_zero_output_commitments_and_capsule_digests_in_either_slot() {
    for slot in 0..OUTPUT_SLOTS {
        let mut zero_note = fields();
        zero_note.output_note_commitments[slot] = [0; SHA384_DIGEST_BYTES];
        zero_note = fields_with_recomputed_digest(zero_note);
        assert_eq!(
            FullRelationDirectPublicBoundary::from_verifier_fields(zero_note),
            Err(FullRelationDirectPublicBoundaryError::ZeroOutputNoteCommitment),
            "note commitment slot {slot}"
        );

        let mut zero_capsule = fields();
        zero_capsule.output_capsule_digests[slot] = [0; SHA384_DIGEST_BYTES];
        zero_capsule = fields_with_recomputed_digest(zero_capsule);
        assert_eq!(
            FullRelationDirectPublicBoundary::from_verifier_fields(zero_capsule),
            Err(FullRelationDirectPublicBoundaryError::ZeroOutputCapsuleDigest),
            "capsule digest slot {slot}"
        );
    }
}

#[test]
fn rejects_equal_or_reversed_public_nullifier_slots() {
    let baseline = fields();
    let mut equal = baseline;
    equal.ordered_nullifiers[1] = equal.ordered_nullifiers[0];
    equal = fields_with_recomputed_digest(equal);
    assert_eq!(
        FullRelationDirectPublicBoundary::from_verifier_fields(equal),
        Err(FullRelationDirectPublicBoundaryError::PublicNullifiersNotStrictlyAscending)
    );

    let mut reversed = baseline;
    reversed.ordered_nullifiers.swap(0, 1);
    reversed = fields_with_recomputed_digest(reversed);
    assert_eq!(
        FullRelationDirectPublicBoundary::from_verifier_fields(reversed),
        Err(FullRelationDirectPublicBoundaryError::PublicNullifiersNotStrictlyAscending)
    );
}

#[test]
fn rejects_an_expected_digest_that_does_not_match_reconstructed_bytes() {
    let mut mismatch = fields();
    mismatch.expected_statement_digest[0] ^= 1;
    assert_eq!(
        FullRelationDirectPublicBoundary::from_verifier_fields(mismatch),
        Err(FullRelationDirectPublicBoundaryError::StatementDigestMismatch)
    );
}

#[test]
fn fixed_routes_cover_each_public_statement_and_nullifier_byte_once() {
    let map = FullRelationDirectPublicBoundaryRoutes::fixed().unwrap();
    map.validate().unwrap();
    assert_eq!(
        map.routes().len(),
        PUBLIC_TRANSFER_STATEMENT_BYTES + NULLIFIER_SLOTS * SHA384_DIGEST_BYTES
    );

    let mut targets = BTreeSet::new();
    let mut consumers = BTreeSet::new();
    for route in map.routes() {
        assert!(targets.insert(route.target()));
        assert!(consumers.insert((
            route.consumer_selector(),
            route.consumer_call_ordinal(),
            route.consumer_compression_block(),
            route.consumer_round(),
            route.consumer_part(),
            route.consumer_part_offset(),
            route.consumer_round_row(),
            route.consumer_schedule_le_byte(),
        )));
    }
    for byte in 0..PUBLIC_TRANSFER_STATEMENT_BYTES {
        assert!(targets.contains(&PublicBoundaryByteTarget::Statement {
            byte: u16::try_from(byte).unwrap(),
        }));
    }
    for source in 0..NULLIFIER_SLOTS {
        for byte in 0..SHA384_DIGEST_BYTES {
            assert!(targets.contains(&PublicBoundaryByteTarget::Nullifier {
                source: u8::try_from(source).unwrap(),
                byte: u8::try_from(byte).unwrap(),
            }));
        }
    }

    let boundary = FullRelationDirectPublicBoundary::from_verifier_fields(fields()).unwrap();
    for route in map.routes() {
        match route.target() {
            PublicBoundaryByteTarget::Statement { byte } => {
                assert_eq!(route.value(&boundary), boundary.bytes()[usize::from(byte)]);
            }
            PublicBoundaryByteTarget::Nullifier { source, byte } => {
                assert_eq!(
                    route.value(&boundary),
                    boundary.nullifier(usize::from(source)).unwrap()[usize::from(byte)]
                );
            }
        }
    }
}

#[test]
fn public_route_validation_rejects_a_retargeted_or_colliding_coordinate() {
    let map = FullRelationDirectPublicBoundaryRoutes::fixed().unwrap();
    let mut retargeted = map.clone();
    retargeted.routes[0].target = retargeted.routes[1].target;
    assert!(retargeted.validate().is_err());

    let mut moved_consumer = map;
    moved_consumer.routes[0].consumer_part_offset ^= 1;
    assert!(moved_consumer.validate().is_err());
}
