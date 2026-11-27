use super::*;
use std::collections::BTreeSet;

#[test]
fn routes_are_deterministic_complete_and_distinguish_payloads() {
    let first = CanonicalShaPayloadRoutes::fixed().unwrap();
    let second = CanonicalShaPayloadRoutes::fixed().unwrap();
    assert_eq!(first, second);
    first.validate().unwrap();

    let layout = FullRelationDirectAirLayout::fixed().unwrap();
    let expected = layout.plan().compression_block_count() * SHA512_BLOCK_BYTES;
    assert_eq!(first.routes().len(), expected);
    assert_eq!(first.active_round_rows(), layout.active_row_count());
    let expected_payload = layout
        .plan()
        .calls()
        .iter()
        .map(|call| call.part_lengths.iter().sum::<usize>())
        .sum::<usize>();
    assert_eq!(first.payload_routes().count(), expected_payload);
    assert!(first.payload_routes().all(|route| !route.origin.is_fixed()));
    assert!(
        first
            .routes()
            .iter()
            .any(|route| matches!(route.origin, ByteOrigin::Fixed(0x80)))
    );
    assert!(
        first
            .routes()
            .iter()
            .any(|route| matches!(route.origin, ByteOrigin::CallDigest { .. }))
    );
    assert!(
        first
            .routes()
            .iter()
            .any(|route| matches!(route.origin, ByteOrigin::PublicStatement { .. }))
    );
    assert!(
        first
            .routes()
            .iter()
            .any(|route| matches!(route.origin, ByteOrigin::PublicNullifier { .. }))
    );
    assert!(
        first
            .routes()
            .iter()
            .any(|route| matches!(route.origin, ByteOrigin::UnresolvedRelationCell(_)))
    );

    let mut unique_locations = BTreeSet::new();
    let mut previous_full_location = None;
    let mut previous_payload_location = None;
    for route in first.routes() {
        let full_location = (
            route.call_ordinal,
            route.compression_block,
            route.block_byte,
        );
        if let Some(previous) = previous_full_location {
            assert!(previous < full_location);
        }
        previous_full_location = Some(full_location);
        assert!(unique_locations.insert((
            route.call_ordinal,
            route.compression_block,
            route.block_byte,
        )));
        if route.origin.is_fixed() {
            assert_eq!(route.part, None);
            assert_eq!(route.part_offset, None);
        } else {
            let payload_location = (
                route.call_ordinal,
                route.part.expect("payload route has a part"),
                route.part_offset.expect("payload route has an offset"),
            );
            if let Some(previous) = previous_payload_location {
                assert!(previous < payload_location);
            }
            previous_payload_location = Some(payload_location);
        }
    }
}

#[test]
fn routes_cover_multiblock_calls_without_crossing_w0_through_w15_or_tail() {
    let schema = CanonicalShaPayloadRoutes::fixed().unwrap();
    let layout = FullRelationDirectAirLayout::fixed().unwrap();
    let call = layout
        .plan()
        .calls()
        .iter()
        .find(|call| call.compression_blocks > 1)
        .expect("fixed TSP-2 plan has a multi-block SHA call");
    for block in 0..call.compression_blocks {
        let block_routes = schema
            .routes()
            .iter()
            .filter(|route| route.call_ordinal == call.ordinal && route.compression_block == block)
            .collect::<Vec<_>>();
        assert_eq!(block_routes.len(), SHA512_BLOCK_BYTES);
        for route in block_routes {
            assert!(route.round_row < schema.active_round_rows());
            assert!(usize::from(route.block_byte) < SHA512_BLOCK_BYTES);
            assert!(usize::from(route.schedule_le_byte) < U64_BYTES);
            assert_eq!(
                usize::from(route.block_byte) / U64_BYTES,
                layout.rows()[route.round_row].round() as usize
            );
        }
    }
    assert!(
        schema
            .routes()
            .iter()
            .all(|route| route.round_row < schema.active_round_rows())
    );
}

#[test]
fn fixed_framing_and_padding_are_not_misreported_as_payload_routes() {
    let schema = CanonicalShaPayloadRoutes::fixed().unwrap();
    assert!(schema.routes().iter().any(|route| {
        route.preimage_offset.is_none() && matches!(route.origin, ByteOrigin::Fixed(0x80))
    }));
    assert!(schema.routes().iter().any(|route| {
        route.preimage_offset.is_none() && matches!(route.origin, ByteOrigin::Fixed(0))
    }));
    for route in schema.routes() {
        if route.origin.is_fixed() {
            assert!(route.part.is_none());
            assert!(route.part_offset.is_none());
        } else {
            assert!(route.is_payload());
            assert!(route.part.is_some());
            assert!(route.part_offset.is_some());
        }
    }
}

#[test]
fn payload_origin_categories_follow_the_exact_fixed_part_grammar() {
    let schema = CanonicalShaPayloadRoutes::fixed().unwrap();
    let layout = FullRelationDirectAirLayout::fixed().unwrap();
    let plan = layout.plan();
    let mut call_digest_bytes = 0_usize;
    let mut public_nullifier_bytes = 0_usize;
    let mut public_statement_bytes = 0_usize;
    let mut unresolved_bytes = 0_usize;

    for route in schema.payload_routes() {
        let call = plan
            .calls()
            .iter()
            .find(|call| call.ordinal == route.call_ordinal)
            .expect("every route has a fixed-plan call");
        let part = usize::from(route.part.expect("payload route has a part"));
        let byte = usize::try_from(route.part_offset.expect("payload route has an offset"))
            .expect("fixed TSP-2 offsets fit usize");
        assert!(part < call.part_lengths.len());
        assert!(byte < call.part_lengths[part]);

        match route.origin {
            ByteOrigin::Fixed(_) => panic!("payload route cannot be fixed"),
            ByteOrigin::UnresolvedRelationCell(location) => {
                unresolved_bytes += 1;
                assert_eq!(location.consumer_selector, call.kind.selector());
                assert_eq!(usize::from(location.part), part);
                assert_eq!(usize::try_from(location.byte).unwrap(), byte);
            }
            ByteOrigin::CallDigest {
                producer_call_ordinal,
                byte: digest_byte,
            } => {
                call_digest_bytes += 1;
                assert_eq!(call.part_lengths[part], SHA384_DIGEST_BYTES);
                assert_eq!(usize::from(digest_byte), byte);
                let expected_producer = direct_digest_producer(call.kind, part)
                    .expect("only canonical digest parts use CallDigest");
                assert_eq!(
                    producer_call_ordinal,
                    call_ordinal(plan, expected_producer).unwrap()
                );
                assert!(producer_call_ordinal < call.ordinal);
            }
            ByteOrigin::PublicStatement {
                byte: statement_byte,
            } => {
                public_statement_bytes += 1;
                assert_eq!(call.kind, Sha384BatchCallKind::PublicStatement);
                assert_eq!(call.part_lengths.len(), 1);
                assert_eq!(part, 0);
                assert_eq!(usize::from(statement_byte), byte);
            }
            ByteOrigin::PublicNullifier {
                source,
                byte: nullifier_byte,
            } => {
                public_nullifier_bytes += 1;
                assert_eq!(call.kind, Sha384BatchCallKind::TransferIntent);
                assert_eq!(call.part_lengths.len(), 12);
                assert_eq!(part, 10 + usize::from(source));
                assert_eq!(call.part_lengths[part], SHA384_DIGEST_BYTES);
                assert_eq!(usize::from(nullifier_byte), byte);
            }
        }
    }

    assert_eq!(public_nullifier_bytes, 2 * SHA384_DIGEST_BYTES);
    assert!(public_statement_bytes > 0);
    assert!(call_digest_bytes > 0);
    assert!(unresolved_bytes > 0);
}

#[test]
fn route_validation_rejects_gaps_duplicates_cross_block_and_tail_locations() {
    let schema = CanonicalShaPayloadRoutes::fixed().unwrap();

    let mut gap = schema.clone();
    gap.routes.pop();
    assert!(gap.validate().is_err());

    let mut duplicate = schema.clone();
    duplicate.routes[1] = duplicate.routes[0].clone();
    assert!(duplicate.validate().is_err());

    let mut cross_block = schema.clone();
    cross_block.routes[0].compression_block = 1;
    assert!(cross_block.validate().is_err());

    let mut tail = schema;
    tail.routes[0].round_row = tail.active_round_rows;
    assert!(tail.validate().is_err());

    let mut changed_origin = CanonicalShaPayloadRoutes::fixed().unwrap();
    let payload = changed_origin
        .routes
        .iter()
        .position(CanonicalShaByteRoute::is_payload)
        .expect("fixed TSP-2 has payload routes");
    changed_origin.routes[payload].origin = ByteOrigin::Fixed(0);
    assert!(changed_origin.validate().is_err());
}
