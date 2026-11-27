use super::*;

#[test]
fn an_availability_identifier_list_is_not_decoded() {
    let (announcement, _) = fixture("wire-cut-identifier-list");
    let mut writer = tenrai_primitives::codec::Writer::default();
    writer.u8(4);
    writer.bytes(&announcement.candidate.commitment().encode());
    writer.bytes(&announcement.candidate.state().encode());
    let certificate = announcement.certificate.encode();
    writer.u32(certificate.len() as u32);
    writer.bytes(&certificate);
    let parent_precommit_receipt = announcement.parent_precommit_receipt.encode();
    writer.u32(parent_precommit_receipt.len() as u32);
    writer.bytes(&parent_precommit_receipt);
    let transition_proof = announcement.transition_proof.encode().unwrap();
    writer.u32(transition_proof.len() as u32);
    writer.bytes(&transition_proof);
    writer.u16(0);
    writer.u16(0);

    assert!(PeerMessage::decode(&writer.finish(), limits()).is_err());
}

#[test]
fn a_cut_range_keeps_its_order() {
    let (announcement, _) = fixture("wire-range");
    let message = PeerMessage::Cuts {
        cuts: vec![announcement.clone()],
    };
    let PeerMessage::Cuts { cuts } = round_trip(&message) else {
        panic!("wrong message");
    };
    assert_eq!(cuts.len(), 1);
    assert_eq!(cuts[0].candidate, announcement.candidate);
}

#[test]
fn cut_range_builder_stops_at_the_exact_frame_boundary() {
    let (announcement, _) = fixture("wire-range-frame-boundary");
    let cut_bytes = cut_announcement_encoded_bytes(&announcement).unwrap();
    let frame_bytes = CUT_RANGE_HEADER_BYTES + 2 * cut_bytes;
    let mut range = CutRangeBuilder::new(frame_bytes);

    assert_eq!(range.try_push(announcement.clone()), CutRangePush::Added);
    assert_eq!(range.try_push(announcement.clone()), CutRangePush::Added);
    assert_eq!(range.try_push(announcement.clone()), CutRangePush::Full);

    let encoded = PeerMessage::Cuts {
        cuts: range.finish(),
    }
    .encode();
    assert_eq!(encoded.len(), frame_bytes);

    let mut too_small = CutRangeBuilder::new(CUT_RANGE_HEADER_BYTES + cut_bytes - 1);
    assert_eq!(too_small.try_push(announcement), CutRangePush::Oversized);
}

#[test]
fn a_work_body_survives_the_wire_unchanged() {
    let (_, work) = fixture("wire-work");
    let message = PeerMessage::Work(work.clone());
    let PeerMessage::Work(decoded) = round_trip(&message) else {
        panic!("wrong message");
    };
    assert_eq!(decoded.len(), work.len());
    for (decoded, original) in decoded.iter().zip(&work) {
        assert_eq!(decoded.header.block_id(), original.header.block_id());
        assert_eq!(decoded.body.encode(), original.body.encode());
    }
}

#[test]
fn a_work_body_with_a_mismatched_header_length_is_refused() {
    let (_, work) = fixture("wire-work-length");
    let header = &work.first().expect("the fixture holds work").header;
    let header_bytes = header.encode();
    let declared_length = header.payload_length();
    assert_ne!(declared_length, 0);
    let mut encoded = PeerMessage::Work(work).encode();
    let header_start = 1 + size_of::<u16>();
    assert_eq!(
        &encoded[header_start..header_start + WORK_HEADER_BYTES],
        &header_bytes
    );
    // The fixed work-header layout places its big-endian length at bytes 195..199.
    let payload_length = header_start + 195;
    assert_eq!(
        &encoded[payload_length..payload_length + 4],
        &declared_length.to_be_bytes()
    );
    encoded[payload_length..payload_length + 4].copy_from_slice(&0_u32.to_be_bytes());

    assert!(matches!(
        PeerMessage::decode(&encoded, limits()),
        Err(DecodeError::InvalidField("work payload length"))
    ));
}

#[test]
fn a_work_request_must_name_at_least_one_block() {
    let message = PeerMessage::GetWork { ids: Vec::new() };
    assert!(PeerMessage::decode(&message.encode(), limits()).is_err());
}

#[test]
fn a_work_response_must_name_at_least_one_block() {
    let message = PeerMessage::Work(Vec::new());
    assert!(PeerMessage::decode(&message.encode(), limits()).is_err());
}

#[test]
fn a_work_request_cannot_exceed_one_response() {
    assert_eq!(MAX_WORK_IDS, MAX_WORK_RESPONSE_ITEMS);
    let encoded = |count: usize| {
        let mut writer = Writer::default();
        writer.u8(5);
        writer.u16(u16::try_from(count).unwrap());
        for index in 0..count {
            writer.bytes(Hash384([u8::try_from(index).unwrap(); 48]).as_bytes());
        }
        writer.finish()
    };

    assert!(matches!(
        PeerMessage::decode(&encoded(MAX_WORK_RESPONSE_ITEMS), limits()),
        Ok(PeerMessage::GetWork { ids }) if ids.len() == MAX_WORK_RESPONSE_ITEMS
    ));
    assert!(matches!(
        PeerMessage::decode(&encoded(MAX_WORK_RESPONSE_ITEMS + 1), limits()),
        Err(DecodeError::LengthLimit)
    ));
}

#[test]
fn a_repeated_identifier_in_one_request_is_refused() {
    let mut writer = Writer::default();
    writer.u8(5);
    writer.u16(2);
    writer.bytes(Hash384([6; 48]).as_bytes());
    writer.bytes(Hash384([6; 48]).as_bytes());
    assert!(matches!(
        PeerMessage::decode(&writer.finish(), limits()),
        Err(DecodeError::InvalidField("duplicate content ID"))
    ));
}

#[test]
fn inventory_identifiers_are_deduplicated_before_they_are_sent() {
    let message =
        PeerMessage::CutInventory(vec![Hash384([1; 48]), Hash384([1; 48]), Hash384([2; 48])]);
    let PeerMessage::CutInventory(ids) = round_trip(&message) else {
        panic!("wrong message");
    };
    assert_eq!(ids, vec![Hash384([1; 48]), Hash384([2; 48])]);
}

#[test]
fn transactions_travel_as_canonical_bytes() {
    let message = PeerMessage::Transactions(vec![vec![1, 2, 3], vec![4, 5]]);
    let PeerMessage::Transactions(decoded) = round_trip(&message) else {
        panic!("wrong message");
    };
    assert_eq!(decoded, vec![vec![1, 2, 3], vec![4, 5]]);
}

#[test]
fn a_maximum_size_public_transaction_survives_the_wire() {
    let transaction = vec![7; MAX_WIRE_BYTES];
    let message = PeerMessage::Transactions(vec![transaction.clone()]);
    let PeerMessage::Transactions(decoded) = round_trip(&message) else {
        panic!("wrong message");
    };
    assert_eq!(decoded, vec![transaction]);
}

#[test]
fn a_full_transaction_batch_stays_inside_one_reserved_frame() {
    let transactions = (0..MAX_TRANSACTION_RESPONSE_ITEMS)
        .map(|index| vec![u8::try_from(index).expect("batch index fits"); MAX_WIRE_BYTES])
        .collect::<Vec<_>>();
    let message = PeerMessage::Transactions(transactions.clone());
    let encoded = message.encode();

    assert_eq!(
        encoded.len(),
        MAX_TRANSACTION_RESPONSE_BYTES,
        "the reservation matches the encoded maximum"
    );
    assert!(encoded.len() <= MAX_FRAME_BYTES);
    assert_eq!(
        transaction_response_bytes(MAX_TRANSACTION_RESPONSE_ITEMS),
        Some(MAX_TRANSACTION_RESPONSE_BYTES as u64)
    );
    let PeerMessage::Transactions(decoded) = PeerMessage::decode(&encoded, limits()).unwrap()
    else {
        panic!("wrong message");
    };
    assert_eq!(decoded, transactions);
}

#[test]
fn a_transaction_response_above_the_bulk_bound_is_refused() {
    let encoded = |count: usize| {
        let mut writer = Writer::default();
        writer.u8(17);
        writer.u16(u16::try_from(count).unwrap());
        for index in 0..count {
            writer.u32(1);
            writer.u8(u8::try_from(index).unwrap());
        }
        writer.finish()
    };

    assert!(matches!(
        PeerMessage::decode(&encoded(MAX_TRANSACTION_RESPONSE_ITEMS), limits()),
        Ok(PeerMessage::Transactions(transactions))
            if transactions.len() == MAX_TRANSACTION_RESPONSE_ITEMS
    ));
    assert!(matches!(
        PeerMessage::decode(&encoded(MAX_TRANSACTION_RESPONSE_ITEMS + 1), limits()),
        Err(DecodeError::LengthLimit)
    ));
}

#[test]
fn a_transaction_request_above_the_bulk_bound_is_refused() {
    let encoded = |count: usize| {
        let mut writer = Writer::default();
        writer.u8(16);
        writer.u16(u16::try_from(count).unwrap());
        for index in 0..count {
            writer.bytes(Hash384([u8::try_from(index).unwrap(); 48]).as_bytes());
        }
        writer.finish()
    };

    assert!(matches!(
        PeerMessage::decode(&encoded(MAX_TRANSACTION_FETCH_IDS), limits()),
        Ok(PeerMessage::GetTransactions { ids }) if ids.len() == MAX_TRANSACTION_FETCH_IDS
    ));
    assert!(matches!(
        PeerMessage::decode(&encoded(MAX_TRANSACTION_FETCH_IDS + 1), limits()),
        Err(DecodeError::LengthLimit)
    ));
}

#[test]
fn an_empty_transaction_is_refused() {
    let encoded = |raw: &[u8]| {
        let mut writer = Writer::default();
        writer.u8(17);
        writer.u16(1);
        writer.u32(u32::try_from(raw.len()).unwrap());
        writer.bytes(raw);
        writer.finish()
    };

    assert!(matches!(
        PeerMessage::decode(&encoded(&[7]), limits()),
        Ok(PeerMessage::Transactions(transactions)) if transactions == vec![vec![7]]
    ));
    assert!(matches!(
        PeerMessage::decode(&encoded(&[]), limits()),
        Err(DecodeError::LengthLimit)
    ));
}

#[test]
fn trailing_bytes_are_refused() {
    let mut encoded = PeerMessage::Ack.encode();
    encoded.push(0);
    assert!(PeerMessage::decode(&encoded, limits()).is_err());
}

#[test]
fn an_unknown_tag_is_refused() {
    assert!(PeerMessage::decode(&[200], limits()).is_err());
}
