use super::*;

fn availability_fixture(label: &str) -> CutAnnouncement {
    let path = directory(label);
    let mut node = engine(&path);
    advance_with_receipt(&mut node);
    mine_to(&mut node, 2, [7; 40], 0);
    let announcement = advance_with_receipt(&mut node).payload.announcement();
    assert!(
        announcement
            .parent_precommit_receipt
            .certificate()
            .is_some(),
        "the cut carries the precommits of its predecessor"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
    announcement
}

fn encoded_cut(
    announcement: &CutAnnouncement,
    registrations: &[Hash384],
    receipt: &[u8],
) -> Vec<u8> {
    encoded_cut_with_parent_precommit_receipt(
        announcement,
        registrations,
        &announcement.parent_precommit_receipt.encode(),
        receipt,
    )
}

fn encoded_cut_with_parent_precommit_receipt(
    announcement: &CutAnnouncement,
    registrations: &[Hash384],
    parent_precommit_receipt: &[u8],
    receipt: &[u8],
) -> Vec<u8> {
    let mut writer = tenrai_primitives::codec::Writer::default();
    writer.u8(4);
    writer.bytes(&announcement.candidate.commitment().encode());
    writer.bytes(&announcement.candidate.state().encode());
    let certificate = announcement.certificate.encode();
    writer.u32(certificate.len() as u32);
    writer.bytes(&certificate);
    writer.u32(parent_precommit_receipt.len() as u32);
    writer.bytes(parent_precommit_receipt);
    let transition_proof = announcement.transition_proof.encode().unwrap();
    writer.u32(transition_proof.len() as u32);
    writer.bytes(&transition_proof);
    writer.u16(registrations.len() as u16);
    for registration in registrations {
        writer.bytes(registration.as_bytes());
    }
    writer.u32(u32::try_from(receipt.len()).unwrap());
    writer.bytes(receipt);
    writer.u16(0);
    writer.finish()
}

fn encoded_cut_without_transition(
    announcement: &CutAnnouncement,
    registrations: &[Hash384],
) -> Vec<u8> {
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
    writer.u16(registrations.len() as u16);
    for registration in registrations {
        writer.bytes(registration.as_bytes());
    }
    writer.finish()
}

pub(super) fn work_ids(namespace: u8, count: usize) -> Vec<Hash384> {
    (0..count)
        .map(|index| {
            let mut bytes = [0; 48];
            bytes[0] = namespace;
            bytes[46..].copy_from_slice(
                &u16::try_from(index + 1)
                    .expect("test identifier fits")
                    .to_be_bytes(),
            );
            Hash384(bytes)
        })
        .collect()
}

pub(super) fn registration_ids(count: usize) -> Vec<Hash384> {
    work_ids(1, count)
}

fn private_item_ids() -> Vec<Tsp2ItemId> {
    vec![
        Tsp2ItemId::Registration(Hash384([7; 48])),
        Tsp2ItemId::Statement(Tsp2StatementId {
            class: Tsp2StatementClass::Enter,
            digest: Hash384([8; 48]),
        }),
    ]
}

#[test]
fn private_item_messages_round_trip() {
    let ids = private_item_ids();
    let PeerMessage::PrivateInventory(decoded) =
        round_trip(&PeerMessage::PrivateInventory(ids.clone()))
    else {
        panic!("the wrong message came back");
    };
    assert_eq!(decoded, ids);
    let PeerMessage::GetPrivateItems { ids: decoded } =
        round_trip(&PeerMessage::GetPrivateItems { ids: ids.clone() })
    else {
        panic!("the wrong message came back");
    };
    assert_eq!(decoded, ids);
    let items = vec![
        PrivateItem {
            id: ids[0],
            bytes: vec![1, 2, 3],
        },
        PrivateItem {
            id: ids[1],
            bytes: vec![4; 1_103_546],
        },
    ];
    let message = PeerMessage::PrivateItems(items.clone());
    assert!(
        message.encode().len() <= MAX_FRAME_BYTES,
        "a statement of the release profile fits one frame"
    );
    let PeerMessage::PrivateItems(decoded) = round_trip(&message) else {
        panic!("the wrong message came back");
    };
    assert_eq!(decoded, items);
    let PeerMessage::PrivateItems(decoded) = round_trip(&PeerMessage::PrivateItems(Vec::new()))
    else {
        panic!("the wrong message came back");
    };
    assert!(
        decoded.is_empty(),
        "a peer may hold nothing of what was asked"
    );
}

#[test]
fn private_item_messages_refuse_what_they_cannot_be() {
    let id = private_item_ids()[0];
    let refused = |bytes: Vec<u8>| PeerMessage::decode(&bytes, limits()).is_err();
    let list = |tag: u8, count: u16, ids: &[Tsp2ItemId]| {
        let mut bytes = vec![tag];
        bytes.extend_from_slice(&count.to_be_bytes());
        for id in ids {
            bytes.extend_from_slice(&id.encode());
        }
        bytes
    };
    assert!(refused(list(25, 0, &[])), "an empty announcement");
    assert!(refused(list(26, 0, &[])), "an empty request");
    assert!(refused(list(25, 2, &[id, id])), "one item twice");
    let many = vec![id; MAX_PRIVATE_INVENTORY_IDS + 1];
    assert!(
        refused(list(25, many.len() as u16, &many)),
        "too many in an announcement"
    );
    let many = vec![id; MAX_PRIVATE_FETCH_IDS + 1];
    assert!(
        refused(list(26, many.len() as u16, &many)),
        "too many in a request"
    );
    let mut unknown = list(26, 1, &[id]);
    unknown[3] = 9;
    assert!(refused(unknown), "an unknown kind of item");
    let mut empty_item = vec![27, 0, 1];
    empty_item.extend_from_slice(&id.encode());
    empty_item.extend_from_slice(&0_u32.to_be_bytes());
    assert!(refused(empty_item), "an item without bytes");
    let mut oversized = vec![27, 0, 1];
    oversized.extend_from_slice(&id.encode());
    oversized.extend_from_slice(&((MAX_PRIVATE_ITEMS_BYTES + 1) as u32).to_be_bytes());
    assert!(refused(oversized), "an item above the frame's bound");
    let mut too_many = vec![27];
    too_many.extend_from_slice(&((MAX_PRIVATE_FETCH_IDS + 1) as u16).to_be_bytes());
    assert!(refused(too_many), "more items than a request asks for");
}

#[test]
fn a_cut_carries_its_private_items_and_others_keep_two_empty_bytes() {
    let (announcement, _) = fixture("wire-private-cut");
    let ordinary = PeerMessage::Cut(Box::new(announcement.clone())).encode();
    let PeerMessage::Cut(decoded) = PeerMessage::decode(&ordinary, limits()).unwrap() else {
        panic!("the wrong message came back");
    };
    assert!(decoded.private.is_empty());
    assert_eq!(ordinary[ordinary.len() - 2..], [0, 0]);

    let mut private = announcement.clone();
    private.private = Tsp2CutItems::new(
        vec![Hash384([7; 48])],
        vec![Tsp2StatementId {
            class: Tsp2StatementClass::Exit,
            digest: Hash384([8; 48]),
        }],
    )
    .unwrap();
    let bytes = PeerMessage::Cut(Box::new(private.clone())).encode();
    let PeerMessage::Cut(decoded) = PeerMessage::decode(&bytes, limits()).unwrap() else {
        panic!("the wrong message came back");
    };
    assert_eq!(decoded.private, private.private);

    // A section without items is not how a cut without items looks.
    let mut empty = ordinary[..ordinary.len() - 2].to_vec();
    let items = Tsp2CutItems::default().encode();
    empty.extend_from_slice(&(items.len() as u16).to_be_bytes());
    empty.extend_from_slice(&items);
    assert!(PeerMessage::decode(&empty, limits()).is_err());
    let mut oversized = ordinary[..ordinary.len() - 2].to_vec();
    oversized.extend_from_slice(&((TSP2_CUT_ITEMS_MAX_BYTES + 1) as u16).to_be_bytes());
    assert!(PeerMessage::decode(&oversized, limits()).is_err());
}

#[test]
fn hello_round_trips_a_384_bit_identity() {
    let rules = tenrai_traidag::RulesAnnouncement {
        digest: Hash384([6; 48]),
        last_height: 40,
        last_version: 2,
    };
    let message = PeerMessage::Hello(Hello {
        version: 1,
        chain_id: Hash384([3; 48]),
        height: 91,
        tip: Hash384([4; 48]),
        history_floor: 0,
        storage: StorageCapability {
            mode: StorageMode::Archive,
            prune_days: None,
            archive_capable: true,
        },
        catching_up: true,
        rules,
    });
    let PeerMessage::Hello(decoded) = round_trip(&message) else {
        panic!("wrong message");
    };
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.chain_id, Hash384([3; 48]));
    assert_eq!(decoded.height, 91);
    assert_eq!(decoded.tip, Hash384([4; 48]));
    assert_eq!(decoded.history_floor, 0);
    assert!(decoded.storage.archive_capable);
    assert_eq!(decoded.storage.mode, StorageMode::Archive);
    assert!(decoded.catching_up);
    assert_eq!(decoded.rules, rules);
}

#[test]
fn hello_round_trips_pruned_retention_metadata() {
    let message = PeerMessage::Hello(Hello {
        version: 1,
        chain_id: Hash384([3; 48]),
        height: 91,
        tip: Hash384([4; 48]),
        history_floor: 37,
        storage: StorageCapability {
            mode: StorageMode::Pruned,
            prune_days: Some(999),
            archive_capable: false,
        },
        catching_up: false,
        rules: crate::p2p::wire::TEST_RULES,
    });

    let PeerMessage::Hello(decoded) = round_trip(&message) else {
        panic!("wrong message");
    };
    assert_eq!(decoded.history_floor, 37);
    assert_eq!(decoded.storage.mode, StorageMode::Pruned);
    assert_eq!(decoded.storage.prune_days, Some(999));
    assert!(!decoded.storage.archive_capable);
}

#[test]
fn hello_rejects_inconsistent_storage_metadata() {
    let hello = Hello {
        version: 1,
        chain_id: Hash384([3; 48]),
        height: 91,
        tip: Hash384([4; 48]),
        history_floor: 0,
        storage: StorageCapability::default(),
        catching_up: false,
        rules: crate::p2p::wire::TEST_RULES,
    };
    // A full node keeps a bounded history and says how many days.
    let invalid = [
        (
            StorageCapability {
                mode: StorageMode::Full,
                prune_days: None,
                archive_capable: false,
            },
            0,
        ),
        (
            StorageCapability {
                mode: StorageMode::Full,
                prune_days: None,
                archive_capable: true,
            },
            0,
        ),
        (
            StorageCapability {
                mode: StorageMode::Archive,
                prune_days: None,
                archive_capable: true,
            },
            1,
        ),
        (
            StorageCapability {
                mode: StorageMode::Pruned,
                prune_days: None,
                archive_capable: false,
            },
            0,
        ),
        (
            StorageCapability {
                mode: StorageMode::Pruned,
                prune_days: Some(1_000),
                archive_capable: false,
            },
            0,
        ),
    ];

    assert!(PeerMessage::decode(&PeerMessage::Hello(hello).encode(), limits()).is_ok());
    for (storage, history_floor) in invalid {
        let mut invalid_hello = hello;
        invalid_hello.storage = storage;
        invalid_hello.history_floor = history_floor;
        let encoded = PeerMessage::Hello(invalid_hello).encode();
        assert!(PeerMessage::decode(&encoded, limits()).is_err());
    }
}

#[test]
fn hello_rejects_a_history_floor_above_its_tip() {
    let message = PeerMessage::Hello(Hello {
        version: 1,
        chain_id: Hash384([3; 48]),
        height: 91,
        tip: Hash384([4; 48]),
        history_floor: 92,
        storage: StorageCapability::default(),
        catching_up: false,
        rules: crate::p2p::wire::TEST_RULES,
    });
    assert!(PeerMessage::decode(&message.encode(), limits()).is_err());
}

#[test]
fn a_cut_request_carries_the_height_it_starts_from() {
    let message = PeerMessage::GetCuts {
        from_height: 77,
        from_cut_id: Hash384([5; 48]),
        maximum: MAX_CUTS,
    };
    let PeerMessage::GetCuts {
        from_height,
        from_cut_id,
        maximum,
    } = round_trip(&message)
    else {
        panic!("wrong message");
    };
    assert_eq!(from_height, 77);
    assert_eq!(from_cut_id, Hash384([5; 48]));
    assert_eq!(maximum, MAX_CUTS);
}

#[test]
fn a_cut_request_above_the_bound_is_refused() {
    let message = PeerMessage::GetCuts {
        from_height: 1,
        from_cut_id: Hash384([5; 48]),
        maximum: MAX_CUTS + 1,
    };
    assert!(PeerMessage::decode(&message.encode(), limits()).is_err());
}

#[test]
fn a_certified_cut_survives_the_wire_unchanged() {
    let (announcement, _) = fixture("wire-cut");
    let message = PeerMessage::Cut(Box::new(announcement.clone()));
    let PeerMessage::Cut(decoded) = round_trip(&message) else {
        panic!("wrong message");
    };
    assert_eq!(decoded.candidate, announcement.candidate);
    assert_eq!(
        decoded.certificate.encode(),
        announcement.certificate.encode()
    );
    assert_eq!(
        decoded.parent_precommit_receipt,
        announcement.parent_precommit_receipt
    );
    assert_eq!(decoded.transition_proof, announcement.transition_proof);
    assert_eq!(decoded.registrations, announcement.registrations);
    assert_eq!(
        decoded.availability_receipt,
        announcement.availability_receipt
    );
}

#[test]
fn a_certified_cut_carries_its_certified_availability_outcome() {
    let announcement = availability_fixture("wire-cut-availability");
    let message = PeerMessage::Cut(Box::new(announcement.clone()));
    let PeerMessage::Cut(decoded) = round_trip(&message) else {
        panic!("wrong message");
    };
    assert!(
        !decoded
            .availability_receipt
            .outcome()
            .descriptors()
            .is_empty()
    );
    assert_eq!(
        decoded.availability_receipt,
        announcement.availability_receipt
    );
}

#[test]
fn a_cut_without_a_transition_proof_is_refused() {
    let (announcement, _) = fixture("wire-cut-no-transition");
    let bytes = encoded_cut_without_transition(&announcement, &announcement.registrations);

    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}

#[test]
fn an_oversized_transition_proof_is_refused_before_parsing() {
    let (announcement, _) = fixture("wire-cut-transition-limit");
    let mut bytes = encoded_cut(
        &announcement,
        &[],
        &announcement.availability_receipt.encode(),
    );
    let proof_length_offset = 1
        + announcement.candidate.commitment().encode().len()
        + announcement.candidate.state().encode().len()
        + 4
        + announcement.certificate.encode().len()
        + 4
        + announcement.parent_precommit_receipt.encode().len();
    bytes[proof_length_offset..proof_length_offset + 4].copy_from_slice(
        &u32::try_from(MAX_CUT_TRANSITION_PROOF_BYTES + 1)
            .unwrap()
            .to_be_bytes(),
    );

    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}

#[test]
fn a_cut_with_an_oversized_parent_precommit_receipt_is_refused_before_parsing() {
    let (announcement, _) = fixture("wire-cut-parent-receipt-limit");
    let mut bytes = encoded_cut(
        &announcement,
        &[],
        &announcement.availability_receipt.encode(),
    );
    let receipt_length_offset = 1
        + announcement.candidate.commitment().encode().len()
        + announcement.candidate.state().encode().len()
        + 4
        + announcement.certificate.encode().len();
    bytes[receipt_length_offset..receipt_length_offset + 4].copy_from_slice(
        &u32::try_from(limits().max_parent_precommit_receipt_bytes + 1)
            .unwrap()
            .to_le_bytes(),
    );

    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}

#[test]
fn a_parent_precommit_receipt_for_another_cut_is_refused() {
    let (announcement, _) = fixture("wire-cut-parent-receipt-binding");
    let replacement = ParentPrecommitReceipt::sampled(
        announcement.certificate.clone(),
        limits().max_availability_signers,
    )
    .unwrap()
    .encode();
    assert_ne!(
        ParentPrecommitReceipt::from_bytes(&replacement, limits().max_availability_signers)
            .unwrap()
            .id(),
        announcement
            .candidate
            .commitment()
            .parent_precommit_receipt_id()
    );
    let bytes = encoded_cut_with_parent_precommit_receipt(
        &announcement,
        &[],
        &replacement,
        &announcement.availability_receipt.encode(),
    );

    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}

#[test]
fn registration_work_bounds_cover_every_active_work_profile() {
    let release = usize::try_from(OperatingWorkProfile::release().registration_block_cap())
        .expect("registration cap fits usize");
    let testnet_100 = usize::try_from(OperatingWorkProfile::testnet_100().registration_block_cap())
        .expect("registration cap fits usize");

    assert_eq!(MAX_CUT_REGISTRATIONS, release.max(testnet_100));
}

#[test]
fn a_cut_at_the_largest_active_registration_bound_decodes() {
    let (announcement, _) = fixture("wire-cut-registration-bound");
    let registrations = registration_ids(MAX_CUT_REGISTRATIONS);
    let bytes = encoded_cut(
        &announcement,
        &registrations,
        &announcement.availability_receipt.encode(),
    );

    let PeerMessage::Cut(decoded) = PeerMessage::decode(&bytes, limits()).expect("cut decodes")
    else {
        panic!("wrong message");
    };
    assert_eq!(decoded.registrations, registrations);
}

#[test]
fn a_cut_above_the_largest_active_registration_bound_is_refused() {
    let (announcement, _) = fixture("wire-cut-registration-overflow");
    let registrations = registration_ids(MAX_CUT_REGISTRATIONS + 1);
    let bytes = encoded_cut(
        &announcement,
        &registrations,
        &announcement.availability_receipt.encode(),
    );

    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}

#[test]
fn a_cut_with_a_duplicate_registration_is_refused() {
    let (announcement, _) = fixture("wire-cut-registration-duplicate");
    let registration = Hash384([41; 48]);
    let bytes = encoded_cut(
        &announcement,
        &[registration, registration],
        &announcement.availability_receipt.encode(),
    );

    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}

#[test]
fn a_cut_names_work_it_admits_and_registers_in_both_groups() {
    let announcement = availability_fixture("wire-cut-group-overlap");
    let block_id = announcement.availability_receipt.outcome().descriptors()[0].block_id();
    assert_eq!(announcement.registrations, vec![block_id]);
    let message = PeerMessage::Cut(Box::new(announcement.clone()));
    let PeerMessage::Cut(decoded) = round_trip(&message) else {
        panic!("wrong message");
    };
    assert_eq!(decoded.registrations, vec![block_id]);
    assert_eq!(
        decoded.availability_receipt,
        announcement.availability_receipt
    );
}

#[test]
fn a_cut_with_a_zero_work_identifier_is_refused() {
    let (announcement, _) = fixture("wire-cut-zero-work-id");
    let bytes = encoded_cut(
        &announcement,
        &[Hash384::ZERO],
        &announcement.availability_receipt.encode(),
    );
    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}

#[test]
fn a_cut_with_a_receipt_above_the_active_profile_bound_is_refused() {
    let (announcement, _) = fixture("wire-cut-receipt-limit");
    let mut bytes = encoded_cut(
        &announcement,
        &[],
        &announcement.availability_receipt.encode(),
    );
    let receipt_length_offset = 1
        + announcement.candidate.commitment().encode().len()
        + announcement.candidate.state().encode().len()
        + 4
        + announcement.certificate.encode().len()
        + 4
        + announcement.parent_precommit_receipt.encode().len()
        + 4
        + announcement.transition_proof.encode().unwrap().len()
        + 2;
    bytes[receipt_length_offset..receipt_length_offset + 4].copy_from_slice(
        &u32::try_from(limits().max_availability_receipt_bytes + 1)
            .unwrap()
            .to_le_bytes(),
    );
    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}

#[test]
fn a_receipt_with_more_descriptors_than_the_active_profile_is_refused() {
    let (announcement, _) = fixture("wire-cut-receipt-entry-limit");
    let mut receipt = announcement.availability_receipt.encode();
    let descriptor_count_offset = 8 + AVAILABILITY_OUTCOME_HEADER_BYTES;
    receipt[descriptor_count_offset..descriptor_count_offset + 4].copy_from_slice(
        &limits()
            .availability_batch
            .max_entries
            .checked_add(1)
            .unwrap()
            .to_be_bytes(),
    );
    let bytes = encoded_cut(&announcement, &[], &receipt);

    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}

#[test]
fn a_receipt_for_another_cut_is_refused_before_work_is_requested() {
    let (announcement, _) = fixture("wire-cut-receipt-binding");
    let mut bytes = encoded_cut(
        &announcement,
        &[],
        &announcement.availability_receipt.encode(),
    );
    let outcome_offset = 1 + 402;
    bytes[outcome_offset] ^= 1;

    assert!(PeerMessage::decode(&bytes, limits()).is_err());
}
