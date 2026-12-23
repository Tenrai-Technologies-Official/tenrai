use super::*;
use crate::p2p::{node_auth::NodeAuthenticator, validator_address::record::RecordFields};
use libp2p::Multiaddr;
use tenrai_auth::MlDsa65KeygenSeed;

const CHAIN: Hash384 = Hash384([0x41; 48]);
const NOW: u64 = 50_000;

fn signer(byte: u8) -> NodeAuthenticator {
    NodeAuthenticator::new(MlDsa65KeygenSeed::from_bytes([byte; 32]))
}

fn validator(index: u8) -> Hash384 {
    Hash384([index; 48])
}

fn committee(signers: &[&NodeAuthenticator]) -> ActiveCommittee {
    let members = signers
        .iter()
        .zip(1_u8..)
        .map(|(signer, index)| (validator(index), signer.identity_id(), PeerId::random()))
        .collect::<Vec<_>>();
    crate::p2p::validator_address::test_committee(CHAIN, &members)
}

fn record(signer: &NodeAuthenticator, index: u8, sequence: u64, port: u16) -> AddressRecord {
    issued(signer, index, sequence, port, NOW - 600 + 20 * sequence)
}

fn issued(
    signer: &NodeAuthenticator,
    index: u8,
    sequence: u64,
    port: u16,
    issued_at: u64,
) -> AddressRecord {
    AddressRecord::sign(
        signer,
        RecordFields {
            chain_id: CHAIN,
            validator_id: validator(index),
            sequence,
            issued_at,
            expires_at: NOW + 3_000,
            addresses: vec![
                format!("/ip4/203.0.113.7/udp/{port}/quic-v1")
                    .parse::<Multiaddr>()
                    .unwrap(),
            ],
        },
    )
    .unwrap()
}

#[test]
fn a_large_address_book_still_sends_a_legacy_digest() {
    use crate::p2p::validator_address::AddressRequest;
    let book = AddressBook::new(CHAIN);
    let member = signer(1);
    for id in 0..=u8::MAX {
        let record = record(&member, id, 1, 1005);
        book.lock()
            .records
            .insert(record.validator_id(), Arc::new(record));
    }
    let digest = book.digest();
    assert_eq!(digest.len(), 128);
    assert_eq!(book.newer_than(&digest).len(), 128);
    let request = AddressRequest::Digest(digest);
    let encoded = request.encode().unwrap();
    assert_eq!(AddressRequest::decode(&encoded).unwrap(), request);
}

#[test]
fn only_the_newest_record_of_a_member_counts() {
    let (first, second) = (signer(11), signer(12));
    let book = AddressBook::new(CHAIN);
    book.set_committee(&committee(&[&first, &second]));
    let mut changes = book.subscribe();
    changes.mark_unchanged();

    assert_eq!(
        book.offer(record(&first, 1, 5, 1_005), NOW),
        Ok(Offered::Stored)
    );
    assert!(changes.has_changed().unwrap());
    assert_eq!(
        book.offer(record(&first, 1, 5, 1_005), NOW),
        Ok(Offered::Known)
    );
    assert_eq!(
        book.offer(record(&first, 1, 4, 1_004), NOW),
        Ok(Offered::Stale)
    );
    assert_eq!(
        book.offer(record(&first, 1, 6, 1_006), NOW),
        Ok(Offered::Stored)
    );
    assert_eq!(book.record(&validator(1)).unwrap().sequence(), 6);

    assert_eq!(
        book.offer(record(&first, 1, 6, 2_006), NOW),
        Err(RecordRefused::Conflict)
    );
    assert_eq!(book.newer_than(&[(validator(1), 5)]).len(), 1);
    assert!(book.newer_than(&book.digest()).is_empty());
}

#[test]
fn records_of_strangers_old_ones_and_early_ones_stay_out() {
    let (member, stranger) = (signer(13), signer(14));
    let book = AddressBook::new(CHAIN);
    assert_eq!(
        book.offer(record(&member, 1, 1, 1_001), NOW),
        Err(RecordRefused::NoCommittee)
    );
    book.set_committee(&committee(&[&member]));

    assert_eq!(
        book.offer(record(&stranger, 1, 1, 1_001), NOW),
        Err(RecordRefused::ForeignKey)
    );
    assert_eq!(
        book.offer(record(&member, 9, 1, 1_001), NOW),
        Err(RecordRefused::NotMember)
    );
    assert_eq!(
        book.offer(record(&member, 1, 1, 1_001), NOW + 3_000),
        Err(RecordRefused::Expired)
    );
    assert_eq!(
        book.offer(
            record(&member, 1, 1, 1_001),
            NOW - 580 - MAX_CLOCK_SKEW_SECS - 1
        ),
        Err(RecordRefused::Early)
    );
    assert!(book.records().is_empty());
}

#[test]
fn a_forged_signature_counts_against_the_sender() {
    let member = signer(15);
    let book = AddressBook::new(CHAIN);
    book.set_committee(&committee(&[&member]));
    let mut bytes = record(&member, 1, 3, 1_003).encode();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x40;
    let forged = AddressRecord::decode(&bytes).unwrap();

    let refused = book.offer(forged, NOW).unwrap_err();

    assert_eq!(refused, RecordRefused::Signature);
    assert!(refused.is_misconduct());
    assert!(!RecordRefused::Expired.is_misconduct());
}

#[test]
fn a_new_committee_drops_whom_it_no_longer_names() {
    let (first, second) = (signer(16), signer(17));
    let book = AddressBook::new(CHAIN);
    book.set_committee(&committee(&[&first, &second]));
    book.offer(record(&first, 1, 1, 1_001), NOW).unwrap();
    book.offer(record(&second, 2, 1, 1_002), NOW).unwrap();

    book.set_committee(&committee(&[&second]));

    assert!(
        book.record(&validator(1)).is_none(),
        "the seat now belongs to another key"
    );
    assert!(book.record(&validator(2)).is_none());
    assert!(!book.expire(NOW));
}

#[test]
fn expired_records_leave_the_book() {
    let member = signer(18);
    let book = AddressBook::new(CHAIN);
    book.set_committee(&committee(&[&member]));
    book.offer(record(&member, 1, 1, 1_001), NOW).unwrap();

    assert!(!book.expire(NOW));
    assert!(book.expire(NOW + 3_000));
    assert!(book.records().is_empty());
}

#[test]
fn the_book_names_the_identity_behind_a_member_peer() {
    let member = signer(19);
    let committee = committee(&[&member]);
    let peer = PeerId::from_bytes(committee.active()[0].endpoint.peer_id()).unwrap();
    let book = AddressBook::new(CHAIN);
    assert_eq!(book.member_identity(&peer), None);

    book.set_committee(&committee);

    assert_eq!(book.member_identity(&peer), Some(member.identity_id()));
    assert_eq!(book.member_identity(&PeerId::random()), None);
}

#[test]
fn a_validator_cannot_replace_its_record_faster_than_the_interval() {
    let member = signer(20);
    let book = AddressBook::new(CHAIN);
    book.set_committee(&committee(&[&member]));
    book.offer(issued(&member, 1, 1, 1_001, NOW - 100), NOW)
        .unwrap();

    assert_eq!(
        book.offer(issued(&member, 1, 2, 1_002, NOW - 95), NOW),
        Err(RecordRefused::TooSoon)
    );
    assert!(!RecordRefused::TooSoon.is_misconduct());
    assert_eq!(
        book.offer(issued(&member, 1, 3, 1_003, NOW - 90), NOW),
        Ok(Offered::Stored)
    );
}
