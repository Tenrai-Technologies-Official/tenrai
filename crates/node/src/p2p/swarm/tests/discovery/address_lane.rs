use super::*;
use crate::p2p::{
    node_auth::NodeAuthenticator,
    validator_address::{AddressRecord, RecordFields},
};
use tenrai_auth::MlDsa65KeygenSeed;

fn record(validator: u8, sequence: u64) -> AddressRecord {
    AddressRecord::sign(
        &NodeAuthenticator::new(MlDsa65KeygenSeed::from_bytes([validator; 32])),
        RecordFields {
            chain_id: Hash384([1; 48]),
            validator_id: Hash384([validator; 48]),
            sequence,
            issued_at: 100,
            expires_at: 200,
            addresses: vec!["/ip4/203.0.113.8/tcp/28704".parse().unwrap()],
        },
    )
    .unwrap()
}

#[test]
fn address_push_drains_a_full_committee_in_bounded_batches() {
    let records = (0..=u8::MAX)
        .map(|id| Arc::new(record(id, 1)))
        .collect::<Vec<_>>();
    for size in [64_usize, 128, 129, 205, 255, 256] {
        let mut state = PeerRecords::default();
        let mut sent = 0;
        for _ in 0..size.div_ceil(MAX_RECORDS_PER_MESSAGE) {
            let (batch, more) = state.next_push(&records[..size]);
            assert_eq!(batch.len(), (size - sent).min(MAX_RECORDS_PER_MESSAGE));
            sent += batch.len();
            assert_eq!(more, sent < size);
            for entry in batch {
                assert!(state.lacks(&entry));
                state.holds(&entry);
            }
        }
        assert_eq!(state.next_push(&records[..size]), (vec![], false));
    }
}

#[test]
fn a_peer_lacks_only_what_is_newer_than_it_holds() {
    let mut peer = PeerRecords::default();
    let first = record(1, 5);

    assert!(peer.lacks(&first));
    peer.holds(&first);
    assert!(!peer.lacks(&first));
    assert!(!peer.lacks(&record(1, 4)));
    assert!(peer.lacks(&record(1, 6)));
    assert!(peer.lacks(&record(2, 1)));
}

#[test]
fn holding_an_older_record_does_not_forget_a_newer_one() {
    let mut peer = PeerRecords::default();
    peer.holds(&record(3, 9));
    peer.holds(&record(3, 2));

    assert!(!peer.lacks(&record(3, 9)));
}

#[test]
fn arbitrary_address_digests_keep_peer_memory_bounded() {
    let mut peer = PeerRecords::default();
    let id = |number: u64| {
        let mut bytes = [0; 48];
        bytes[..8].copy_from_slice(&number.to_be_bytes());
        Hash384(bytes)
    };
    for batch in 0..32_u64 {
        let digest = (0..MAX_PEER_KNOWN_RECORDS as u64)
            .map(|offset| (id(batch * MAX_PEER_KNOWN_RECORDS as u64 + offset), 7))
            .collect::<Vec<_>>();
        peer.hear_digest(&digest);
        assert_eq!(peer.known.len(), MAX_PEER_KNOWN_RECORDS);
        assert_eq!(peer.known_order.len(), MAX_PEER_KNOWN_RECORDS);
        assert!(
            digest
                .iter()
                .all(|(validator, _)| peer.known.get(validator) == Some(&7))
        );
    }
    let latest = id(32 * MAX_PEER_KNOWN_RECORDS as u64 - 1);
    peer.hear_digest(&[(latest, 9), (latest, 2)]);
    assert_eq!(peer.known.get(&latest), Some(&9));
    assert_eq!(peer.known_order.len(), MAX_PEER_KNOWN_RECORDS);
}

#[test]
fn refused_address_records_do_not_fill_peer_knowledge() {
    use crate::p2p::validator_address::test_committee;

    let member = record(1, 1);
    let book = Arc::new(AddressBook::new(Hash384([1; 48])));
    book.set_committee(&test_committee(
        Hash384([1; 48]),
        &[(
            member.validator_id(),
            member.node_identity(),
            PeerId::random(),
        )],
    ));
    let (mut gossip, _) = AddressGossip::new(Arc::clone(&book));
    let peer = PeerId::random();
    gossip.peers.insert(peer, PeerRecords::default());
    for foreign in 2..16 {
        gossip.take(&peer, vec![record(foreign, 1)]).unwrap();
    }
    assert!(gossip.peers[&peer].known.is_empty());
    assert!(gossip.peers[&peer].known_order.is_empty());

    let now = unix_now();
    let accepted = AddressRecord::sign(
        &NodeAuthenticator::new(MlDsa65KeygenSeed::from_bytes([1; 32])),
        RecordFields {
            chain_id: Hash384([1; 48]),
            validator_id: member.validator_id(),
            sequence: 2,
            issued_at: now,
            expires_at: now + 60,
            addresses: vec!["/ip4/203.0.113.8/tcp/28704".parse().unwrap()],
        },
    )
    .unwrap();
    gossip.take(&peer, vec![accepted.clone()]).unwrap();
    assert_eq!(gossip.peers[&peer].known.len(), 1);
    assert!(!gossip.peers[&peer].lacks(&accepted));
    assert_eq!(book.records().len(), 1);
}
