use super::{
    StagedTailError, TailHello, TailRequest, TailResponse, configured_peers, has_duplicate_ids,
    pinned,
};
use crate::p2p::handshake::{Expectation, IdentityGate};
use crate::p2p::wire::PeerMessage;
use crate::p2p::{node_auth::NodeIdentityId, swarm::SwarmPeer};
use crate::{StorageCapability, StorageMode};
use libp2p::PeerId;
use tenrai_primitives::Hash384;
use tenrai_traidag::{RuleSchedule, RulesAnnouncement};

fn tail_rules() -> (RuleSchedule, Hash384, Hash384) {
    let fixture = crate::p2p::load_fixture::funded(1, 1_000_000);
    let (rules, genesis) = fixture.manifest.build().expect("test genesis builds");
    (
        rules,
        genesis.descriptor().chain_id(),
        genesis.descriptor().genesis_id(),
    )
}

fn peer(seed: u8, identity: u8) -> SwarmPeer {
    let key = libp2p::identity::Keypair::generate_ed25519();
    SwarmPeer {
        peer_id: PeerId::from(key.public()),
        node_identity: NodeIdentityId::from_bytes([identity; 32]),
        addresses: vec![format!("/ip4/127.0.0.{seed}/tcp/28704").parse().unwrap()],
    }
}

fn archive_storage() -> StorageCapability {
    StorageCapability {
        mode: StorageMode::Archive,
        prune_days: None,
        archive_capable: true,
    }
}

#[test]
fn only_configured_tail_peers_get_through_with_their_identity() {
    let local = PeerId::random();
    let expected = peer(1, 7);
    let peer_id = expected.peer_id;
    let peers =
        configured_peers(local, NodeIdentityId::from_bytes([1; 32]), vec![expected]).unwrap();
    let gate = pinned(&peers);

    assert_eq!(
        gate.expect(&peer_id),
        Expectation::Exactly(NodeIdentityId::from_bytes([7; 32]))
    );
    assert_eq!(gate.expect(&PeerId::random()), Expectation::Refuse);
}

#[test]
fn duplicate_peer_or_node_identity_is_rejected() {
    let local = PeerId::random();
    let first = peer(1, 7);
    let mut duplicate_peer = peer(2, 8);
    duplicate_peer.peer_id = first.peer_id;
    assert!(
        configured_peers(
            local,
            NodeIdentityId::from_bytes([1; 32]),
            vec![first.clone(), duplicate_peer],
        )
        .is_err()
    );

    let mut duplicate_identity = peer(3, 9);
    duplicate_identity.node_identity = first.node_identity;
    assert!(
        configured_peers(
            local,
            NodeIdentityId::from_bytes([1; 32]),
            vec![first, duplicate_identity],
        )
        .is_err()
    );
}

#[test]
fn tail_status_requires_consistent_history_and_rules() {
    let (rules, chain, genesis_id) = tail_rules();
    let announcement = rules.announcement(genesis_id);
    assert!(
        TailHello::new(
            chain,
            8,
            Hash384([4; 48]),
            0,
            archive_storage(),
            announcement
        )
        .validate_for(chain, genesis_id, rules)
        .is_ok()
    );
    assert!(
        TailHello::new(
            Hash384([5; 48]),
            8,
            Hash384([4; 48]),
            0,
            archive_storage(),
            announcement,
        )
        .validate_for(chain, genesis_id, rules)
        .is_err()
    );
    assert!(
        TailHello::new(
            chain,
            7,
            Hash384([4; 48]),
            8,
            StorageCapability::default(),
            announcement,
        )
        .validate_for(chain, genesis_id, rules)
        .is_err()
    );
    assert!(
        TailHello::new(
            chain,
            8,
            Hash384([4; 48]),
            1,
            archive_storage(),
            announcement
        )
        .validate_for(chain, genesis_id, rules)
        .is_err()
    );
    let conflicting = RulesAnnouncement {
        digest: Hash384([9; 48]),
        ..announcement
    };
    assert!(
        TailHello::new(
            chain,
            8,
            Hash384([4; 48]),
            0,
            StorageCapability::default(),
            conflicting,
        )
        .validate_for(chain, genesis_id, rules)
        .is_err()
    );
    let ahead = RulesAnnouncement {
        last_version: announcement.last_version.checked_add(1).unwrap(),
        ..announcement
    };
    assert!(
        TailHello::new(
            chain,
            8,
            Hash384([4; 48]),
            0,
            StorageCapability::default(),
            ahead,
        )
        .validate_for(chain, genesis_id, rules)
        .is_err()
    );
}

#[test]
fn work_requests_are_bounded_and_unique() {
    let valid = TailRequest::Work {
        ids: vec![Hash384([1; 48]), Hash384([2; 48])],
    };
    assert!(valid.validate().is_ok());
    assert!(
        TailRequest::Work {
            ids: vec![Hash384([1; 48]), Hash384([1; 48])],
        }
        .validate()
        .is_err()
    );
    assert!(TailRequest::Work { ids: Vec::new() }.validate().is_err());
    assert!(has_duplicate_ids(&[Hash384([9; 48]), Hash384([9; 48])]));
}

#[test]
fn busy_rejection_is_distinct_from_other_tail_responses() {
    let work = TailRequest::Work {
        ids: vec![Hash384([1; 48])],
    };
    assert!(matches!(
        work.accept_response(PeerMessage::Cuts { cuts: Vec::new() }),
        Err(StagedTailError::Protocol)
    ));
    assert!(matches!(
        work.accept_response(PeerMessage::Reject(3)),
        Err(StagedTailError::Busy)
    ));
    assert!(matches!(
        work.accept_response(PeerMessage::Reject(4)),
        Err(StagedTailError::Unavailable)
    ));
    assert!(matches!(
        work.accept_response(PeerMessage::Reject(1)),
        Err(StagedTailError::Rejected)
    ));

    let cuts = TailRequest::Cuts {
        from_height: 11,
        from_cut_id: Hash384([7; 48]),
        maximum: 1,
    };
    assert!(matches!(
        cuts.accept_response(PeerMessage::Cuts { cuts: Vec::new() }),
        Ok(TailResponse::Cuts(received)) if received.is_empty()
    ));
}
