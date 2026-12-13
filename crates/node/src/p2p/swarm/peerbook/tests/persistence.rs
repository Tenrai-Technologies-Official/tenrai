use super::super::{MAX_ADDRESSES_PER_PEER, MAX_DIALS_PER_TICK, PeerBook};
use super::*;
use crate::{StorageCapability, StorageMode};
use libp2p::identity::Keypair;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn directory() -> PathBuf {
    let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-peerbook-{sequence}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn peer(port: u16) -> PersistedPeer {
    let peer_id = PeerId::from(Keypair::generate_ed25519().public());
    PersistedPeer {
        node_identity: Some(NodeIdentityId::from_bytes([9; 32])),
        addresses: vec![
            format!("/ip4/1.1.1.1/tcp/{port}/p2p/{peer_id}")
                .parse()
                .unwrap(),
        ],
        peer_id,
        authenticated_at: unix_seconds().unwrap(),
        history: None,
    }
}

fn archive_storage() -> StorageCapability {
    StorageCapability {
        mode: StorageMode::Archive,
        prune_days: None,
        archive_capable: true,
    }
}

fn pruned_storage(days: u16) -> StorageCapability {
    StorageCapability {
        mode: StorageMode::Pruned,
        prune_days: Some(days),
        archive_capable: false,
    }
}

#[test]
fn an_atomic_snapshot_round_trips_for_its_chain() {
    let directory = directory();
    let path = directory.join("network").join("peerbook-v2.json");
    let chain_id = "11".repeat(48);
    let mut expected = peer(28700);
    expected.history = HistoryCapability::new(100, 0, archive_storage(), expected.authenticated_at);

    PeerBookSnapshot::new(path.clone(), chain_id.clone(), vec![expected.clone()])
        .write()
        .unwrap();
    let restored = load(&path, &chain_id).unwrap();

    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].peer_id, expected.peer_id);
    assert_eq!(restored[0].node_identity, expected.node_identity);
    assert_eq!(restored[0].addresses, expected.addresses);
    assert_eq!(restored[0].authenticated_at, expected.authenticated_at);
    assert_eq!(restored[0].history, expected.history);
    assert_eq!(
        load(&path, &"22".repeat(48)).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn authenticated_address_refresh_reaches_reconnect_gossip_and_restart() {
    let directory = directory();
    let path = directory.join("network").join("peerbook-v2.json");
    let chain_id = "11".repeat(48);
    let target = peer(28700);
    let identity = target.node_identity.unwrap();
    let address = |port| {
        format!("/ip4/1.1.1.1/tcp/{port}")
            .parse::<Multiaddr>()
            .unwrap()
    };
    let old = (28700..28708).map(address).collect::<Vec<_>>();
    let fresh = address(28800);
    let mut peers = PeerBook::new();
    assert!(peers.observe_authenticated(target.peer_id, identity, None, old.clone()));
    assert!(peers.observe_authenticated(
        target.peer_id,
        identity,
        None,
        [fresh.clone(), fresh.clone(), old[0].clone()],
    ));
    let refreshed = peers.peers[&target.peer_id].record.addresses.clone();
    assert_eq!(refreshed.len(), MAX_ADDRESSES_PER_PEER);
    assert_eq!(refreshed[0], fresh);
    assert!(refreshed.contains(&old[0]), "useful older hints remain");
    assert!(
        !refreshed.contains(&old[7]),
        "the cap retires the oldest tail"
    );
    assert_eq!(
        refreshed
            .iter()
            .filter(|address| *address == &fresh)
            .count(),
        1
    );
    assert_eq!(
        refreshed
            .iter()
            .filter(|address| *address == &old[0])
            .count(),
        1
    );
    assert!(peers.observe_authenticated(
        target.peer_id,
        identity,
        None,
        [fresh.clone(), fresh.clone(), old[0].clone()],
    ));
    assert_eq!(peers.peers[&target.peer_id].record.addresses, refreshed);
    assert!(!peers.observe_referral(
        peer(28900).peer_id,
        target.peer_id,
        identity,
        [address(29000)],
    ));
    assert_eq!(peers.peers[&target.peer_id].record.addresses, refreshed);

    let now = std::time::Instant::now();
    assert!(peers.disconnected_at(target.peer_id, now));
    let due = peers.due_dials(now + Duration::from_secs(5), MAX_DIALS_PER_TICK);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].addresses[0], fresh);
    assert_eq!(due[0].addresses.len(), MAX_ADDRESSES_PER_PEER);
    let advertised = peers.advertisements(peer(28900).peer_id, 16);
    assert_eq!(advertised.len(), 1);
    assert_eq!(advertised[0].addresses[0], fresh);

    peers
        .persistence_snapshot(path.clone(), chain_id.clone())
        .write()
        .unwrap();
    let restored = load(&path, &chain_id).unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].addresses[0], fresh);
    assert_eq!(restored[0].addresses.len(), MAX_PERSISTED_ADDRESSES);
    let saved = &restored[0];
    let mut restarted = PeerBook::new();
    assert!(restarted.restore_persisted(
        saved.peer_id,
        saved.node_identity,
        saved.addresses.clone(),
        saved.authenticated_at,
        saved.history,
    ));
    let reconnect = restarted.due_dials(
        std::time::Instant::now() + Duration::from_secs(5),
        MAX_DIALS_PER_TICK,
    );
    assert_eq!(reconnect.len(), 1);
    assert_eq!(reconnect[0].addresses[0], fresh);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn address_refresh_preserves_pins_and_refuses_unverified_replacements() {
    let target = peer(28700);
    let identity = target.node_identity.unwrap();
    let address = |port| {
        format!("/ip4/1.1.1.1/tcp/{port}")
            .parse::<Multiaddr>()
            .unwrap()
    };
    let pinned = (28700..28708).map(address).collect::<Vec<_>>();
    let learned = address(28800);
    let configured = address(28900);
    let mut peers = PeerBook::new();
    assert!(peers.observe_authenticated(target.peer_id, identity, None, pinned.clone()));
    peers
        .insert_pinned(target.peer_id, identity, [configured.clone()])
        .unwrap();
    let expected = peers.peers[&target.peer_id].record.addresses.clone();
    assert_eq!(expected.len(), MAX_ADDRESSES_PER_PEER);
    assert_eq!(
        expected[0], configured,
        "operator pins lead when a learned peer is promoted"
    );
    assert!(expected.contains(&pinned[0]));
    assert!(peers.observe_authenticated(target.peer_id, identity, None, [learned.clone()]));
    assert_eq!(peers.peers[&target.peer_id].record.addresses, expected);
    assert!(!peers.observe_referral(
        peer(29000).peer_id,
        target.peer_id,
        identity,
        [learned.clone()],
    ));
    assert_eq!(peers.peers[&target.peer_id].record.addresses, expected);
    assert!(!peers.observe_authenticated(
        target.peer_id,
        NodeIdentityId::from_bytes([10; 32]),
        None,
        [learned],
    ));
    assert_eq!(peers.peers[&target.peer_id].record.addresses, expected);
}

#[test]
fn a_pruned_history_capability_keeps_its_retention_metadata() {
    let directory = directory();
    let path = directory.join("network").join("peerbook-v2.json");
    let chain_id = "11".repeat(48);
    let mut expected = peer(28700);
    expected.history =
        HistoryCapability::new(100, 25, pruned_storage(999), expected.authenticated_at);

    PeerBookSnapshot::new(path.clone(), chain_id.clone(), vec![expected.clone()])
        .write()
        .unwrap();
    let restored = load(&path, &chain_id).unwrap();

    assert_eq!(restored[0].history, expected.history);
    assert_eq!(restored[0].history.unwrap().storage.prune_days, Some(999));
    let _ = fs::remove_dir_all(directory);
}

#[test]
fn an_atomic_snapshot_replaces_an_existing_peerbook() {
    let directory = directory();
    let path = directory.join("network").join("peerbook-v2.json");
    let chain_id = "11".repeat(48);
    let first = peer(28700);
    let second = peer(28701);

    PeerBookSnapshot::new(path.clone(), chain_id.clone(), vec![first])
        .write()
        .unwrap();
    PeerBookSnapshot::new(path.clone(), chain_id.clone(), vec![second.clone()])
        .write()
        .unwrap();

    let restored = load(&path, &chain_id).unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].peer_id, second.peer_id);
    assert_eq!(restored[0].addresses, second.addresses);

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn a_non_file_destination_is_left_untouched() {
    let directory = directory();
    let path = directory.join("network").join("peerbook-v2.json");
    fs::create_dir_all(&path).unwrap();

    let error = PeerBookSnapshot::new(path.clone(), "11".repeat(48), vec![peer(28700)])
        .write()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(path.is_dir());

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn malformed_or_oversized_peerbooks_are_rejected() {
    let directory = directory();
    let path = directory.join("network").join("peerbook-v2.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"not json").unwrap();
    assert_eq!(
        load(&path, &"11".repeat(48)).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    fs::write(&path, vec![0_u8; MAX_PEERBOOK_BYTES as usize + 1]).unwrap();
    assert_eq!(
        load(&path, &"11".repeat(48)).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn expired_entries_do_not_survive_recovery() {
    let directory = directory();
    let path = directory.join("network").join("peerbook-v2.json");
    let chain_id = "11".repeat(48);
    let mut stale = peer(28700);
    stale.authenticated_at = unix_seconds()
        .unwrap()
        .saturating_sub(MAX_PERSISTED_AGE.as_secs() + 1);

    PeerBookSnapshot::new(path.clone(), chain_id.clone(), vec![stale])
        .write()
        .unwrap();
    assert!(load(&path, &chain_id).unwrap().is_empty());

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn stale_history_hints_are_dropped_without_losing_the_peer() {
    let directory = directory();
    let path = directory.join("network").join("peerbook-v2.json");
    let chain_id = "11".repeat(48);
    let mut expected = peer(28700);
    expected.history = HistoryCapability::new(100, 0, archive_storage(), 0);

    PeerBookSnapshot::new(path.clone(), chain_id.clone(), vec![expected])
        .write()
        .unwrap();
    let restored = load(&path, &chain_id).unwrap();

    assert_eq!(restored.len(), 1);
    assert!(restored[0].history.is_none());

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn older_peerbooks_without_a_node_identity_remain_dial_hints() {
    let directory = directory();
    let path = directory.join("network").join("peerbook-v2.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let peer = PeerId::from(Keypair::generate_ed25519().public());
    let document = format!(
        r#"{{"version":2,"chain_id":"{}","peers":[{{"peer_id":"{peer}","addresses":["/ip4/1.1.1.1/tcp/28700/p2p/{peer}"],"authenticated_at":{}}}]}}"#,
        "11".repeat(48),
        unix_seconds().unwrap()
    );
    fs::write(&path, document).unwrap();

    let restored = load(&path, &"11".repeat(48)).unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].node_identity, None);

    let _ = fs::remove_dir_all(directory);
}
