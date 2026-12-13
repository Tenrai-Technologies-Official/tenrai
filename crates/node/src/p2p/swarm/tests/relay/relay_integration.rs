use super::{
    inventory::InventoryId,
    live_work::LiveWorkLimits,
    relay::{FetchReadiness, RelayFetch, RelayState},
    request_tracker::{
        PendingRequest, ProtocolLane, RelaySlot, RequestTracker, ResponseLookupError,
    },
    runner::relay_expected_failed,
};
use libp2p::{
    PeerId,
    request_response::{Behaviour, Config, OutboundRequestId, ProtocolSupport},
};
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;

use super::super::{
    codec::{TenraiCodec, WireRequest, protocol_for_chain},
    wire::PeerMessage,
};

fn request_ids(count: usize) -> Vec<OutboundRequestId> {
    let mut behaviour = Behaviour::with_codec(
        TenraiCodec::new(
            crate::p2p::wire::test_wire_limits(),
            crate::p2p::metrics::SwarmMetrics::new(),
        ),
        [(protocol_for_chain(Hash384([1; 48])), ProtocolSupport::Full)],
        Config::default(),
    );
    let peer = PeerId::random();
    (0..count)
        .map(|nonce| {
            behaviour.send_request(&peer, WireRequest::from(PeerMessage::Ping(nonce as u64)))
        })
        .collect()
}

fn request_limits() -> LiveWorkLimits {
    LiveWorkLimits::for_test(64 * 1024, 8 * 1024, 1_024, 1_024, 1_024)
}

fn requests() -> RequestTracker {
    RequestTracker::new(request_limits())
}

#[test]
fn repeated_inventory_announcements_reserve_one_live_fetch() {
    let now = Instant::now();
    let first = PeerId::random();
    let second = PeerId::random();
    let id = Hash384([11; 48]);
    let object = InventoryId::Work(id);
    let mut relay = RelayState::new();

    relay.observe_remote(first, object, now);
    relay.observe_remote(first, object, now + Duration::from_millis(1));
    relay.observe_remote(second, object, now + Duration::from_millis(2));

    let fetch = relay
        .next_fetch(now + Duration::from_millis(3), |_, _| FetchReadiness::Ready)
        .unwrap();
    assert!(matches!(&fetch, RelayFetch::Work { ids, .. } if ids.as_slice() == [id]));
    assert!(relay.reserve_fetch(&fetch, now + Duration::from_millis(3)));

    relay.observe_remote(first, object, now + Duration::from_millis(4));
    relay.observe_remote(second, object, now + Duration::from_millis(5));
    assert_eq!(
        relay.next_fetch(now + Duration::from_millis(5), |_, _| FetchReadiness::Ready),
        None
    );

    relay.mark_known(object, now + Duration::from_millis(6));
    assert_eq!(
        relay.next_fetch(now + Duration::from_millis(6), |_, _| FetchReadiness::Ready),
        None
    );
}

#[test]
fn unavailable_provider_releases_the_exact_request_for_an_alternate() {
    let now = Instant::now();
    let first = PeerId::random();
    let second = PeerId::random();
    let id = Hash384([12; 48]);
    let object = InventoryId::Work(id);
    let mut relay = RelayState::new();
    let mut requests = requests();

    relay.observe_remote(first, object, now);
    relay.observe_remote(second, object, now);
    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    let selected = fetch.peer();
    let alternate = if selected == first { second } else { first };
    assert!(relay.reserve_fetch(&fetch, now));

    let request_id = request_ids(1)[0];
    assert!(requests.insert(
        ProtocolLane::Relay,
        request_id,
        PendingRequest::live_work_fetch(selected, &[id], request_limits()).expect("one identifier"),
    ));
    let pending = requests
        .take_response(ProtocolLane::Relay, request_id, selected)
        .unwrap();
    relay_expected_failed(&mut relay, selected, pending.expected_relay_response);

    assert!(requests.has_relay_slot(RelaySlot::Work, selected));
    assert_eq!(
        relay.next_fetch(now + Duration::from_millis(1), |_, _| FetchReadiness::Ready),
        Some(RelayFetch::Work {
            peer: alternate,
            ids: vec![id],
        })
    );
}

#[test]
fn capacity_deferral_keeps_a_healthy_provider_ready_for_the_next_dispatch() {
    let now = Instant::now();
    let saturated = PeerId::random();
    let available = PeerId::random();
    let deferred_id = Hash384([13; 48]);
    let ready_id = Hash384([14; 48]);
    let deferred = InventoryId::Work(deferred_id);
    let ready = InventoryId::Work(ready_id);
    let mut relay = RelayState::new();

    relay.observe_remote(saturated, deferred, now);
    relay.observe_remote(available, ready, now);

    // The selector models a saturated relay-request lane for one otherwise healthy peer.
    let ready_fetch = relay
        .next_fetch(now, |peer, _| {
            if peer == saturated {
                FetchReadiness::Deferred
            } else {
                FetchReadiness::Ready
            }
        })
        .expect("a later ready provider must not be stalled by capacity elsewhere");
    assert_eq!(
        ready_fetch,
        RelayFetch::Work {
            peer: available,
            ids: vec![ready_id],
        }
    );
    assert!(relay.reserve_fetch(&ready_fetch, now));
    relay.mark_known(ready, now);

    assert_eq!(
        relay.next_fetch(now + Duration::from_millis(1), |_, _| FetchReadiness::Ready),
        Some(RelayFetch::Work {
            peer: saturated,
            ids: vec![deferred_id],
        })
    );
}

#[test]
fn connection_cleanup_drops_stale_requests_and_allows_a_clean_reconnect() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = Hash384([15; 48]);
    let object = InventoryId::Work(id);
    let mut relay = RelayState::new();
    let mut requests = requests();

    relay.observe_remote(peer, object, now);
    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert!(relay.reserve_fetch(&fetch, now));
    let ids = request_ids(2);
    let headers = PeerMessage::GetCuts {
        from_height: 1,
        from_cut_id: Hash384([16; 48]),
        maximum: 1,
    };
    assert!(requests.insert(
        ProtocolLane::Sync,
        ids[0],
        PendingRequest::sync(peer, &headers).unwrap(),
    ));
    assert!(requests.insert(
        ProtocolLane::Relay,
        ids[1],
        PendingRequest::live_work_fetch(peer, &[id], request_limits()).expect("one identifier"),
    ));

    requests.remove_peer(peer);
    relay.forget_peer(peer);

    assert_eq!(
        requests.take_response(ProtocolLane::Sync, ids[0], peer),
        Err(ResponseLookupError::Missing)
    );
    assert_eq!(
        requests.take_response(ProtocolLane::Relay, ids[1], peer),
        Err(ResponseLookupError::Missing)
    );
    assert!(requests.can_insert(ProtocolLane::Sync, peer));
    assert!(requests.has_relay_slot(RelaySlot::Work, peer));

    let after_disconnect = Instant::now();
    assert_eq!(
        relay.next_fetch(after_disconnect, |_, _| FetchReadiness::Ready),
        None
    );
    relay.observe_remote(peer, object, after_disconnect + Duration::from_millis(1));
    let reconnect_fetch = relay
        .next_fetch(after_disconnect + Duration::from_millis(2), |_, _| {
            FetchReadiness::Ready
        })
        .unwrap();
    assert_eq!(
        reconnect_fetch,
        RelayFetch::Work {
            peer,
            ids: vec![id]
        }
    );
    assert!(relay.reserve_fetch(
        &reconnect_fetch,
        after_disconnect + Duration::from_millis(2)
    ));
}

#[test]
fn disconnecting_a_fetch_source_requeues_an_announced_alternate() {
    let now = Instant::now();
    let first = PeerId::random();
    let second = PeerId::random();
    let id = Hash384([17; 48]);
    let object = InventoryId::Work(id);
    let mut relay = RelayState::new();

    relay.observe_remote(first, object, now);
    relay.observe_remote(second, object, now);
    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    let source = fetch.peer();
    let alternate = if source == first { second } else { first };
    assert!(relay.reserve_fetch(&fetch, now));

    relay.forget_peer(source);

    assert_eq!(
        relay.next_fetch(now + Duration::from_millis(1), |_, _| FetchReadiness::Ready),
        Some(RelayFetch::Work {
            peer: alternate,
            ids: vec![id],
        })
    );
}

#[test]
fn stalled_download_switches_and_late_events_cannot_release_the_new_reservation() {
    for tx in [false, true] {
        let mut relay = RelayState::new();
        let mut tracker = requests();
        let ids = request_ids(2);
        let primary = PeerId::random();
        let backup = PeerId::random();
        let key = Hash384([42; 48]);
        let object = if tx {
            InventoryId::Transaction(key)
        } else {
            InventoryId::Work(key)
        };
        let request = |peer| {
            if tx {
                PendingRequest::transaction_fetch(peer, &[key]).unwrap()
            } else {
                PendingRequest::live_work_fetch(peer, &[key], request_limits()).unwrap()
            }
        };
        let start = Instant::now();
        relay.observe_remote(primary, object, start);
        let first = relay
            .next_fetch(start, |_, _| FetchReadiness::Ready)
            .unwrap();
        assert!(relay.reserve_fetch(&first, start));
        let original = request(primary);
        let stream = original.download().unwrap();
        assert!(tracker.insert(ProtocolLane::Relay, ids[0], original));
        tracker.watch_download(ids[0], stream.clone(), Some(Duration::from_millis(50)));
        let at = Instant::now() + Duration::from_secs(1);
        assert!(
            tracker
                .switch_stalled(&mut relay, at, |_, _, _| true)
                .is_none()
        );
        relay.observe_remote(backup, object, at);
        let at = at + Duration::from_millis(100);
        assert!(
            tracker
                .switch_stalled(&mut relay, at, |_, _, _| false)
                .is_none()
        );
        assert!(!stream.cancelled());
        let at = at + Duration::from_millis(100);
        relay.note_answer(primary, at);
        let next = tracker
            .switch_stalled(&mut relay, at, |_, p, _| p == backup)
            .unwrap();
        assert_eq!(next.peer(), backup);
        assert!(stream.cancelled());
        assert!(relay.reserve_fetch(&next, at));
        let replacement = request(backup);
        let other_stream = replacement.download().unwrap();
        assert!(tracker.insert(ProtocolLane::Relay, ids[1], replacement));
        tracker.watch_download(ids[1], other_stream.clone(), None);
        tracker.set_download_time(ids[1], at);
        assert_eq!(tracker.pending_on(ProtocolLane::Relay), 2);
        assert_eq!(
            tracker.take_response(ProtocolLane::Relay, ids[0], backup),
            Err(ResponseLookupError::WrongPeer)
        );
        for _ in 0..2 {
            assert_eq!(
                tracker.take_response(ProtocolLane::Relay, ids[0], primary),
                Err(ResponseLookupError::Missing)
            );
        }
        assert_eq!(tracker.pending_on(ProtocolLane::Relay), 1);
        let later = at + Duration::from_secs(2);
        relay.observe_remote(PeerId::random(), object, later);
        assert!(
            tracker
                .switch_stalled(&mut relay, later, |_, _, _| true)
                .is_none()
        );
        assert!(!other_stream.cancelled());
        assert!(
            relay
                .next_fetch(later, |_, _| FetchReadiness::Ready)
                .is_none()
        );
        assert!(
            tracker
                .take_response(ProtocolLane::Relay, ids[1], backup)
                .is_ok()
        );
        relay.mark_known(object, later);
        assert_eq!(tracker.pending_on(ProtocolLane::Relay), 0);
        assert_eq!(tracker.live_bytes_owed(primary), (0, 0));
    }
}

#[test]
fn a_stalled_batch_is_not_split_or_sent_to_an_unconfirmed_source() {
    let mut relay = RelayState::new();
    let mut tracker = requests();
    let primary = PeerId::random();
    let a = PeerId::random();
    let b = PeerId::random();
    let ids = [Hash384([1; 48]), Hash384([2; 48])];
    let now = Instant::now();
    for id in ids {
        relay.observe_remote(primary, InventoryId::Work(id), now);
    }
    let first = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert!(relay.reserve_fetch(&first, now));
    let id = request_ids(1)[0];
    let request = PendingRequest::live_work_fetch(primary, &ids, request_limits()).unwrap();
    let stream = request.download().unwrap();
    assert!(tracker.insert(ProtocolLane::Relay, id, request));
    tracker.watch_download(id, stream.clone(), Some(Duration::from_millis(500)));
    let t = Instant::now() + Duration::from_secs(2);
    relay.observe_remote(a, InventoryId::Work(ids[0]), t);
    relay.observe_remote(b, InventoryId::Work(ids[1]), t);
    assert!(
        tracker
            .switch_stalled(&mut relay, t, |_, _, _| true)
            .is_none()
    );
    let t = t + Duration::from_secs(1);
    assert!(
        tracker
            .switch_stalled(&mut relay, t, |_, _, _| true)
            .is_none()
    );
    relay.observe_remote(b, InventoryId::Work(ids[0]), t);
    relay.mark_known(InventoryId::Work(ids[1]), t);
    assert!(
        tracker
            .switch_stalled(&mut relay, t + Duration::from_secs(1), |_, _, _| true)
            .is_none()
    );
    assert!(!stream.cancelled());
}

#[test]
fn reconnect_drops_the_old_watch_and_never_charges_the_new_session() {
    let mut tracker = requests();
    let mut relay = RelayState::new();
    let peer = PeerId::random();
    let key = Hash384([10; 48]);
    let id = request_ids(1)[0];
    let pending = PendingRequest::transaction_fetch(peer, &[key]).unwrap();
    let download = pending.download().unwrap();
    assert!(tracker.insert(ProtocolLane::Relay, id, pending));
    tracker.watch_download(id, download.clone(), None);
    assert_eq!(tracker.remove_peer(peer).len(), 1);
    assert!(download.cancelled());
    assert_eq!(tracker.pending_transaction_fetches(peer), (0, 0));
    assert!(
        tracker
            .switch_stalled(
                &mut relay,
                Instant::now() + Duration::from_secs(4),
                |_, _, _| true
            )
            .is_none()
    );
    assert!(
        tracker
            .take_response(ProtocolLane::Relay, id, peer)
            .is_err()
    );
}

#[test]
fn a_second_stall_needs_a_longer_wait_and_a_third_source() {
    let mut relay = RelayState::new();
    let mut tracker = requests();
    let ids = request_ids(3);
    let peers = [
        PeerId::random(),
        PeerId::random(),
        PeerId::random(),
        PeerId::random(),
    ];
    let key = Hash384([28; 48]);
    let obj = InventoryId::Work(key);
    let mut at = Instant::now();
    relay.observe_remote(peers[0], obj, at);
    let mut fetch = relay.next_fetch(at, |_, _| FetchReadiness::Ready).unwrap();
    for (i, &id) in ids.iter().enumerate() {
        assert_eq!(fetch.peer(), peers[i]);
        assert!(relay.reserve_fetch(&fetch, at));
        let req = PendingRequest::live_work_fetch(peers[i], &[key], request_limits()).unwrap();
        let stream = req.download().unwrap();
        assert!(tracker.insert(ProtocolLane::Relay, id, req));
        tracker.watch_download(id, stream.clone(), Some(Duration::from_millis(50)));
        tracker.set_download_time(id, at);
        relay.observe_remote(peers[i + 1], obj, at);
        if i == 1 {
            assert!(
                tracker
                    .switch_stalled(&mut relay, at + Duration::from_secs(1), |_, _, _| true)
                    .is_none()
            );
            let later = at + Duration::from_millis(2300);
            relay.observe_remote(peers[0], obj, later);
            assert!(
                tracker
                    .switch_stalled(&mut relay, later, |_, p, _| p == peers[0])
                    .is_none()
            );
        }
        at += Duration::from_millis([800, 2500, 3000][i]);
        let next = tracker.switch_stalled(&mut relay, at, |_, _, _| true);
        if i == 2 {
            assert!(next.is_none());
            assert!(!stream.cancelled());
            assert!(
                tracker
                    .take_response(ProtocolLane::Relay, id, peers[i])
                    .is_ok()
            );
            break;
        }
        assert!(stream.cancelled());
        assert_eq!(
            tracker.take_response(ProtocolLane::Relay, id, peers[i]),
            Err(ResponseLookupError::Missing)
        );
        fetch = next.unwrap();
    }
    assert_eq!(tracker.pending_on(ProtocolLane::Relay), 0);
}
