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
        .map(|nonce| behaviour.send_request(&peer, WireRequest(PeerMessage::Ping(nonce as u64))))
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
