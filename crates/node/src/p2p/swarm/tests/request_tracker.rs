use super::super::super::codec::{TenraiCodec, WireRequest, protocol_for_chain};
use super::super::super::metrics::SwarmMetrics;
use super::super::super::wire::test_wire_limits;
use super::*;
use libp2p::request_response::{Behaviour, Config, ProtocolSupport};

fn request_ids(count: usize) -> Vec<OutboundRequestId> {
    let mut behaviour = Behaviour::with_codec(
        TenraiCodec::new(test_wire_limits(), SwarmMetrics::new()),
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

fn tracker() -> RequestTracker {
    RequestTracker::new(LiveWorkLimits::for_test(
        64 * 1024,
        8 * 1024,
        1_024,
        1_024,
        1_024,
    ))
}

#[test]
fn sync_and_relay_ids_are_distinct_tracker_keys() {
    let id = request_ids(1)[0];
    let peer = PeerId::random();
    let mut tracker = tracker();
    let hello = PeerMessage::Hello(super::super::super::wire::Hello {
        version: 1,
        chain_id: Hash384([1; 48]),
        height: 0,
        tip: Hash384([1; 48]),
        history_floor: 0,
        storage: Default::default(),
        catching_up: false,
        rules: crate::p2p::wire::TEST_RULES,
    });

    assert!(tracker.insert(
        ProtocolLane::Sync,
        id,
        PendingRequest::sync(peer, &hello).unwrap(),
    ));
    assert!(tracker.insert(
        ProtocolLane::Relay,
        id,
        PendingRequest::cut_inventory(peer, Hash384([2; 48])),
    ));
    assert!(tracker.remove(ProtocolLane::Sync, id).is_some());
    assert!(tracker.remove(ProtocolLane::Relay, id).is_some());
}

#[test]
fn inventory_response_releases_without_a_body_reservation() {
    let peer = PeerId::random();
    let request_id = request_ids(1)[0];
    let mut tracker = tracker();

    assert!(tracker.insert(
        ProtocolLane::Relay,
        request_id,
        PendingRequest::cut_inventory(peer, Hash384([2; 48])),
    ));
    assert!(
        tracker
            .take_response(ProtocolLane::Relay, request_id, peer)
            .is_ok()
    );
}

#[test]
fn relay_capacity_cannot_consume_sync_capacity() {
    let peer = PeerId::random();
    let mut capacity = PendingCapacity::default();
    for _ in 0..MAX_PENDING_OTHER_RELAY_PER_PEER {
        assert!(capacity.reserve(PendingCapacityClass::RelayOther, peer));
    }
    assert!(!capacity.reserve(PendingCapacityClass::RelayOther, peer));
    assert!(capacity.reserve(PendingCapacityClass::SyncControl, peer));
}

#[test]
fn announcements_blocks_and_transactions_never_wait_for_each_other() {
    let peer = PeerId::random();
    let mut tracker = tracker();
    let ids = request_ids(MAX_PENDING_ANNOUNCEMENTS_PER_PEER + 1);
    for (index, request_id) in ids
        .iter()
        .take(MAX_PENDING_ANNOUNCEMENTS_PER_PEER)
        .enumerate()
    {
        assert!(tracker.insert(
            ProtocolLane::Relay,
            *request_id,
            PendingRequest::cut_inventory(peer, Hash384([index as u8; 48])),
        ));
    }
    assert!(!tracker.has_relay_slot(RelaySlot::Announcement, peer));
    assert!(!tracker.insert(
        ProtocolLane::Relay,
        ids[MAX_PENDING_ANNOUNCEMENTS_PER_PEER],
        PendingRequest::cut_inventory(peer, Hash384([0xee; 48])),
    ));

    assert!(tracker.has_relay_slot(RelaySlot::Work, peer));
    assert!(tracker.has_relay_slot(RelaySlot::Transactions, peer));
    assert!(tracker.has_transaction_slot(peer, 0, 0));
    assert!(tracker.has_relay_slot(RelaySlot::Other, peer));
    assert!(tracker.can_fetch_work_transactions(peer, 1));
}

#[test]
fn other_block_fetches_leave_slots_to_the_blocks_the_finality_waits_for() {
    let class = PendingCapacityClass::WorkFetches;
    let peer = PeerId::random();
    let mut one = tracker();
    for _ in 0..MAX_PENDING_WORK_FETCHES_PER_PEER - WANTED_WORK_FETCHES_PER_PEER {
        assert!(one.has_relay_slot(RelaySlot::Work, peer));
        assert!(one.capacity.reserve(class, peer));
    }
    assert!(!one.has_relay_slot(RelaySlot::Work, peer));
    for _ in 0..WANTED_WORK_FETCHES_PER_PEER {
        assert!(one.has_relay_slot(RelaySlot::WantedWork, peer));
        assert!(one.capacity.reserve(class, peer));
    }
    assert!(!one.has_relay_slot(RelaySlot::WantedWork, peer));

    let mut all = tracker();
    let per_peer = MAX_PENDING_WORK_FETCHES_PER_PEER - WANTED_WORK_FETCHES_PER_PEER;
    let others = MAX_PENDING_WORK_FETCHES_GLOBAL - WANTED_WORK_FETCHES_GLOBAL;
    for _ in 0..others / per_peer {
        let busy = PeerId::random();
        for _ in 0..per_peer {
            assert!(all.capacity.reserve(class, busy));
        }
    }
    let fresh = PeerId::random();
    assert!(!all.has_relay_slot(RelaySlot::Work, fresh));
    assert!(all.has_relay_slot(RelaySlot::WantedWork, fresh));
    for _ in 0..WANTED_WORK_FETCHES_GLOBAL / WANTED_WORK_FETCHES_PER_PEER {
        let waiting = PeerId::random();
        for _ in 0..WANTED_WORK_FETCHES_PER_PEER {
            assert!(all.capacity.reserve(class, waiting));
        }
    }
    assert!(!all.has_relay_slot(RelaySlot::WantedWork, fresh));
}

#[test]
fn waiting_transaction_batches_keep_their_fetch_slot() {
    let tracker = tracker();
    let peer = PeerId::random();

    assert!(tracker.has_transaction_slot(peer, MAX_PENDING_TRANSACTION_FETCHES_PER_PEER - 1, 0));
    assert!(!tracker.has_transaction_slot(peer, MAX_PENDING_TRANSACTION_FETCHES_PER_PEER, 0));
    assert!(tracker.has_transaction_slot(peer, 0, MAX_PENDING_TRANSACTION_FETCHES_GLOBAL - 1));
    assert!(!tracker.has_transaction_slot(peer, 0, MAX_PENDING_TRANSACTION_FETCHES_GLOBAL));
}

#[test]
fn work_inventory_tracks_every_identifier_in_one_bounded_request() {
    let peer = PeerId::random();
    let ids = (0..crate::p2p::wire::MAX_WORK_INVENTORY_IDS)
        .map(|index| Hash384([index as u8; 48]))
        .collect::<Vec<_>>();
    let request = PendingRequest::work_inventory(peer, &ids).unwrap();

    assert!(matches!(
        request.expected_relay_response,
        ExpectedRelayResponse::Announcements(ref announced) if announced.len() == ids.len()
    ));
    let mut too_many = ids;
    too_many.push(Hash384([0xff; 48]));
    assert!(PendingRequest::work_inventory(peer, &too_many).is_none());
}

#[test]
fn body_downloads_have_a_bounded_lane_without_blocking_control() {
    let peer = PeerId::random();
    let ids = request_ids(MAX_PENDING_SYNC_BODIES_PER_PEER + 2);
    let mut tracker = tracker();

    for (index, request_id) in ids
        .iter()
        .copied()
        .take(MAX_PENDING_SYNC_BODIES_PER_PEER)
        .enumerate()
    {
        let request = PeerMessage::GetWork {
            ids: vec![Hash384([u8::try_from(index + 1).unwrap(); 48])],
        };
        assert!(tracker.insert(
            ProtocolLane::Sync,
            request_id,
            PendingRequest::sync(peer, &request).unwrap(),
        ));
    }

    let extra_body = PeerMessage::GetWork {
        ids: vec![Hash384([9; 48])],
    };
    assert!(!tracker.can_insert_request(
        ProtocolLane::Sync,
        &PendingRequest::sync(peer, &extra_body).unwrap(),
    ));
    assert!(tracker.insert(
        ProtocolLane::Sync,
        ids[MAX_PENDING_SYNC_BODIES_PER_PEER],
        PendingRequest::sync(peer, &PeerMessage::GetPeers).unwrap(),
    ));
    assert!(
        !tracker.insert(
            ProtocolLane::Sync,
            ids[MAX_PENDING_SYNC_BODIES_PER_PEER + 1],
            PendingRequest::sync(
                peer,
                &PeerMessage::Hello(super::super::super::wire::Hello {
                    version: 1,
                    chain_id: Hash384([1; 48]),
                    height: 0,
                    tip: Hash384([1; 48]),
                    history_floor: 0,
                    storage: Default::default(),
                    catching_up: false,
                    rules: crate::p2p::wire::TEST_RULES,
                })
            )
            .unwrap(),
        )
    );
}

#[test]
fn body_ticket_stays_bound_to_its_response_identifier() {
    let peer = PeerId::random();
    let request_id = request_ids(1)[0];
    let ticket = WorkTicket {
        owner: 1,
        session_generation: 2,
        sync_epoch: 7,
        cut_id: Hash384([3; 48]),
        cut_height: 11,
        expected_id: Hash384([4; 48]),
    };
    let mut tracker = tracker();

    assert!(tracker.insert(
        ProtocolLane::Sync,
        request_id,
        PendingRequest::work_sync(peer, vec![ticket]),
    ));
    assert_eq!(
        tracker
            .take_response(ProtocolLane::Sync, request_id, peer)
            .unwrap()
            .work_tickets,
        vec![ticket]
    );
}

#[test]
fn bodies_a_helper_still_owes_name_their_sync_when_it_leaves() {
    let (helper, owner) = (PeerId::random(), PeerId::random());
    let ids = request_ids(2);
    let ticket = WorkTicket {
        owner: 1,
        session_generation: 2,
        sync_epoch: 7,
        cut_id: Hash384([3; 48]),
        cut_height: 11,
        expected_id: Hash384([4; 48]),
    };
    let mut tracker = tracker();
    assert!(tracker.insert(
        ProtocolLane::Sync,
        ids[0],
        PendingRequest::shared_work_sync(helper, owner, vec![ticket]),
    ));
    assert!(tracker.insert(
        ProtocolLane::Sync,
        ids[1],
        PendingRequest::work_sync(owner, vec![ticket]),
    ));

    let owed = tracker.remove_peer(helper);
    assert_eq!(owed.len(), 1);
    assert_eq!(owed[0].owner, Some(owner));
    assert_eq!(owed[0].work_tickets, vec![ticket]);
    assert_eq!(tracker.pending_work_sync(helper), 0);
    assert_eq!(tracker.pending_work_sync(owner), 1);
}

#[test]
fn a_body_asked_of_two_peers_stays_asked_until_both_requests_end() {
    let (helper, owner, other) = (PeerId::random(), PeerId::random(), PeerId::random());
    let ids = request_ids(3);
    let ticket = WorkTicket {
        owner: 1,
        session_generation: 2,
        sync_epoch: 7,
        cut_id: Hash384([3; 48]),
        cut_height: 11,
        expected_id: Hash384([4; 48]),
    };
    let mut tracker = tracker();
    let before = std::time::Instant::now();
    let at = |seconds| before + std::time::Duration::from_secs(seconds);
    let (soon, later) = (
        SyncBodyDue {
            hedge: at(1),
            stuck: at(3),
        },
        SyncBodyDue {
            hedge: at(5),
            stuck: at(9),
        },
    );
    assert!(tracker.insert_sync_body(ids[0], PendingRequest::work_sync(owner, vec![ticket]), soon));
    assert!(tracker.insert_sync_body(
        ids[1],
        PendingRequest::shared_work_sync(helper, owner, vec![ticket]),
        later
    ));
    assert!(tracker.insert(
        ProtocolLane::Sync,
        ids[2],
        PendingRequest::work_sync(other, Vec::new()),
    ));

    assert_eq!(tracker.ticket_requests(ticket), 2);
    assert_eq!(
        (
            tracker.owed_sync_bodies(owner),
            tracker.owed_sync_bodies(helper),
            tracker.owed_sync_bodies(other)
        ),
        (1, 1, 0)
    );
    assert!(
        tracker
            .oldest_unanswered(owner)
            .is_some_and(|sent| sent >= before)
    );
    assert!(tracker.sync_bodies_to_hedge(owner, before).is_empty());
    let hedged = tracker.sync_bodies_to_hedge(owner, at(1));
    assert_eq!(hedged.len(), 1, "each request is late at its own time");
    assert_eq!(hedged[0].0, owner);
    assert!(tracker.sync_bodies_stuck(owner, at(1)).is_empty());
    assert_eq!(tracker.sync_bodies_stuck(owner, at(3)).len(), 1);
    assert_eq!(tracker.sync_bodies_stuck(owner, at(9)).len(), 2);
    let waiting = tracker.sync_bodies_to_hedge(owner, at(5));
    assert_eq!(waiting.len(), 2, "not the request of another sync");
    // A request sent without a measure is late at the shortest waits.
    assert!(tracker.sync_bodies_to_hedge(other, at(1)).is_empty());
    assert_eq!(tracker.sync_bodies_to_hedge(other, at(3)).len(), 1);
    assert!(tracker.sync_bodies_stuck(other, at(5)).is_empty());
    assert_eq!(tracker.sync_bodies_stuck(other, at(7)).len(), 1);
    for peer in [owner, helper] {
        assert!(
            waiting
                .iter()
                .any(|(asked, _, tickets)| *asked == peer && *tickets == vec![ticket])
        );
    }

    assert!(tracker.remove(ProtocolLane::Sync, ids[0]).is_some());
    assert!(tracker.requests_ticket(ticket));
    assert!(tracker.remove(ProtocolLane::Sync, ids[1]).is_some());
    assert!(!tracker.requests_ticket(ticket));
    assert_eq!(tracker.oldest_unanswered(owner), None);
}

#[test]
fn a_block_asked_whole_takes_a_slot_of_its_own_apart_from_what_a_sync_is_owed() {
    let peer = PeerId::random();
    let id = request_ids(1)[0];
    let block = Hash384([9; 48]);
    let mut tracker = tracker();
    let slots = tracker.available_work_sync_slots(peer);
    let sent = std::time::Instant::now();
    assert!(tracker.has_wanted_body_slot(peer));

    assert!(tracker.insert_sync_body(
        id,
        PendingRequest::wanted_work(peer, vec![block]),
        SyncBodyDue::earliest(sent)
    ));

    assert_eq!(
        tracker.available_work_sync_slots(peer),
        slots,
        "the sync keeps every body slot"
    );
    assert!(
        !tracker.has_wanted_body_slot(peer),
        "one at a time per peer"
    );
    assert!(tracker.has_wanted_body_slot(PeerId::random()));
    assert_eq!(tracker.owed_sync_bodies(peer), 0);
    assert!(tracker.asks_whole(&block));
    assert!(!tracker.asks_whole(&Hash384([8; 48])));
    assert_eq!(tracker.owed_work(peer), vec![block]);
    assert!(
        tracker
            .sync_bodies_to_hedge(peer, sent + std::time::Duration::from_secs(60))
            .is_empty(),
        "a block asked whole is no sync body to hedge"
    );
    let request = tracker.take_response(ProtocolLane::Sync, id, peer).unwrap();
    assert_eq!(request.kind, PendingKind::WantedWork);
    assert!(!tracker.asks_whole(&block));
    assert!(tracker.has_wanted_body_slot(peer));
}

#[test]
fn transaction_fetches_retain_exact_content_ids() {
    let requested = (0..MAX_TRANSACTION_FETCH_IDS)
        .map(|index| Hash384([u8::try_from(index).unwrap(); 48]))
        .collect::<Vec<_>>();
    let pending = PendingRequest::transaction_fetch(PeerId::random(), &requested).unwrap();

    assert_eq!(
        pending.expected_relay_response,
        ExpectedRelayResponse::Transactions(requested.clone())
    );
    assert_eq!(
        pending.transaction_response_bytes,
        transaction_response_bytes(MAX_TRANSACTION_FETCH_IDS).unwrap()
    );
    assert!(PendingRequest::transaction_fetch(PeerId::random(), &[]).is_none());
    assert!(
        PendingRequest::transaction_fetch(PeerId::random(), &[Hash384([7; 48]), Hash384([7; 48])],)
            .is_none()
    );
    let mut too_many = requested;
    too_many.push(Hash384([0xff; 48]));
    assert!(PendingRequest::transaction_fetch(PeerId::random(), &too_many).is_none());
}

#[test]
fn transaction_bulk_reservations_use_the_full_wire_bound_and_release() {
    let mut tracker = tracker();
    let peer = PeerId::random();
    let limit = MAX_PENDING_TRANSACTION_FETCHES_PER_PEER;
    let request_ids = request_ids(limit + 2);
    let batch = (0..MAX_TRANSACTION_FETCH_IDS)
        .map(|index| Hash384([u8::try_from(index).unwrap(); 48]))
        .collect::<Vec<_>>();
    let half = &batch[..MAX_TRANSACTION_FETCH_IDS / 2];
    let first = PendingRequest::transaction_fetch(peer, half).unwrap();

    assert_eq!(
        first.transaction_response_bytes,
        MAX_TRANSACTION_RESPONSE_BYTES as u64
    );
    assert!(tracker.insert(ProtocolLane::Relay, request_ids[0], first));
    for request_id in &request_ids[1..limit] {
        assert!(tracker.insert(
            ProtocolLane::Relay,
            *request_id,
            PendingRequest::transaction_fetch(peer, half).unwrap(),
        ));
    }
    assert!(
        !tracker.can_insert_request(
            ProtocolLane::Relay,
            &PendingRequest::transaction_fetch(peer, half).unwrap()
        ),
        "each request reserves the largest legal response"
    );

    tracker
        .take_response(ProtocolLane::Relay, request_ids[0], peer)
        .unwrap();
    assert!(tracker.insert(
        ProtocolLane::Relay,
        request_ids[limit],
        PendingRequest::transaction_fetch(peer, &batch).unwrap(),
    ));

    tracker.remove_peer(peer);
    assert!(tracker.insert(
        ProtocolLane::Relay,
        request_ids[limit + 1],
        PendingRequest::transaction_fetch(peer, &batch).unwrap(),
    ));
}

#[test]
fn transaction_bulk_reservations_bound_the_global_window() {
    let mut tracker = tracker();
    let batch = (0..MAX_TRANSACTION_FETCH_IDS)
        .map(|index| Hash384([u8::try_from(index).unwrap(); 48]))
        .collect::<Vec<_>>();
    let filled = MAX_PENDING_TRANSACTION_FETCHES_GLOBAL / MAX_PENDING_TRANSACTION_FETCHES_PER_PEER;
    let peers = (0..=filled).map(|_| PeerId::random()).collect::<Vec<_>>();
    let request_ids = request_ids(MAX_PENDING_TRANSACTION_FETCHES_GLOBAL + 1);
    let mut next = request_ids.iter().copied();

    for peer in peers.iter().copied().take(filled) {
        for _ in 0..MAX_PENDING_TRANSACTION_FETCHES_PER_PEER {
            assert!(tracker.insert(
                ProtocolLane::Relay,
                next.next().unwrap(),
                PendingRequest::transaction_fetch(peer, &batch).unwrap(),
            ));
        }
    }
    let last = peers[filled];
    assert!(
        !tracker.can_insert_request(
            ProtocolLane::Relay,
            &PendingRequest::transaction_fetch(last, &batch).unwrap(),
        ),
        "the full frames of every slot are the global bulk receive reservation"
    );
    tracker
        .take_response(ProtocolLane::Relay, request_ids[0], peers[0])
        .unwrap();
    assert!(tracker.insert(
        ProtocolLane::Relay,
        next.next().unwrap(),
        PendingRequest::transaction_fetch(last, &batch).unwrap(),
    ));
}

#[test]
fn transaction_serving_is_bounded_per_peer_and_globally() {
    let tracker = tracker();
    let peer = PeerId::random();

    let mut first = (0..MAX_TRANSACTION_SERVES_PER_PEER)
        .map(|_| {
            tracker
                .try_acquire_transaction_serve(peer)
                .expect("a peer's serving slots are initially available")
        })
        .collect::<Vec<_>>();
    assert!(
        tracker.try_acquire_transaction_serve(peer).is_none(),
        "one peer may not take more than its reads"
    );

    let others = (0..(MAX_CONCURRENT_TRANSACTION_SERVES - MAX_TRANSACTION_SERVES_PER_PEER))
        .map(|_| {
            tracker
                .try_acquire_transaction_serve(PeerId::random())
                .expect("a distinct peer fits the global serving budget")
        })
        .collect::<Vec<_>>();
    assert!(
        tracker
            .try_acquire_transaction_serve(PeerId::random())
            .is_none(),
        "the global serving budget remains bounded"
    );

    drop(first.pop());
    assert!(tracker.try_acquire_transaction_serve(peer).is_some());
    drop(first);
    drop(others);
    assert!(tracker.transaction_serving_peers.lock().unwrap().is_empty());
}

#[test]
fn one_id_request_releases_a_full_wire_response_before_validation() {
    let mut tracker = tracker();
    let peer = PeerId::random();
    let request_ids = request_ids(2);
    let requested = [Hash384([44; 48])];
    let pending = PendingRequest::transaction_fetch(peer, &requested).unwrap();
    assert_eq!(
        pending.transaction_response_bytes,
        MAX_TRANSACTION_RESPONSE_BYTES as u64
    );
    assert!(tracker.insert(ProtocolLane::Relay, request_ids[0], pending));

    let bodies = (0..super::super::super::wire::MAX_TRANSACTION_RESPONSE_ITEMS)
        .map(|index| {
            vec![u8::try_from(index).unwrap(); tenrai_primitives::params::consensus::MAX_WIRE_BYTES]
        })
        .collect::<Vec<_>>();
    let encoded = PeerMessage::Transactions(bodies).encode();
    let PeerMessage::Transactions(decoded) =
        PeerMessage::decode(&encoded, test_wire_limits()).unwrap()
    else {
        panic!("wrong message");
    };
    assert_eq!(
        decoded.len(),
        super::super::super::wire::MAX_TRANSACTION_RESPONSE_ITEMS
    );
    assert!(decoded.len() > requested.len());

    // The handler takes the slot before inspecting response contents.
    tracker
        .take_response(ProtocolLane::Relay, request_ids[0], peer)
        .unwrap();
    let next = (0..MAX_TRANSACTION_FETCH_IDS)
        .map(|index| Hash384([u8::try_from(index).unwrap(); 48]))
        .collect::<Vec<_>>();
    assert!(tracker.insert(
        ProtocolLane::Relay,
        request_ids[1],
        PendingRequest::transaction_fetch(peer, &next).unwrap(),
    ));
}

#[test]
fn a_finished_status_handshake_frees_the_control_slot_for_sync() {
    let peer = PeerId::random();
    let ids = request_ids(2);
    let mut tracker = tracker();

    let hello = PeerMessage::Hello(crate::p2p::wire::Hello {
        version: 1,
        chain_id: Hash384([1; 48]),
        height: 0,
        tip: Hash384([2; 48]),
        history_floor: 0,
        storage: Default::default(),
        catching_up: false,
        rules: crate::p2p::wire::TEST_RULES,
    });
    assert!(tracker.insert(
        ProtocolLane::Sync,
        ids[0],
        PendingRequest::sync(peer, &hello).unwrap(),
    ));

    // While it is outstanding there is no room for a second control request.
    let range = PeerMessage::GetCuts {
        from_height: 1,
        from_cut_id: Hash384([3; 48]),
        maximum: 4,
    };
    let pending = PendingRequest::sync(peer, &range).unwrap();
    assert!(!tracker.can_insert_request(ProtocolLane::Sync, &pending));

    // The slot must be free again, or a peer could never get from Hello to GetCuts.
    tracker
        .take_response(ProtocolLane::Sync, ids[0], peer)
        .unwrap();
    let pending = PendingRequest::sync(peer, &range).unwrap();
    assert!(tracker.can_insert_request(ProtocolLane::Sync, &pending));
    assert!(tracker.insert(ProtocolLane::Sync, ids[1], pending));
}

#[test]
fn an_optional_peer_list_cannot_be_queued_alongside_a_sync_request() {
    let peer = PeerId::random();
    let ids = request_ids(2);
    let mut tracker = tracker();

    let range = PeerMessage::GetCuts {
        from_height: 1,
        from_cut_id: Hash384([3; 48]),
        maximum: 4,
    };
    assert!(tracker.insert(
        ProtocolLane::Sync,
        ids[0],
        PendingRequest::sync(peer, &range).unwrap(),
    ));

    // One control budget, so order decides. This breaks if it is swapped.
    let peers = PendingRequest::sync(peer, &PeerMessage::GetPeers).unwrap();
    assert!(!tracker.can_insert_request(ProtocolLane::Sync, &peers));
    assert!(!tracker.insert(ProtocolLane::Sync, ids[1], peers));
}

#[test]
fn live_work_reservations_bound_each_peer_and_the_global_window() {
    let limits = LiveWorkLimits::for_test(300, 200, 100, 100, 100);
    let mut tracker = RequestTracker::new(limits);
    let first = PeerId::random();
    let second = PeerId::random();
    let ids = request_ids(4);
    let pair = [Hash384([1; 48]), Hash384([2; 48])];
    let single = [Hash384([3; 48])];

    let first_pair = PendingRequest::live_work_fetch(first, &pair, limits).unwrap();
    assert!(tracker.insert(ProtocolLane::Relay, ids[0], first_pair));
    assert!(
        !tracker.can_insert_request(
            ProtocolLane::Relay,
            &PendingRequest::live_work_fetch(first, &single, limits).unwrap(),
        ),
        "one source cannot take more than its reserved live-body window"
    );

    let second_single = PendingRequest::live_work_fetch(second, &single, limits).unwrap();
    assert!(tracker.insert(ProtocolLane::Relay, ids[1], second_single));
    assert!(
        !tracker.can_insert_request(
            ProtocolLane::Relay,
            &PendingRequest::live_work_fetch(second, &single, limits).unwrap(),
        ),
        "the global live-body window is full"
    );

    tracker
        .take_response(ProtocolLane::Relay, ids[0], first)
        .unwrap();
    assert!(tracker.can_insert_request(
        ProtocolLane::Relay,
        &PendingRequest::live_work_fetch(first, &pair, limits).unwrap(),
    ));
}

#[test]
fn live_work_fetches_keep_small_batches() {
    let limits = LiveWorkLimits::for_test(1 << 20, 1 << 20, 1_024, 1_024, 1_024);
    let ids = (0..=MAX_LIVE_WORK_IDS)
        .map(|index| Hash384([u8::try_from(index + 1).unwrap(); 48]))
        .collect::<Vec<_>>();

    assert!(
        PendingRequest::live_work_fetch(PeerId::random(), &ids[..MAX_LIVE_WORK_IDS], limits)
            .is_some()
    );
    assert!(PendingRequest::live_work_fetch(PeerId::random(), &ids, limits).is_none());
}

#[test]
fn removing_a_peer_releases_its_live_work_reservations() {
    let limits = LiveWorkLimits::for_test(200, 200, 100, 100, 100);
    let mut tracker = RequestTracker::new(limits);
    let peer = PeerId::random();
    let request_id = request_ids(1)[0];
    let ids = [Hash384([4; 48]), Hash384([5; 48])];
    let pending = PendingRequest::live_work_fetch(peer, &ids, limits).unwrap();

    assert!(tracker.insert(ProtocolLane::Relay, request_id, pending));
    tracker.remove_peer(peer);
    assert!(tracker.can_insert_request(
        ProtocolLane::Relay,
        &PendingRequest::live_work_fetch(peer, &ids, limits).unwrap(),
    ));
}
