use super::*;
use std::time::Duration;

fn work(value: u8) -> InventoryId {
    InventoryId::Work(Hash384([value; 48]))
}

fn transaction(value: u8) -> InventoryId {
    InventoryId::Transaction(Hash384([value; 48]))
}

#[test]
fn a_signer_of_the_waiting_proposal_is_asked_before_a_peer_that_only_might_hold_it() {
    let now = Instant::now();
    let mut peers = (0..3).map(|_| PeerId::random()).collect::<Vec<_>>();
    peers.sort();
    let (first, second, signer) = (peers[0], peers[1], peers[2]);
    let wanted = Hash384([30; 48]);
    let mut relay = RelayState::new();

    relay.want_work(&[second, first, signer], &[signer], wanted, now);
    let fetch = relay
        .next_wanted_fetch(now, &mut |_, _| FetchReadiness::Ready)
        .unwrap();
    assert_eq!(fetch.peer(), signer, "the one that holds it goes first");

    let other = Hash384([31; 48]);
    let mut relay = RelayState::new();
    relay.want_work(&[second, first], &[], other, now);
    let fetch = relay
        .next_wanted_fetch(now, &mut |_, _| FetchReadiness::Ready)
        .unwrap();
    assert_eq!(
        fetch.peer(),
        second,
        "without a holder or a ping the order the peers were named in counts, not their IDs"
    );

    // Prefer the lower-latency holder even if it announced later.
    let mut relay = RelayState::new();
    let block = work(32);
    relay.observe_remote(second, block, now);
    relay.observe_remote(first, block, now);
    relay.note_round_trip(second, Duration::from_millis(330));
    relay.note_round_trip(first, Duration::from_millis(120));
    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert_eq!(fetch.peer(), first);
}

#[test]
fn a_block_a_proposal_waits_for_goes_before_the_queue_and_skips_a_slow_request() {
    let now = Instant::now();
    let (slow, fast) = (PeerId::random(), PeerId::random());
    let mut relay = RelayState::new();
    for value in 1..=20 {
        relay.observe_remote(slow, work(value), now);
    }
    let wanted = Hash384([20; 48]);

    let first = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert!(matches!(&first, RelayFetch::Work { ids, .. } if !ids.contains(&wanted)));
    relay.want_work(&[slow], &[], wanted, now);
    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert_eq!(fetch.peer(), slow);
    assert!(matches!(&fetch, RelayFetch::Work { ids, .. } if ids == &vec![wanted]));
    assert!(relay.reserve_fetch(&fetch, now));

    // Keep the first request in flight during the retry window.
    relay.want_work(&[slow], &[], wanted, now + Duration::from_millis(100));
    assert!(
        relay
            .next_wanted_fetch(now + Duration::from_millis(100), &mut |_, _| {
                FetchReadiness::Ready
            })
            .is_none()
    );

    // After the wait, try another provider without penalizing the first.
    let later = now + WANTED_WORK_HEDGE;
    relay.want_work(&[slow, fast], &[], wanted, later);
    let hedged = relay
        .next_wanted_fetch(later, &mut |_, _| FetchReadiness::Ready)
        .unwrap();
    assert_eq!(
        hedged,
        RelayFetch::Work {
            peer: fast,
            ids: vec![wanted],
        }
    );

    // Expire wanted blocks that are never requested again.
    assert!(
        relay
            .next_wanted_fetch(later + WANTED_WORK_LIFETIME, &mut |_, _| {
                FetchReadiness::Ready
            })
            .is_none()
    );
    assert!(relay.wanted_work.is_empty());
}

#[test]
fn a_provider_that_keeps_answering_is_not_asked_twice_for_a_wanted_block() {
    let now = Instant::now();
    let (busy, other) = (PeerId::random(), PeerId::random());
    let wanted = Hash384([40; 48]);
    let mut relay = RelayState::new();
    relay.want_work(&[busy, other], &[busy], wanted, now);
    let fetch = relay
        .next_wanted_fetch(now, &mut |_, _| FetchReadiness::Ready)
        .unwrap();
    assert_eq!(fetch.peer(), busy);
    assert!(relay.reserve_fetch(&fetch, now));

    // A recent reply shows this peer is busy and still making progress.
    let later = now + WANTED_WORK_HEDGE;
    relay.note_answer(busy, later - Duration::from_millis(100));
    relay.want_work(&[busy, other], &[busy], wanted, later);
    assert!(
        relay
            .next_wanted_fetch(later, &mut |_, _| FetchReadiness::Ready)
            .is_none()
    );

    // A request that waited too long goes to another provider all the same.
    let stuck = now + WANTED_WORK_STUCK;
    relay.note_answer(busy, stuck - Duration::from_millis(100));
    relay.want_work(&[busy, other], &[busy], wanted, stuck);
    let hedged = relay
        .next_wanted_fetch(stuck, &mut |_, _| FetchReadiness::Ready)
        .unwrap();
    assert_eq!(hedged.peer(), other);
}

#[test]
fn a_wanted_block_goes_to_the_next_holder_when_the_closest_has_no_free_slot() {
    let now = Instant::now();
    let (near, far) = (PeerId::random(), PeerId::random());
    let wanted = Hash384([41; 48]);
    let mut relay = RelayState::new();
    relay.note_round_trip(near, Duration::from_millis(80));
    relay.note_round_trip(far, Duration::from_millis(300));
    relay.want_work(&[near, far], &[near, far], wanted, now);

    let fetch = relay
        .next_wanted_fetch(now, &mut |peer, _| {
            if peer == near {
                FetchReadiness::Deferred
            } else {
                FetchReadiness::Ready
            }
        })
        .unwrap();
    assert_eq!(fetch.peer(), far);
}

#[test]
fn a_full_pool_fetches_only_the_blocks_a_proposal_waits_for() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut relay = RelayState::new();
    relay.observe_remote(peer, work(42), now);
    relay.set_pool_room(false);
    assert_eq!(relay.next_fetch(now, |_, _| FetchReadiness::Ready), None);

    let wanted = Hash384([43; 48]);
    relay.want_work(&[peer], &[peer], wanted, now);
    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert_eq!(
        fetch,
        RelayFetch::Work {
            peer,
            ids: vec![wanted],
        }
    );
    assert!(relay.reserve_fetch(&fetch, now));

    relay.set_pool_room(true);
    assert!(matches!(
        relay.next_fetch(now, |_, _| FetchReadiness::Ready),
        Some(RelayFetch::Work { ids, .. }) if ids == vec![Hash384([42; 48])]
    ));
}

#[test]
fn a_wanted_block_asks_in_the_slots_kept_for_it_and_other_blocks_in_their_own() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut relay = RelayState::new();
    relay.observe_remote(peer, work(44), now);
    let mut slots = Vec::new();
    relay.next_fetch(now, |_, slot| {
        slots.push(slot);
        FetchReadiness::Ready
    });
    assert_eq!(slots, vec![RelaySlot::Work]);

    relay.want_work(&[peer], &[peer], Hash384([45; 48]), now);
    slots.clear();
    relay.next_fetch(now, |_, slot| {
        slots.push(slot);
        FetchReadiness::Ready
    });
    assert_eq!(slots, vec![RelaySlot::WantedWork]);
}

#[test]
fn a_block_stays_wanted_until_it_is_held_its_want_expires_or_newer_ones_push_it_out() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut relay = RelayState::new();
    let held = Hash384([46; 48]);
    let expired = Hash384([47; 48]);
    relay.want_work(&[peer], &[peer], held, now);
    relay.want_work(&[peer], &[peer], expired, now);
    relay.want_work(&[peer], &[peer], held, now + Duration::from_secs(2));
    assert!(relay.wants(&held) && relay.wants(&expired));

    relay.mark_known(InventoryId::Work(held), now + Duration::from_secs(3));
    let later = now + WANTED_WORK_LIFETIME;
    relay.next_wanted_fetch(later, &mut |_, _| FetchReadiness::Ready);
    assert!(!relay.wants(&held), "a block held here is no longer wanted");
    assert!(!relay.wants(&expired), "nobody asked for it again");
    assert!(relay.wanted_work.is_empty() && relay.wanted_ids.is_empty());

    let first = Hash384([48; 48]);
    relay.want_work(&[peer], &[], first, later);
    for value in 0..MAX_WANTED_WORK {
        let mut id = [49; 48];
        id[..8].copy_from_slice(&(value as u64).to_le_bytes());
        relay.want_work(&[peer], &[], Hash384(id), later);
    }
    assert!(
        !relay.wants(&first),
        "the oldest want gave way to the newest"
    );
    assert_eq!(relay.wanted_ids.len(), MAX_WANTED_WORK);
    assert_eq!(relay.wanted_work.len(), MAX_WANTED_WORK);
}

#[test]
fn the_first_fetch_starts_with_work() {
    let now = Instant::now();
    let work_peer = PeerId::random();
    let transaction_peer = PeerId::random();
    let mut relay = RelayState::new();
    relay.observe_remote(transaction_peer, transaction(1), now);
    relay.observe_remote(work_peer, work(2), now);

    assert_eq!(
        relay.next_fetch(now, |_, _| FetchReadiness::Ready),
        Some(RelayFetch::Work {
            peer: work_peer,
            ids: vec![Hash384([2; 48])],
        })
    );
}

#[test]
fn ready_work_and_transactions_take_turns() {
    let now = Instant::now();
    let work_peer = PeerId::random();
    let transaction_peer = PeerId::random();
    let work_id = Hash384([21; 48]);
    let transaction_id = Hash384([22; 48]);
    let mut relay = RelayState::new();
    relay.observe_remote(
        transaction_peer,
        InventoryId::Transaction(transaction_id),
        now,
    );
    relay.observe_remote(work_peer, InventoryId::Work(work_id), now);

    let work = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert!(matches!(&work, RelayFetch::Work { .. }));
    assert!(relay.reserve_fetch(&work, now));

    assert_eq!(
        relay.next_fetch(now, |_, _| FetchReadiness::Ready),
        Some(RelayFetch::Transactions {
            peer: transaction_peer,
            ids: vec![transaction_id],
        })
    );
}

#[test]
fn transaction_fetches_fill_the_bounded_bulk_window() {
    let now = Instant::now();
    let peer = PeerId::random();
    let ids = (0..MAX_TRANSACTION_FETCH_IDS)
        .map(|index| Hash384([u8::try_from(index).unwrap(); 48]))
        .collect::<Vec<_>>();
    let mut relay = RelayState::new();
    for id in &ids {
        relay.observe_remote(peer, InventoryId::Transaction(*id), now);
    }

    assert_eq!(
        relay.next_fetch(now, |_, _| FetchReadiness::Ready),
        Some(RelayFetch::Transactions { peer, ids })
    );
}

#[test]
fn transactions_whose_source_record_was_pushed_out_do_not_stop_the_fetches_behind_them() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = |index: u32| {
        let mut bytes = [0_u8; 48];
        bytes[..4].copy_from_slice(&index.to_be_bytes());
        Hash384(bytes)
    };
    let mut relay = RelayState::new();
    // One peer announces more than its source records hold, so the oldest at the head of
    // the queue have no source left.
    for index in 0..5_000 {
        relay.observe_remote(peer, InventoryId::Transaction(id(index)), now);
    }

    let Some(RelayFetch::Transactions { peer: asked, ids }) =
        relay.next_fetch(now, |_, _| FetchReadiness::Ready)
    else {
        panic!("the transactions with a source are fetched");
    };
    assert_eq!(asked, peer);
    assert_eq!(ids.len(), MAX_TRANSACTION_FETCH_IDS);
    assert!(ids.iter().all(|id| {
        relay
            .inventory
            .has_provider(InventoryId::Transaction(*id), now)
    }));
}

/// Every work fetch due now, each set aside as a node too far behind does.
fn set_aside_due_work(relay: &mut RelayState, now: Instant) -> HashSet<Hash384> {
    let mut set_aside = HashSet::new();
    while let Some(RelayFetch::Work { peer, ids }) =
        relay.next_fetch(now, |_, _| FetchReadiness::Ready)
    {
        relay.set_aside_work(peer, &ids, now);
        set_aside.extend(ids);
    }
    set_aside
}

/// Every work fetch due now, from whom it goes.
fn due_work(relay: &mut RelayState, now: Instant) -> HashSet<(PeerId, Hash384)> {
    let mut due = HashSet::new();
    while let Some(RelayFetch::Work { peer, ids }) =
        relay.next_fetch(now, |_, _| FetchReadiness::Ready)
    {
        assert!(relay.reserve_fetch(
            &RelayFetch::Work {
                peer,
                ids: ids.clone()
            },
            now
        ));
        due.extend(ids.into_iter().map(|id| (peer, id)));
    }
    due
}

#[test]
fn blocks_set_aside_while_catching_up_are_asked_for_once_the_node_is_back() {
    let now = Instant::now();
    let peer = PeerId::random();
    let ids = [Hash384([11; 48]), Hash384([12; 48]), Hash384([13; 48])];
    let mut relay = RelayState::new();
    for id in ids {
        relay.observe_remote(peer, InventoryId::Work(id), now);
    }

    assert_eq!(set_aside_due_work(&mut relay, now), HashSet::from(ids));
    assert!(
        relay
            .next_fetch(now, |_, _| FetchReadiness::Ready)
            .is_none(),
        "nothing is fetched while the node catches up"
    );
    assert!(
        ids.iter().all(|id| relay.inventory.state(InventoryId::Work(*id), now)
            == InventoryState::Unknown),
        "nothing set aside counts as known"
    );
    assert!(relay.holds_set_aside_work());
    relay.mark_known(InventoryId::Work(ids[1]), now);

    assert_eq!(relay.restore_set_aside_work(now), 2);
    assert!(!relay.holds_set_aside_work());
    assert_eq!(
        due_work(&mut relay, now),
        HashSet::from([(peer, ids[0]), (peer, ids[2])]),
        "what came meanwhile with its cut is not asked for again"
    );
}

#[test]
fn a_block_set_aside_longer_than_its_lifetime_is_left_to_the_sync() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = Hash384([21; 48]);
    let mut relay = RelayState::new();
    relay.observe_remote(peer, InventoryId::Work(id), now);
    assert_eq!(set_aside_due_work(&mut relay, now), HashSet::from([id]));

    let later = now + SET_ASIDE_WORK_LIFETIME;
    assert_eq!(relay.restore_set_aside_work(later), 0);
    assert!(due_work(&mut relay, later).is_empty());
    assert!(!relay.holds_set_aside_work());
}

#[test]
fn a_block_set_aside_is_asked_of_the_peer_that_offered_it_after_its_records_turned_over() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = Hash384([31; 48]);
    let mut relay = RelayState::new();
    relay.observe_remote(peer, InventoryId::Work(id), now);
    assert_eq!(set_aside_due_work(&mut relay, now), HashSet::from([id]));
    // Under a full transaction load the provider records of a peer last seconds.
    relay.inventory = ObjectInventory::default();

    assert_eq!(relay.restore_set_aside_work(now), 1);
    assert_eq!(due_work(&mut relay, now), HashSet::from([(peer, id)]));
}

#[test]
fn a_full_set_aside_list_gives_up_its_oldest_block_and_keeps_each_once() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = |index: usize| {
        let mut bytes = [0_u8; 48];
        bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
        Hash384(bytes)
    };
    let mut relay = RelayState::new();
    for index in 0..=MAX_SET_ASIDE_WORK {
        relay.set_aside_work(peer, &[id(index)], now);
    }
    relay.set_aside_work(peer, &[id(5)], now);

    assert_eq!(relay.set_aside_work.len(), MAX_SET_ASIDE_WORK);
    assert_eq!(relay.set_aside_ids.len(), MAX_SET_ASIDE_WORK);
    assert!(!relay.set_aside_ids.contains(&id(0)));
    assert!(relay.set_aside_ids.contains(&id(MAX_SET_ASIDE_WORK)));
}

#[test]
fn transactions_skipped_while_catching_up_come_back_with_a_later_announcement() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = Hash384([41; 48]);
    let mut relay = RelayState::new();
    relay.observe_remote(peer, InventoryId::Transaction(id), now);
    let Some(RelayFetch::Transactions { ids, .. }) =
        relay.next_fetch(now, |_, _| FetchReadiness::Ready)
    else {
        panic!("the announced transaction is due");
    };
    relay.skip_transactions(&ids);
    assert!(
        relay
            .next_fetch(now, |_, _| FetchReadiness::Ready)
            .is_none()
    );
    assert_eq!(
        relay.inventory.state(InventoryId::Transaction(id), now),
        InventoryState::Unknown
    );

    relay.observe_remote(peer, InventoryId::Transaction(id), now);
    assert!(matches!(
        relay.next_fetch(now, |_, _| FetchReadiness::Ready),
        Some(RelayFetch::Transactions { ids, .. }) if ids == vec![id]
    ));
}

#[test]
fn failed_work_fetch_uses_an_alternate_provider() {
    let now = Instant::now();
    let first = PeerId::random();
    let second = PeerId::random();
    let id = Hash384([3; 48]);
    let mut relay = RelayState::new();
    relay.observe_remote(first, InventoryId::Work(id), now);
    relay.observe_remote(second, InventoryId::Work(id), now);

    let first_fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert!(relay.reserve_fetch(&first_fetch, now));
    relay.fetch_failed(&first_fetch, now + Duration::from_millis(1));

    let second_fetch = relay
        .next_fetch(now + Duration::from_millis(1), |_, _| FetchReadiness::Ready)
        .unwrap();
    assert_ne!(first_fetch.peer(), second_fetch.peer());
}

#[test]
fn local_deferral_keeps_the_current_provider_eligible() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = Hash384([9; 48]);
    let mut relay = RelayState::new();
    relay.observe_remote(peer, InventoryId::Work(id), now);

    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert!(relay.reserve_fetch(&fetch, now));
    relay.fetch_deferred(&fetch, now);

    assert_eq!(
        relay.next_fetch(now + Duration::from_millis(101), |_, _| {
            FetchReadiness::Ready
        }),
        Some(RelayFetch::Work {
            peer,
            ids: vec![id],
        })
    );
}

#[test]
fn a_source_does_not_receive_its_own_inventory_back() {
    let now = Instant::now();
    let source = PeerId::random();
    let destination = PeerId::random();
    let id = work(4);
    let mut relay = RelayState::new();
    relay.observe_remote(source, id, now);

    assert!(!relay.should_announce(source, id, now));
    assert!(relay.should_announce(destination, id, now));
    assert!(!relay.should_announce(destination, id, now));
}

#[test]
fn remote_known_objects_are_not_fetched_again() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = transaction(5);
    let mut relay = RelayState::new();
    relay.mark_known(id, now);
    relay.observe_remote(peer, id, now);

    assert_eq!(relay.next_fetch(now, |_, _| FetchReadiness::Ready), None);
}

#[test]
fn direct_cut_admission_deduplicates_before_using_the_worker() {
    let now = Instant::now();
    let first = Hash384([6; 48]);
    let second = Hash384([7; 48]);
    let mut relay = RelayState::new();

    assert_eq!(
        relay.begin_direct_cut(first, now),
        DirectCutAdmission::Start
    );
    assert_eq!(
        relay.begin_direct_cut(first, now),
        DirectCutAdmission::KnownOrInFlight
    );
    assert_eq!(
        relay.begin_direct_cut(second, now),
        DirectCutAdmission::Busy
    );

    relay.finish_direct_cut(first);
    relay.mark_known(InventoryId::Cut(first), now);
    assert_eq!(
        relay.begin_direct_cut(first, now),
        DirectCutAdmission::KnownOrInFlight
    );
    assert_eq!(
        relay.begin_direct_cut(second, now),
        DirectCutAdmission::Start
    );
}

#[test]
fn distinct_competing_work_ids_are_not_collapsed() {
    let now = Instant::now();
    let peer = PeerId::random();
    let first = Hash384([6; 48]);
    let second = Hash384([7; 48]);
    let mut relay = RelayState::new();
    relay.observe_remote(peer, InventoryId::Work(first), now);
    relay.observe_remote(peer, InventoryId::Work(second), now);

    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    let RelayFetch::Work { ids, .. } = &fetch else {
        panic!("a work fetch");
    };
    assert_eq!(ids.len(), 2, "both identifiers survive the batch");
    assert!(ids.contains(&first) && ids.contains(&second));

    assert!(relay.reserve_fetch(&fetch, now));
    relay.mark_known(InventoryId::Work(first), now);
    assert_eq!(
        relay.next_fetch(now, |_, _| FetchReadiness::Ready),
        None,
        "one request already covers them"
    );
}

#[test]
fn a_work_batch_stops_at_the_wire_limit() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut relay = RelayState::new();
    for index in 0..(MAX_WORK_FETCH_IDS as u8 + 8) {
        relay.observe_remote(peer, InventoryId::Work(Hash384([index; 48])), now);
    }
    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    let RelayFetch::Work { ids, .. } = &fetch else {
        panic!("a work fetch");
    };
    assert_eq!(ids.len(), MAX_WORK_FETCH_IDS);
}

#[test]
fn local_work_announcements_are_deduplicated_and_batched() {
    let mut relay = RelayState::new();
    let first = Hash384([0x31; 48]);
    let second = Hash384([0x32; 48]);

    relay.queue_local_work(first);
    relay.queue_local_work(first);
    relay.queue_local_work(second);

    assert_eq!(relay.take_local_work(1), vec![first]);
    assert_eq!(relay.take_local_work(MAX_WORK_FETCH_IDS), vec![second]);
    assert!(relay.take_local_work(MAX_WORK_FETCH_IDS).is_empty());
}

#[test]
fn a_peer_hears_again_of_what_lingers_once_its_last_greeting_is_out() {
    let now = Instant::now();
    let peer = PeerId::random();
    let (block, later) = (Hash384([70; 48]), Hash384([71; 48]));
    let mut relay = RelayState::new();

    assert!(relay.should_announce(peer, InventoryId::Work(block), now));
    assert!(
        !relay.should_announce(peer, InventoryId::Work(block), now),
        "without a reminder a block is announced once"
    );

    relay.remind(peer, &[block], now);
    relay.remind(peer, &[later], now);
    assert_eq!(
        relay.take_greeting(peer, 8),
        [block],
        "a peer that has not taken the last reminder gets no new one"
    );
    assert!(
        relay.should_announce(peer, InventoryId::Work(block), now),
        "the reminder may go out"
    );

    relay.remind(peer, &[later], now);
    assert_eq!(relay.take_greeting(peer, 8), [later]);
}

#[test]
fn a_reminder_is_due_every_few_seconds() {
    let mut relay = RelayState::new();
    let start = Instant::now();
    assert_eq!(relay.reminder_due(start), None);
    let due = start + WORK_REMINDER_EVERY;
    assert_eq!(relay.reminder_due(due), Some(1));
    assert_eq!(relay.reminder_due(due), None);
    assert_eq!(relay.reminder_due(due + WORK_REMINDER_EVERY), Some(2));
}

#[test]
fn a_block_a_full_fetch_queue_gave_up_comes_back_with_the_next_announcement() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = |value: usize| {
        let mut bytes = [0; 48];
        bytes[..8].copy_from_slice(&(value as u64).to_be_bytes());
        InventoryId::Work(Hash384(bytes))
    };
    let mut relay = RelayState::new();
    for value in 0..=MAX_QUEUED_WORK {
        relay.observe_remote(peer, id(value), now);
    }
    assert!(!relay.queued.contains(&id(0)), "the oldest had to go");

    relay.observe_remote(peer, id(0), now);
    assert!(
        relay.queued.contains(&id(0)),
        "hearing of it again brings it back"
    );
}

#[test]
fn a_dispatch_looks_at_a_bounded_part_of_a_long_block_queue_and_still_reaches_all_of_it() {
    let now = Instant::now();
    let (busy, free) = (PeerId::random(), PeerId::random());
    let id = |value: usize| {
        let mut bytes = [0; 48];
        bytes[..8].copy_from_slice(&(value as u64).to_be_bytes());
        Hash384(bytes)
    };
    let mut relay = RelayState::new();
    let deep = MAX_QUEUED_WORK - 2;
    for value in 0..MAX_QUEUED_WORK {
        let announcer = if value == deep { free } else { busy };
        relay.observe_remote(announcer, InventoryId::Work(id(value)), now);
    }

    let mut asked = 0;
    let mut dispatches = 0;
    let fetch = loop {
        dispatches += 1;
        let mut this_dispatch = 0;
        let fetch = relay.next_fetch(now, |peer, _| {
            this_dispatch += 1;
            if peer == free {
                FetchReadiness::Ready
            } else {
                FetchReadiness::Deferred
            }
        });
        assert!(
            this_dispatch <= MAX_WORK_FETCH_SCAN,
            "one dispatch asked {this_dispatch} times"
        );
        asked += this_dispatch;
        if let Some(fetch) = fetch {
            break fetch;
        }
        assert!(
            dispatches <= MAX_QUEUED_WORK.div_ceil(MAX_WORK_FETCH_SCAN),
            "the block deep in the queue was never reached"
        );
    };
    assert_eq!(
        fetch,
        RelayFetch::Work {
            peer: free,
            ids: vec![id(deep)]
        }
    );
    assert_eq!(asked, deep + 1, "every block before it was looked at once");
}

#[path = "relay_announced_sync.rs"]
mod announced_sync;

#[test]
fn disconnect_keeps_an_alternate_provider_on_backoff() {
    for object in [work(81), transaction(82)] {
        let mut relay = RelayState::new();
        let now = Instant::now();
        let first = PeerId::random();
        let second = PeerId::random();
        relay.observe_remote(first, object, now);
        relay.observe_remote(second, object, now);
        let failed = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
        assert!(relay.reserve_fetch(&failed, now));
        relay.fetch_failed(&failed, now);
        let retry = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
        assert_ne!(failed.peer(), retry.peer());
        assert!(relay.reserve_fetch(&retry, now));
        relay.forget_peer(retry.peer());
        assert!(
            relay
                .next_fetch(now, |_, _| FetchReadiness::Ready)
                .is_none()
        );
        let later = now + Duration::from_secs(6);
        let recovered = relay
            .next_fetch(later, |_, _| FetchReadiness::Ready)
            .unwrap();
        assert_eq!(recovered.peer(), failed.peer());
        assert!(relay.reserve_fetch(&recovered, later));
    }
}
