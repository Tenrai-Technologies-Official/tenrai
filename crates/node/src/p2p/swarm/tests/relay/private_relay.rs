use super::offers::{MAX_OFFERS, MAX_OFFERS_PER_PEER, tests::items};
use super::*;
use crate::chain::engine::EngineLock;
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::cut_items::{Tsp2StatementClass, Tsp2StatementId};

fn source(peer: PeerId) -> PrivateItemSource {
    PrivateItemSource {
        peer,
        session_generation: None,
    }
}

fn track(
    relay: &mut PrivateRelay,
    peer: PeerId,
    started: Instant,
    ids: Vec<Tsp2ItemId>,
) -> PrivateFetchTicket {
    let ticket = relay.next_fetch_ticket(source(peer)).unwrap();
    relay.fetching.insert(
        peer,
        PrivateFetch {
            ticket,
            started,
            ids,
            answered: false,
        },
    );
    ticket
}

#[path = "private_relay_fixture.rs"]
mod fixture;
use fixture::{Lie, Named, honest_items_arrive_among};

#[path = "private_relay_ownership.rs"]
mod ownership;

fn statement(byte: u8) -> Tsp2ItemId {
    Tsp2ItemId::Statement(Tsp2StatementId {
        class: Tsp2StatementClass::Transfer,
        digest: Hash384([byte; 48]),
    })
}

fn registration(byte: u8) -> Tsp2ItemId {
    Tsp2ItemId::Registration(Hash384([byte; 48]))
}

#[test]
fn what_a_cut_waits_for_comes_before_what_peers_offer() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    relay.offer(
        peer,
        vec![statement(1), statement(2), registration(3)],
        Instant::now(),
    );
    let held = BTreeSet::from([statement(2)]);
    let now = Instant::now();
    let none = BTreeSet::new();
    assert_eq!(
        relay.items_for(peer, &[statement(9)], &held, &none, now),
        [statement(9), registration(3)],
        "one statement fills an answer: the one a cut waits for, beside a registration"
    );
    assert_eq!(
        relay.items_for(peer, &[], &held, &none, now),
        [statement(1), registration(3)],
        "the held one is left out"
    );
    assert_eq!(
        relay.items_for(PeerId::random(), &[], &held, &none, now),
        Vec::<Tsp2ItemId>::new(),
        "another peer offered nothing"
    );
}

#[test]
fn an_item_is_not_asked_for_again_too_soon() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    relay.offer(peer, vec![statement(1)], Instant::now());
    let now = Instant::now();
    relay
        .asked
        .entry(statement(1))
        .or_default()
        .insert(peer, now);
    let (held, none) = (BTreeSet::new(), BTreeSet::new());
    assert!(relay.items_for(peer, &[], &held, &none, now).is_empty());
    assert_eq!(
        relay.items_for(peer, &[], &held, &none, now + ASK_AGAIN_AFTER),
        [statement(1)]
    );
}

#[test]
fn a_peer_that_lacks_an_item_does_not_keep_it_from_the_peer_that_holds_it() {
    let (lacking, holding) = (PeerId::random(), PeerId::random());
    let mut relay = PrivateRelay::default();
    let now = Instant::now();
    relay
        .asked
        .entry(statement(1))
        .or_default()
        .insert(lacking, now);
    let (held, none) = (BTreeSet::new(), BTreeSet::new());
    let wanted = [statement(1)];
    assert!(
        relay
            .items_for(lacking, &wanted, &held, &none, now)
            .is_empty(),
        "it just said it has none"
    );
    assert_eq!(
        relay.items_for(holding, &wanted, &held, &none, now),
        wanted,
        "the other is asked at once"
    );
}

#[test]
fn fetches_run_from_several_peers_and_never_ask_twice_for_one_item() {
    let peers: Vec<PeerId> = (0..MAX_FETCHES + 2).map(|_| PeerId::random()).collect();
    let mut relay = PrivateRelay::default();
    let wanted: Vec<Tsp2ItemId> = (1..=8).map(statement).collect();
    let held = BTreeSet::new();
    let now = Instant::now();
    let plan = relay.plan(&peers, 0, &wanted, &held, now);
    assert_eq!(
        plan.len(),
        MAX_FETCHES,
        "no more fetches at once than the limit"
    );
    let asked: Vec<Tsp2ItemId> = plan
        .iter()
        .flat_map(|(_, ids)| ids.iter().copied())
        .collect();
    assert_eq!(
        asked,
        wanted[..MAX_FETCHES],
        "one statement each, what the cut waits for in order"
    );
    let distinct: BTreeSet<PeerId> = plan.iter().map(|(peer, _)| *peer).collect();
    assert_eq!(distinct.len(), MAX_FETCHES, "each fetch from another peer");

    let (first, first_ids) = plan[0].clone();
    for (peer, ids) in plan {
        track(&mut relay, peer, now, ids);
    }
    assert!(
        relay.plan(&peers, 0, &wanted, &held, now).is_empty(),
        "all slots are taken"
    );
    relay.fetch_ended(relay.fetching[&first].ticket);
    let next = relay.plan(&peers, 0, &wanted, &held, now);
    assert_eq!(next.len(), 1, "the slot that ended is free again");
    assert_eq!(
        next[0].1, first_ids,
        "what the ended fetch did not bring is due again"
    );
    assert!(
        next[0]
            .1
            .iter()
            .all(|id| !relay.fetching.values().any(|fetch| fetch.ids.contains(id))),
        "an item under way is not asked of another peer"
    );
}

#[test]
fn a_peer_that_announced_something_unasked_comes_first() {
    let (quiet, offering) = (PeerId::random(), PeerId::random());
    let mut relay = PrivateRelay::default();
    relay.offer(offering, vec![statement(4)], Instant::now());
    let plan = relay.plan(&[quiet, offering], 0, &[], &BTreeSet::new(), Instant::now());
    assert_eq!(plan, [(offering, vec![statement(4)])]);
}

#[test]
fn offers_leave_with_their_peer_and_its_fetch() {
    let mut relay = PrivateRelay::default();
    let peers: Vec<PeerId> = (0..6).map(|_| PeerId::random()).collect();
    let now = Instant::now();
    for peer in &peers {
        relay.offer(*peer, vec![statement(1)], now);
    }
    assert_eq!(
        relay.offers.peers_of(statement(1)),
        peers.iter().copied().collect()
    );
    track(&mut relay, peers[0], now, vec![statement(1)]);
    for peer in &peers {
        relay.forget_peer(*peer);
    }
    assert!(relay.offers.is_empty(), "nobody offers it anymore");
    assert!(
        relay.fetching.is_empty(),
        "a peer that left takes its fetch along"
    );
}

#[test]
fn what_is_held_now_and_what_ran_out_is_dropped() {
    let (renewing, silent) = (PeerId::random(), PeerId::random());
    let mut relay = PrivateRelay::default();
    let start = Instant::now();
    relay.offer(renewing, vec![statement(1)], start);
    relay.offer(silent, vec![statement(2), statement(3)], start);
    relay.tidy(&BTreeSet::from([statement(3)]), &[], start);
    assert!(relay.offers.peers_of(statement(3)).is_empty());
    relay.offer(renewing, vec![statement(1)], start + ANNOUNCE_AGAIN_AFTER);
    relay.tidy(&BTreeSet::new(), &[], start + 2 * ANNOUNCE_AGAIN_AFTER);
    assert_eq!(
        relay.offers.peers_of(statement(1)),
        BTreeSet::from([renewing])
    );
    assert_eq!(relay.offers.held_by(silent), 0, "never made again");
    relay.offers.assert_consistent();
}

#[test]
fn a_peer_keeps_what_it_offered_but_what_it_was_asked_for_and_did_not_send() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    let now = Instant::now();
    relay.offer(peer, items(0, 10), now);
    relay.settle(peer, false, &items(2, 2).into_iter().collect(), now);
    assert_eq!(relay.offers.held_by(peer), 8, "some came");
    assert!(relay.fruitless.is_empty());
    relay.settle(peer, true, &items(4, 2).into_iter().collect(), now);
    assert_eq!(relay.offers.held_by(peer), 6, "none came");
    assert_eq!(relay.fruitless[&peer].fetches, 1);
    relay.settle(peer, true, &BTreeSet::from([statement(9)]), now);
    assert_eq!(
        relay.fruitless[&peer].fetches, 1,
        "lacking a cut's item it never offered costs it nothing"
    );
    let ticket = track(&mut relay, peer, now, items(6, 2));
    relay.fetch_refused(ticket, now);
    assert_eq!(
        relay.offers.held_by(peer),
        6,
        "a busy peer keeps its offers"
    );
    assert_eq!(relay.fruitless[&peer].fetches, 2);
    let ticket = track(&mut relay, peer, now, items(6, 2));
    relay.fetch_timed_out(ticket, &items(6, 2), now);
    assert_eq!(relay.offers.held_by(peer), 4, "no answer came in time");
    assert_eq!(relay.fruitless[&peer].fetches, 3);
    assert!(relay.fetching.is_empty());
    relay.settle(peer, false, &BTreeSet::new(), now);
    assert!(
        relay.fruitless.is_empty(),
        "a fetch that brought anything ends the count"
    );
    relay.offers.assert_consistent();
}

#[test]
fn what_a_peer_offers_waits_longer_after_each_fetch_that_brought_nothing() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    let (held, none) = (BTreeSet::new(), BTreeSet::new());
    let mut now = Instant::now();
    let mut waits = Vec::new();
    for round in 0..10_u16 {
        relay.offer(peer, items(round * 10, 4), now);
        let asked = relay.items_for(peer, &[], &held, &none, now);
        assert_eq!(asked.len(), 4, "round {round}: asked once the wait is over");
        relay.settle(peer, true, &asked.into_iter().collect(), now);
        relay.offer(peer, items(round * 10 + 4, 1), now);
        let mut waited = Duration::ZERO;
        while relay
            .items_for(peer, &[], &held, &none, now + waited)
            .is_empty()
        {
            waited += Duration::from_millis(500);
            assert!(waited <= LONGEST_WAIT, "round {round}");
            assert!(
                !relay
                    .items_for(peer, &[statement(1)], &held, &none, now + waited)
                    .is_empty(),
                "what a cut waits for is asked of it all the same"
            );
        }
        waits.push(waited.as_secs());
        now += waited;
        relay.offers.clear();
    }
    assert_eq!(waits, [0, 0, 1, 2, 4, 8, 16, 30, 30, 30]);
    relay.forget_peer(peer);
    relay.brought_nothing(peer, now, LONGEST_WAIT);
    relay.offer(peer, items(900, 1), now);
    assert!(
        relay.items_for(peer, &[], &held, &none, now).is_empty(),
        "connecting again does not end the wait"
    );
    relay.tidy(&held, &[], now + LONGEST_WAIT + FRUITLESS_MEMORY);
    assert!(relay.fruitless.is_empty(), "nor does it last");
}

#[test]
fn a_busy_peer_is_asked_again_within_a_second_however_often_it_refused() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    let (held, none, now) = (BTreeSet::new(), BTreeSet::new(), Instant::now());
    relay.offer(peer, items(0, 4), now);
    for _ in 0..20 {
        let ticket = track(&mut relay, peer, now, items(0, 4));
        relay.fetch_refused(ticket, now);
        let asked = relay.items_for(peer, &[], &held, &none, now + FIRST_WAIT);
        assert_eq!(asked, items(0, 4), "it keeps its offers");
    }
    assert_eq!(relay.fruitless[&peer].fetches, 20);
}

#[test]
fn a_peer_whose_last_fetch_brought_nothing_is_asked_after_the_others() {
    let (lying, honest) = (PeerId::random(), PeerId::random());
    let mut relay = PrivateRelay::default();
    let (held, now) = (BTreeSet::new(), Instant::now());
    relay.offer(lying, vec![statement(1), statement(2)], now);
    relay.offer(honest, vec![statement(1)], now);
    let first_asked =
        |relay: &mut PrivateRelay, turn| relay.plan(&[lying, honest], turn, &[], &held, now)[0].0;
    assert_eq!(first_asked(&mut relay, 0), lying, "in turn");
    assert_eq!(first_asked(&mut relay, 1), honest);
    relay.brought_nothing(lying, now, LONGEST_WAIT);
    for turn in 0..2 {
        assert_eq!(first_asked(&mut relay, turn), honest);
    }
    relay.settle(lying, false, &BTreeSet::new(), now);
    assert_eq!(first_asked(&mut relay, 0), lying, "it sent something again");
}

#[test]
fn a_fetch_past_its_patience_leaves_its_slot_and_its_items_to_other_peers() {
    let peers: Vec<PeerId> = (0..MAX_FETCHES + 1).map(|_| PeerId::random()).collect();
    let mut relay = PrivateRelay::default();
    let now = Instant::now();
    let wanted = [statement(1)];
    let held = BTreeSet::new();
    for (index, peer) in (0_u16..).zip(&peers[..MAX_FETCHES]) {
        track(&mut relay, *peer, now, items(index * 10, 4));
    }
    track(&mut relay, peers[0], now, wanted.to_vec());
    assert!(relay.plan(&peers, 0, &wanted, &held, now).is_empty());
    let late = now + FETCH_PATIENCE;
    assert_eq!(
        relay.plan(&peers, 0, &wanted, &held, late),
        [(peers[MAX_FETCHES], wanted.to_vec())],
        "the peers under way are not asked again, another is, for the same item"
    );
    assert!(
        relay.owns_fetch(relay.fetching[&peers[0]].ticket),
        "a late answer still counts"
    );
    // Verification keeps the fetch slot and its items reserved.
    for peer in &peers[..MAX_FETCHES] {
        relay.fetching.get_mut(peer).unwrap().answered = true;
    }
    assert!(relay.plan(&peers, 0, &wanted, &held, late).is_empty());
}

#[test]
fn peers_that_never_answer_hold_a_bounded_number_of_fetches() {
    let silent: Vec<PeerId> = (0..40).map(|_| PeerId::random()).collect();
    let mut relay = PrivateRelay::default();
    let start = Instant::now();
    let held = BTreeSet::new();
    for (index, peer) in (0_u16..).zip(&silent) {
        relay.offer(*peer, items(index * 100, 100), start);
    }
    // No fetch ends: every three seconds four more begin, up to sixteen in all.
    let mut open = Vec::new();
    for turn in 0..300_usize {
        let now = start + Duration::from_millis(100) * u32::try_from(turn).unwrap();
        for (peer, ids) in relay.plan(&silent, turn, &[], &held, now) {
            track(&mut relay, peer, now, ids);
        }
        let under_way = relay
            .fetching
            .values()
            .filter(|fetch| fetch.keeps_slot(now))
            .count();
        assert!(under_way <= 4, "turn {turn}: {under_way} under way");
        if turn % 30 == 0 {
            open.push(relay.fetching.len());
        }
    }
    assert_eq!(open, [4, 8, 12, 16, 16, 16, 16, 16, 16, 16]);
}

/// The dearest table: full, and every offer of it was asked for a moment ago and is still offered.
#[test]
fn a_turn_over_a_full_table_costs_little() {
    let flooding: Vec<PeerId> = (0..MAX_OFFERS / MAX_OFFERS_PER_PEER)
        .map(|_| PeerId::random())
        .collect();
    let mut relay = PrivateRelay::default();
    let start = Instant::now();
    for (index, peer) in (0_u16..).zip(&flooding) {
        relay.offer(*peer, items(index * 600, 600), start);
    }
    assert_eq!(relay.offers.len(), MAX_OFFERS);
    for peer in &flooding {
        for id in relay.offers.of(*peer).collect::<Vec<_>>() {
            relay.asked.entry(id).or_default().insert(*peer, start);
        }
    }
    let held: BTreeSet<Tsp2ItemId> = items(50_000, 320).into_iter().collect();
    let turns = 80_u32;
    let clock = Instant::now();
    for turn in 0..turns {
        let now = start + TURN_INTERVAL * turn;
        relay.tidy(&held, &[], now);
        let plan = relay.plan(&flooding, usize::try_from(turn).unwrap(), &[], &held, now);
        assert!(plan.is_empty(), "all of it was asked for within a second");
    }
    let each = clock.elapsed() / turns;
    println!("{each:?} a turn over a full table");
    assert!(each < 2 * TURN_INTERVAL, "{each:?} a turn");
}

/// A peer whose offers were all asked for a moment ago is passed by, but only until the first of them
/// may be asked for again, and no longer once it offers something new.
#[test]
fn a_peer_asked_for_everything_is_passed_by_only_while_nothing_is_due() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    let held = BTreeSet::new();
    let start = Instant::now();
    relay.offer(peer, vec![registration(1), registration(2)], start);
    relay
        .asked
        .entry(registration(1))
        .or_default()
        .insert(peer, start);
    let later = start + ASK_AGAIN_AFTER / 2;
    relay
        .asked
        .entry(registration(2))
        .or_default()
        .insert(peer, later);

    assert!(relay.plan(&[peer], 0, &[], &held, later).is_empty());
    assert!(relay.is_quiet(peer, later));
    assert_eq!(
        relay.plan(&[peer], 0, &[], &held, start + ASK_AGAIN_AFTER),
        [(peer, vec![registration(1)])],
        "the first offer asked for is due again"
    );

    relay
        .asked
        .entry(registration(1))
        .or_default()
        .insert(peer, later);
    assert!(relay.plan(&[peer], 0, &[], &held, later).is_empty());
    assert_eq!(
        relay.plan(&[peer], 0, &[registration(9)], &held, later),
        [(peer, vec![registration(9)])],
        "what a cut waits for is asked for from a peer that is passed by"
    );
    relay.offer(peer, vec![registration(3)], later);
    assert_eq!(
        relay.plan(&[peer], 0, &[], &held, later),
        [(peer, vec![registration(3)])],
        "a new offer is asked for at once"
    );
}

#[test]
fn honest_items_go_on_among_peers_that_offer_items_and_never_send_them() {
    for named in [Named::Nobodys, Named::HonestOnes] {
        for lie in [Lie::SendNothing, Lie::Refuse, Lie::NeverAnswer, Lie::Mixed] {
            for floods in [1, 8, 24] {
                let mut waits = honest_items_arrive_among(floods, lie, named);
                // After the initial requests, one fetch can delay an item by at most FETCH_PATIENCE.
                let (first, later) = waits.split_at_mut(20);
                later.sort_unstable();
                let (middle, longest) = (later[later.len() / 2], later[later.len() - 1]);
                let first = first.iter().copied().max().unwrap();
                println!(
                    "{floods} peers, {lie:?}, {named:?}: {first}, then {middle} and {longest} ms"
                );
                assert!(
                    first <= 40_000 && middle <= 3_500 && longest <= 10_000,
                    "{floods} peers, {lie:?}, {named:?}: {first} ms at first, then {middle} ms in the \
                     middle and {longest} ms at most"
                );
            }
        }
    }
}

#[test]
fn an_item_for_a_cut_ahead_waits_here_is_not_asked_for_again_and_leaves_with_its_cut() {
    let (peer, other) = (PeerId::random(), PeerId::random());
    let mut relay = PrivateRelay::default();
    let item = |id: Tsp2ItemId, size: usize| PrivateItem {
        id,
        bytes: vec![1; size],
    };
    relay.keep_ahead(
        source(peer),
        vec![item(statement(1), 10), item(statement(2), 10)],
    );
    relay.keep_ahead(source(other), vec![item(statement(3), 10)]);

    let wanted = [statement(1), statement(2), statement(3), statement(4)];
    let (held, now) = (BTreeSet::new(), Instant::now());
    assert_eq!(
        relay
            .plan(&[peer, other], 0, &wanted, &held, now)
            .iter()
            .flat_map(|(_, ids)| ids.clone())
            .collect::<Vec<_>>(),
        [statement(4)],
        "what is kept here is not fetched again"
    );

    let due = relay.take_due(&[statement(1), statement(9)], now, MAX_FETCHES);
    assert_eq!(due.len(), 1);
    assert_eq!(
        due[0].0.peer, peer,
        "it goes back under the peer that sent it"
    );
    assert_eq!(
        due[0].1.iter().map(|item| item.id).collect::<Vec<_>>(),
        [statement(1)]
    );
    assert!(
        relay
            .plan(&[peer, other], 0, &[statement(1)], &held, now)
            .is_empty(),
        "nor while it is checked"
    );
    relay.checked(source(peer), None, now, &[statement(1)], Vec::new());
    assert_eq!(
        relay
            .plan(&[peer, other], 0, &[statement(1)], &held, now)
            .len(),
        1,
        "it did not pass its checks: one more fetch"
    );

    relay.tidy(&held, &[statement(3)], now);
    assert_eq!(
        relay.ahead.keys().copied().collect::<Vec<_>>(),
        [statement(3)],
        "nothing waits for the other anymore"
    );
}

#[test]
fn what_waits_for_its_cut_stays_within_a_limit() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    let item = |id: Tsp2ItemId, size: usize| PrivateItem {
        id,
        bytes: vec![1; size],
    };
    relay.keep_ahead(
        source(peer),
        vec![
            item(statement(1), MAX_AHEAD_BYTES - 10),
            item(statement(2), 11),
            item(statement(3), 10),
        ],
    );
    assert_eq!(
        relay.ahead.keys().copied().collect::<Vec<_>>(),
        [statement(1), statement(3)],
        "what does not fit is asked for again when its cut is due"
    );
}

#[test]
fn a_fetch_that_never_reports_back_frees_its_slot() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    let wanted = [statement(1)];
    let held = BTreeSet::new();
    let now = Instant::now();
    track(&mut relay, peer, now, vec![statement(1)]);
    assert!(relay.plan(&[peer], 0, &wanted, &held, now).is_empty());
    relay.tidy(&held, &wanted, now + FETCH_DEADLINE);
    assert_eq!(
        relay
            .plan(&[peer], 0, &wanted, &held, now + FETCH_DEADLINE)
            .len(),
        1
    );
    track(&mut relay, peer, now, vec![statement(1)]);
    relay.fetch_ended(relay.fetching[&peer].ticket);
    assert!(relay.fetching.is_empty());
}

#[test]
fn an_old_private_check_cannot_finish_a_newer_fetch_or_check() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    let old = Instant::now();
    let new = old + FETCH_DEADLINE;
    let id = statement(1);
    let old_fetch = relay.next_fetch_ticket(source(peer)).unwrap();
    let new_fetch = track(&mut relay, peer, new, vec![id]);
    relay
        .checking
        .insert(id, (source(peer), Some(new_fetch), new));

    relay.checked(
        source(peer),
        Some(old_fetch),
        old,
        &[id],
        vec![PrivateItem {
            id,
            bytes: vec![7; 10],
        }],
    );
    assert_eq!(
        relay.fetching.get(&peer).map(|fetch| fetch.started),
        Some(new)
    );
    assert_eq!(
        relay.checking.get(&id),
        Some(&(source(peer), Some(new_fetch), new))
    );
    assert!(
        relay.ahead.is_empty(),
        "the stale result cannot replace newer checking state"
    );
    assert!(
        relay
            .plan(&[peer], 0, &[id], &BTreeSet::new(), new)
            .is_empty(),
        "the old completion cannot open a second fetch while the new one runs"
    );
    relay.checked(source(peer), Some(new_fetch), new, &[id], Vec::new());
    assert!(relay.fetching.is_empty());
    assert!(relay.checking.is_empty());
}

#[test]
fn due_private_items_stay_cached_until_a_worker_slot_is_available() {
    let (first, second) = (PeerId::random(), PeerId::random());
    let mut relay = PrivateRelay::default();
    for (peer, value) in [(first, 1), (second, 2)] {
        relay.keep_ahead(
            source(peer),
            vec![PrivateItem {
                id: statement(value),
                bytes: vec![value; 10],
            }],
        );
    }
    let due = [statement(1), statement(2)];
    let now = Instant::now();
    assert!(relay.take_due(&due, now, 0).is_empty());
    assert_eq!(relay.ahead.len(), 2);
    assert!(relay.checking.is_empty());
    let first_batch = relay.take_due(&due, now, 1);
    assert_eq!(first_batch.len(), 1);
    assert_eq!(first_batch[0].1[0].id, due[0]);
    assert_eq!(relay.ahead.len(), 1);
    assert_eq!(relay.ahead[&due[1]].1, vec![2; 10]);
    assert_eq!(relay.take_due(&due, now, 1)[0].1[0].id, due[1]);
}

#[test]
fn private_workers_keep_their_global_slots_after_disconnect_and_retry_expiry() {
    use crate::chain::engine::tests::{directory, engine};
    use crate::p2p::swarm::runner::MAX_BLOCKING_PRIVATE_ITEM_WORK;
    use std::sync::Arc;
    use tokio::sync::{Semaphore, mpsc};

    let path = directory("private-relay-worker-bound");
    let shared = Arc::new(EngineLock::new(engine(&path)));
    let node = NodeHost::new(Arc::clone(&shared));
    let initial = node.head().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .max_blocking_threads(MAX_BLOCKING_PRIVATE_ITEM_WORK)
        .build()
        .unwrap();
    let (completions, mut completed) = mpsc::channel(1);
    // Completion backpressure is part of the reservation, even after verification returns.
    assert!(
        completions
            .try_send(
                super::super::work::WorkCompletion::SnapshotPackageExported {
                    height: 0,
                    result: Ok(None),
                }
            )
            .is_ok()
    );
    let lane = || Arc::new(Semaphore::new(1));
    let work = WorkQueues {
        history_serve: lane(),
        history_serve_capacity: 1,
        sync_validation: lane(),
        live_blocks: lane(),
        cut_apply: lane(),
        body_serve: lane(),
        transactions: lane(),
        private_items: Arc::new(Semaphore::new(MAX_BLOCKING_PRIVATE_ITEM_WORK)),
        bridges: lane(),
        completions,
    };
    let mut relay = PrivateRelay::default();
    let started = Instant::now();
    let blocked = shared.write().unwrap();
    {
        let _entered = runtime.enter();
        for value in 0..MAX_BLOCKING_PRIVATE_ITEM_WORK {
            let peer = PeerId::random();
            let id = statement(u8::try_from(value).unwrap());
            let origin = PrivateItemSource {
                peer,
                session_generation: Some(17),
            };
            let fetch = relay.next_fetch_ticket(origin).unwrap();
            relay.fetching.insert(
                peer,
                PrivateFetch {
                    ticket: fetch,
                    started,
                    ids: vec![id],
                    answered: false,
                },
            );
            assert!(
                try_start_admission(
                    &node,
                    &work,
                    origin,
                    vec![PrivateItem {
                        id,
                        bytes: vec![1; 1024]
                    }],
                    Some(fetch),
                    started,
                )
                .is_ok()
            );
            relay.forget_peer(peer);
        }
        relay.tidy(&BTreeSet::new(), &[], started + FETCH_DEADLINE);
        assert!(relay.fetching.is_empty(), "every network lease retired");
        assert_eq!(work.private_items.available_permits(), 0);
        let extra = vec![PrivateItem {
            id: statement(99),
            bytes: vec![9; 1024],
        }];
        let extra_source = source(PeerId::random());
        let extra_fetch = relay.next_fetch_ticket(extra_source).unwrap();
        let refused = try_start_admission(
            &node,
            &work,
            extra_source,
            extra,
            Some(extra_fetch),
            started + FETCH_DEADLINE,
        )
        .unwrap_err();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].bytes, vec![9; 1024]);
    }
    drop(blocked);
    // The channel is full: finishing a proof cannot release a slot before its completion sends.
    assert_eq!(work.private_items.available_permits(), 0);
    runtime.block_on(async {
        let drain = async {
            let mut checks = 0;
            for _ in 0..=MAX_BLOCKING_PRIVATE_ITEM_WORK {
                if let super::super::work::WorkCompletion::PrivateItemsAdmitted {
                    source,
                    fetch,
                    ..
                } = completed.recv().await.unwrap()
                {
                    assert_eq!(source.session_generation, Some(17));
                    assert_eq!(
                        fetch.map(|fetch| fetch.source),
                        Some(source),
                        "the real worker preserves its request origin"
                    );
                    checks += 1;
                }
            }
            assert_eq!(checks, MAX_BLOCKING_PRIVATE_ITEM_WORK);
            while work.private_items.available_permits() != MAX_BLOCKING_PRIVATE_ITEM_WORK {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), drain)
            .await
            .expect("all owned workers and permits return");
    });
    assert_eq!(
        node.head().unwrap(),
        initial,
        "no private input changes finalized state"
    );
    drop(work);
    drop(node);
    drop(shared);
    runtime.shutdown_timeout(Duration::from_secs(2));
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn an_old_private_check_cannot_borrow_a_new_ticket_at_the_same_instant() {
    let peer = PeerId::random();
    let mut relay = PrivateRelay::default();
    let now = Instant::now();
    let id = statement(1);
    let original = track(&mut relay, peer, now, vec![id]);
    let current = track(&mut relay, peer, now, vec![id]);
    relay
        .checking
        .insert(id, (source(peer), Some(current), now));
    relay.checked(
        source(peer),
        Some(original),
        now,
        &[id],
        vec![PrivateItem { id, bytes: vec![9] }],
    );
    assert!(relay.owns_fetch(current));
    assert_eq!(
        relay.checking.get(&id),
        Some(&(source(peer), Some(current), now))
    );
    assert!(
        relay.ahead.is_empty(),
        "a timestamp cannot substitute for the exact fetch ticket"
    );
    relay.checked(source(peer), Some(current), now, &[id], Vec::new());
    assert!(relay.fetching.is_empty());
    assert!(relay.checking.is_empty());
}
