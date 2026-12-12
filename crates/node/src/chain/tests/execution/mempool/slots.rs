use super::expiry::arrivals;
use super::*;

fn seat(index: usize, members: usize) -> Option<TemplateSlot> {
    TemplateSlot::new(index, members)
}

fn lease_at(pool: &Mempool, slot: Option<TemplateSlot>, now: Instant) -> TemplateLease {
    pool.template_book().replace_held(&BTreeMap::new());
    pool.lease_template_at(
        TemplateRequest {
            parents: &ParentSet::new(Vec::new()).unwrap(),
            limit: 10,
            body_limits: body_limits(),
            mass_rules: mass_rules(),
            scheduling: scheduling(256),
            slot,
        },
        None,
        now,
    )
    .unwrap()
}

fn waited(now: Instant) -> Arrival {
    Arrival {
        at: now.checked_sub(scheduling(8).relayed_wait).unwrap(),
        submitted_here: false,
    }
}

fn empty_pool(random: u64) -> Mempool {
    let pool = Mempool::new(4_096, 32 * 1024 * 1024, 32 * 1024 * 1024, fit());
    pool.templates.lock().unwrap().random = SplitMix(random);
    pool
}

/// What two validators take in ten templates each from the same waited transactions.
fn taken_by_two(slots: [Option<TemplateSlot>; 2]) -> [BTreeSet<Hash384>; 2] {
    let now = Instant::now();
    let mut pools = [empty_pool(1), empty_pool(2)];
    for pool in &mut pools {
        arrivals(pool, 1..=400, 1, waited(now));
    }
    let mut taken = [BTreeSet::new(), BTreeSet::new()];
    for _ in 0..10 {
        for (index, pool) in pools.iter().enumerate() {
            taken[index].extend(ids(&lease_at(pool, slots[index], now)));
        }
    }
    taken
}

#[test]
fn two_seats_take_different_waited_transactions_where_seatless_nodes_collide() {
    let [first, second] = taken_by_two([seat(0, 2), seat(1, 2)]);
    assert_eq!((first.len(), second.len()), (100, 100));
    assert!(first.is_disjoint(&second), "two seats share no transaction");

    let [first, second] = taken_by_two([None, None]);
    assert_eq!((first.len(), second.len()), (100, 100));
    assert!(
        !first.is_disjoint(&second),
        "drawn at random from one window, nodes without seats take some of the same"
    );
}

#[test]
fn a_young_transaction_stays_with_the_node_it_was_submitted_to() {
    let now = Instant::now();
    let mut pool = empty_pool(3);
    let local = arrivals(
        &mut pool,
        1..=10,
        1,
        Arrival {
            at: now,
            submitted_here: true,
        },
    );
    let relayed = arrivals(
        &mut pool,
        11..=30,
        1,
        Arrival {
            at: now,
            submitted_here: false,
        },
    );
    let chosen = ids(&lease_at(&pool, seat(1, 4), now));
    assert_eq!(chosen, local, "every seat's young local transactions");
    assert!(chosen.is_disjoint(&relayed));
}

#[test]
fn a_waited_transaction_moves_on_to_the_next_seat_after_each_wait() {
    let wait = Duration::from_secs(10);
    let named_zero = Hash384([0; 48]);
    let seats = (0..4)
        .map(|index| seat(index, 4).unwrap())
        .collect::<Vec<_>>();
    for (waits, owner) in [(0, 0), (1, 1), (2, 2), (3, 3), (4, 0), (9, 1)] {
        let past = wait * waits + Duration::from_millis(1);
        for (index, slot) in seats.iter().enumerate() {
            assert_eq!(
                slot.owns(&named_zero, past, wait),
                index == owner,
                "seat {index} after {waits} further waits"
            );
        }
    }
}

#[test]
fn other_seats_fill_what_the_own_seat_leaves_and_never_wait_for_it() {
    let now = Instant::now();
    let mut pool = empty_pool(4);
    let all = arrivals(&mut pool, 1..=20, 1, waited(now));
    let slot = seat(0, 4).unwrap();
    let wait = scheduling(8).relayed_wait;
    let own = all
        .iter()
        .filter(|id| slot.owns(id, Duration::ZERO, wait))
        .copied()
        .collect::<BTreeSet<_>>();
    assert!(own.len() < 10, "{} of 20 are the seat's own", own.len());

    let chosen = ids(&lease_at(&pool, Some(slot), now));
    assert_eq!(chosen.len(), 10, "the template fills from the other seats");
    assert!(chosen.is_superset(&own), "the own seat comes first");
}

#[test]
fn a_higher_fee_level_of_other_seats_comes_before_the_own_seat() {
    let now = Instant::now();
    let mut pool = empty_pool(5);
    let higher = arrivals(&mut pool, 1..=12, 5, waited(now));
    let lower = arrivals(&mut pool, 13..=60, 1, waited(now));
    let chosen = ids(&lease_at(&pool, seat(2, 4), now));
    assert_eq!(chosen.len(), 10);
    assert!(chosen.is_subset(&higher), "the fee order stays first");
    assert!(chosen.is_disjoint(&lower));
}
