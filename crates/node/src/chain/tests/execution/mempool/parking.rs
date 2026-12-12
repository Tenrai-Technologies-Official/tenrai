use super::*;

fn leases() -> TemplateLeases {
    TemplateLeases {
        next_issue: 1,
        active: BTreeMap::new(),
        assigned: BTreeMap::new(),
        ready: BTreeSet::new(),
        candidates: BTreeMap::new(),
        held: BTreeMap::new(),
        base: None,
        next_version: 1,
        moving: false,
        stalled: false,
        random: SplitMix(1),
        stats: TemplateStats::default(),
        slots: SlotState::default(),
    }
}

fn listed(lease: &TemplateLease) -> Vec<Hash384> {
    ids(lease).into_iter().collect()
}

#[test]
fn a_lease_whose_block_is_held_stops_counting_and_still_keeps_its_transactions_out() {
    let pool = pool(30);
    let now = Instant::now();
    let held = BTreeMap::new();
    let first = lease_with_capacity(&pool, &held, 2, 10, now);
    let second = lease_with_capacity(&pool, &held, 2, 10, now);
    assert!(
        lease_with_capacity(&pool, &held, 2, 10, now)
            .body
            .transactions()
            .is_empty()
    );

    pool.park_template_leases(&listed(&first));
    let third = lease_with_capacity(&pool, &held, 2, 10, now);
    assert_eq!(third.body.transactions().len(), 10);
    assert!(ids(&third).is_disjoint(&ids(&first)));
    assert!(ids(&third).is_disjoint(&ids(&second)));

    pool.park_template_leases(&listed(&second));
    assert!(
        lease_with_capacity(&pool, &held, 2, 10, now)
            .body
            .transactions()
            .is_empty(),
        "the parked leases still hold the rest"
    );

    // Their TTL ends them as before.
    let expired = now + TEMPLATE_LEASE_TTL + Duration::from_nanos(1);
    let mut free = BTreeSet::new();
    for _ in 0..3 {
        free.extend(ids(&lease_with_capacity(&pool, &held, 3, 10, expired)));
    }
    assert!(free.is_superset(&ids(&first)));
}

#[test]
fn parking_never_changes_which_transactions_are_excluded() {
    // The same templates, blocks, executions and expiries, once parked and once counted as before.
    let (mut parking, mut counting) = (leases(), leases());
    let universe = (0..96_u8)
        .map(|byte| Hash384([byte; 48]))
        .collect::<Vec<_>>();
    let mut random = SplitMix(0x5eed);
    let mut now = Instant::now();
    let mut parked_some = false;
    for step in 0..20_000 {
        let mut pick = |count: u64| {
            (0..count)
                .map(|_| universe[(random.next() % universe.len() as u64) as usize])
                .collect::<Vec<_>>()
        };
        match pick(1)[0].0[0] % 4 {
            0 => {
                let wanted = 1 + (pick(1)[0].0[0] % 10) as usize;
                let offset = pick(1)[0].0[0] as usize;
                let free = (0..universe.len())
                    .map(|index| universe[(offset + index) % universe.len()])
                    .filter(|id| !parking.assigned.contains_key(id))
                    .take(wanted)
                    .collect::<BTreeSet<_>>();
                if !free.is_empty() {
                    let issue = parking.next_issue();
                    assert_eq!(counting.next_issue(), issue);
                    parking.insert(issue, now, free.clone());
                    counting.insert(issue, now, free);
                }
            }
            1 => parking.park(&pick(10)),
            2 => {
                let executed = pick(6);
                parking.release(&executed);
                counting.release(&executed);
            }
            _ => {
                now += Duration::from_millis(u64::from(pick(1)[0].0[0]) * 15);
                parking.prune(now);
                counting.prune(now);
            }
        }
        assert_eq!(parking.assigned, counting.assigned, "step {step}");
        assert!(
            parking.active.keys().eq(counting.active.keys()),
            "step {step}"
        );
        assert_eq!(counting.counted(), counting.active.len());
        assert!(parking.counted() <= counting.counted());
        parked_some |= parking.counted() < parking.active.len();
    }
    assert!(parked_some);
}

#[test]
fn a_parked_lease_keeps_its_transactions_out_after_its_block_leaves_the_pool() {
    let pool = pool(20);
    let now = Instant::now();
    let first = lease_with_capacity(&pool, &BTreeMap::new(), 4, 10, now);
    let block = listed(&first);
    let held = block
        .iter()
        .map(|id| (*id, 1_usize))
        .collect::<BTreeMap<_, _>>();
    pool.park_template_leases(&block);
    let while_held = lease_with_capacity(&pool, &held, 4, 10, now);
    assert!(ids(&while_held).is_disjoint(&ids(&first)));

    // Displaced, past its window or refused: the block is gone, its lease still runs.
    let displaced = lease_with_capacity(&pool, &BTreeMap::new(), 4, 10, now);
    assert!(displaced.body.transactions().is_empty());

    let expired = now + TEMPLATE_LEASE_TTL + Duration::from_nanos(1);
    let mut free = BTreeSet::new();
    for _ in 0..2 {
        free.extend(ids(&lease_with_capacity(
            &pool,
            &BTreeMap::new(),
            4,
            10,
            expired,
        )));
    }
    assert!(free.is_superset(&ids(&first)));
}

#[test]
fn after_a_restart_the_blocks_restored_into_the_pool_keep_their_transactions_out() {
    let before = pool(20);
    let now = Instant::now();
    let first = lease_with_capacity(&before, &BTreeMap::new(), 4, 10, now);
    before.park_template_leases(&listed(&first));

    // A restart keeps the pooled transactions and the held block, but no lease.
    let after = pool(20);
    let held = listed(&first)
        .into_iter()
        .map(|id| (id, 1_usize))
        .collect::<BTreeMap<_, _>>();
    let mut handed_out = BTreeSet::new();
    for _ in 0..3 {
        handed_out.extend(ids(&lease_with_capacity(&after, &held, 4, 10, now)));
    }
    assert!(handed_out.is_disjoint(&ids(&first)));
    assert_eq!(handed_out.len(), 10);
}

#[test]
fn no_transaction_goes_to_two_live_templates_or_to_one_its_block_holds() {
    // Blocks parked as the node parks them, and once never parked, as leases were counted before.
    for parking in [false, true] {
        let mut pool = pool(60);
        let mut random = SplitMix(0x7e57 + u64::from(parking));
        let mut now = Instant::now();
        let mut live: BTreeMap<u64, (BTreeSet<Hash384>, Instant)> = BTreeMap::new();
        let mut held: BTreeMap<Hash384, usize> = BTreeMap::new();
        let (mut next_marker, mut most_live) = (10_000_u32, 0);
        for step in 0..5_000 {
            live.retain(|_, (_, until)| *until > now);
            match random.next() % 6 {
                0 | 1 => {
                    let lease = lease_with_capacity(&pool, &held, 3, 10, now);
                    let taken = ids(&lease);
                    for (issue, (other, _)) in &live {
                        assert!(
                            taken.is_disjoint(other),
                            "step {step}: lease {issue} has it"
                        );
                    }
                    assert!(
                        taken.iter().all(|id| !held.contains_key(id)),
                        "step {step}: a block holds it"
                    );
                    if !taken.is_empty() {
                        live.insert(lease.issue, (taken, now + TEMPLATE_LEASE_TTL));
                    }
                    most_live = most_live.max(live.len());
                }
                2 if !live.is_empty() => {
                    let pick = (random.next() % live.len() as u64) as usize;
                    let block = live.values().nth(pick).unwrap().0.iter().copied();
                    let block = block.collect::<Vec<_>>();
                    if parking {
                        pool.park_template_leases(&block);
                    }
                    for id in block {
                        *held.entry(id).or_default() += 1;
                    }
                }
                3 if !held.is_empty() => {
                    let pick = (random.next() % held.len() as u64) as usize;
                    let gone = *held.keys().nth(pick).unwrap();
                    held.remove(&gone);
                }
                4 if !held.is_empty() => {
                    let pick = (random.next() % held.len() as u64) as usize;
                    let executed = *held.keys().nth(pick).unwrap();
                    held.remove(&executed);
                    pool.release([executed]);
                    for (taken, _) in live.values_mut() {
                        taken.remove(&executed);
                    }
                    next_marker += 1;
                    admit_with_fee(&mut pool, next_marker, 1);
                }
                _ => now += Duration::from_millis(random.next() % 1_000),
            }
        }
        if parking {
            assert!(most_live > 3, "parked leases left room for more templates");
        }
    }
}

#[test]
fn templates_and_parking_on_many_threads_never_share_a_transaction() {
    let pool = pool(2_000);
    let now = Instant::now();
    let held = BTreeMap::new();
    let leases = std::thread::scope(|scope| {
        let miners: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    let mut found = Vec::new();
                    for _ in 0..100 {
                        let lease = lease_with_capacity(&pool, &held, 8, 10, now);
                        if !lease.body.transactions().is_empty() {
                            pool.park_template_leases(&listed(&lease));
                        }
                        found.push(lease);
                    }
                    found
                })
            })
            .collect();
        miners
            .into_iter()
            .flat_map(|miner| miner.join().unwrap())
            .collect::<Vec<_>>()
    });
    let mut seen = BTreeSet::new();
    for lease in &leases {
        for id in ids(lease) {
            assert!(seen.insert(id), "a transaction went to two templates");
        }
    }
    assert_eq!(seen.len(), 2_000);
    let filled = leases
        .iter()
        .filter(|lease| !lease.body.transactions().is_empty())
        .count();
    assert_eq!(filled, 200);
}
