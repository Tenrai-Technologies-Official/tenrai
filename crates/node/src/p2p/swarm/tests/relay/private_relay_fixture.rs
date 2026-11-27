use super::*;

#[derive(Clone, Copy, Debug)]
pub(super) enum Lie {
    SendNothing,
    Refuse,
    NeverAnswer,
    Mixed,
}

/// Offers are either fabricated items or items held by the honest peer.
#[derive(Clone, Copy, Debug)]
pub(super) enum Named {
    Nobodys,
    HonestOnes,
}

/// Measures the fetch latency of honest offers under simulated peer traffic.
pub(super) fn honest_items_arrive_among(floods: usize, lie: Lie, named: Named) -> Vec<u64> {
    let flooding: Vec<PeerId> = (0..floods).map(|_| PeerId::random()).collect();
    let honest = PeerId::random();
    let peers: Vec<PeerId> = flooding.iter().copied().chain([honest]).collect();
    let mut relay = PrivateRelay::default();
    let start = Instant::now();
    let turn_length = Duration::from_millis(100);
    let no_answer_after = Duration::from_secs(10);
    let seconds = 180_u16;
    let honest_item = |second: u16| items(60_000 + second, 1)[0];
    let mut held = BTreeSet::new();
    let mut arrived = BTreeMap::new();
    let mut next_flood = 0_u16;
    for turn in 0..usize::from(seconds) * 10 {
        let now = start + turn_length * u32::try_from(turn).unwrap();
        let second = u16::try_from(turn / 10).unwrap();
        for pair in flooding.chunks(2) {
            let offered = match named {
                Named::Nobodys => {
                    next_flood = (next_flood + 32) % 59_000;
                    items(next_flood, 32)
                }
                Named::HonestOnes => (0..seconds - 60)
                    .filter(|item| *item <= second + 1)
                    .map(honest_item)
                    .filter(|id| !held.contains(id))
                    .collect(),
            };
            for peer in pair {
                relay.offer(*peer, offered.clone(), now);
            }
        }
        if turn % 10 == 0 && second < seconds - 60 {
            relay.offer(honest, vec![honest_item(second)], now);
        }
        if turn % 300 == 0 {
            let pool = (0..second.min(seconds - 60)).map(honest_item).collect();
            relay.offer(honest, pool, now);
        }
        relay.tidy(&held, &[], now);
        let open: Vec<(PeerId, Instant, Vec<Tsp2ItemId>, PrivateFetchTicket)> = relay
            .fetching
            .iter()
            .map(|(peer, fetch)| (*peer, fetch.started, fetch.ids.clone(), fetch.ticket))
            .collect();
        for (peer, started, ids, ticket) in open {
            let waited = now.saturating_duration_since(started);
            let lie = match lie {
                Lie::Mixed => [Lie::SendNothing, Lie::Refuse, Lie::NeverAnswer][turn % 3],
                other => other,
            };
            if peer == honest {
                relay.settle(peer, false, &BTreeSet::new(), now);
                relay.fetch_ended(ticket);
                for id in ids {
                    relay.offers.drop_item(id);
                    held.insert(id);
                    arrived.entry(id).or_insert(now);
                }
            } else if waited >= no_answer_after {
                relay.fetch_timed_out(ticket, &ids, now);
            } else {
                match lie {
                    Lie::SendNothing => {
                        relay.settle(peer, true, &ids.into_iter().collect(), now);
                        relay.fetch_ended(ticket);
                    }
                    Lie::Refuse => relay.fetch_refused(ticket, now),
                    Lie::NeverAnswer | Lie::Mixed => {}
                }
            }
        }
        for (peer, ids) in relay.plan(&peers, turn, &[], &held, now) {
            for id in &ids {
                relay.asked.entry(*id).or_default().insert(peer, now);
            }
            track(&mut relay, peer, now, ids);
        }
        if turn % 50 == 0 {
            relay.offers.assert_consistent();
        }
        assert!(relay.fetching.len() <= MAX_OPEN_FETCHES);
        assert!(relay.fruitless.len() <= peers.len());
        assert!(relay.asked.len() <= 60 * 10 * MAX_FETCHES * MAX_PRIVATE_FETCH_IDS);
    }
    (0..seconds - 60)
        .map(|second| {
            let offered = start + Duration::from_secs(u64::from(second));
            let at = arrived
                .get(&honest_item(second))
                .unwrap_or_else(|| panic!("{floods} {lie:?}: the item of second {second} came"));
            u64::try_from(at.saturating_duration_since(offered).as_millis()).unwrap()
        })
        .collect()
}
