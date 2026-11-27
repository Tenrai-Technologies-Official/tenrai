use super::*;
use tenrai_primitives::Hash384;

/// Registrations whose digests begin with the two bytes of `first..first + count`.
pub(in crate::p2p::swarm::private_relay) fn items(first: u16, count: u16) -> Vec<Tsp2ItemId> {
    (first..first + count)
        .map(|value| {
            let mut digest = [0xee; 48];
            digest[..2].copy_from_slice(&value.to_be_bytes());
            Tsp2ItemId::Registration(Hash384(digest))
        })
        .collect()
}

fn peers(count: usize) -> Vec<PeerId> {
    (0..count).map(|_| PeerId::random()).collect()
}

/// More than fill the table.
const MANY_PEERS: usize = PUBLIC_MAX_CONNECTIONS + 8;

#[test]
fn one_peer_holds_its_share_and_no_more() {
    let (flooding, honest) = (PeerId::random(), PeerId::random());
    let mut offers = Offers::default();
    let now = Instant::now();
    offers.add(flooding, items(0, 10_000), now);
    offers.add(flooding, items(20_000, 10_000), now);
    assert_eq!(offers.len(), MAX_OFFERS_PER_PEER);
    let honest_pool = items(60_000, 64 + 256);
    offers.add(honest, honest_pool.clone(), now);
    assert_eq!(
        offers.of(honest).collect::<Vec<_>>(),
        honest_pool,
        "a whole honest pool fits beside it"
    );
    offers.assert_consistent();
}

#[test]
fn the_peers_of_a_standard_node_do_not_take_room_from_each_other() {
    let flooding = peers(PUBLIC_MAX_CONNECTIONS - 1);
    let honest = PeerId::random();
    let mut offers = Offers::default();
    let now = Instant::now();
    for (index, peer) in (0_u16..).zip(&flooding) {
        offers.add(*peer, items(index * 1_000, 1_000), now);
    }
    let honest_pool = items(60_000, 64 + 256);
    offers.add(honest, honest_pool.clone(), now);
    for (index, peer) in (0_u16..).zip(&flooding) {
        offers.add(*peer, items(index * 1_000 + 500, 500), now);
        assert_eq!(offers.held_by(*peer), MAX_OFFERS_PER_PEER);
    }
    assert_eq!(offers.of(honest).collect::<Vec<_>>(), honest_pool);
    offers.assert_consistent();
}

/// Peers that offer an item first, however many, leave the peer that holds it its own offer.
#[test]
fn every_peer_that_offers_an_item_is_remembered() {
    let item = items(1, 1)[0];
    let first = peers(PUBLIC_MAX_CONNECTIONS - 1);
    let holding = PeerId::random();
    let mut offers = Offers::default();
    let now = Instant::now();
    for peer in &first {
        offers.add(*peer, vec![item], now);
    }
    offers.add(holding, vec![item], now);
    let all: BTreeSet<PeerId> = first.iter().copied().chain([holding]).collect();
    assert_eq!(offers.peers_of(item), all);
    for peer in &first {
        assert!(offers.withdraw(*peer, item));
    }
    assert_eq!(offers.peers_of(item), BTreeSet::from([holding]));
    offers.assert_consistent();
}

/// The peers of a full table offer items of their own, the same items in fours, or all the same ones.
#[test]
fn peers_that_fill_the_table_cannot_keep_another_peer_out() {
    for together in [1, 4, u16::MAX] {
        let flooding = peers(MANY_PEERS);
        let mut offers = Offers::default();
        let now = Instant::now();
        for (index, peer) in (0_u16..).zip(&flooding) {
            offers.add(*peer, items(index / together * 1_000, 1_000), now);
        }
        assert_eq!(offers.len(), MAX_OFFERS, "{together}: the table is full");
        let honest = PeerId::random();
        let honest_pool = items(50_000, 320);
        assert!(MAX_OFFERS / (MANY_PEERS + 1) > honest_pool.len());
        for batch in honest_pool.chunks(64) {
            offers.add(honest, batch.to_vec(), now);
            for peer in &flooding {
                offers.add(*peer, items(45_000, 64), now);
            }
        }
        assert_eq!(
            offers.of(honest).collect::<Vec<_>>(),
            honest_pool,
            "{together}: the whole honest pool"
        );
        assert_eq!(offers.len(), MAX_OFFERS);
        offers.assert_consistent();
    }
}

#[test]
fn a_full_table_takes_every_new_item_of_a_peer_that_offers_little() {
    let flooding = peers(MANY_PEERS);
    let honest = PeerId::random();
    let mut offers = Offers::default();
    let start = Instant::now();
    for turn in 0..200_u16 {
        let now = start + Duration::from_millis(u64::from(turn) * 100);
        for (index, peer) in (0_u16..).zip(&flooding) {
            let first = (turn * 40 + index) % 400 * 100;
            offers.add(*peer, items(first, 64), now);
        }
        let item = items(50_000 + turn, 1);
        offers.add(honest, item.clone(), now);
        assert_eq!(
            offers.peers_of(item[0]),
            BTreeSet::from([honest]),
            "turn {turn}"
        );
        assert!(turn < 8 || offers.len() == MAX_OFFERS, "turn {turn}");
        if turn >= 20 {
            // Sent and held a while after it was offered.
            offers.drop_item(items(50_000 + turn - 20, 1)[0]);
        }
    }
    offers.assert_consistent();
}

/// Peers that share a full table equally get the rest of their room back when others leave.
#[test]
fn an_evicted_offer_comes_back_when_it_is_made_again() {
    let (early, late) = (peers(24), peers(24));
    let mut offers = Offers::default();
    let now = Instant::now();
    for (index, peer) in (0_u16..).zip(&early) {
        offers.add(*peer, items(index * 1_000, 1_000), now);
    }
    for (index, peer) in (24_u16..).zip(&late) {
        offers.add(*peer, items(index * 1_000, 1_000), now);
    }
    assert_eq!(offers.len(), MAX_OFFERS);
    let share = MAX_OFFERS / 48;
    for peer in early.iter().chain(&late) {
        let held = offers.held_by(*peer);
        assert!((share - 1..=share + 1).contains(&held), "its share: {held}");
    }
    for peer in &late {
        offers.forget_peer(*peer);
    }
    for (index, peer) in (0_u16..).zip(&early) {
        offers.add(*peer, items(index * 1_000, 1_000), now);
        assert_eq!(offers.held_by(*peer), MAX_OFFERS_PER_PEER);
    }
    offers.assert_consistent();
}

#[test]
fn offers_expire_unless_their_peer_makes_them_again() {
    let (renewing, silent) = (PeerId::random(), PeerId::random());
    let (one, two) = (items(1, 1)[0], items(2, 1)[0]);
    let mut offers = Offers::default();
    let start = Instant::now();
    offers.add(renewing, vec![one], start);
    offers.add(silent, vec![one, two], start);
    offers.add(renewing, vec![one], start + ANNOUNCE_AGAIN_AFTER);
    offers.expire(start + OFFER_LIFETIME - Duration::from_millis(1));
    assert_eq!(offers.len(), 3);
    offers.expire(start + OFFER_LIFETIME);
    assert_eq!(
        offers.peers_of(one),
        BTreeSet::from([renewing]),
        "made again in time"
    );
    assert!(offers.peers_of(two).is_empty());
    assert_eq!(offers.held_by(silent), 0);
    offers.assert_consistent();
}

#[test]
fn offers_leave_with_their_peer_and_with_their_item() {
    let (first, second) = (PeerId::random(), PeerId::random());
    let mut offers = Offers::default();
    let now = Instant::now();
    offers.add(first, items(0, 4), now);
    offers.add(second, items(2, 4), now);
    offers.drop_item(items(2, 1)[0]);
    assert_eq!((offers.held_by(first), offers.held_by(second)), (3, 3));
    assert!(offers.withdraw(second, items(3, 1)[0]));
    assert!(
        !offers.withdraw(second, items(3, 1)[0]),
        "not offered any more"
    );
    assert_eq!(offers.peers_of(items(3, 1)[0]), BTreeSet::from([first]));
    offers.assert_consistent();
    offers.forget_peer(first);
    assert_eq!(offers.len(), 2);
    offers.assert_consistent();
    offers.forget_peer(second);
    assert!(offers.is_empty());
    offers.add(first, items(0, 4), now);
    offers.clear();
    assert!(offers.is_empty());
}

/// Any order of offers, answers, departures and lapses keeps both views alike and every bound.
#[test]
fn any_order_of_events_keeps_the_table_within_its_bounds() {
    let peers = peers(MANY_PEERS + 8);
    let mut offers = Offers::default();
    let start = Instant::now();
    let mut seed = 0x5eed_u64;
    let mut draw = |bound: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % bound
    };
    let mut fullest = 0;
    for step in 0..20_000_u64 {
        let now = start + Duration::from_millis(step * 2);
        let peer = peers[usize::try_from(draw(peers.len() as u64)).unwrap()];
        let first = u16::try_from(draw(60_000)).unwrap();
        match draw(40) {
            0..=35 => offers.add(peer, items(first, 64), now),
            36 if step % 50 == 0 => offers.forget_peer(peer),
            37 => items(first, 64)
                .into_iter()
                .for_each(|id| offers.drop_item(id)),
            38 => offers.expire(now),
            _ => {
                for id in items(first, 8) {
                    offers.withdraw(peer, id);
                }
            }
        }
        fullest = fullest.max(offers.len());
        if step % 500 == 0 {
            offers.assert_consistent();
        }
    }
    assert_eq!(fullest, MAX_OFFERS, "the table was full at times");
    offers.assert_consistent();
}
