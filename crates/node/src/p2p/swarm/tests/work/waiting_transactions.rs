use super::*;

fn batch(peer: PeerId, marker: u8) -> WaitingBatch {
    WaitingBatch {
        peer,
        requested: vec![Hash384([marker; 48])],
        transactions: vec![vec![marker]],
    }
}

#[test]
fn the_oldest_startable_batch_goes_first_and_a_gone_peer_takes_its_own() {
    let busy = PeerId::random();
    let free = PeerId::random();
    let mut waiting = WaitingTransactions::default();
    waiting.push(batch(busy, 1));
    waiting.push(batch(free, 2));
    waiting.push(batch(free, 3));
    assert_eq!((waiting.len(), waiting.for_peer(free)), (3, 2));

    let next = waiting.take_next(|peer| peer == free).unwrap();
    assert_eq!(next.requested, vec![Hash384([2; 48])]);
    assert!(waiting.take_next(|_| false).is_none());

    assert_eq!(waiting.forget_peer(busy), 1);
    assert_eq!((waiting.len(), waiting.for_peer(busy)), (1, 0));
    assert_eq!(
        waiting.take_next(|_| true).unwrap().requested,
        vec![Hash384([3; 48])]
    );
}
