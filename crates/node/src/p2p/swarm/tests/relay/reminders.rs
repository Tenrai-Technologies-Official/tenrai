use super::*;

fn transaction(value: u8) -> Hash384 {
    Hash384([value; 48])
}

#[test]
fn a_transaction_reminder_is_due_every_ten_seconds() {
    let mut relay = RelayState::new();
    let start = Instant::now();
    assert_eq!(relay.transaction_reminder_due(start), None);
    let due = start + TRANSACTION_REMINDER_EVERY;
    assert_eq!(relay.transaction_reminder_due(due), Some(1));
    assert_eq!(relay.transaction_reminder_due(due), None);
    assert_eq!(
        relay.transaction_reminder_due(due + TRANSACTION_REMINDER_EVERY),
        Some(2)
    );
}

#[test]
fn a_reminder_announces_a_pooled_transaction_again_except_to_its_source() {
    let now = Instant::now();
    let (source, other) = (PeerId::random(), PeerId::random());
    let id = transaction(90);
    let object = InventoryId::Transaction(id);
    let mut relay = RelayState::new();
    relay.observe_remote(source, object, now);
    relay.mark_known(object, now);
    assert!(relay.should_announce(other, object, now));
    assert!(!relay.should_announce(other, object, now), "announced once");
    assert!(!relay.should_announce(source, object, now));

    relay.remind_transactions(&[source, other], &[id], now);
    assert_eq!(relay.take_local_transactions(8), [id]);
    assert!(
        relay.should_announce(other, object, now),
        "the reminder may go out"
    );
    assert!(
        !relay.should_announce(source, object, now),
        "the peer that offered it holds it"
    );
}

#[test]
fn a_reminder_does_not_queue_a_transaction_twice() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = transaction(91);
    let mut relay = RelayState::new();
    relay.queue_local_transaction(id);
    relay.remind_transactions(&[peer], &[id], now);
    relay.remind_transactions(&[peer], &[id], now);
    assert_eq!(relay.take_local_transactions(8), [id]);
}

#[test]
fn a_full_pool_pauses_transaction_fetches_for_a_moment() {
    let now = Instant::now();
    let mut relay = RelayState::new();
    assert!(relay.has_transaction_room(now));
    relay.pool_full(now);
    assert!(!relay.has_transaction_room(now));
    assert!(!relay.has_transaction_room(now + FULL_POOL_PAUSE / 2));
    assert!(relay.has_transaction_room(now + FULL_POOL_PAUSE));
}

#[test]
fn a_transaction_the_pool_displaced_is_fetched_again_when_a_peer_offers_it() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = transaction(92);
    let object = InventoryId::Transaction(id);
    let mut relay = RelayState::new();
    relay.transaction_pooled(id, now);
    assert_eq!(relay.take_local_transactions(8), [id]);
    relay.observe_remote(peer, object, now);
    assert!(
        !relay.queued.contains(&object),
        "a held transaction is not fetched"
    );

    relay.transaction_displaced(id, now);
    relay.observe_remote(peer, object, now);
    assert!(relay.queued.contains(&object));
}

#[test]
fn a_late_notice_of_pooling_does_not_undo_a_displacement() {
    let now = Instant::now();
    let peer = PeerId::random();
    let id = transaction(93);
    let object = InventoryId::Transaction(id);
    let mut relay = RelayState::new();
    relay.transaction_displaced(id, now);
    relay.transaction_pooled(id, now);
    assert!(relay.take_local_transactions(8).is_empty());
    relay.observe_remote(peer, object, now);
    assert!(relay.queued.contains(&object));

    let later = now + DISPLACED_GRACE;
    relay.transaction_pooled(id, later);
    assert_eq!(relay.take_local_transactions(8), [id]);
    assert!(
        !relay.queued.contains(&object),
        "taken again, it counts as held"
    );
}
