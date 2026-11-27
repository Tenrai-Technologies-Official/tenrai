use super::super::behaviour::RELAY_REQUEST_TIMEOUT;
use super::*;

fn block(value: u8) -> InventoryId {
    InventoryId::Cut(Hash384([value; 48]))
}

fn transaction(value: u8) -> InventoryId {
    InventoryId::Transaction(Hash384([value; 48]))
}

fn cache() -> ObjectInventory {
    ObjectInventory::new(8, 16, Duration::from_secs(5), Duration::from_secs(30))
}

#[test]
fn duplicate_announcements_reserve_only_one_fetch() {
    let now = Instant::now();
    let id = block(1);
    let mut inventory = cache();

    assert_eq!(inventory.state(id, now), InventoryState::Unknown);
    assert!(inventory.begin_request(id, now));
    assert_eq!(inventory.state(id, now), InventoryState::Requested);
    assert!(!inventory.begin_request(id, now + Duration::from_secs(1)));

    inventory.mark_known(id, now + Duration::from_secs(2));
    assert_eq!(
        inventory.state(id, now + Duration::from_secs(2)),
        InventoryState::Known
    );
    assert!(!inventory.begin_request(id, now + Duration::from_secs(3)));
}

#[test]
fn failed_fetch_can_be_retried_after_its_backoff() {
    let now = Instant::now();
    let id = transaction(2);
    let mut inventory = cache();

    assert!(inventory.begin_request(id, now));
    inventory.request_failed(id, now + Duration::from_secs(1));
    assert!(!inventory.begin_request(id, now + Duration::from_secs(5)));
    assert!(inventory.begin_request(id, now + Duration::from_secs(6)));
}

#[test]
fn failed_provider_yields_the_next_available_source() {
    let now = Instant::now();
    let id = block(3);
    let first = PeerId::random();
    let second = PeerId::random();
    let mut inventory = cache();

    inventory.observe_provider(first, id, now);
    inventory.observe_provider(second, id, now);
    let selected = inventory.next_provider(id, now).unwrap();
    let alternate = if selected == first { second } else { first };
    assert!(inventory.reserve_request_from(id, selected, now));
    inventory.provider_failed(id, selected, now + Duration::from_millis(1));

    assert_eq!(
        inventory.next_provider(id, now + Duration::from_millis(1)),
        Some(alternate)
    );
    assert!(inventory.reserve_request_from(id, alternate, now + Duration::from_millis(1)));
}

#[test]
fn block_reservation_outlives_the_relay_response_deadline() {
    let now = Instant::now();
    let id = block(31);
    let peer = PeerId::random();
    let mut inventory = ObjectInventory::default();

    inventory.observe_provider(peer, id, now);
    assert!(inventory.reserve_request_from(id, peer, now));
    assert_eq!(
        inventory.state(id, now + RELAY_REQUEST_TIMEOUT),
        InventoryState::Requested
    );
}

#[test]
fn exhausted_provider_recovers_after_its_block_backoff() {
    let now = Instant::now();
    let id = block(4);
    let peer = PeerId::random();
    let mut inventory = cache();

    inventory.observe_provider(peer, id, now);
    assert!(inventory.reserve_request_from(id, peer, now));
    inventory.provider_failed(id, peer, now);
    assert_eq!(inventory.next_provider(id, now), None);
    assert_eq!(
        inventory.next_provider(id, now + BLOCK_PROVIDER_RETRY),
        Some(peer)
    );
}

#[test]
fn provider_sources_expire_without_new_announcements() {
    let now = Instant::now();
    let id = transaction(5);
    let peer = PeerId::random();
    let mut inventory = cache();

    inventory.observe_provider(peer, id, now);
    assert_eq!(inventory.next_provider(id, now), Some(peer));
    assert_eq!(
        inventory.next_provider(id, now + Duration::from_secs(30)),
        None
    );
}

#[test]
fn provider_sources_are_capped_per_object() {
    let now = Instant::now();
    let id = block(6);
    let mut inventory =
        ObjectInventory::new(32, 32, Duration::from_secs(5), Duration::from_secs(30));
    let peers = (0..=MAX_PROVIDERS_PER_OBJECT)
        .map(|_| PeerId::random())
        .collect::<Vec<_>>();

    for peer in &peers {
        inventory.observe_provider(*peer, id, now);
    }
    assert!(!inventory.reserve_request_from(id, peers[0], now));
}

#[test]
fn transaction_pressure_does_not_evict_block_inventory() {
    let now = Instant::now();
    let protected = block(6);
    let mut inventory = ObjectInventory::new(8, 8, Duration::from_secs(5), Duration::from_secs(30));

    inventory.mark_known(protected, now);
    for value in 10..20 {
        inventory.mark_known(transaction(value), now);
    }
    assert_eq!(inventory.state(protected, now), InventoryState::Known);
}

#[test]
fn relays_each_object_once_per_peer_and_skips_the_source() {
    let now = Instant::now();
    let id = block(7);
    let source = PeerId::random();
    let destination = PeerId::random();
    let mut inventory = cache();

    inventory.mark_peer_has(source, id, now);
    assert!(!inventory.should_announce(source, id, now));
    assert!(inventory.should_announce(destination, id, now));
    assert!(!inventory.should_announce(destination, id, now));

    inventory.forget_peer(destination);
    assert!(inventory.should_announce(destination, id, now));
}

#[test]
fn object_and_announcement_caps_evict_in_insertion_order() {
    let now = Instant::now();
    let mut inventory = ObjectInventory::new(8, 8, Duration::from_secs(5), Duration::from_secs(30));
    let first = block(8);
    let second = block(9);
    let third = block(10);

    inventory.mark_known(first, now);
    inventory.mark_known(second, now);
    inventory.mark_known(third, now);
    assert_eq!(inventory.state(first, now), InventoryState::Unknown);
    assert_eq!(inventory.state(second, now), InventoryState::Known);
    assert_eq!(inventory.state(third, now), InventoryState::Known);

    let peer = PeerId::random();
    assert!(inventory.should_announce(peer, first, now));
    assert!(inventory.should_announce(peer, second, now));
    assert!(inventory.should_announce(peer, third, now));
    assert!(inventory.should_announce(peer, first, now));
}

#[test]
fn block_and_transaction_hashes_are_distinct_inventory_objects() {
    let now = Instant::now();
    let hash = Hash384([11; 48]);
    let mut inventory = cache();

    inventory.mark_known(InventoryId::Cut(hash), now);
    assert_eq!(
        inventory.state(InventoryId::Transaction(hash), now),
        InventoryState::Unknown
    );
}

fn numbered(value: usize) -> InventoryId {
    let mut hash = [0_u8; 48];
    hash[..8].copy_from_slice(&value.to_be_bytes());
    InventoryId::Transaction(Hash384(hash))
}

fn roomy() -> ObjectInventory {
    ObjectInventory::new(
        MAX_OBJECT_CAPACITY,
        MAX_ANNOUNCEMENT_CAPACITY,
        Duration::from_secs(5),
        Duration::from_secs(30),
    )
}

#[test]
fn a_full_peer_gives_up_its_oldest_announcement() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut inventory = roomy();
    for value in 0..MAX_CACHE_ENTRIES_PER_PEER {
        assert!(inventory.should_announce(peer, numbered(value), now));
    }
    inventory.mark_peer_has(peer, numbered(0), now);

    assert!(inventory.should_announce(peer, numbered(MAX_CACHE_ENTRIES_PER_PEER), now));
    assert!(inventory.should_announce(peer, numbered(1), now));
    assert!(!inventory.should_announce(peer, numbered(0), now));
    assert!(!inventory.should_announce(peer, numbered(3), now));

    let other = PeerId::random();
    assert!(inventory.should_announce(other, numbered(1), now));
    assert!(!inventory.should_announce(other, numbered(1), now));
}

#[test]
fn a_full_peer_gives_up_its_oldest_provided_object() {
    let now = Instant::now();
    let peer = PeerId::random();
    let mut inventory = roomy();
    for value in 0..=MAX_CACHE_ENTRIES_PER_PEER {
        inventory.observe_provider(peer, numbered(value), now);
    }

    assert_eq!(inventory.next_provider(numbered(0), now), None);
    assert_eq!(inventory.next_provider(numbered(1), now), Some(peer));
    assert_eq!(
        inventory.next_provider(numbered(MAX_CACHE_ENTRIES_PER_PEER), now),
        Some(peer)
    );

    inventory.forget_peer(peer);
    assert_eq!(inventory.next_provider(numbered(1), now), None);
}
