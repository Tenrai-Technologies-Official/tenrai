use super::*;

#[test]
fn exact_sync_sources_require_live_announcements_not_possible_providers() {
    let (possible, announced) = (PeerId::random(), PeerId::random());
    let now = Instant::now();
    let id = Hash384([0x41; 48]);
    let mut relay = RelayState::new();
    relay.want_work(&[possible], &[], id, now);
    assert!(!relay.work_announced_by(possible, id, now));
    relay.observe_remote(announced, InventoryId::Work(id), now);
    assert!(relay.work_announced_by(announced, id, now));
    assert!(!relay.work_announced_by(announced, Hash384([0x42; 48]), now));
    relay.set_aside_work(announced, &[id], now);
    assert!(relay.work_announced_by(announced, id, now));

    let later = now + Duration::from_secs(91);
    assert!(!relay.work_announced_by(announced, id, later));
    relay.observe_remote(announced, InventoryId::Work(id), later);
    relay.forget_peer(announced);
    assert!(!relay.work_announced_by(announced, id, later));
}

#[test]
fn relay_reservations_do_not_hide_a_source_and_failures_keep_their_backoff() {
    let peer = PeerId::random();
    let now = Instant::now();
    let id = Hash384([0x43; 48]);
    let mut relay = RelayState::new();
    relay.observe_remote(peer, InventoryId::Work(id), now);
    let fetch = relay.next_fetch(now, |_, _| FetchReadiness::Ready).unwrap();
    assert!(relay.reserve_fetch(&fetch, now));
    assert!(relay.work_announced_by(peer, id, now));
    relay.fetch_failed(&fetch, now);
    assert!(!relay.work_announced_by(peer, id, now));
    assert!(relay.work_announced_by(peer, id, now + Duration::from_secs(3)));
}
