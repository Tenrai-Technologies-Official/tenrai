use super::*;

const UNAVAILABLE: Result<BootstrapResponse, BootstrapTransportError> =
    Err(BootstrapTransportError::Unavailable);

#[test]
fn a_peer_that_could_not_be_reached_waits_longer_after_each_failure_up_to_half_a_minute() {
    let (mut cooldowns, peer, now) = (Cooldowns::default(), PeerId::random(), Instant::now());
    let mut waits = Vec::new();
    for _ in 0..8 {
        cooldowns.note(peer, &UNAVAILABLE, now);
        waits.push(cooldowns.ready_in(&[peer], now).as_secs());
    }
    assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30, 30]);
    assert!(cooldowns.waiting(&peer, now + Duration::from_secs(29)));
    assert!(!cooldowns.waiting(&peer, now + Duration::from_secs(30)));
}

#[test]
fn an_answer_ends_the_wait_busy_keeps_it_and_a_refusal_waits_five_minutes() {
    let (mut cooldowns, peer, now) = (Cooldowns::default(), PeerId::random(), Instant::now());
    cooldowns.note(peer, &UNAVAILABLE, now);
    cooldowns.note(peer, &UNAVAILABLE, now);
    cooldowns.note(peer, &Err(BootstrapTransportError::NotHeld), now);
    assert!(!cooldowns.waiting(&peer, now));
    cooldowns.note(peer, &UNAVAILABLE, now);
    assert_eq!(
        cooldowns.ready_in(&[peer], now),
        Duration::from_secs(1),
        "the failures count from the answer on"
    );
    cooldowns.note(peer, &Err(BootstrapTransportError::Busy), now);
    assert_eq!(cooldowns.ready_in(&[peer], now), Duration::from_secs(1));
    cooldowns.note(peer, &Err(BootstrapTransportError::Rejected), now);
    assert_eq!(cooldowns.ready_in(&[peer], now), Duration::from_secs(300));
}

#[test]
fn the_first_peer_free_again_says_how_long_to_wait() {
    let (mut cooldowns, now) = (Cooldowns::default(), Instant::now());
    let (near, far, free) = (PeerId::random(), PeerId::random(), PeerId::random());
    cooldowns.note(far, &Err(BootstrapTransportError::Rejected), now);
    cooldowns.note(near, &UNAVAILABLE, now);
    assert_eq!(
        cooldowns.ready_in(&[far, near], now),
        Duration::from_secs(1)
    );
    assert_eq!(cooldowns.ready_in(&[far, near, free], now), Duration::ZERO);
    assert_eq!(cooldowns.ready_in(&[], now), Duration::ZERO);
}

#[test]
fn a_walk_asks_again_with_growing_waits_until_its_patience_is_spent() {
    let (mut unanswered, start) = (Unanswered::default(), Instant::now());
    let mut now = start;
    let mut waits = Vec::new();
    while let Some(wait) = unanswered.wait(Duration::ZERO, now) {
        waits.push(wait.as_secs());
        now += wait;
    }
    assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30]);
    assert!(now - start <= UNANSWERED_PATIENCE);
    assert_eq!(
        unanswered.wait(Duration::ZERO, now),
        None,
        "spent stays spent"
    );

    unanswered.answered();
    assert_eq!(
        unanswered.wait(Duration::from_secs(8), now),
        Some(Duration::from_secs(8)),
        "an answer starts over, and no peer is asked before it is free again"
    );
}
