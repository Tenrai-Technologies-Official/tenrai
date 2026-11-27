use super::*;

#[test]
fn only_a_peer_that_left_a_request_unanswered_too_long_turns_silent() {
    let peer = PeerId::random();
    let start = Instant::now();
    let mut peers = SilentPeers::default();

    assert!(
        !peers.turns_silent(peer, None, start + SILENT_PEER * 2),
        "nothing asked, nothing owed"
    );
    assert!(
        !peers.turns_silent(
            peer,
            Some(start),
            start + SILENT_PEER - Duration::from_millis(1)
        ),
        "the request is young"
    );
    peers.heard(peer, start + Duration::from_millis(500));
    assert!(
        !peers.turns_silent(peer, Some(start), start + SILENT_PEER * 2),
        "it sent something after the request went out"
    );
    assert!(!peers.is_silent(&peer));

    let asked = start + Duration::from_secs(1);
    assert!(peers.turns_silent(peer, Some(asked), asked + SILENT_PEER));
    assert!(peers.is_silent(&peer));
    assert!(
        !peers.turns_silent(peer, Some(asked), asked + SILENT_PEER * 2),
        "a peer turns silent once"
    );
}

#[test]
fn a_silent_peer_is_back_once_it_is_heard_and_forgotten_when_it_leaves() {
    let peer = PeerId::random();
    let start = Instant::now();
    let mut peers = SilentPeers::default();
    assert!(peers.turns_silent(peer, Some(start), start + SILENT_PEER));

    assert!(peers.heard(peer, start + SILENT_PEER * 2));
    assert!(!peers.is_silent(&peer));
    assert!(
        !peers.heard(peer, start + SILENT_PEER * 3),
        "it was not silent"
    );

    assert!(peers.turns_silent(peer, Some(start + SILENT_PEER * 4), start + SILENT_PEER * 5));
    peers.forget(&peer);
    assert!(!peers.is_silent(&peer));
}
