use super::*;
use crate::p2p::node_auth::NODE_ID_BYTES;

fn identity(byte: u8) -> NodeIdentityId {
    NodeIdentityId::from_bytes([byte; NODE_ID_BYTES])
}

#[test]
fn a_pinned_peer_has_to_prove_its_pinned_identity() {
    let peer = PeerId::random();
    let gate = PublicGate::new(HashMap::from([(peer, identity(1))]));

    assert_eq!(gate.expect(&peer), Expectation::Exactly(identity(1)));
    assert_eq!(gate.expect(&PeerId::random()), Expectation::Anyone);
}

#[test]
fn a_second_identity_for_one_peer_id_is_refused_for_a_while() {
    let peer = PeerId::random();
    let gate = PublicGate::new(HashMap::new());

    assert!(gate.admit(peer, identity(1)));
    assert!(gate.admit(peer, identity(1)));
    assert!(!gate.admit(peer, identity(2)));
    assert_eq!(gate.identity(&peer), Some(identity(1)));
}

#[test]
fn proven_identities_stay_bounded() {
    let gate = PublicGate::new(HashMap::new());
    for _ in 0..MAX_PROVEN + 10 {
        assert!(gate.admit(PeerId::random(), identity(3)));
    }

    let proven = gate.proven.lock().unwrap();
    assert_eq!(proven.identities.len(), MAX_PROVEN);
    assert!(proven.order.len() <= 2 * MAX_PROVEN);
}
