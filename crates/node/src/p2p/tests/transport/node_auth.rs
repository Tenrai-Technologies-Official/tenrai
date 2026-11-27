use super::*;
use libp2p::identity::Keypair;

fn peer() -> PeerId {
    PeerId::from(Keypair::generate_ed25519().public())
}

fn authenticator(value: u8) -> NodeAuthenticator {
    NodeAuthenticator::new(MlDsa65KeygenSeed::from_bytes([value; 32]))
}

fn binding(value: u8) -> ChannelBinding {
    [value; CHANNEL_BINDING_BYTES]
}

#[test]
fn mutual_authentication_binds_both_peers_and_nonces() {
    let alice = authenticator(1);
    let bob = authenticator(2);
    let alice_peer = peer();
    let bob_peer = peer();
    let chain_id = Hash384([7; 48]);
    let bound = binding(11);

    let init = alice
        .create_init(chain_id, &bound, &alice_peer, &bob_peer)
        .unwrap();
    verify_init(chain_id, &bound, &alice_peer, &bob_peer, &init).unwrap();
    let challenge = bob
        .create_challenge(chain_id, &bound, &alice_peer, &bob_peer, &init)
        .unwrap();
    verify_challenge(chain_id, &bound, &alice_peer, &bob_peer, &init, &challenge).unwrap();
    let finish = alice
        .create_finish(chain_id, &bound, &alice_peer, &bob_peer, &init, &challenge)
        .unwrap();
    verify_finish(
        chain_id,
        &bound,
        &alice_peer,
        &bob_peer,
        &init,
        &challenge,
        &finish,
    )
    .unwrap();
    let ack = bob
        .create_ack(chain_id, &bound, &alice_peer, &bob_peer, &init, &challenge)
        .unwrap();
    verify_ack(
        chain_id,
        &bound,
        &alice_peer,
        &bob_peer,
        &init,
        &challenge,
        &ack,
    )
    .unwrap();

    assert_ne!(alice.identity_id(), bob.identity_id());
}

#[test]
fn challenge_cannot_move_to_another_chain_or_peer() {
    let alice = authenticator(3);
    let bob = authenticator(4);
    let alice_peer = peer();
    let bob_peer = peer();
    let other_peer = peer();
    let chain_id = Hash384([9; 48]);
    let bound = binding(12);
    let init = alice
        .create_init(chain_id, &bound, &alice_peer, &bob_peer)
        .unwrap();
    let challenge = bob
        .create_challenge(chain_id, &bound, &alice_peer, &bob_peer, &init)
        .unwrap();

    assert!(
        verify_challenge(
            Hash384([8; 48]),
            &bound,
            &alice_peer,
            &bob_peer,
            &init,
            &challenge
        )
        .is_err()
    );
    assert!(
        verify_challenge(
            chain_id,
            &bound,
            &alice_peer,
            &other_peer,
            &init,
            &challenge
        )
        .is_err()
    );
}

#[test]
fn changed_nonce_or_signature_is_rejected() {
    let alice = authenticator(5);
    let bob = authenticator(6);
    let alice_peer = peer();
    let bob_peer = peer();
    let chain_id = Hash384([3; 48]);
    let bound = binding(13);
    let init = alice
        .create_init(chain_id, &bound, &alice_peer, &bob_peer)
        .unwrap();
    let mut challenge = bob
        .create_challenge(chain_id, &bound, &alice_peer, &bob_peer, &init)
        .unwrap();
    challenge.responder_nonce[0] ^= 1;
    assert!(verify_challenge(chain_id, &bound, &alice_peer, &bob_peer, &init, &challenge).is_err());

    let mut init = init;
    init.signature[0] ^= 1;
    assert!(verify_init(chain_id, &bound, &alice_peer, &bob_peer, &init).is_err());
}

#[test]
fn a_relay_across_two_channels_cannot_reuse_the_transcript() {
    let alice = authenticator(21);
    let bob = authenticator(22);
    let alice_peer = peer();
    let bob_peer = peer();
    let chain_id = Hash384([4; 48]);
    let alice_channel = binding(31);
    let bob_channel = binding(32);
    assert_ne!(alice_channel, bob_channel);

    let init = alice
        .create_init(chain_id, &alice_channel, &alice_peer, &bob_peer)
        .unwrap();
    verify_init(chain_id, &alice_channel, &alice_peer, &bob_peer, &init).unwrap();

    assert!(matches!(
        verify_init(chain_id, &bob_channel, &alice_peer, &bob_peer, &init),
        Err(NodeAuthError::InvalidSignature)
    ));

    let challenge = bob
        .create_challenge(chain_id, &bob_channel, &alice_peer, &bob_peer, &init)
        .unwrap();
    assert!(matches!(
        verify_challenge(
            chain_id,
            &alice_channel,
            &alice_peer,
            &bob_peer,
            &init,
            &challenge
        ),
        Err(NodeAuthError::InvalidSignature)
    ));
}

#[test]
fn one_channel_completes_the_whole_exchange() {
    let alice = authenticator(23);
    let bob = authenticator(24);
    let alice_peer = peer();
    let bob_peer = peer();
    let chain_id = Hash384([5; 48]);
    let shared = binding(33);

    let init = alice
        .create_init(chain_id, &shared, &alice_peer, &bob_peer)
        .unwrap();
    verify_init(chain_id, &shared, &alice_peer, &bob_peer, &init).unwrap();
    let challenge = bob
        .create_challenge(chain_id, &shared, &alice_peer, &bob_peer, &init)
        .unwrap();
    verify_challenge(chain_id, &shared, &alice_peer, &bob_peer, &init, &challenge).unwrap();
    let finish = alice
        .create_finish(chain_id, &shared, &alice_peer, &bob_peer, &init, &challenge)
        .unwrap();
    verify_finish(
        chain_id,
        &shared,
        &alice_peer,
        &bob_peer,
        &init,
        &challenge,
        &finish,
    )
    .unwrap();
    let ack = bob
        .create_ack(chain_id, &shared, &alice_peer, &bob_peer, &init, &challenge)
        .unwrap();
    verify_ack(
        chain_id,
        &shared,
        &alice_peer,
        &bob_peer,
        &init,
        &challenge,
        &ack,
    )
    .unwrap();
}

#[test]
fn the_transcript_commits_the_channel_binding_length() {
    let alice_peer = peer();
    let bob_peer = peer();
    let key = [0_u8; ML_DSA65_PUBLIC_KEY_BYTES];
    let first = AuthTranscript {
        chain_id: Hash384([1; 48]),
        channel_binding: &binding(1),
        initiator: &alice_peer,
        responder: &bob_peer,
        initiator_key: &key,
        responder_key: None,
        initiator_nonce: [0; NODE_AUTH_NONCE_BYTES],
        responder_nonce: None,
    }
    .encode(Stage::Init)
    .unwrap();
    let second = AuthTranscript {
        chain_id: Hash384([1; 48]),
        channel_binding: &binding(2),
        initiator: &alice_peer,
        responder: &bob_peer,
        initiator_key: &key,
        responder_key: None,
        initiator_nonce: [0; NODE_AUTH_NONCE_BYTES],
        responder_nonce: None,
    }
    .encode(Stage::Init)
    .unwrap();

    assert_eq!(first.len(), second.len());
    assert_ne!(first, second);
}
