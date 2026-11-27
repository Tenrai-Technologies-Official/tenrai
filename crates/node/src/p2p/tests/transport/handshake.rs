use super::*;
use futures_util::future::poll_fn;
use libp2p::core::{
    Endpoint, Multiaddr,
    transport::{
        DialOpts, ListenerId, MemoryTransport, PortUse, Transport, TransportEvent, memory::Channel,
    },
};
use std::pin::Pin;

const BINDING: ChannelBinding = [7; 48];

struct Open;

impl IdentityGate for Open {
    fn expect(&self, _: &PeerId) -> Expectation {
        Expectation::Anyone
    }

    fn admit(&self, _: PeerId, _: NodeIdentityId) -> bool {
        true
    }
}

struct Closed;

impl IdentityGate for Closed {
    fn expect(&self, _: &PeerId) -> Expectation {
        Expectation::Refuse
    }

    fn admit(&self, _: PeerId, _: NodeIdentityId) -> bool {
        true
    }
}

struct Full;

impl IdentityGate for Full {
    fn expect(&self, _: &PeerId) -> Expectation {
        Expectation::Anyone
    }

    fn admit(&self, _: PeerId, _: NodeIdentityId) -> bool {
        false
    }
}

struct MutableGate(Arc<std::sync::RwLock<Expectation>>);

impl IdentityGate for MutableGate {
    fn expect(&self, _: &PeerId) -> Expectation {
        *self.0.read().unwrap()
    }

    fn admit(&self, _: PeerId, _: NodeIdentityId) -> bool {
        true
    }
}

fn seed(byte: u8) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([byte; 32])
}

fn identity(byte: u8) -> NodeIdentityId {
    NodeIdentityId::for_public_key(seed(byte).public_key().as_bytes())
}

fn node(byte: u8, gate: impl IdentityGate + 'static) -> NodeHandshake {
    NodeHandshake::new(Hash384([1; 48]), seed(byte), Arc::new(gate))
}

async fn next_event(
    transport: &mut MemoryTransport,
) -> TransportEvent<
    <MemoryTransport as Transport>::ListenerUpgrade,
    <MemoryTransport as Transport>::Error,
> {
    poll_fn(|cx| Pin::new(&mut *transport).poll(cx)).await
}

async fn pipe() -> (Channel<Vec<u8>>, Channel<Vec<u8>>) {
    let mut listener = MemoryTransport::default();
    listener
        .listen_on(ListenerId::next(), "/memory/0".parse().unwrap())
        .unwrap();
    let address: Multiaddr = loop {
        if let TransportEvent::NewAddress { listen_addr, .. } = next_event(&mut listener).await {
            break listen_addr;
        }
    };
    let dial = MemoryTransport::default()
        .dial(
            address,
            DialOpts {
                role: Endpoint::Dialer,
                port_use: PortUse::New,
            },
        )
        .unwrap();
    let accept = async {
        loop {
            if let TransportEvent::Incoming { upgrade, .. } = next_event(&mut listener).await {
                return upgrade.await.unwrap();
            }
        }
    };
    let (dialed, accepted) = futures_util::join!(dial, accept);
    (dialed.unwrap(), accepted)
}

struct Side<'a> {
    node: &'a NodeHandshake,
    local: PeerId,
    remote: PeerId,
    binding: ChannelBinding,
}

impl<'a> Side<'a> {
    fn new(node: &'a NodeHandshake, local: PeerId, remote: PeerId) -> Self {
        Self {
            node,
            local,
            remote,
            binding: BINDING,
        }
    }
}

/// Each side drops its end once it is done, so the other one never waits on a dead stream.
async fn exchange(
    dialer: Side<'_>,
    responder: Side<'_>,
) -> (io::Result<NodeIdentityId>, io::Result<NodeIdentityId>) {
    let (mut dialer_stream, mut responder_stream) = pipe().await;
    let dialing = async move {
        let result = dialer
            .node
            .run(
                &mut dialer_stream,
                true,
                dialer.local,
                dialer.remote,
                &dialer.binding,
            )
            .await;
        drop(dialer_stream);
        result
    };
    let responding = async move {
        let result = responder
            .node
            .run(
                &mut responder_stream,
                false,
                responder.local,
                responder.remote,
                &responder.binding,
            )
            .await;
        drop(responder_stream);
        result
    };
    futures_util::join!(dialing, responding)
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn both_sides_learn_the_identity_the_other_proved() {
    let (dialer, responder) = (node(1, Open), node(2, Open));
    let (a, b) = (PeerId::random(), PeerId::random());

    let (dialed, responded) = block_on(exchange(
        Side::new(&dialer, a, b),
        Side::new(&responder, b, a),
    ));

    assert_eq!(dialed.unwrap(), identity(2));
    assert_eq!(responded.unwrap(), identity(1));
}

#[test]
fn a_handshake_cannot_finish_after_its_identity_pin_is_rotated_or_revoked() {
    for guarded_dialer in [false, true] {
        for replacement in [Expectation::Exactly(identity(3)), Expectation::Refuse] {
            let (a, b) = (PeerId::random(), PeerId::random());
            let gate = Arc::new(std::sync::RwLock::new(Expectation::Exactly(identity(
                if guarded_dialer { 2 } else { 1 },
            ))));
            let guarded = node(
                if guarded_dialer { 1 } else { 2 },
                MutableGate(Arc::clone(&gate)),
            );
            let manual = node(if guarded_dialer { 2 } else { 1 }, Open);
            let (guarded_result, _) = block_on(async {
                let (mut dialer_stream, mut responder_stream) = pipe().await;
                if guarded_dialer {
                    let dialing = guarded.run(&mut dialer_stream, true, a, b, &BINDING);
                    let responding = async {
                        let NodeAuthMessage::Init(init) =
                            read_auth_message(&mut responder_stream).await?
                        else {
                            return Err(out_of_order());
                        };
                        verify_init(manual.chain_id, &BINDING, &a, &b, &init)
                            .map_err(auth_error)?;
                        let challenge = manual
                            .signer
                            .create_challenge(manual.chain_id, &BINDING, &a, &b, &init)
                            .map_err(auth_error)?;
                        write_auth_message(
                            &mut responder_stream,
                            NodeAuthMessage::Challenge(challenge.clone()),
                        )
                        .await?;
                        let NodeAuthMessage::Finish(finish) =
                            read_auth_message(&mut responder_stream).await?
                        else {
                            return Err(out_of_order());
                        };
                        verify_finish(
                            manual.chain_id,
                            &BINDING,
                            &a,
                            &b,
                            &init,
                            &challenge,
                            &finish,
                        )
                        .map_err(auth_error)?;
                        // The dialer has checked the old challenge and waits for its Ack.
                        *gate.write().unwrap() = replacement;
                        let ack = manual
                            .signer
                            .create_ack(manual.chain_id, &BINDING, &a, &b, &init, &challenge)
                            .map_err(auth_error)?;
                        write_auth_message(&mut responder_stream, NodeAuthMessage::Ack(ack)).await
                    };
                    futures_util::join!(dialing, responding)
                } else {
                    let responding = async {
                        let result = guarded
                            .run(&mut responder_stream, false, b, a, &BINDING)
                            .await;
                        drop(responder_stream);
                        result
                    };
                    let dialing = async {
                        let init = manual
                            .signer
                            .create_init(manual.chain_id, &BINDING, &a, &b)
                            .map_err(auth_error)?;
                        write_auth_message(&mut dialer_stream, NodeAuthMessage::Init(init.clone()))
                            .await?;
                        let NodeAuthMessage::Challenge(challenge) =
                            read_auth_message(&mut dialer_stream).await?
                        else {
                            return Err(out_of_order());
                        };
                        verify_challenge(manual.chain_id, &BINDING, &a, &b, &init, &challenge)
                            .map_err(auth_error)?;
                        // The responder has checked the old Init and waits for Finish.
                        *gate.write().unwrap() = replacement;
                        let finish = manual
                            .signer
                            .create_finish(manual.chain_id, &BINDING, &a, &b, &init, &challenge)
                            .map_err(auth_error)?;
                        write_auth_message(&mut dialer_stream, NodeAuthMessage::Finish(finish))
                            .await?;
                        read_auth_message(&mut dialer_stream).await.map(|_| ())
                    };
                    futures_util::join!(responding, dialing)
                }
            });
            assert_eq!(
                guarded_result.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }
}

#[test]
fn a_pinned_peer_has_to_prove_the_pinned_identity() {
    let (a, b) = (PeerId::random(), PeerId::random());
    let dialer = node(1, PinnedPeers::new(HashMap::from([(b, identity(3))])));
    let responder = node(2, Open);

    let (dialed, responded) = block_on(exchange(
        Side::new(&dialer, a, b),
        Side::new(&responder, b, a),
    ));

    assert_eq!(dialed.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(responded.is_err());
}

#[test]
fn the_responder_checks_its_pin_before_it_signs_anything() {
    let (a, b) = (PeerId::random(), PeerId::random());
    let dialer = node(1, Open);
    let responder = node(2, PinnedPeers::new(HashMap::from([(a, identity(3))])));

    let (dialed, responded) = block_on(exchange(
        Side::new(&dialer, a, b),
        Side::new(&responder, b, a),
    ));

    assert_eq!(
        responded.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(dialed.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn an_unknown_peer_is_refused_without_a_single_message() {
    let (a, b) = (PeerId::random(), PeerId::random());
    let dialer = node(1, Open);
    let responder = node(2, Closed);

    let (dialed, responded) = block_on(exchange(
        Side::new(&dialer, a, b),
        Side::new(&responder, b, a),
    ));

    assert_eq!(
        responded.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(dialed.is_err());
}

#[test]
fn a_relayed_handshake_fails_because_the_tls_sessions_differ() {
    let (dialer, responder) = (node(1, Open), node(2, Open));
    let (a, b) = (PeerId::random(), PeerId::random());
    let mut relayed = Side::new(&responder, b, a);
    relayed.binding = [8; 48];

    let (dialed, responded) = block_on(exchange(Side::new(&dialer, a, b), relayed));

    assert_eq!(responded.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert!(dialed.is_err());
}

#[test]
fn a_handshake_from_another_chain_fails() {
    let dialer = NodeHandshake::new(Hash384([9; 48]), seed(1), Arc::new(Open));
    let responder = node(2, Open);
    let (a, b) = (PeerId::random(), PeerId::random());

    let (dialed, responded) = block_on(exchange(
        Side::new(&dialer, a, b),
        Side::new(&responder, b, a),
    ));

    assert_eq!(responded.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert!(dialed.is_err());
}

#[test]
fn a_handshake_signed_for_another_peer_id_fails() {
    let (dialer, responder) = (node(1, Open), node(2, Open));
    let (a, b, other) = (PeerId::random(), PeerId::random(), PeerId::random());

    let (dialed, responded) = block_on(exchange(
        Side::new(&dialer, a, b),
        Side::new(&responder, b, other),
    ));

    assert_eq!(responded.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert!(dialed.is_err());
}

#[test]
fn an_identity_the_gate_will_not_admit_is_refused() {
    let (a, b) = (PeerId::random(), PeerId::random());
    let (dialer, responder) = (node(1, Full), node(2, Open));

    let (dialed, _) = block_on(exchange(
        Side::new(&dialer, a, b),
        Side::new(&responder, b, a),
    ));

    assert_eq!(dialed.unwrap_err().kind(), io::ErrorKind::PermissionDenied);

    let (dialer, responder) = (node(1, Open), node(2, Full));
    let (dialed, responded) = block_on(exchange(
        Side::new(&dialer, a, b),
        Side::new(&responder, b, a),
    ));

    assert_eq!(
        responded.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(dialed.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}
