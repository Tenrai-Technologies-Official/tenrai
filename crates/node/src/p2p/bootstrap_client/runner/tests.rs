use super::*;
use crate::p2p::bootstrap_wire::BootstrapOfferRequest;
use libp2p::swarm::{ConnectionId, DialError};
use tokio::sync::oneshot;

fn waiting_runner() -> (
    Runner,
    PeerId,
    oneshot::Receiver<Result<BootstrapResponse, BootstrapTransportError>>,
) {
    let remote = PeerId::random();
    let configured = SwarmPeer {
        peer_id: remote,
        node_identity: NodeIdentityId::from_bytes([2; 32]),
        addresses: vec!["/ip4/127.0.0.1/tcp/28704".parse().unwrap()],
    };
    let mut runner = Runner::new(
        Hash384([1; 48]),
        libp2p::identity::Keypair::generate_ed25519(),
        MlDsa65KeygenSeed::from_bytes([1; 32]),
        vec![configured],
        None,
    )
    .unwrap();
    let (reply, result) = oneshot::channel();
    runner.pending.insert(
        remote,
        PendingRequest {
            request: BootstrapRequest::Offer(
                BootstrapOfferRequest::new(Hash384([1; 48]), Hash384([2; 48]), Hash384([3; 48]))
                    .unwrap(),
            ),
            reply,
            request_id: None,
            deadline: Instant::now() + BOOTSTRAP_SESSION_TIMEOUT,
        },
    );
    (runner, remote, result)
}

#[tokio::test]
async fn obsolete_dial_failure_preserves_an_authenticated_bootstrap_request() {
    let (mut runner, peer, mut result) = waiting_runner();
    runner.links.insert(
        peer,
        LinkState::Authenticated(ConnectionId::new_unchecked(1)),
    );
    runner.dispatch_bootstrap_request(peer);
    let current = runner.pending[&peer].request_id;
    assert!(current.is_some());
    runner.handle_swarm_event(SwarmEvent::OutgoingConnectionError {
        connection_id: ConnectionId::new_unchecked(99),
        peer_id: Some(peer),
        error: DialError::NoAddresses,
    });
    assert!(matches!(
        runner.links.get(&peer),
        Some(LinkState::Authenticated(_))
    ));
    assert_eq!(runner.pending[&peer].request_id, current);
    assert!(matches!(
        result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn failed_initial_bootstrap_dial_still_releases_the_waiting_request() {
    let (mut runner, peer, mut result) = waiting_runner();
    runner
        .links
        .insert(peer, LinkState::Dialing(ConnectionId::new_unchecked(100)));
    runner.handle_swarm_event(SwarmEvent::OutgoingConnectionError {
        connection_id: ConnectionId::new_unchecked(100),
        peer_id: None,
        error: DialError::NoAddresses,
    });
    assert!(!runner.links.contains_key(&peer));
    assert!(!runner.pending.contains_key(&peer));
    assert_eq!(
        result.try_recv().unwrap(),
        Err(BootstrapTransportError::Unavailable)
    );
}

#[tokio::test]
async fn retired_response_cannot_cancel_the_new_request_on_a_reused_session() {
    let (mut runner, peer, _retired_reply) = waiting_runner();
    runner.links.insert(
        peer,
        LinkState::Authenticated(ConnectionId::new_unchecked(101)),
    );
    runner.dispatch_bootstrap_request(peer);
    let retired_id = runner.pending[&peer].request_id.unwrap();
    let request = runner.pending[&peer].request.clone();
    runner.finish_peer_request(peer, Err(BootstrapTransportError::Unavailable));
    let (reply, mut current_reply) = oneshot::channel();
    runner.pending.insert(
        peer,
        PendingRequest {
            request,
            reply,
            request_id: None,
            deadline: Instant::now() + BOOTSTRAP_SESSION_TIMEOUT,
        },
    );
    runner.dispatch_bootstrap_request(peer);
    let current_id = runner.pending[&peer].request_id.unwrap();
    assert_ne!(retired_id, current_id);
    runner.handle_bootstrap_event(request_response::Event::Message {
        peer,
        connection_id: ConnectionId::new_unchecked(101),
        message: request_response::Message::Response {
            request_id: retired_id,
            response: BootstrapResponse::Reject(BootstrapReject::Busy).into(),
        },
    });
    assert!(matches!(
        runner.links.get(&peer),
        Some(LinkState::Authenticated(_))
    ));
    assert_eq!(runner.pending[&peer].request_id, Some(current_id));
    assert!(matches!(
        current_reply.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn a_current_response_still_requires_an_authenticated_session() {
    let (mut runner, peer, mut result) = waiting_runner();
    runner.links.insert(
        peer,
        LinkState::Authenticated(ConnectionId::new_unchecked(102)),
    );
    runner.dispatch_bootstrap_request(peer);
    let current_id = runner.pending[&peer].request_id.unwrap();
    runner.links.remove(&peer);
    runner.handle_bootstrap_event(request_response::Event::Message {
        peer,
        connection_id: ConnectionId::new_unchecked(102),
        message: request_response::Message::Response {
            request_id: current_id,
            response: BootstrapResponse::Reject(BootstrapReject::Busy).into(),
        },
    });
    assert!(!runner.links.contains_key(&peer));
    assert!(!runner.pending.contains_key(&peer));
    assert_eq!(
        result.try_recv().unwrap(),
        Err(BootstrapTransportError::Rejected)
    );
}

#[tokio::test]
async fn remote_artifact_absence_is_distinct_from_a_failed_transport() {
    let (mut runner, peer, mut result) = waiting_runner();
    runner.links.insert(
        peer,
        LinkState::Authenticated(ConnectionId::new_unchecked(104)),
    );
    runner.dispatch_bootstrap_request(peer);
    let request_id = runner.pending[&peer].request_id.unwrap();
    runner.handle_bootstrap_event(request_response::Event::Message {
        peer,
        connection_id: ConnectionId::new_unchecked(104),
        message: request_response::Message::Response {
            request_id,
            response: BootstrapResponse::Reject(BootstrapReject::Unavailable).into(),
        },
    });
    assert!(matches!(
        result.try_recv().unwrap(),
        Err(BootstrapTransportError::NotHeld)
    ));
    assert!(matches!(
        runner.links.get(&peer),
        Some(LinkState::Authenticated(_))
    ));
}

#[tokio::test]
async fn a_closed_queued_request_does_not_start_a_bootstrap_link() {
    let (mut runner, peer, original) = waiting_runner();
    let request = runner.pending.remove(&peer).unwrap().request;
    drop(original);
    let (reply, result) = oneshot::channel();
    drop(result);
    runner.handle_command(Command {
        peer,
        request,
        reply,
    });
    assert!(runner.pending.is_empty());
    assert!(runner.links.is_empty());
}

#[tokio::test]
async fn a_cancelled_sent_request_retires_only_its_link_and_waits_before_redial() {
    let (mut runner, peer, result) = waiting_runner();
    let old_connection = links::dial(peer, runner.peers[&peer].addresses.clone()).connection_id();
    runner
        .links
        .insert(peer, LinkState::Authenticated(old_connection));
    runner.dispatch_bootstrap_request(peer);
    let old_request = runner.pending[&peer].request_id.unwrap();
    let request = runner.pending[&peer].request.clone();
    drop(result);
    runner.expire();
    assert!(!runner.pending.contains_key(&peer));
    assert_eq!(runner.links[&peer], LinkState::Retiring(old_connection));

    let (reply, mut current) = oneshot::channel();
    runner.handle_command(Command {
        peer,
        request,
        reply,
    });
    assert_eq!(runner.pending[&peer].request_id, None);
    assert_eq!(runner.links[&peer], LinkState::Retiring(old_connection));
    runner.handle_bootstrap_event(request_response::Event::OutboundFailure {
        peer,
        connection_id: old_connection,
        request_id: old_request,
        error: request_response::OutboundFailure::ConnectionClosed,
    });
    assert!(matches!(
        current.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    runner.connection_closed(peer, old_connection);
    let LinkState::Dialing(new_connection) = runner.links[&peer] else {
        panic!("the interested successor dials after the old connection closes");
    };
    assert_ne!(new_connection, old_connection);
    runner.connection_closed(peer, old_connection);
    runner.handle_swarm_event(SwarmEvent::OutgoingConnectionError {
        peer_id: Some(peer),
        connection_id: old_connection,
        error: DialError::NoAddresses,
    });
    assert_eq!(runner.links[&peer], LinkState::Dialing(new_connection));
    assert!(matches!(
        current.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn an_interested_successor_reuses_the_cancelled_requests_inflight_dial() {
    let (mut runner, peer, result) = waiting_runner();
    let connection = ConnectionId::new_unchecked(210);
    runner.links.insert(peer, LinkState::Dialing(connection));
    let request = runner.pending[&peer].request.clone();
    drop(result);
    runner.expire();
    assert!(!runner.pending.contains_key(&peer));
    assert_eq!(runner.links[&peer], LinkState::Dialing(connection));
    let (reply, mut current) = oneshot::channel();
    runner.handle_command(Command {
        peer,
        request,
        reply,
    });
    assert_eq!(runner.links[&peer], LinkState::Dialing(connection));
    assert_eq!(runner.pending[&peer].request_id, None);
    assert!(matches!(
        current.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn cleanup_does_not_retire_a_different_interested_peers_request() {
    let (mut runner, abandoned, result) = waiting_runner();
    let interested = PeerId::random();
    runner.peers.insert(
        interested,
        BootstrapPeer {
            identity: NodeIdentityId::from_bytes([3; 32]),
            addresses: vec!["/ip4/127.0.0.1/tcp/28705".parse().unwrap()],
        },
    );
    let (reply, mut current) = oneshot::channel();
    runner.pending.insert(
        interested,
        PendingRequest {
            request: runner.pending[&abandoned].request.clone(),
            reply,
            request_id: None,
            deadline: Instant::now() + BOOTSTRAP_SESSION_TIMEOUT,
        },
    );
    let connection = ConnectionId::new_unchecked(220);
    runner
        .links
        .insert(interested, LinkState::Dialing(connection));
    drop(result);
    runner.expire();
    assert!(!runner.pending.contains_key(&abandoned));
    assert!(runner.pending.contains_key(&interested));
    assert_eq!(runner.links[&interested], LinkState::Dialing(connection));
    assert!(matches!(
        current.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
}

struct LoopbackTasks(Vec<tokio::task::JoinHandle<()>>);

impl Drop for LoopbackTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

#[tokio::test]
async fn a_cancelled_loopback_offer_yields_to_the_next_request_and_healthy_reuse() {
    use crate::p2p::{
        bootstrap_client::BootstrapClient,
        bootstrap_sync::BootstrapTransport,
        bootstrap_wire::{BootstrapArtifactDescriptor, BootstrapOffer},
        codec::{BootstrapCodec, bootstrap_protocol_for_chain},
        handshake::PinnedPeers,
    };
    use libp2p::Transport;
    use std::sync::Mutex;
    use tokio::sync::Notify;

    let chain = Hash384([41; 48]);
    let client_key = libp2p::identity::Keypair::generate_ed25519();
    let client_peer = PeerId::from(client_key.public());
    let client_identity = MlDsa65KeygenSeed::from_bytes([42; 32]);
    let server_key = libp2p::identity::Keypair::generate_ed25519();
    let server_peer = PeerId::from(server_key.public());
    let server_identity = MlDsa65KeygenSeed::from_bytes([43; 32]);
    let server_node = NodeIdentityId::for_public_key(server_identity.public_key().as_bytes());
    let gate = Arc::new(PinnedPeers::new(HashMap::from([(
        client_peer,
        NodeIdentityId::for_public_key(client_identity.public_key().as_bytes()),
    )])));
    let handshake = NodeHandshake::new(chain, server_identity, gate);
    let transport =
        transport::tcp_transport(&server_key, handshake, transport::bounded_yamux_config())
            .unwrap()
            .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        BootstrapCodec,
        [(
            bootstrap_protocol_for_chain(chain),
            request_response::ProtocolSupport::Inbound,
        )],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(60))
            .with_max_concurrent_streams(1),
    );
    let mut server = Swarm::new(
        transport,
        behaviour,
        server_peer,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(30)),
    );
    server
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
                break address;
            }
        }
    })
    .await
    .unwrap();
    let first_seen = Arc::new(Notify::new());
    let seen_by_server = Arc::clone(&first_seen);
    let connections = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&connections);
    let (stop, mut stopped) = oneshot::channel();
    let mut tasks = LoopbackTasks(vec![tokio::spawn(async move {
        let mut held = Vec::new();
        let mut requests = 0;
        loop {
            tokio::select! {
                _ = &mut stopped => return,
                event = server.select_next_some() => match event {
                    SwarmEvent::Behaviour(request_response::Event::Message {
                        connection_id,
                        message: request_response::Message::Request { request, channel, .. },
                        ..
                    }) => {
                        let BootstrapRequest::Offer(query) = request else {
                            panic!("the fixture serves ordinary offer requests");
                        };
                        recorded.lock().unwrap().push(connection_id);
                        requests += 1;
                        if requests == 1 {
                            // The backend is still preparing this reply when its caller leaves.
                            held.push((connection_id, channel));
                            seen_by_server.notify_one();
                        } else {
                            let offer = BootstrapOffer::new(
                                query,
                                2,
                                BootstrapArtifactDescriptor::new(Hash384([44; 48]), 1).unwrap(),
                                BootstrapArtifactDescriptor::new(Hash384([45; 48]), 1).unwrap(),
                            ).unwrap();
                            server.behaviour_mut().send_response(channel, BootstrapResponse::Offer(offer).into()).unwrap();
                        }
                    }
                    SwarmEvent::ConnectionClosed { connection_id, .. } => {
                        held.retain(|(owned, _)| *owned != connection_id);
                    }
                    _ => {}
                },
            }
        }
    })]);
    let memory = Arc::new(
        tenrai_traidag_storage::BootstrapMetadataReservation::try_reserve(1 << 20).unwrap(),
    );
    let (client, task) = BootstrapClient::spawn_owned(
        chain,
        client_key,
        client_identity,
        vec![SwarmPeer {
            peer_id: server_peer,
            node_identity: server_node,
            addresses: vec![address],
        }],
        memory,
    )
    .unwrap();
    tasks.0.push(task);
    let query = BootstrapOfferRequest::new(chain, Hash384([46; 48]), Hash384([47; 48])).unwrap();
    {
        let first = client.request(server_peer, BootstrapRequest::Offer(query));
        tokio::pin!(first);
        tokio::select! {
            _ = first_seen.notified() => {}
            result = &mut first => panic!("the first backend reply should still be pending: {result:?}"),
            _ = tokio::time::sleep(Duration::from_secs(10)) => panic!("the server sees the first real request"),
        }
        // Leaving the scope drops the actual request future and its oneshot receiver.
    }
    for _ in 0..2 {
        let reply = tokio::time::timeout(
            Duration::from_secs(10),
            client.request(server_peer, BootstrapRequest::Offer(query)),
        )
        .await
        .unwrap()
        .unwrap();
        let BootstrapResponse::Offer(offer) = reply else {
            panic!("the next normal request receives its matching offer");
        };
        offer.require_request(query).unwrap();
    }
    let seen = connections.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert_ne!(
        seen[0], seen[1],
        "the abandoned sent stream is physically retired"
    );
    assert_eq!(
        seen[1], seen[2],
        "successful requests reuse their healthy connection"
    );
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), &mut tasks.0[1])
        .await
        .unwrap()
        .unwrap();
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), &mut tasks.0[0])
        .await
        .unwrap()
        .unwrap();
}
