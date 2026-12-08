use super::*;
use futures_util::StreamExt;
use libp2p::{
    Swarm, SwarmBuilder, connection_limits,
    identity::Keypair,
    swarm::{
        NetworkBehaviour, SwarmEvent,
        dial_opts::{DialOpts, PeerCondition},
    },
};
use std::time::Duration;

#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct Probe {
    reachability: Reachability,
    limits: connection_limits::Behaviour,
}

fn pinned_tls(key: &Keypair) -> Result<libp2p::tls::Config, libp2p::tls::certificate::GenError> {
    libp2p::tls::Config::new_with_provider(key, tenrai_transport::pinned_provider())
}

fn swarm() -> Swarm<Probe> {
    swarm_with(Some(1))
}

fn swarm_with(per_peer: Option<u32>) -> Swarm<Probe> {
    SwarmBuilder::with_existing_identity(Keypair::generate_ed25519())
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default(),
            pinned_tls,
            libp2p::yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|key| Probe {
            reachability: Reachability::new(autonat::Behaviour::new(
                key.public().to_peer_id(),
                autonat::Config {
                    boot_delay: Duration::from_millis(100),
                    retry_interval: Duration::from_millis(500),
                    throttle_server_period: Duration::ZERO,
                    only_global_ips: false,
                    ..autonat::Config::default()
                },
            )),
            limits: connection_limits::Behaviour::new(
                connection_limits::ConnectionLimits::default()
                    .with_max_established_per_peer(per_peer),
            ),
        })
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(30)))
        .build()
}

#[test]
fn a_refused_dial_back_still_proves_the_node_is_reachable() {
    let runtime = crate::p2p::swarm_socket_tests::runtime();
    runtime.block_on(async {
        let mut client = swarm();
        let mut server = swarm();
        client
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        server
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let server_address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
                break address;
            }
        };
        client.dial(server_address).unwrap();

        let deadline = tokio::time::sleep(Duration::from_secs(20));
        tokio::pin!(deadline);
        let mut most_connections = 0;
        let status = loop {
            tokio::select! {
                event = client.select_next_some() => {
                    if let SwarmEvent::Behaviour(ProbeEvent::Reachability(
                        autonat::Event::StatusChanged { new, .. },
                    )) = event
                    {
                        break Some(new);
                    }
                }
                event = server.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { num_established, .. } = event {
                        most_connections = most_connections.max(num_established.get());
                    }
                }
                () = &mut deadline => break None,
            }
        };
        assert!(
            matches!(status, Some(autonat::NatStatus::Public(_))),
            "the client learns it is reachable, got {status:?}"
        );
        assert_eq!(
            most_connections, 1,
            "the dial-back never became a second connection"
        );
    });
    runtime.shutdown_timeout(Duration::from_secs(2));
}

/// The limits refuse a second connection after AutoNAT took it into its books: AutoNAT forgets it
/// again, and the close of the first one finds its books in step with the swarm.
#[test]
fn a_refused_second_connection_leaves_nothing_in_autonat() {
    let runtime = crate::p2p::swarm_socket_tests::runtime();
    runtime.block_on(async {
        let mut client = swarm_with(None);
        let mut server = swarm_with(Some(1));
        server
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
                break address;
            }
        };
        let server_peer = *server.local_peer_id();
        for _ in 0..2 {
            client
                .dial(
                    DialOpts::peer_id(server_peer)
                        .addresses(vec![address.clone()])
                        .condition(PeerCondition::Always)
                        .build(),
                )
                .unwrap();
        }

        let deadline = tokio::time::sleep(Duration::from_secs(20));
        tokio::pin!(deadline);
        let (mut opened, mut refused) = (0, 0);
        while opened == 0 || refused == 0 {
            tokio::select! {
                _ = client.select_next_some() => {}
                event = server.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { .. } => opened += 1,
                    SwarmEvent::IncomingConnectionError { .. } => refused += 1,
                    _ => {}
                },
                () = &mut deadline => panic!("{opened} opened and {refused} refused"),
            }
        }
        assert_eq!((opened, refused), (1, 1));
        let books = &server.behaviour().reachability;
        assert!(
            books.inbound.is_empty(),
            "the refused connection is forgotten"
        );
        assert_eq!(books.established_with(client.local_peer_id()), 1);

        client.disconnect_peer_id(server_peer).unwrap();
        loop {
            tokio::select! {
                _ = client.select_next_some() => {}
                event = server.select_next_some() => {
                    if let SwarmEvent::ConnectionClosed { num_established: 0, .. } = event {
                        break;
                    }
                }
                () = &mut deadline => panic!("the connection did not close"),
            }
        }
        let books = &server.behaviour().reachability;
        assert!(books.established.is_empty() && books.handshakes.is_empty());
    });
    runtime.shutdown_timeout(Duration::from_secs(2));
}
