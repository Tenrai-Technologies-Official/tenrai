use super::*;
use futures_util::StreamExt;
use libp2p::{
    Swarm, SwarmBuilder, connection_limits,
    identity::Keypair,
    swarm::{NetworkBehaviour, SwarmEvent},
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
                    .with_max_established_per_peer(Some(1)),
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
