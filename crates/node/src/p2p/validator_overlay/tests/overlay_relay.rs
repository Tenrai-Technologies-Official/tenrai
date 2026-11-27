use super::super::{announce::Announcer, gate::CommitteeGate};
use super::mesh_tests::{
    Validator, cleanup, connected, flush, publish, run, seed, start, validator_id,
};
use super::transport_tests::overlay_swarm;
use super::*;
use crate::p2p::{
    handshake::{Expectation, IdentityGate, NodeHandshake},
    node_auth::NodeAuthenticator,
    overlay_hints::OverlayHints,
    swarm::relay_service_config,
    transport::{self, AuthenticatedTls},
    validator_address::{AddressRecord, unix_now},
};
use futures_util::future::select_all;
use libp2p::{
    SwarmBuilder, identity::Keypair, multiaddr::Protocol, ping, relay, swarm::NetworkBehaviour,
};
use tenrai_auth::MlDsa65KeygenSeed;

const RELAY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct RelayNode {
    relay: relay::Behaviour,
    ping: ping::Behaviour,
}

struct AnyNode;

impl IdentityGate for AnyNode {
    fn expect(&self, _: &PeerId) -> Expectation {
        Expectation::Anyone
    }

    fn admit(&self, _: PeerId, _: NodeIdentityId) -> bool {
        true
    }
}

struct Relay {
    swarm: Swarm<RelayNode>,
    hint: RelayHint,
}

async fn relay(validators: &[Validator]) -> Relay {
    let chain_id = validators[0].node.chain_id().unwrap();
    let book = Arc::new(AddressBook::new(chain_id));
    book.set_committee(validators[0].state.authority.as_ref().unwrap().committee());
    let key = Keypair::generate_ed25519();
    let peer = PeerId::from(key.public());
    let mldsa = MlDsa65KeygenSeed::from_bytes([0x5a; 32]);
    let identity = NodeIdentityId::for_public_key(mldsa.public_key().as_bytes());
    let handshake = NodeHandshake::new(chain_id, mldsa, Arc::new(AnyNode));
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default().nodelay(true),
            move |keypair: &Keypair| AuthenticatedTls::new(keypair, handshake),
            transport::overlay_yamux_config,
        )
        .unwrap()
        .with_behaviour(|_| RelayNode {
            relay: relay::Behaviour::new(peer, relay_service_config(book)),
            ping: ping::Behaviour::default(),
        })
        .unwrap()
        .with_swarm_config(|config| {
            config.with_idle_connection_timeout(transport::DIRECT_IDLE_CONNECTION_TIMEOUT)
        })
        .build();
    swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            break address;
        }
    };
    swarm.add_external_address(address.clone());
    Relay {
        swarm,
        hint: RelayHint {
            peer,
            identity,
            address,
        },
    }
}

fn use_relay(validators: &mut [Validator], relay: &Relay) {
    for (index, validator) in validators.iter_mut().enumerate() {
        let chain_id = validator.node.chain_id().unwrap();
        validator.state.announcer = Some(Announcer::new(
            Arc::new(NodeAuthenticator::new(seed(index))),
            chain_id,
            None,
        ));
        let hints = OverlayHints {
            relays: vec![relay.hint.clone()],
            public_address: None,
        };
        validator.node.overlay_hints().publish(hints.clone());
        reach::hints_changed(&mut validator.swarm, &mut validator.state, hints);
    }
}

/// Stands in for the public swarm, which passes the records on.
fn share_records(validators: &[Validator]) {
    for (index, from) in validators.iter().enumerate() {
        let Some(record) = from.node.validator_addresses().record(&validator_id(index)) else {
            continue;
        };
        for to in validators {
            let _ = to
                .node
                .validator_addresses()
                .offer(AddressRecord::clone(&record), unix_now());
        }
    }
}

async fn drive(
    validators: &mut [Validator],
    relay: &mut Relay,
    done: impl Fn(&[Validator]) -> bool,
) -> bool {
    let deadline = tokio::time::Instant::now() + RELAY_TIMEOUT;
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    loop {
        if done(validators) {
            return true;
        }
        let event = {
            let events = validators.iter_mut().enumerate().map(|(index, validator)| {
                Box::pin(async move { (index, validator.swarm.select_next_some().await) })
            });
            tokio::select! {
                ((index, event), _, _) = select_all(events) => Some(Some((index, event))),
                _ = relay.swarm.select_next_some() => None,
                _ = tick.tick() => Some(None),
                () = tokio::time::sleep_until(deadline) => return false,
            }
        };
        match event {
            Some(Some((index, event))) => {
                let validator = &mut validators[index];
                handle_swarm_event(
                    &validator.node,
                    &mut validator.swarm,
                    &mut validator.state,
                    event,
                );
                flush(validator);
            }
            Some(None) => {
                for validator in validators.iter_mut() {
                    reach::tick(&validator.node, &mut validator.swarm, &mut validator.state);
                }
                share_records(validators);
                for validator in validators.iter_mut() {
                    reach::book_changed(&mut validator.swarm, &mut validator.state);
                    flush(validator);
                }
            }
            None => {}
        }
    }
}

fn relayed(validators: &[Validator], left: usize, right: usize) -> bool {
    validators[left]
        .state
        .sessions
        .get(&validators[right].peer)
        .is_some_and(ValidatorSession::relayed)
}

#[test]
fn validators_without_open_ports_meet_through_a_relay_with_their_own_handshake() {
    run(async {
        let mut validators = start(&[], &[Vec::new(), Vec::new()]).await;
        let mut relay = relay(&validators).await;
        use_relay(&mut validators, &relay);

        let met = drive(&mut validators, &mut relay, |validators| {
            relayed(validators, 0, 1) && relayed(validators, 1, 0)
        })
        .await;
        assert!(met, "both validators hold a session through the relay");
        let announced = validators[1]
            .node
            .validator_addresses()
            .record(&validator_id(0))
            .expect("the record of the other validator arrived");
        assert!(
            announced
                .addresses()
                .iter()
                .any(|address| address.iter().any(|item| item == Protocol::P2pCircuit))
        );

        let there = publish(&mut validators, 0, 1);
        let back = publish(&mut validators, 1, 2);
        let delivered = drive(&mut validators, &mut relay, |validators| {
            validators[1].received.contains(&there) && validators[0].received.contains(&back)
        })
        .await;
        assert!(delivered, "signed votes cross the relay both ways");
        assert!(connected(&validators, 0, 1));
        cleanup(validators);
    });
}

#[test]
fn a_direct_link_replaces_the_relayed_one_once_it_answers() {
    run(async {
        let mut validators = start(&[1], &[Vec::new(), Vec::new()]).await;
        let mut relay = relay(&validators).await;
        use_relay(&mut validators, &relay);
        let met = drive(&mut validators, &mut relay, |validators| {
            relayed(validators, 0, 1) && relayed(validators, 1, 0)
        })
        .await;
        assert!(met, "the validators meet through the relay first");

        // As when the router starts to forward the port of validator 1.
        let direct = validators[1]
            .swarm
            .listeners()
            .find(|address| !address.iter().any(|item| item == Protocol::P2pCircuit))
            .cloned()
            .expect("validator 1 listens directly");
        validators[1].state.upnp_addresses.push(direct);
        let upgraded = drive(&mut validators, &mut relay, |validators| {
            connected(validators, 0, 1)
                && connected(validators, 1, 0)
                && !relayed(validators, 0, 1)
                && !relayed(validators, 1, 0)
        })
        .await;
        assert!(upgraded, "the direct link takes over on both sides");

        let vote = publish(&mut validators, 0, 3);
        let delivered = drive(&mut validators, &mut relay, |validators| {
            validators[1].received.contains(&vote)
        })
        .await;
        assert!(delivered, "votes flow over the direct link");
        cleanup(validators);
    });
}

#[test]
fn a_stranger_gets_no_slot_at_a_relay_for_validators() {
    run(async {
        let validators = start(&[], &[Vec::new(), Vec::new()]).await;
        let mut relay = relay(&validators).await;
        let node = &validators[0].node;
        let gate = Arc::new(CommitteeGate::default());
        gate.set_relays(
            [(relay.hint.peer, Some(relay.hint.identity))]
                .into_iter()
                .collect(),
        );
        let mut stranger = overlay_swarm(
            Keypair::generate_ed25519(),
            node.chain_id().unwrap(),
            node.rules().unwrap().genesis().into(),
            MlDsa65KeygenSeed::from_bytes([0x77; 32]),
            gate,
        );
        let circuit = relay
            .hint
            .address
            .clone()
            .with(Protocol::P2p(relay.hint.peer))
            .with(Protocol::P2pCircuit);
        let listener = stranger.listen_on(circuit).unwrap();

        let deadline = tokio::time::Instant::now() + RELAY_TIMEOUT;
        let refused = loop {
            tokio::select! {
                event = stranger.select_next_some() => match event {
                    SwarmEvent::NewListenAddr { listener_id, .. } if listener_id == listener => break false,
                    SwarmEvent::ListenerClosed { listener_id, reason, .. } if listener_id == listener => {
                        break reason.is_err();
                    }
                    _ => {}
                },
                _ = relay.swarm.select_next_some() => {}
                () = tokio::time::sleep_until(deadline) => break false,
            }
        };
        assert!(refused, "only committee members may reserve a slot");
        cleanup(validators);
    });
}
