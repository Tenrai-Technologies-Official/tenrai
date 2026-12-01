use super::super::{behaviour::BehaviourConfig, gate::CommitteeGate};
use super::*;
use crate::p2p::{
    availability::AvailabilityWireLimits,
    consensus::ConsensusWireLimits,
    handshake::NodeHandshake,
    metrics::SwarmMetrics,
    node_auth::NodeIdentityId,
    transport::{self, AuthenticatedTls},
};
use futures_util::StreamExt;
use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder, identity::Keypair, multiaddr::Protocol,
    swarm::SwarmEvent,
};
use std::{sync::Arc, time::Duration};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, CommitteeLimits, RuleSchedule, ValidatorOverlayEndpoint,
    ValidatorOverlayHost, ValidatorOverlayRoute,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const LEFT: u8 = 0x41;
const MEMBER: u8 = 0x42;
const FORGER: u8 = 0x66;

pub(super) fn overlay_swarm(
    host_key: Keypair,
    chain_id: Hash384,
    rules: RuleSchedule,
    seed: MlDsa65KeygenSeed,
    gate: Arc<CommitteeGate>,
) -> Swarm<Behaviour> {
    let handshake = NodeHandshake::new(chain_id, seed, gate);
    let relay_handshake = handshake.clone();
    SwarmBuilder::with_existing_identity(host_key)
        .with_tokio()
        .with_other_transport(move |keypair| {
            transport::tcp_transport(keypair, handshake, transport::overlay_yamux_config())
        })
        .expect("the bounded TCP transport builds")
        .with_relay_client(
            move |keypair: &Keypair| AuthenticatedTls::new(keypair, relay_handshake),
            transport::overlay_yamux_config,
        )
        .expect("the relay transport builds")
        .with_behaviour(
            |_, relay_client| -> Result<Behaviour, Box<dyn std::error::Error + Send + Sync>> {
                Ok(Behaviour::new(
                    chain_id,
                    ConsensusWireLimits::for_rules(rules),
                    AvailabilityWireLimits::for_rules(rules),
                    SwarmMetrics::new(),
                    BehaviourConfig::validator_overlay(),
                    relay_client,
                    false,
                ))
            },
        )
        .expect("the validator behaviour builds")
        .with_swarm_config(|config| {
            config
                .with_idle_connection_timeout(transport::DIRECT_IDLE_CONNECTION_TIMEOUT)
                .with_max_negotiating_inbound_streams(
                    transport::OVERLAY_MAX_NEGOTIATING_INBOUND_STREAMS,
                )
        })
        .with_connection_timeout(transport::DIRECT_CONNECTION_TIMEOUT)
        .build()
}

pub(super) async fn listen(swarm: &mut Swarm<Behaviour>) -> Multiaddr {
    swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("a loopback address"))
        .expect("the overlay listens");
    loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            return address;
        }
    }
}

fn seed(byte: u8) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([byte; 32])
}

fn identity(seed: &MlDsa65KeygenSeed) -> NodeIdentityId {
    NodeIdentityId::for_public_key(seed.public_key().as_bytes())
}

fn endpoint(
    peer: &PeerId,
    seed: &MlDsa65KeygenSeed,
    address: &Multiaddr,
) -> ValidatorOverlayEndpoint {
    let port = address
        .iter()
        .find_map(|protocol| match protocol {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("the overlay listener uses TCP");
    ValidatorOverlayEndpoint::new(
        identity(seed).to_bytes().to_vec(),
        peer.to_bytes(),
        vec![
            ValidatorOverlayRoute::tcp(ValidatorOverlayHost::ipv4([127, 0, 0, 1]), port)
                .expect("a loopback endpoint"),
        ],
    )
    .expect("a canonical endpoint")
}

fn authority(
    chain_id: Hash384,
    left: (&PeerId, &MlDsa65KeygenSeed, &Multiaddr),
    right: (&PeerId, &MlDsa65KeygenSeed, &Multiaddr),
) -> ValidatorOverlayAuthority {
    let active = vec![
        ActiveValidator {
            validator_id: Hash384([1; 48]),
            consensus_public_key: left.1.public_key().to_bytes(),
            endpoint: endpoint(left.0, left.1, left.2),
            weight: 100,
        },
        ActiveValidator {
            validator_id: Hash384([2; 48]),
            consensus_public_key: right.1.public_key().to_bytes(),
            endpoint: endpoint(right.0, right.1, right.2),
            weight: 100,
        },
    ];
    authority_for_members(chain_id, active)
}

fn authority_for_members(
    chain_id: Hash384,
    mut active: Vec<ActiveValidator>,
) -> ValidatorOverlayAuthority {
    active.sort_by(|left, right| {
        right
            .weight
            .cmp(&left.weight)
            .then_with(|| left.validator_id.cmp(&right.validator_id))
    });
    let committee = ActiveCommittee::new(
        chain_id,
        1,
        active.iter().map(|member| member.weight).sum(),
        active,
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 8_000,
        },
    )
    .expect("a certified committee shape");
    ValidatorOverlayAuthority::from_committee(&committee).expect("valid committee endpoints")
}

/// `unregistered` lets a validator run with a key the committee does not list.
fn state(
    node: &NodeHost,
    authority: ValidatorOverlayAuthority,
    peer: PeerId,
    seed: &MlDsa65KeygenSeed,
    gate: Arc<CommitteeGate>,
    unregistered: bool,
) -> RunnerState {
    let local_identity = identity(seed);
    let local_validator = authority.local_validator(&peer, local_identity);
    let local_validator = if unregistered {
        local_validator.unwrap_or(Hash384([0xff; 48]))
    } else {
        local_validator.expect("the local endpoint belongs to the committee")
    };
    RunnerState::new(
        node,
        authority,
        Some(local_validator),
        local_identity,
        gate,
        OverlayReach {
            listen_addrs: Vec::new(),
            allow_private: true,
            announcer: None,
        },
    )
    .expect("the runner state builds")
}

struct Member {
    swarm: Swarm<Behaviour>,
    state: RunnerState,
    peer: PeerId,
}

struct Pair {
    node: NodeHost,
    node_path: std::path::PathBuf,
    chain_id: Hash384,
    rules: RuleSchedule,
    left: Member,
    right: Member,
    left_address: Multiaddr,
    right_key: Keypair,
    authority: ValidatorOverlayAuthority,
}

/// Two committee members; the right one runs with seed `runs` while seed `registered` is listed.
async fn pair(runs: u8, registered: u8) -> Pair {
    let node_path = crate::chain::engine::tests::directory("validator-overlay-transport");
    let node = crate::p2p::swarm_socket_tests::open(&node_path);
    let chain_id = node.chain_id().expect("the test chain ID");
    let rules = node.rules().expect("the test rules");
    let (left_host, right_host) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let (left_peer, right_peer) = (
        PeerId::from(left_host.public()),
        PeerId::from(right_host.public()),
    );
    let (left_gate, right_gate) = (
        Arc::new(CommitteeGate::default()),
        Arc::new(CommitteeGate::default()),
    );
    let mut left = overlay_swarm(left_host, chain_id, rules, seed(LEFT), left_gate.clone());
    let mut right = overlay_swarm(
        right_host.clone(),
        chain_id,
        rules,
        seed(runs),
        right_gate.clone(),
    );
    let left_address = listen(&mut left).await;
    let right_address = listen(&mut right).await;
    let authority = authority(
        chain_id,
        (&left_peer, &seed(LEFT), &left_address),
        (&right_peer, &seed(registered), &right_address),
    );
    let left_state = state(
        &node,
        authority.clone(),
        left_peer,
        &seed(LEFT),
        left_gate,
        false,
    );
    let right_state = state(
        &node,
        authority.clone(),
        right_peer,
        &seed(runs),
        right_gate,
        true,
    );
    Pair {
        left: Member {
            state: left_state,
            swarm: left,
            peer: left_peer,
        },
        right: Member {
            state: right_state,
            swarm: right,
            peer: right_peer,
        },
        node,
        node_path,
        chain_id,
        rules,
        left_address,
        right_key: right_host,
        authority,
    }
}

impl Pair {
    async fn drive(&mut self, done: impl Fn(&Pair) -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        loop {
            if done(self) {
                return true;
            }
            tokio::select! {
                event = self.left.swarm.select_next_some() => {
                    handle_swarm_event(&self.node, &mut self.left.swarm, &mut self.left.state, event);
                }
                event = self.right.swarm.select_next_some() => {
                    handle_swarm_event(&self.node, &mut self.right.swarm, &mut self.right.state, event);
                }
                () = tokio::time::sleep_until(deadline) => return done(self),
            }
        }
    }

    /// Dials the left member with `host_key` and the ML-DSA key of seed `proves`, keeping both
    /// members running until that dial ends.
    async fn dial_left_as(&mut self, host_key: Keypair, proves: u8) -> bool {
        let gate = Arc::new(CommitteeGate::default());
        gate.set(Some(self.authority.clone()));
        let mut forger = overlay_swarm(host_key, self.chain_id, self.rules, seed(proves), gate);
        forger
            .dial(
                libp2p::swarm::dial_opts::DialOpts::peer_id(self.left.peer)
                    .addresses(vec![self.left_address.clone()])
                    .build(),
            )
            .expect("the dial starts");
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        loop {
            tokio::select! {
                event = forger.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { .. } => return true,
                    SwarmEvent::OutgoingConnectionError { .. } => return false,
                    _ => {}
                },
                event = self.left.swarm.select_next_some() => {
                    handle_swarm_event(&self.node, &mut self.left.swarm, &mut self.left.state, event);
                }
                event = self.right.swarm.select_next_some() => {
                    handle_swarm_event(&self.node, &mut self.right.swarm, &mut self.right.state, event);
                }
                () = tokio::time::sleep_until(deadline) => panic!("the forged dial never ended"),
            }
        }
    }

    fn connected(&self) -> bool {
        self.left.state.sessions.contains_key(&self.right.peer)
            && self.right.state.sessions.contains_key(&self.left.peer)
    }

    fn left_dial_failures(&self) -> u8 {
        self.left
            .state
            .dial_backoff
            .get(&self.right.peer)
            .map_or(0, |backoff| backoff.failures)
    }

    fn finish(self) {
        drop(self.left);
        drop(self.right);
        drop(self.node);
        let _ = std::fs::remove_dir_all(self.node_path);
    }
}

fn run(test: impl std::future::Future<Output = ()>) {
    let _guard = crate::p2p::swarm_socket_tests::exclusive();
    let runtime = crate::p2p::swarm_socket_tests::runtime();
    runtime.block_on(test);
    runtime.shutdown_timeout(Duration::from_secs(2));
}

#[test]
fn certified_committee_endpoints_authenticate_over_tcp() {
    run(async {
        let mut pair = pair(MEMBER, MEMBER).await;
        dialing::dial_missing(&mut pair.left.swarm, &mut pair.left.state);

        assert!(
            pair.drive(Pair::connected).await,
            "both members authenticate"
        );
        assert_eq!(pair.left.state.metrics.disconnects(), (0, 0));
        pair.finish();
    });
}

#[test]
fn epoch_weight_changes_keep_live_sessions_under_the_new_signer_indices() {
    use crate::p2p::handshake::{Expectation, IdentityGate};

    run(async {
        let mut pair = pair(MEMBER, MEMBER).await;
        dialing::dial_missing(&mut pair.left.swarm, &mut pair.left.state);
        assert!(pair.drive(Pair::connected).await);
        let left = &pair.left.state.sessions[&pair.right.peer];
        let right = &pair.right.state.sessions[&pair.left.peer];
        let (left_connection, left_generation) = (left.connection, left.generation());
        let (right_connection, right_generation) = (right.connection, right.generation());

        let mut members = pair.authority.committee().active().to_vec();
        members[1].weight += 1;
        let incoming = authority_for_members(pair.chain_id, members);
        assert_ne!(
            incoming.validator_set_id(),
            pair.authority.validator_set_id()
        );
        assert_eq!(pair.authority.index_of(&pair.right.peer), Some(1));
        assert_eq!(incoming.index_of(&pair.right.peer), Some(0));

        install_authority(
            &pair.node,
            &mut pair.left.swarm,
            &mut pair.left.state,
            Some(incoming.clone()),
        );
        install_authority(
            &pair.node,
            &mut pair.right.swarm,
            &mut pair.right.state,
            Some(incoming),
        );
        assert!(pair.connected());
        assert!(
            pair.left
                .state
                .is_session(&pair.right.peer, left_connection)
        );
        assert!(
            pair.right
                .state
                .is_session(&pair.left.peer, right_connection)
        );
        assert!(pair.left.state.sessions[&pair.right.peer].generation() > left_generation);
        assert!(pair.right.state.sessions[&pair.left.peer].generation() > right_generation);
        assert!(pair.left.state.routes.ready(&pair.right.peer));
        assert!(pair.right.state.routes.ready(&pair.left.peer));
        assert_eq!(pair.left.state.metrics.disconnects(), (0, 0));
        assert_eq!(pair.right.state.metrics.disconnects(), (0, 0));

        let only_left = vec![pair.authority.committee().active()[0].clone()];
        let without_right = authority_for_members(pair.chain_id, only_left);
        install_authority(
            &pair.node,
            &mut pair.left.swarm,
            &mut pair.left.state,
            Some(without_right),
        );
        assert!(pair.left.state.local_validator.is_some());
        assert!(
            !pair
                .left
                .state
                .is_session(&pair.right.peer, left_connection)
        );
        assert!(!pair.left.state.routes.ready(&pair.right.peer));
        assert_eq!(
            pair.left.state.gate.expect(&pair.right.peer),
            Expectation::Refuse
        );
        pair.finish();
    });
}

#[test]
fn epoch_endpoint_rotation_or_local_removal_retires_the_old_session() {
    use crate::p2p::handshake::{Expectation, IdentityGate};

    run(async {
        let mut pair = pair(MEMBER, MEMBER).await;
        dialing::dial_missing(&mut pair.left.swarm, &mut pair.left.state);
        assert!(pair.drive(Pair::connected).await);
        let left_connection = pair.left.state.sessions[&pair.right.peer].connection;
        let right_connection = pair.right.state.sessions[&pair.left.peer].connection;

        let mut members = pair.authority.committee().active().to_vec();
        let new_identity = identity(&seed(FORGER));
        members[1].endpoint = ValidatorOverlayEndpoint::new(
            new_identity.to_bytes().to_vec(),
            pair.right.peer.to_bytes(),
            members[1].endpoint.routes().to_vec(),
        )
        .unwrap();
        let incoming = authority_for_members(pair.chain_id, members);
        install_authority(
            &pair.node,
            &mut pair.left.swarm,
            &mut pair.left.state,
            Some(incoming.clone()),
        );
        install_authority(
            &pair.node,
            &mut pair.right.swarm,
            &mut pair.right.state,
            Some(incoming),
        );

        assert!(
            !pair
                .left
                .state
                .is_session(&pair.right.peer, left_connection)
        );
        assert!(
            !pair
                .right
                .state
                .is_session(&pair.left.peer, right_connection)
        );
        assert_eq!(
            pair.left.state.gate.expect(&pair.right.peer),
            Expectation::Exactly(new_identity)
        );
        assert_eq!(
            pair.right.state.gate.expect(&pair.left.peer),
            Expectation::Refuse
        );
        assert!(pair.right.state.local_validator.is_none());
        assert_eq!(pair.left.state.metrics.disconnects(), (2, 0));
        pair.finish();
    });
}

#[test]
fn a_member_that_proves_another_mldsa_key_never_gets_a_session() {
    run(async {
        let mut pair = pair(0x52, MEMBER).await;
        dialing::dial_missing(&mut pair.left.swarm, &mut pair.left.state);

        let ended = pair.drive(|pair| pair.left_dial_failures() > 0).await;
        assert!(ended, "the handshake refused the wrong key");
        assert!(pair.left.state.sessions.is_empty());
        assert!(pair.right.state.sessions.is_empty());
        pair.finish();
    });
}

#[test]
fn a_stolen_host_key_takes_over_nothing() {
    run(async {
        let mut pair = pair(MEMBER, MEMBER).await;
        dialing::dial_missing(&mut pair.left.swarm, &mut pair.left.state);
        assert!(
            pair.drive(Pair::connected).await,
            "both members authenticate"
        );
        let generation = pair.left.state.sessions[&pair.right.peer].generation();

        let right_key = pair.right_key.clone();
        let forged = pair.dial_left_as(right_key.clone(), FORGER).await;
        assert!(
            !forged,
            "a second connection with the stolen key is refused"
        );
        assert_eq!(
            pair.left.state.sessions[&pair.right.peer].generation(),
            generation,
            "the member's own session stays untouched"
        );

        let right_peer = pair.right.peer;
        pair.right.swarm = overlay_swarm(
            Keypair::generate_ed25519(),
            pair.chain_id,
            pair.rules,
            seed(0x67),
            Arc::new(CommitteeGate::default()),
        );
        let closed = pair
            .drive(|pair| !pair.left.state.sessions.contains_key(&right_peer))
            .await;
        assert!(closed, "the member went away");

        let forged = pair.dial_left_as(right_key, FORGER).await;
        assert!(!forged, "a reconnect with the stolen key is refused");
        assert!(!pair.left.state.sessions.contains_key(&right_peer));
        pair.finish();
    });
}

fn kept_certificate(pair: &Pair, height: u64) -> tenrai_traidag::Certificate {
    use tenrai_traidag::{Certificate, Vote, VoteBody, VotePhase};
    let body = VoteBody::new(
        pair.chain_id,
        pair.rules.id_at(height).protocol_version,
        Hash384([0x71; 48]),
        height,
        0,
        VotePhase::Precommit,
        Hash384([0x72; 48]),
    );
    let vote = Vote::sign(
        body,
        0,
        &seed(LEFT),
        [3; tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .expect("the test vote signs");
    Certificate::from_votes(vec![vote]).expect("one vote makes a certificate")
}

/// The left member is one height behind the right one, which finalized height 5.
async fn left_one_height_behind(pair: &mut Pair, kept: bool) {
    dialing::dial_missing(&mut pair.left.swarm, &mut pair.left.state);
    assert!(
        pair.drive(Pair::connected).await,
        "both members authenticate"
    );
    let wait = Duration::from_millis(1);
    if kept {
        let certificate = kept_certificate(pair, 5);
        pair.right
            .state
            .kept_certificates
            .keep(5, certificate, wait);
    }
    pair.left.state.certificate_wants = CertificateWants::new(4, wait);
    let since = std::time::Instant::now()
        .checked_sub(wait)
        .expect("the clock runs");
    let right = pair.right.peer;
    pair.left.state.certificate_wants.saw(right, 6, since);
    consensus_lane::request_certificate(&mut pair.left.swarm, &mut pair.left.state);
    assert_eq!(pair.left.state.certificate_requests.len(), 1);
}

#[test]
fn a_member_one_height_behind_gets_the_certificate_it_asks_for() {
    run(async {
        let mut pair = pair(MEMBER, MEMBER).await;
        let inbox = std::cell::RefCell::new(
            pair.node
                .take_consensus_inbox()
                .expect("a free consensus inbox"),
        );
        left_one_height_behind(&mut pair, true).await;

        let received = std::cell::RefCell::new(None);
        let arrived = pair
            .drive(|_| {
                if let Ok(queued) = inbox.borrow_mut().try_recv() {
                    *received.borrow_mut() = Some(queued.into_inner().message);
                }
                received.borrow().is_some()
            })
            .await;
        assert!(arrived, "the certificate reached the finality inbox");
        assert!(matches!(
            received.into_inner(),
            Some(crate::p2p::consensus::ConsensusMessage::Certificate(certificate))
                if certificate.body().height() == 5
        ));
        assert_eq!(pair.left.state.metrics.disconnects(), (0, 0));
        assert_eq!(pair.right.state.metrics.disconnects(), (0, 0));
        pair.finish();
    });
}

#[test]
fn asking_for_a_certificate_the_member_does_not_keep_costs_nothing() {
    run(async {
        let mut pair = pair(MEMBER, MEMBER).await;
        let mut inbox = pair
            .node
            .take_consensus_inbox()
            .expect("a free consensus inbox");
        left_one_height_behind(&mut pair, false).await;

        let answered = pair
            .drive(|pair| pair.left.state.certificate_requests.is_empty())
            .await;
        assert!(answered, "the request was answered");
        assert!(
            inbox.try_recv().is_err(),
            "nothing came for a height nobody keeps"
        );
        assert!(pair.connected());
        assert_eq!(pair.left.state.metrics.disconnects(), (0, 0));
        pair.finish();
    });
}
