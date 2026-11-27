use super::super::{availability_lane, consensus_lane, gate::CommitteeGate, route_lane};
use super::transport_tests::{listen, overlay_swarm};
use super::*;
use crate::p2p::{
    consensus::{ConsensusInbox, ConsensusMessage},
    node_auth::NodeIdentityId,
};
use futures_util::future::select_all;
use libp2p::{identity::Keypair, multiaddr::Protocol};
use std::{collections::HashSet, path::PathBuf};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, CommitteeLimits, RuleSchedule, ValidatorOverlayEndpoint,
    ValidatorOverlayHost, ValidatorOverlayRoute, Vote, VoteBody, VotePhase,
};

pub(super) const PHASE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
struct Context {
    chain_id: Hash384,
    protocol_version: u16,
    rules: RuleSchedule,
}

struct Member {
    peer: PeerId,
    port: Option<u16>,
}

pub(super) struct Validator {
    pub(super) node: NodeHost,
    path: PathBuf,
    pub(super) host: Keypair,
    pub(super) swarm: Swarm<Behaviour>,
    pub(super) state: RunnerState,
    inbox: ConsensusInbox,
    pub(super) received: HashSet<Hash384>,
    pub(super) peer: PeerId,
    running: bool,
    forwards: bool,
}

pub(super) fn seed(index: usize) -> MlDsa65KeygenSeed {
    MlDsa65KeygenSeed::from_bytes([0x60 + index as u8; 32])
}

pub(super) fn validator_id(index: usize) -> Hash384 {
    Hash384([index as u8 + 1; 48])
}

/// One validator's view of the committee: only members in `dialable` show their route to it.
fn authority(
    context: Context,
    members: &[Member],
    dialable: &[usize],
) -> ValidatorOverlayAuthority {
    let active = members
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let routes = match member.port {
                Some(port) if dialable.contains(&index) => vec![
                    ValidatorOverlayRoute::tcp(ValidatorOverlayHost::ipv4([127, 0, 0, 1]), port)
                        .expect("a loopback route"),
                ],
                _ => Vec::new(),
            };
            let node_identity = NodeIdentityId::for_public_key(seed(index).public_key().as_bytes());
            ActiveValidator {
                validator_id: validator_id(index),
                consensus_public_key: seed(index).public_key().to_bytes(),
                endpoint: ValidatorOverlayEndpoint::new(
                    node_identity.to_bytes().to_vec(),
                    member.peer.to_bytes(),
                    routes,
                )
                .expect("a canonical endpoint"),
                weight: 100,
            }
        })
        .collect::<Vec<_>>();
    let total = 100 * u128::try_from(active.len()).unwrap();
    let committee = ActiveCommittee::new(
        context.chain_id,
        context.protocol_version,
        total,
        active,
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 8_000,
        },
    )
    .expect("a committee in validator order");
    ValidatorOverlayAuthority::from_committee(&committee).expect("valid committee endpoints")
}

pub(super) fn runner_state(
    node: &NodeHost,
    authority: ValidatorOverlayAuthority,
    index: usize,
    gate: Arc<CommitteeGate>,
) -> RunnerState {
    RunnerState::new(
        node,
        authority,
        Some(validator_id(index)),
        NodeIdentityId::for_public_key(seed(index).public_key().as_bytes()),
        gate,
        OverlayReach {
            listen_addrs: Vec::new(),
            allow_private: true,
            announcer: None,
        },
    )
    .expect("the runner state builds")
}

/// Starts validators that listen only when in `listening`; validator `i` may dial `views[i]`.
pub(super) async fn start(listening: &[usize], views: &[Vec<usize>]) -> Vec<Validator> {
    let mut nodes = Vec::new();
    for index in 0..views.len() {
        let path =
            crate::chain::engine::tests::directory(&format!("validator-overlay-mesh-{index}"));
        let node = crate::p2p::swarm_socket_tests::open(&path);
        let inbox = node.take_consensus_inbox().expect("a free consensus inbox");
        nodes.push((node, path, inbox));
    }
    let rules = nodes[0].0.rules().expect("the test rules");
    let context = Context {
        chain_id: nodes[0].0.chain_id().expect("the test chain ID"),
        protocol_version: rules.genesis().execution_rules().protocol_version(),
        rules,
    };
    let mut swarms = Vec::new();
    let mut members = Vec::new();
    for index in 0..views.len() {
        let host = Keypair::generate_ed25519();
        let peer = PeerId::from(host.public());
        let gate = Arc::new(CommitteeGate::default());
        let mut swarm = overlay_swarm(
            host.clone(),
            context.chain_id,
            context.rules,
            seed(index),
            gate.clone(),
        );
        let port = if listening.contains(&index) {
            listen(&mut swarm)
                .await
                .iter()
                .find_map(|protocol| match protocol {
                    Protocol::Tcp(port) => Some(port),
                    _ => None,
                })
        } else {
            None
        };
        swarms.push((swarm, gate, host));
        members.push(Member { peer, port });
    }
    nodes
        .into_iter()
        .zip(swarms)
        .enumerate()
        .map(
            |(index, ((node, path, inbox), (swarm, gate, host)))| Validator {
                state: runner_state(
                    &node,
                    authority(context, &members, &views[index]),
                    index,
                    gate,
                ),
                node,
                path,
                host,
                swarm,
                inbox,
                received: HashSet::new(),
                peer: members[index].peer,
                running: true,
                forwards: true,
            },
        )
        .collect()
}

pub(super) fn flush(validator: &mut Validator) {
    if !validator.running {
        return;
    }
    route_lane::flush(&mut validator.swarm, &mut validator.state);
    if validator.forwards {
        consensus_lane::flush_outbound(&mut validator.swarm, &mut validator.state);
        availability_lane::flush_outbound(&mut validator.swarm, &mut validator.state);
    }
    while let Ok(queued) = validator.inbox.try_recv() {
        let message = queued.into_inner().message;
        validator
            .received
            .insert(message.id().expect("a canonical message"));
    }
}

pub(super) async fn drive(
    validators: &mut [Validator],
    done: impl Fn(&[Validator]) -> bool,
) -> bool {
    drive_for(validators, PHASE_TIMEOUT, done).await
}

pub(super) async fn drive_for(
    validators: &mut [Validator],
    budget: Duration,
    done: impl Fn(&[Validator]) -> bool,
) -> bool {
    let deadline = tokio::time::Instant::now() + budget;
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
                ((index, event), _, _) = select_all(events) => Some((index, event)),
                _ = tick.tick() => None,
                () = tokio::time::sleep_until(deadline) => return false,
            }
        };
        match event {
            Some((index, event)) => {
                let validator = &mut validators[index];
                if validator.running {
                    handle_swarm_event(
                        &validator.node,
                        &mut validator.swarm,
                        &mut validator.state,
                        event,
                    );
                    flush(validator);
                }
            }
            None => {
                for validator in validators.iter_mut().filter(|validator| validator.running) {
                    validator
                        .state
                        .duplicates
                        .close_overdue(&mut validator.swarm, Instant::now());
                    dialing::dial_missing(&mut validator.swarm, &mut validator.state);
                    flush(validator);
                }
            }
        }
    }
}

/// Drops a validator's swarm, so every connection to it closes at once.
fn stop(validators: &mut [Validator], index: usize) {
    let validator = &mut validators[index];
    let rules = validator.node.rules().expect("the test rules");
    let chain_id = validator.node.chain_id().expect("the test chain ID");
    validator.swarm = overlay_swarm(
        Keypair::generate_ed25519(),
        chain_id,
        rules,
        seed(index),
        Arc::new(CommitteeGate::default()),
    );
    validator.running = false;
}

pub(super) fn connected(validators: &[Validator], left: usize, right: usize) -> bool {
    validators[left]
        .state
        .sessions
        .contains_key(&validators[right].peer)
}

/// `to` asked `via` to forward what `from` signs.
pub(super) fn routed(validators: &[Validator], from: usize, via: usize, to: usize) -> bool {
    validators[via]
        .state
        .routes
        .wants(&validators[to].peer, Some(from), None)
}

pub(super) fn publish(validators: &mut [Validator], signer: usize, height: u64) -> Hash384 {
    let validator = &mut validators[signer];
    let rules = validator.node.rules().expect("the test rules");
    let validator_set_id = validator
        .state
        .authority
        .as_ref()
        .expect("an authority")
        .validator_set_id();
    let body = VoteBody::new(
        validator.node.chain_id().expect("the test chain ID"),
        rules.genesis().execution_rules().protocol_version(),
        validator_set_id,
        height,
        0,
        VotePhase::Prevote,
        Hash384([height as u8; 48]),
    );
    let message = ConsensusMessage::Vote(
        Vote::sign(
            body,
            u32::try_from(signer).unwrap(),
            &seed(signer),
            [height as u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .expect("a signed test vote"),
    );
    let id = message.id().expect("a canonical vote");
    consensus_lane::queue_outbound(&mut validator.state, message);
    flush(validator);
    id
}

pub(super) fn cleanup(validators: Vec<Validator>) {
    let paths = validators
        .iter()
        .map(|validator| validator.path.clone())
        .collect::<Vec<_>>();
    drop(validators);
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
}

pub(super) fn run(test: impl std::future::Future<Output = ()>) {
    let _guard = crate::p2p::swarm_socket_tests::exclusive();
    let runtime = crate::p2p::swarm_socket_tests::runtime();
    runtime.block_on(test);
    runtime.shutdown_timeout(Duration::from_secs(2));
}

#[test]
fn validators_without_open_ports_hear_each_other_through_two_others() {
    run(async {
        let open = vec![0, 1];
        let mut validators = start(&open, &vec![open.clone(); 4]).await;
        let meshed = drive(&mut validators, |validators| {
            [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3)]
                .into_iter()
                .all(|(left, right)| connected(validators, left, right))
                && routed(validators, 2, 0, 3)
                && routed(validators, 2, 1, 3)
                && routed(validators, 3, 0, 2)
                && routed(validators, 3, 1, 2)
        })
        .await;
        assert!(meshed, "both open validators forward for the closed ones");
        assert!(!connected(&validators, 2, 3));

        let from_closed = publish(&mut validators, 2, 1);
        let back = publish(&mut validators, 3, 2);
        let delivered = drive(&mut validators, |validators| {
            validators[3].received.contains(&from_closed)
                && validators[2].received.contains(&back)
                && validators[0].received.contains(&from_closed)
                && validators[1].received.contains(&back)
        })
        .await;
        assert!(delivered, "votes cross between the closed validators");

        stop(&mut validators, 0);
        let after_loss = publish(&mut validators, 2, 3);
        let delivered = drive(&mut validators, |validators| {
            validators[3].received.contains(&after_loss)
                && validators[1].received.contains(&after_loss)
        })
        .await;
        assert!(
            delivered,
            "the remaining open validator carries the traffic alone"
        );
        cleanup(validators);
    });
}

#[test]
fn a_forwarder_that_drops_everything_cuts_nobody_off() {
    run(async {
        let open = vec![0, 1];
        let mut validators = start(&open, &vec![open.clone(); 4]).await;
        let meshed = drive(&mut validators, |validators| {
            routed(validators, 2, 0, 3) && routed(validators, 2, 1, 3)
        })
        .await;
        assert!(meshed, "both open validators forward for the closed ones");

        validators[0].forwards = false;
        let id = publish(&mut validators, 2, 4);
        let delivered = drive(&mut validators, |validators| {
            validators[3].received.contains(&id)
        })
        .await;
        assert!(delivered, "the honest open validator still forwards");
        cleanup(validators);
    });
}

#[test]
fn an_answer_to_a_request_given_up_here_cuts_nobody_off() {
    run(async {
        let open = vec![0, 1];
        let mut validators = start(&open, &vec![open.clone(); 2]).await;
        let linked = drive(&mut validators, |validators| {
            connected(validators, 0, 1) && connected(validators, 1, 0)
        })
        .await;
        assert!(linked, "the two validators connect");

        // The vote is on its way when validator 0 drops the request, as it does when a better
        // connection replaces the one the request left on.
        let id = publish(&mut validators, 0, 5);
        let peer = validators[1].peer;
        consensus_lane::disconnected(&mut validators[0].state, peer);
        let delivered = drive(&mut validators, |validators| {
            validators[1].received.contains(&id)
        })
        .await;
        assert!(delivered, "the vote arrives");
        drive_for(&mut validators, Duration::from_secs(2), |_| false).await;

        assert_eq!(validators[0].state.metrics.disconnects(), (0, 0));
        assert!(connected(&validators, 0, 1));
        cleanup(validators);
    });
}

#[test]
fn votes_cross_three_hops() {
    run(async {
        let views = vec![vec![1], vec![2], vec![3], Vec::new()];
        let mut validators = start(&[1, 2, 3], &views).await;
        let chained = drive(&mut validators, |validators| {
            connected(validators, 0, 1)
                && connected(validators, 1, 2)
                && connected(validators, 2, 3)
                && routed(validators, 0, 2, 3)
                && routed(validators, 3, 1, 0)
        })
        .await;
        assert!(chained, "a line of validators routes end to end");
        assert!(!connected(&validators, 0, 3));

        let forward = publish(&mut validators, 0, 5);
        let back = publish(&mut validators, 3, 6);
        let delivered = drive(&mut validators, |validators| {
            validators[3].received.contains(&forward) && validators[0].received.contains(&back)
        })
        .await;
        assert!(delivered, "votes travel three hops in both directions");
        cleanup(validators);
    });
}
