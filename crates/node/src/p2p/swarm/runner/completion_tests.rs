use super::*;
use crate::chain::engine::EngineLock;
use crate::{
    chain::{
        engine::tests::{advance_with_receipt, directory, engine, mine_to},
        follow::CutAnnouncement,
    },
    p2p::{
        host::NodeHost,
        node_auth::NodeIdentityId,
        swarm::{
            admission::IpAdmission,
            behaviour::{Behaviour, BehaviourConfig},
            discovery::PeerDiscovery,
            identity_gate::PublicGate,
            live_work::{LiveWorkLimits, LiveWorkQueue},
            partial_work::PartialWorkQueue,
            relay::RelayState,
            relay_admission::RelayCircuitQuota,
            request_tracker::RequestTracker,
            serve_budget::ByteBudget,
            session::{CutRequest, PeerSession, RelayLimits, WorkTicket},
            sync_serve::{HistoricalServeWorkers, SyncServeBudget},
        },
        wire::{Hello, WireLimits},
    },
};
use libp2p::{
    PeerId, Swarm,
    core::{Transport as _, muxing::StreamMuxerBox, transport::dummy::DummyTransport},
    identity::Keypair,
    relay,
    swarm::Config as SwarmConfig,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::sync::{Semaphore, mpsc};

#[path = "completion_tests/bootstrap_ack.rs"]
mod bootstrap_ack;
#[path = "completion_tests/crossed_endpoints.rs"]
mod crossed_endpoints;
#[path = "completion_tests/live_work_generation.rs"]
mod live_work_generation;
#[path = "completion_tests/owned_work.rs"]
mod owned_work;

// The engine fixture mutates a development RocksDB chain and is not safe to initialize in
// parallel with another instance in this test module.
pub(in crate::p2p::swarm) static ENGINE_FIXTURE_LOCK: Mutex<()> = Mutex::new(());

pub(in crate::p2p::swarm) struct Fixture {
    pub(in crate::p2p::swarm) node: NodeHost,
    cuts: Vec<CutAnnouncement>,
    pub(in crate::p2p::swarm) path: PathBuf,
}

impl Fixture {
    pub(in crate::p2p::swarm) fn new(label: &str) -> Self {
        let source_path = directory(&format!("{label}-source"));
        let mut source = engine(&source_path);
        let mut cuts = Vec::new();
        for height in 0..3 {
            if height == 1 {
                mine_to(&mut source, u64::try_from(height).unwrap() + 1, [7; 40], 0);
            }
            cuts.push(advance_with_receipt(&mut source).payload.announcement());
        }
        drop(source);
        let _ = std::fs::remove_dir_all(&source_path);

        let path = directory(label);
        Self {
            node: NodeHost::new(Arc::new(EngineLock::new(engine(&path)))),
            cuts,
            path,
        }
    }

    pub(in crate::p2p::swarm) fn close(self) {
        drop(self.node);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub(in crate::p2p::swarm) fn authenticated_session(
    fixture: &Fixture,
    height: u64,
    tag: u8,
) -> PeerSession {
    let mut session = PeerSession::new(RelayLimits::for_rules(
        fixture.node.rules().expect("the test node has rules"),
    ));
    session
        .mark_node_authenticated(NodeIdentityId::from_bytes([tag; 32]))
        .expect("the test identity is accepted");
    let head = fixture.node.head().expect("the test node has a head");
    session
        .accept_hello(
            &fixture.node,
            Hello {
                version: crate::p2p::P2P_WIRE_VERSION,
                chain_id: head.chain_id(),
                height,
                tip: if height == head.height() {
                    head.cut_id()
                } else {
                    Hash384([tag; 48])
                },
                history_floor: 0,
                storage: Default::default(),
                catching_up: false,
                rules: fixture.node.rules_announcement(),
            },
        )
        .expect("the test status is accepted");
    session
}

pub(in crate::p2p::swarm) fn state(
    node: &NodeHost,
    data_dir: &Path,
    local_peer: PeerId,
) -> RunnerState {
    let chain_id = node.chain_id().expect("the test node has a chain id");
    let rules = node.rules().expect("the test node has rules");
    let relay_limits = RelayLimits::for_rules(rules);
    let live_work_limits = LiveWorkLimits::for_rules(rules);
    RunnerState {
        sessions: HashMap::new(),
        next_session_generation: 1,
        next_sync_stage_owner: 1,
        active_sync_stage: None,
        retired_sync_stages: VecDeque::new(),
        sync_stage_cleanup_retry: None,
        requests: RequestTracker::new(live_work_limits),
        live_work: LiveWorkQueue::new(live_work_limits),
        wanted_timeline: crate::p2p::swarm::wanted_timeline::WantedTimeline::default(),
        partial_work: PartialWorkQueue::for_rules(rules, live_work_limits),
        waiting_transactions: Default::default(),
        admission: IpAdmission::new(1),
        gate: Arc::new(PublicGate::new(HashMap::new())),
        local_identity: crate::p2p::node_auth::NodeIdentityId::from_bytes([0x91; 32]),
        discovery: PeerDiscovery::new(
            None::<&crate::p2p::swarm::SwarmPeer>,
            std::iter::empty::<&crate::p2p::swarm::SwarmPeer>(),
            &[],
            false,
            data_dir,
            chain_id.to_hex(),
        )
        .expect("an empty test peer book is valid"),
        preferred_sync_peer: None,
        seed_peers: HashSet::new(),
        active_sync_peer: None,
        history_gap_since: None,
        history_gap_warned: None,
        stall: StallWatch::default(),
        catching_up_advertised: false,
        relay: RelayState::new(),
        private_relay: Default::default(),
        private_items_wait: None,
        silence: Default::default(),
        sync_hedges: Default::default(),
        sync_rates: Default::default(),
        request_stats: Default::default(),
        deferred_inventory: Default::default(),
        retired_connections: VecDeque::new(),
        duplicates: Default::default(),
        adoptable: HashMap::new(),
        dial_failures: Default::default(),
        relay_circuits: RelayCircuitQuota::for_inbound_capacity(1),
        sync_dispatch_cursor: 0,
        relay_fanout: 1,
        relay_limits,
        work_body: rules.widest().execution_rules().work_body(),
        local_peer,
        metrics: node.metrics(),
        response_bytes: ByteBudget::new(
            relay_limits
                .response_bytes()
                .saturating_mul(RELAY_RESPONSE_BUDGET_SLOTS),
        ),
        sync_response_bytes: ByteBudget::new(
            relay_limits
                .response_bytes()
                .saturating_mul(SYNC_RESPONSE_BUDGET_SLOTS),
        ),
        sync_serve: SyncServeBudget::new(
            relay_limits.response_bytes(),
            relay_limits.sync_serve_requests(),
        ),
        historical_serve_workers: HistoricalServeWorkers::for_role(true),
        waiting_history: crate::p2p::swarm::sync_serve::WaitingHistory::new(
            crate::p2p::swarm::session::WORK_REQUEST_WINDOW,
            MAX_WAITING_HISTORY,
        ),
        bootstrap: None,
        addresses: super::super::address_lane::AddressGossip::new(node.validator_addresses()).0,
        relay_clients: super::super::relay_service::RelayClients::new(node.validator_addresses()),
        relay_hints: super::super::relay_service::RelayHints::new(false),
        isolated: false,
        divergent_cut: None,
        bridges: super::bridges::BridgeLane::new(),
        packages: super::packages::PackageLane::new(None),
        ahead_probe: super::ahead_probe::AheadProbe::default(),
    }
}

pub(in crate::p2p::swarm) fn queues() -> WorkQueues {
    let (completions, _) = mpsc::channel(1);
    WorkQueues {
        history_serve: Arc::new(Semaphore::new(1)),
        history_serve_capacity: 1,
        sync_validation: Arc::new(Semaphore::new(1)),
        live_blocks: Arc::new(Semaphore::new(1)),
        cut_apply: Arc::new(Semaphore::new(1)),
        body_serve: Arc::new(Semaphore::new(1)),
        transactions: Arc::new(Semaphore::new(1)),
        private_items: Arc::new(Semaphore::new(MAX_BLOCKING_PRIVATE_ITEM_WORK)),
        bridges: Arc::new(Semaphore::new(1)),
        completions,
    }
}

pub(in crate::p2p::swarm) fn swarm(node: &NodeHost) -> Swarm<Behaviour> {
    swarm_with_key(node, Keypair::generate_ed25519())
}

fn swarm_with_key(node: &NodeHost, key: Keypair) -> Swarm<Behaviour> {
    let local_peer = PeerId::from(key.public());
    let (_, relay_client) = relay::client::new(local_peer);
    let behaviour = Behaviour::new(
        &key,
        node.chain_id().expect("the test node has a chain id"),
        WireLimits::for_rules(node.rules().expect("the test node has a profile")),
        node.metrics(),
        relay_client,
        BehaviourConfig::default(),
        node.validator_addresses(),
    )
    .expect("the test behaviour builds");
    Swarm::new(
        DummyTransport::<(PeerId, StreamMuxerBox)>::new().boxed(),
        behaviour,
        local_peer,
        SwarmConfig::with_tokio_executor(),
    )
}

/// Direct routing adapters share the real engine/runner fixture without copying policy into tests.
pub(in crate::p2p::swarm) fn deliver_private_completion(
    node: &NodeHost,
    swarm: &mut Swarm<Behaviour>,
    state: &mut RunnerState,
    work: &WorkQueues,
    completion: WorkCompletion,
) {
    super::handle_completion(node, swarm, state, work, completion);
}

#[path = "completion_tests/transaction_rejections.rs"]
mod transaction_rejections;
