//! Physical acceptance: four independent engines, journals and one signer per node.
//! Both public synchronization and committee finality use the production authenticated TCP
//! transports. No test helper manufactures a receipt, certificate, or finalized cut.

use super::{
    ValidatorOverlayConfig, ValidatorOverlaySettings, attach_validator_overlay,
    prepare_validator_overlay_endpoint,
};
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::directory;
use crate::chain::{
    bootstrap::ChainStore,
    engine::{CommitteeSeat, CutEngine},
    finality::{FinalityConfig, FinalityError, attach_finality_service},
};
use crate::p2p::{
    host::{Acceptance, HostError, NodeHost},
    swarm::{PublicP2pConfig, SwarmPeer, run_public_swarm},
    swarm_socket_tests::{Transport, config, identity, listen_addr, pinned},
};
use libp2p::Multiaddr;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::SpendLock;
use tenrai_primitives::{Address, AddressNetwork, Hash384};
use tenrai_traidag::transaction::{SPEND_CONTEXT, TransactionBody};
use tenrai_traidag::{
    ActiveCommittee, GenesisAllocation, GenesisAllocationManifest, GenesisManifest,
    ManifestAllocation, ManifestValidator, NativeOperation, OPERATION_CONTEXT, OutPoint,
    POSSESSION_CONTEXT, ParentSet, RewardLock, TxOutput, WireTransaction, Witness, WorkBody,
    WorkHeader, tag_extranonce,
};
use tokio::{
    task::JoinHandle,
    time::{Instant, sleep},
};

#[path = "decentralized_finality/outages.rs"]
mod outages;
use outages::*;
#[path = "decentralized_finality/phases.rs"]
mod phases;
use phases::*;
#[path = "decentralized_finality/conflicting_spends.rs"]
mod conflicting_spends;
#[path = "decentralized_finality/package_join.rs"]
mod package_join;

const MEMBERS: usize = 4;
const PHASE_TIMEOUT: Duration = Duration::from_secs(120);

fn seat(index: usize) -> CommitteeSeat {
    CommitteeSeat {
        signer_index: index as u32,
        seed: MlDsa65KeygenSeed::from_bytes([0xa0 + index as u8; 32]),
    }
}

struct Running {
    node: NodeHost,
    finality: Option<JoinHandle<Result<(), FinalityError>>>,
    overlay: Option<JoinHandle<std::io::Result<()>>>,
    public: Option<JoinHandle<std::io::Result<()>>>,
}

impl Running {
    fn healthy(&self) {
        assert!(
            !self.finality.as_ref().unwrap().is_finished(),
            "a finality service exited"
        );
        assert!(
            !self.overlay.as_ref().unwrap().is_finished(),
            "a committee transport exited"
        );
        assert!(
            !self.public.as_ref().unwrap().is_finished(),
            "a public transport exited"
        );
    }

    async fn stop(mut self) -> u64 {
        let finality = self.finality.take();
        let overlay = self.overlay.take().unwrap();
        let public = self.public.take().unwrap();
        if let Some(task) = &finality {
            task.abort();
        }
        overlay.abort();
        public.abort();
        if let Some(task) = finality {
            let _ = task.await;
        }
        let _ = overlay.await;
        let _ = public.await;
        self.node.head().unwrap().height()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(task) = &self.finality {
            task.abort();
        }
        if let Some(task) = &self.overlay {
            task.abort();
        }
        if let Some(task) = &self.public {
            task.abort();
        }
    }
}

struct Fixture {
    manifest: GenesisManifest,
    committee: ActiveCommittee,
    storage: crate::StorageConfig,
    paths: Vec<PathBuf>,
    public_addresses: Vec<Multiaddr>,
    public_configs: Vec<PublicP2pConfig>,
    overlay_addresses: Vec<Multiaddr>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_members(MEMBERS)
    }

    fn with_members(members: usize) -> Self {
        Self::with_weights(&vec![1; members])
    }

    /// Members bonded in these proportions of the manifest's bonded allocation.
    fn with_weights(weights: &[u128]) -> Self {
        let members = weights.len();
        let paths = (0..members)
            .map(|index| directory(&format!("decentralized-finality-{index}")))
            .collect::<Vec<_>>();
        let public_addresses = (0..members)
            .map(|_| listen_addr(Transport::Tcp))
            .collect::<Vec<_>>();
        let overlay_addresses = (0..members)
            .map(|_| listen_addr(Transport::Tcp))
            .collect::<Vec<_>>();
        Self::bonded(weights, paths, public_addresses, overlay_addresses)
    }

    /// Equal members of a test in phases, on the stores and addresses of its first phase.
    fn in_phases(members: usize, phases: &mut Phases) -> Self {
        let paths = (0..members)
            .map(|index| phases.path(&format!("member-{index}")))
            .collect();
        let public_addresses = (0..members)
            .map(|index| phases.address(&format!("member-{index}-public")))
            .collect();
        let overlay_addresses = (0..members)
            .map(|index| phases.address(&format!("member-{index}-overlay")))
            .collect();
        Self::bonded(
            &vec![1; members],
            paths,
            public_addresses,
            overlay_addresses,
        )
    }

    fn bonded(
        weights: &[u128],
        paths: Vec<PathBuf>,
        public_addresses: Vec<Multiaddr>,
        overlay_addresses: Vec<Multiaddr>,
    ) -> Self {
        let members = weights.len();
        let identities = paths.iter().map(identity).collect::<Vec<_>>();
        let public_configs = (0..members)
            .map(|index| {
                let peers = (0..members)
                    .filter(|other| *other != index)
                    .map(|other| SwarmPeer {
                        peer_id: identities[other].peer_id,
                        node_identity: identities[other].node_identity,
                        addresses: vec![pinned(
                            &public_addresses[other],
                            identities[other].peer_id,
                        )],
                    })
                    .collect();
                config(
                    vec![public_addresses[index].clone()],
                    peers,
                    "standard",
                    true,
                )
            })
            .collect();

        let mut manifest = crate::chain::engine::tests::manifest();
        let bonded_atoms = manifest.allocations.remove(0).amount;
        // Leave the division remainder with the treasury.
        let part = bonded_atoms / weights.iter().sum::<u128>();
        let bonds = weights
            .iter()
            .map(|weight| part * weight)
            .collect::<Vec<_>>();
        if let Some(treasury) = manifest
            .allocations
            .iter_mut()
            .max_by_key(|entry| entry.amount)
        {
            treasury.amount += bonded_atoms - bonds.iter().sum::<u128>();
        }
        manifest.validators.clear();
        for index in 0..members {
            let key = seat(index).seed.public_key();
            let address = Address::from_mldsa65_public_key(key.as_bytes())
                .to_text(AddressNetwork::Development);
            let endpoint = prepare_validator_overlay_endpoint(
                &paths[index],
                &[overlay_addresses[index].to_string()],
            )
            .unwrap();
            manifest.allocations.push(ManifestAllocation {
                address: address.clone(),
                amount: bonds[index],
            });
            manifest.validators.push(ManifestValidator {
                validator_id: Hash384([index as u8 + 1; 48]).to_hex(),
                owner_address: address.clone(),
                reward_address: address.clone(),
                consensus_public_key: hex::encode(key.as_bytes()),
                overlay_endpoint_hex: hex::encode(endpoint.canonical_bytes()),
                self_bond_address: address,
                commission_bps: 100,
            });
        }
        let (rules, genesis) = manifest.build().unwrap();
        let committee = genesis.bundle().committee(rules.genesis()).unwrap();
        assert_eq!(committee.active().len(), members);
        for (member, weight) in committee.active().iter().zip(weights) {
            assert_eq!(
                member.weight * weights.iter().sum::<u128>(),
                committee.total_eligible_weight() * weight
            );
        }
        assert_eq!(
            committee.quorum_weight(),
            committee.total_eligible_weight() * 2 / 3 + 1
        );
        Self {
            manifest,
            committee,
            storage: crate::StorageConfig::default(),
            paths,
            public_addresses,
            public_configs,
            overlay_addresses,
        }
    }

    /// Every member as a public peer to dial.
    fn public_peers(&self) -> Vec<SwarmPeer> {
        self.paths
            .iter()
            .zip(&self.public_addresses)
            .map(|(path, address)| {
                let identity = identity(path);
                SwarmPeer {
                    peer_id: identity.peer_id,
                    node_identity: identity.node_identity,
                    addresses: vec![pinned(address, identity.peer_id)],
                }
            })
            .collect()
    }

    fn start(&self, index: usize) -> Running {
        let node = self.host(index);
        let rules = node.chain_store().unwrap().rules();
        self.run_on(index, node, rules)
    }

    /// Opens the same persistent engine without starting its transports or producer.
    fn host(&self, index: usize) -> NodeHost {
        let chain =
            ChainStore::open_with_storage_mode(&self.paths[index], &self.manifest, self.storage)
                .unwrap();
        self.host_from_chain(index, chain)
    }

    fn host_from_chain(&self, index: usize, chain: ChainStore) -> NodeHost {
        let signing_key = seat(index).seed.public_key();
        if chain.finalized_head().unwrap().height() == 0
            && !chain
                .store()
                .has_validator_signer_continuity(signing_key.as_bytes())
                .unwrap()
        {
            chain
                .prepare_genesis_validator_signer_continuity(signing_key.as_bytes())
                .unwrap();
        }
        // Give each engine a single key so it must get votes from its peers.
        let engine = CutEngine::new(chain, vec![seat(index)]).unwrap();
        NodeHost::new(Arc::new(EngineLock::new(engine)))
    }

    /// The services of the member at `index` on `node`, however its store came to be.
    fn run_on(&self, index: usize, node: NodeHost, rules: tenrai_traidag::RuleSchedule) -> Running {
        let finality = attach_finality_service(
            node.clone(),
            seat(index),
            FinalityConfig::for_rules(rules).unwrap(),
        )
        .unwrap();
        let mut overlay = ValidatorOverlayConfig::from_settings(ValidatorOverlaySettings {
            listen_addrs: vec![self.overlay_addresses[index].to_string()],
        })
        .unwrap();
        overlay.set_private_addresses(true);
        let overlay = attach_validator_overlay(node.clone(), &self.paths[index], overlay).unwrap();
        let finality = finality.spawn().unwrap();
        let overlay = overlay.spawn().unwrap();
        let public_node = node.clone();
        let public_path = self.paths[index].clone();
        let public_config = self.public_configs[index].clone();
        Running {
            node,
            finality: Some(finality),
            overlay: Some(overlay),
            public: Some(tokio::spawn(async move {
                run_public_swarm(public_node, public_path, public_config).await
            })),
        }
    }
}

async fn checkpoint(
    nodes: &[Option<Running>],
    indexes: &[usize],
    height: u64,
    committee: &ActiveCommittee,
) -> Value {
    let started = Instant::now();
    loop {
        for index in indexes {
            nodes[*index].as_ref().unwrap().healthy();
        }
        if indexes.iter().all(|index| {
            nodes[*index]
                .as_ref()
                .unwrap()
                .node
                .head()
                .unwrap()
                .height()
                >= height
        }) {
            break;
        }
        assert!(
            started.elapsed() < PHASE_TIMEOUT,
            "nodes did not reach height {height}; heads={:?}",
            indexes
                .iter()
                .map(|index| nodes[*index]
                    .as_ref()
                    .unwrap()
                    .node
                    .head()
                    .unwrap()
                    .height())
                .collect::<Vec<_>>()
        );
        sleep(Duration::from_millis(100)).await;
    }
    let mut cut_id = None;
    let mut state_root = None;
    let mut signers = Vec::new();
    for index in indexes {
        let node = &nodes[*index].as_ref().unwrap().node;
        let cut = node.cuts_from(height, 1).unwrap().remove(0);
        cut.certificate.verify(committee).unwrap();
        cut.availability_receipt.verify(committee).unwrap();
        let signed = cut
            .certificate
            .signatures()
            .iter()
            .map(|signature| committee.validator(signature.signer_index).unwrap().weight)
            .sum::<u128>();
        assert!(signed >= committee.quorum_weight());
        assert_eq!(
            *cut_id.get_or_insert(cut.candidate.id()),
            cut.candidate.id()
        );
        assert_eq!(
            *state_root.get_or_insert(cut.candidate.state().root()),
            cut.candidate.state().root()
        );
        signers.push(
            cut.certificate
                .signatures()
                .iter()
                .map(|signature| signature.signer_index)
                .collect::<Vec<_>>(),
        );
    }
    let result = json!({ "height": height, "nodes": indexes, "cut_id": cut_id.unwrap().to_hex(), "state_root": state_root.unwrap().to_hex(), "certificate_signers": signers, "elapsed_ms": started.elapsed().as_millis() });
    println!("decentralized-finality checkpoint {result}");
    result
}

fn max_height(nodes: &[Option<Running>]) -> u64 {
    nodes
        .iter()
        .flatten()
        .map(|running| running.node.head().unwrap().height())
        .max()
        .unwrap()
}

fn submit_one_work(node: &NodeHost) -> Hash384 {
    let (rules, anchor) = {
        let shared = node.shared_engine();
        let engine = shared.read().unwrap();
        (
            engine
                .chain()
                .rules()
                .at(engine.chain().finalized_head().unwrap().height() + 1)
                .execution_rules(),
            engine.work_anchor().unwrap(),
        )
    };
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        Vec::new(),
        rules.work_body(),
    )
    .unwrap();
    for nonce in 0_u32..4_096 {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            body.encode().len() as u32,
            rules.work_mass().payload_mass(&body).unwrap(),
            RewardLock::key_mldsa65([0x91; 40]).unwrap(),
            bytes,
            tag_extranonce("four-validators", [0x92; 32]).unwrap(),
        )
        .unwrap();
        let id = header.block_id();
        match node.submit_live_work(header, body.clone()) {
            Ok(Acceptance::Accepted) => return id,
            Ok(Acceptance::Known) => panic!("the new fixture work already exists"),
            Err(HostError::Engine(crate::chain::engine::CutEngineError::Pool(
                crate::chain::work_pool::WorkPoolError::Registration(_),
            ))) => {}
            Err(HostError::Work(crate::chain::work_pool::WorkPoolError::Registration(_))) => {}
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no real PoW found within the fixture's bounded probe");
}

#[test]
#[ignore = "acceptance: four persistent independent validator signers and authenticated TCP; about two minutes"]
fn four_independent_validators_finalize_over_tcp_and_recover_a_lost_quorum() {
    let _exclusive = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();
    let runtime = crate::p2p::swarm_socket_tests::runtime();
    runtime.block_on(async {
        let fixture = Fixture::new();
        // With only two keys active from genesis there can be no in-flight old quorum.
        let mut nodes = (0..MEMBERS).map(|index| (index < 2).then(|| fixture.start(index))).collect::<Vec<_>>();
        for _ in 0..100 {
            sleep(Duration::from_millis(100)).await;
            for running in nodes.iter().flatten() {
                running.healthy();
                assert_eq!(running.node.head().unwrap().height(), 0, "two isolated seats fabricated a genesis successor");
            }
        }
        nodes[2] = Some(fixture.start(2));
        nodes[3] = Some(fixture.start(3));
        let mut evidence = Vec::new();
        evidence.push(checkpoint(&nodes, &[0, 1, 2, 3], 4, &fixture.committee).await);

        let work_id = submit_one_work(&nodes[0].as_ref().unwrap().node);
        let work_deadline = Instant::now() + PHASE_TIMEOUT;
        let mut registered_height = None;
        while registered_height.is_none() {
            let node = &nodes[0].as_ref().unwrap().node;
            for height in 5..=node.head().unwrap().height() {
                if node.cuts_from(height, 1).unwrap()[0].availability_receipt.outcome().descriptors().iter().any(|descriptor| descriptor.block_id() == work_id) {
                    registered_height = Some(height);
                    break;
                }
            }
            assert!(Instant::now() < work_deadline, "the public network did not deliver the mined block to an availability quorum");
            sleep(Duration::from_millis(100)).await;
        }
        evidence.push(checkpoint(&nodes, &[0, 1, 2, 3], registered_height.unwrap(), &fixture.committee).await);

        nodes[3].take().unwrap().stop().await;
        let next = max_height(&nodes) + 4;
        evidence.push(checkpoint(&nodes, &[0, 1, 2], next, &fixture.committee).await);
        let last_offline_height = nodes[2].take().unwrap().stop().await;
        // Let any already certified in-flight cut drain before testing the two-seat outage.
        sleep(Duration::from_secs(5)).await;
        let stalled_height = max_height(&nodes);
        let last_in_flight_height = stalled_height.max(last_offline_height + 1);
        for _ in 0..100 {
            sleep(Duration::from_millis(100)).await;
            for running in nodes.iter().flatten() { running.healthy(); }
            assert!(max_height(&nodes) <= last_in_flight_height, "two of four seats finalized a height beyond the last offline signer's possible in-flight vote");
        }
        println!("decentralized-finality quorum outage: before={stalled_height}, after={}, last possible in-flight height={last_in_flight_height}; 10 second guard", max_height(&nodes));

        // Reopen the same durable DB and identity after all of this member's tasks stopped.
        nodes[2] = Some(fixture.start(2));
        evidence.push(checkpoint(&nodes, &[0, 1, 2], last_in_flight_height + 4, &fixture.committee).await);
        nodes[3] = Some(fixture.start(3));
        let final_height = max_height(&nodes) + 4;
        evidence.push(checkpoint(&nodes, &[0, 1, 2, 3], final_height, &fixture.committee).await);

        // Public peers must be authenticated too; the private quorum above verifies actual votes.
        for running in nodes.iter().flatten() {
            assert!(running.node.network_status().peers.iter().any(|peer| peer.authenticated));
        }
        println!("decentralized-finality PASS {}", json!({ "independent_signers": MEMBERS, "keys_per_engine": 1, "transport": "authenticated TCP, public sync plus validator overlay", "fault": "one-seat loss, two-seat quorum loss, durable restart and rejoin", "dataset": "Development4MiB", "work_block": work_id.to_hex(), "phases": evidence, "data_dirs": fixture.paths }));
        for running in nodes.iter_mut().filter_map(Option::take) { running.stop().await; }
        // Keep the fixture databases for inspecting the result.
    });
}

/// The three genesis validators of mainnet with its split of the bonded million: 400,000, 300,000
/// and 300,000 TRAI. The first is in every quorum. Without the second or without the third the
/// other two finalize, and the one away catches up from its own store; without the first the two
/// others hold less than the quorum and finalize nothing new until it is back.
#[test]
#[ignore = "acceptance: three independent validators with the mainnet split over authenticated TCP; a few minutes"]
fn three_validators_with_the_mainnet_split_wait_only_for_the_anchor() {
    let _exclusive = crate::p2p::swarm_socket_tests::exclusive();
    crate::p2p::swarm_socket_tests::trace();
    let runtime = crate::p2p::swarm_socket_tests::runtime();
    runtime.block_on(async {
        let fixture = Fixture::with_weights(&[4, 3, 3]);
        let committee = &fixture.committee;
        let weights = committee
            .active()
            .iter()
            .map(|member| member.weight)
            .collect::<Vec<_>>();
        let quorum = committee.quorum_weight();
        assert_eq!(weights[0] * 10, committee.total_eligible_weight() * 4);
        assert!(weights[0] + weights[1] >= quorum && weights[0] + weights[2] >= quorum);
        assert!(weights[1] + weights[2] < quorum);
        let mut nodes = (0..3)
            .map(|index| Some(fixture.start(index)))
            .collect::<Vec<_>>();
        let mut evidence = vec![checkpoint(&nodes, &[0, 1, 2], 4, committee).await];

        for away in [2, 1] {
            nodes[away].take().unwrap().stop().await;
            let present = (0..3).filter(|index| *index != away).collect::<Vec<_>>();
            let next = max_height(&nodes) + 4;
            evidence.push(checkpoint(&nodes, &present, next, committee).await);
            nodes[away] = Some(fixture.start(away));
            let next = max_height(&nodes) + 4;
            evidence.push(checkpoint(&nodes, &[0, 1, 2], next, committee).await);
        }

        let last_anchor_height = nodes[0].take().unwrap().stop().await;
        // A cut the anchor voted for before it stopped may still become final.
        sleep(Duration::from_secs(5)).await;
        let stalled_height = max_height(&nodes);
        let last_in_flight_height = stalled_height.max(last_anchor_height + 1);
        for _ in 0..3_600 {
            sleep(Duration::from_millis(100)).await;
            for running in nodes.iter().flatten() {
                running.healthy();
            }
            assert!(
                max_height(&nodes) <= last_in_flight_height,
                "the two smaller validators finalized without the anchor"
            );
        }
        println!(
            "three-validators without the anchor: before={stalled_height}, after={}, last possible in-flight height={last_in_flight_height}; 360 second guard",
            max_height(&nodes)
        );
        // The returning anchor must also recover with only one smaller peer available.
        nodes[2].take().unwrap().stop().await;
        nodes[0] = Some(fixture.start(0));
        evidence.push(checkpoint(&nodes, &[0, 1], last_in_flight_height + 4, committee).await);
        nodes[2] = Some(fixture.start(2));
        evidence.push(checkpoint(&nodes, &[0, 1, 2], last_in_flight_height + 4, committee).await);

        let shown = weights.iter().map(u128::to_string).collect::<Vec<_>>();
        println!(
            "three-validators PASS {}",
            json!({ "weights": shown, "quorum": quorum.to_string(), "phases": evidence, "data_dirs": fixture.paths })
        );
        for running in nodes.iter_mut().filter_map(Option::take) {
            running.stop().await;
        }
    });
}

/// A new validator's node starts from a package like any new node, with a key the chain has never
/// seen, which no snapshot can have lost the signing history of. After its registration the key
/// comes into the committee, and with an old member down the cuts need its signature. The key of
/// an old member stays refused on such a store.
#[path = "full_nodes_alone.rs"]
mod full_nodes_alone;
