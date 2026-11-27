//! Snapshot bridges reach every kind of node: two validators that each hold half of the
//! committee sign an epoch end, full, archive and pruned nodes pass on only what they checked
//! until every node holds a quorum, and a node that was away pulls the finished bridge.

use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::directory;
use crate::chain::engine::{CommitteeSeat, CutEngine};
use crate::chain::snapshot_bridge_tests::{DAY_CUTS, genesis_anchor, grow};
use crate::genesis::manifest::GenesisManifest;
use crate::p2p::host::NodeHost;
use crate::p2p::resync_tests::{peer_entry, stop};
use crate::p2p::swarm::{SwarmPeer, run_public_swarm, trace};
use crate::p2p::swarm_socket_tests::{
    Transport, config, copy_store, identity, listen_addr, runtime,
};
use crate::{StorageConfig, StorageMode};
use libp2p::{Multiaddr, PeerId};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Address, AddressNetwork, SpendLock};
use tenrai_traidag::{CertifiedSnapshotBridgeLimits, next_snapshot_bridge_anchor_height};

/// Every node holds the bridge this soon after its swarm starts.
const GATHERED: Duration = Duration::from_secs(30);
const SEEDS: [[u8; 32]; 4] = [[0x44; 32], [0x45; 32], [0x46; 32], [0x47; 32]];

#[derive(Clone, Copy, Debug)]
enum Kind {
    /// Holds the committee seats of these seeds.
    Validator(&'static [usize]),
    Full,
    Archive,
    Pruned,
}

impl Kind {
    fn storage(self) -> StorageConfig {
        match self {
            Self::Validator(_) | Self::Full => StorageConfig::default(),
            Self::Archive => StorageConfig {
                mode: StorageMode::Archive,
                ..StorageConfig::default()
            },
            Self::Pruned => StorageConfig::pruned(1).unwrap(),
        }
    }
}

/// A short-day chain whose committee is four validators of equal stake, so three sign a quorum.
fn committee_manifest() -> GenesisManifest {
    let mut document: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../../../config/development.traidag.json"
    ))
    .unwrap();
    let first = document["validators"][0].clone();
    let bond = document["allocations"][0]["amount"].as_u64().unwrap();
    for (index, seed) in SEEDS.iter().enumerate().skip(1) {
        let key = MlDsa65KeygenSeed::from_bytes(*seed).public_key();
        let address = Address::new(SpendLock::for_mldsa65(key.as_bytes()))
            .to_text(AddressNetwork::Development);
        let allocations = document["allocations"].as_array_mut().unwrap();
        let treasury = allocations
            .iter_mut()
            .max_by_key(|entry| entry["amount"].as_u64())
            .unwrap();
        treasury["amount"] = (treasury["amount"].as_u64().unwrap() - bond).into();
        allocations.push(serde_json::json!({ "address": address, "amount": bond }));
        let mut validator = first.clone();
        validator["validator_id"] = hex::encode([0xa1 + index as u8; 48]).into();
        for field in ["owner_address", "reward_address", "self_bond_address"] {
            validator[field] = address.clone().into();
        }
        validator["consensus_public_key"] = hex::encode(key.as_bytes()).into();

        let endpoint = first["overlay_endpoint_hex"]
            .as_str()
            .unwrap()
            .replace(
                &"42".repeat(32),
                &format!("{:02x}", 0x50 + index).repeat(32),
            )
            .replace(
                &"43".repeat(32),
                &format!("{:02x}", 0x60 + index).repeat(32),
            );
        validator["overlay_endpoint_hex"] = endpoint.into();
        document["validators"]
            .as_array_mut()
            .unwrap()
            .push(validator);
    }
    let mut manifest = GenesisManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    manifest.cuts_per_day = Some(DAY_CUTS);
    manifest
}

/// The seats of these seeds at their places in the genesis committee.
fn seats(chain: &ChainStore, seeds: &[usize]) -> Vec<CommitteeSeat> {
    let committee = CutEngine::new(chain.clone(), Vec::new())
        .unwrap()
        .successor_committee()
        .unwrap();
    seeds
        .iter()
        .map(|&seed| {
            let seed = MlDsa65KeygenSeed::from_bytes(SEEDS[seed]);
            let key = *seed.public_key().as_bytes();
            let index = committee
                .active()
                .iter()
                .position(|validator| validator.consensus_public_key == key)
                .unwrap();
            CommitteeSeat {
                signer_index: u32::try_from(index).unwrap(),
                seed,
            }
        })
        .collect()
}

fn host(path: &Path, manifest: &GenesisManifest, kind: Kind) -> NodeHost {
    let chain = ChainStore::open_with_storage_mode(path, manifest, kind.storage()).unwrap();
    let seats = match kind {
        Kind::Validator(seeds) => seats(&chain, seeds),
        Kind::Full | Kind::Archive | Kind::Pruned => Vec::new(),
    };
    NodeHost::new(Arc::new(EngineLock::new(
        CutEngine::new(chain, seats).unwrap(),
    )))
}

fn spawn(
    host: NodeHost,
    dir: PathBuf,
    listen: Multiaddr,
    peers: Vec<SwarmPeer>,
    kind: Kind,
) -> tokio::task::JoinHandle<()> {
    let mut config = config(vec![listen], peers, "standard", true);
    config.validator = matches!(kind, Kind::Validator(_));
    tokio::spawn(async move {
        let _ = run_public_swarm(host, dir, config).await;
    })
}

/// The stored bridge from genesis, its signer count and the target it reaches.
fn stored(host: &NodeHost) -> Option<(usize, u64)> {
    let chain = host.chain_store().unwrap();
    let path = chain
        .store()
        .load_rooted_certified_snapshot_bridge_path_from_anchor(
            chain.genesis(),
            chain.rules(),
            genesis_anchor(&chain),
            CertifiedSnapshotBridgeLimits::standard(),
        )
        .unwrap();
    let bridge = path.first()?;
    let link = &bridge.bridge().links()[0];
    Some((
        link.bridge_certificate().signatures().len(),
        bridge.target().head().height(),
    ))
}

async fn gathered(host: &NodeHost, within: Duration) -> Option<(usize, u64)> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(found) = stored(host) {
            return Some(found);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn quarantined(peers: &[PeerId]) -> Vec<String> {
    peers
        .iter()
        .flat_map(|peer| trace::verdicts(*peer))
        .filter(|line| line.contains("PeerQuarantined"))
        .collect()
}

#[test]
fn every_kind_of_node_gathers_or_pulls_the_bridge_of_an_epoch_end() {
    let manifest = committee_manifest();
    let seed_path = directory("bridge-relay-seed");
    let end = {
        let chain = ChainStore::open(&seed_path, &manifest).unwrap();
        let all = seats(&chain, &[0, 1, 2, 3]);
        let mut engine = CutEngine::new(chain, all).unwrap();
        let end = next_snapshot_bridge_anchor_height(engine.chain().rules(), 0).unwrap();
        grow(&mut engine, end + 2);
        end
    };
    let kinds = [
        ("first-validator", Kind::Validator(&[0, 1])),
        ("second-validator", Kind::Validator(&[2, 3])),
        ("full", Kind::Full),
        ("archive", Kind::Archive),
        ("pruned", Kind::Pruned),
        ("late", Kind::Full),
    ];
    let paths = kinds
        .iter()
        .map(|(label, _)| {
            let path = directory(&format!("bridge-relay-{label}"));
            copy_store(&seed_path, &path);
            path
        })
        .collect::<Vec<_>>();
    let peers = paths
        .iter()
        .map(|path| identity(path).peer_id)
        .collect::<Vec<_>>();
    let listens = paths
        .iter()
        .map(|_| listen_addr(Transport::Tcp))
        .collect::<Vec<_>>();
    let entry = |node: usize| peer_entry(&paths[node], &listens[node]);
    // The validators meet only through the full node; the pruned node hangs off the archive
    // and the late node off the pruned one.
    let links: [&[usize]; 6] = [&[2], &[2], &[0, 1, 3], &[2, 4], &[3, 5], &[4]];
    trace::reset();

    let runtime = runtime();
    let (gathered_by, pulled, signers) = runtime.block_on(async {
        let hosts = kinds
            .iter()
            .zip(&paths)
            .map(|((_, kind), path)| host(path, &manifest, *kind))
            .collect::<Vec<_>>();
        let mut swarms = Vec::new();
        for node in 0..5 {
            let neighbours = links[node].iter().map(|&peer| entry(peer)).collect();
            swarms.push(spawn(
                hosts[node].clone(),
                paths[node].clone(),
                listens[node].clone(),
                neighbours,
                kinds[node].1,
            ));
        }
        let mut gathered_by = Vec::new();
        for host in &hosts[..5] {
            gathered_by.push(gathered(host, GATHERED).await);
        }
        let signers = stored(&hosts[0]).map(|(signers, _)| signers);
        swarms.push(spawn(
            hosts[5].clone(),
            paths[5].clone(),
            listens[5].clone(),
            vec![entry(4)],
            kinds[5].1,
        ));
        let pulled = gathered(&hosts[5], GATHERED).await;
        for swarm in swarms {
            stop(swarm).await;
        }
        (gathered_by, pulled, signers)
    });
    runtime.shutdown_timeout(Duration::from_secs(5));
    let accused = quarantined(&peers);
    for path in paths.iter().chain([&seed_path]) {
        let _ = std::fs::remove_dir_all(path);
    }

    for ((label, _), found) in kinds.iter().zip(&gathered_by) {
        assert_eq!(
            found.map(|(_, target)| target),
            Some(end),
            "the {label} node gathered the bridge to the epoch end"
        );
    }
    assert_eq!(
        pulled.map(|(_, target)| target),
        Some(end),
        "the late node pulled it"
    );
    assert!(
        signers.is_some_and(|signers| signers >= 3),
        "a quorum of the four seats signed: {signers:?}"
    );
    assert!(
        accused.is_empty(),
        "honest peers were quarantined: {accused:#?}"
    );
}
