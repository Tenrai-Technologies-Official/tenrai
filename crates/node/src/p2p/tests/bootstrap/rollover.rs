//! Real-QC/TCP rollover acceptance. The pause only chooses an interleaving; package construction,
//! authenticated transport, retention, bridge verification, cache re-masking and installation are real.
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::tests::{directory, seats};
use crate::chain::engine::{CutEngine, EngineLock};
use crate::chain::private_tests::{private_manifest, registration, start_private_with};
use crate::chain::snapshot_bridge_tests::{DAY_CUTS, genesis_anchor, grow, store_bridge};
use crate::chain::snapshot_limits::{bootstrap_package_limits, retention_limits};
use crate::chain::snapshot_packages::{export_snapshot_package, prune_published_packages_for_test};
use crate::p2p::bootstrap_client::test_roots;
use crate::p2p::bootstrap_provider::load_served_snapshot_bridges;
use crate::p2p::bootstrap_wire::{
    BootstrapArtifact, BootstrapOffer, BootstrapOfferRequest, BootstrapRequest,
    artifact_descriptor_for_bytes, bootstrap_checkpoint_id,
};
use crate::p2p::host::NodeHost;
use crate::p2p::resync_tests::{finished, peer_entry, reach, stop};
use crate::p2p::snapshot_start_tests::{
    PACKAGES, SYNCED, endpoints, listening, opened, options, sync,
};
use crate::p2p::swarm::{
    load_bootstrap_responder, publish_bootstrap_retention_provider, run_public_swarm,
};
use crate::p2p::swarm_socket_tests::{config, exclusive, runtime, trace};
use crate::{StorageConfig, StorageMode, try_start_compiled_mainnet_peer_bootstrap};
use libp2p::PeerId;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tenrai_traidag::{SegmentDescriptor, SnapshotNamespace};
use tenrai_traidag_storage::{BootstrapBundlePackage, PruningPolicy, RetentionLimits};
use tokio::sync::Notify;

const P: u64 = DAY_CUTS - 1;
const Q: u64 = 2 * DAY_CUTS - 1;

#[derive(Clone, Copy, Eq, PartialEq)]
enum PauseAt {
    StablePrefix,
    MutableState,
}

struct Observation {
    path: PathBuf,
    peer: PeerId,
    phase: PauseAt,
    paused: AtomicBool,
    released: Mutex<bool>,
    release: Condvar,
    reached: Notify,
    record_requests: Mutex<BTreeMap<Hash384, usize>>,
}

fn observers() -> &'static Mutex<Vec<Arc<Observation>>> {
    static OBSERVERS: OnceLock<Mutex<Vec<Arc<Observation>>>> = OnceLock::new();
    OBSERVERS.get_or_init(|| Mutex::new(Vec::new()))
}

struct Observed(Arc<Observation>);

impl Observed {
    fn new(path: &Path, peer: PeerId, phase: PauseAt) -> Self {
        let observation = Arc::new(Observation {
            path: path.to_owned(),
            peer,
            phase,
            paused: AtomicBool::new(false),
            released: Mutex::new(false),
            release: Condvar::new(),
            reached: Notify::new(),
            record_requests: Mutex::new(BTreeMap::new()),
        });
        let mut held = observers().lock().unwrap();
        assert!(held.len() < 8, "bounded fixture observers");
        assert!(!held.iter().any(|other| other.path == path));
        held.push(observation.clone());
        Self(observation)
    }
}

impl Drop for Observed {
    fn drop(&mut self) {
        self.0.resume();
        observers()
            .lock()
            .unwrap()
            .retain(|held| !Arc::ptr_eq(held, &self.0));
    }
}

impl Observation {
    fn resume(&self) {
        *self.released.lock().unwrap() = true;
        self.release.notify_all();
    }

    fn record_requests(&self, package: Hash384) -> usize {
        self.record_requests
            .lock()
            .unwrap()
            .get(&package)
            .copied()
            .unwrap_or(0)
    }
}

/// Records only the selected fixture peer's stable-log requests, never unrelated traffic.
pub(crate) fn record_request(peer: PeerId, request: &BootstrapRequest) {
    let BootstrapRequest::Artifact(request) = request else {
        return;
    };
    if !matches!(
        request.artifact(),
        BootstrapArtifact::Segment {
            namespace: SnapshotNamespace::PrivateRecordLog,
            ..
        }
    ) {
        return;
    }
    for held in observers()
        .lock()
        .unwrap()
        .iter()
        .filter(|held| held.peer == peer)
    {
        let mut counts = held.record_requests.lock().unwrap();
        assert!(counts.contains_key(&request.package_id()) || counts.len() < 4);
        *counts.entry(request.package_id()).or_default() += 1;
    }
}

/// Called after a manifest-bound segment has been durably staged or reused.
pub(crate) fn verified_segment(path: &Path, descriptor: SegmentDescriptor) {
    let selected = observers()
        .lock()
        .unwrap()
        .iter()
        .find(|held| held.path == path)
        .cloned();
    let Some(held) = selected else {
        return;
    };
    let stable = matches!(
        descriptor.namespace(),
        SnapshotNamespace::PrivateRecordLog
            | SnapshotNamespace::PrivateNoteLog
            | SnapshotNamespace::PrivateSpendLog
    );
    let matches = descriptor.encoded_bytes() != 0
        && match held.phase {
            PauseAt::StablePrefix => descriptor.namespace() == SnapshotNamespace::PrivateRecordLog,
            PauseAt::MutableState => !stable,
        };
    if !matches || held.paused.swap(true, Ordering::AcqRel) {
        return;
    }
    held.reached.notify_one();
    let released = held.released.lock().unwrap();
    let (released, timeout) = held
        .release
        .wait_timeout_while(released, SYNCED, |released| !*released)
        .unwrap();
    assert!(
        *released && !timeout.timed_out(),
        "rollover controller did not release the download"
    );
}

fn package(root: &Path, height: u64) -> PathBuf {
    root.join(format!("height-{height:020}"))
}

fn record_segment(chain: &ChainStore, root: &Path, height: u64) -> (Hash384, SegmentDescriptor) {
    let package = BootstrapBundlePackage::open(
        package(root, height),
        chain.genesis(),
        chain.rules(),
        bootstrap_package_limits().unwrap(),
    )
    .unwrap();
    let descriptor = *package
        .manifest()
        .segments()
        .iter()
        .find(|descriptor| {
            descriptor.namespace() == SnapshotNamespace::PrivateRecordLog
                && descriptor.encoded_bytes() != 0
        })
        .expect("the paid registration creates a stable log");
    let bridges = load_served_snapshot_bridges(chain, genesis_anchor(chain)).unwrap();
    let target = *bridges
        .targets()
        .iter()
        .find(|target| target.head().height() == height)
        .unwrap();
    let request = BootstrapOfferRequest::new(
        chain.genesis().chain_id(),
        chain.genesis().genesis_id(),
        bootstrap_checkpoint_id(target),
    )
    .unwrap();
    let offer = BootstrapOffer::new(
        request,
        package.total_bytes(),
        artifact_descriptor_for_bytes(BootstrapArtifact::Manifest, package.manifest_bytes())
            .unwrap(),
        artifact_descriptor_for_bytes(
            BootstrapArtifact::Continuation,
            package
                .continuation_bytes()
                .range(0, package.continuation_bytes().len())
                .unwrap()
                .as_slice(),
        )
        .unwrap(),
    )
    .unwrap();
    (offer.package_id(), descriptor)
}

fn prune(node: &NodeHost) -> u64 {
    prune_until_pin(node, None)
}

fn prune_until_pin(node: &NodeHost, expected_pin: Option<u64>) -> u64 {
    let chain = node.chain_store().unwrap();
    let policy = PruningPolicy::new(1, u32::try_from(86_400_000 / DAY_CUTS).unwrap()).unwrap();
    let limits = RetentionLimits {
        keep_private_rows: true,
        compact_history_days: Some(1),
        ..retention_limits().unwrap()
    };
    for _ in 0..2_048 {
        let outcome = chain
            .store()
            .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
            .unwrap();
        if outcome.deferred() {
            let held = expected_pin.expect("unleased usable provider must admit retention");
            let floor = chain.storage_status().unwrap().body_history_floor;
            assert_eq!(
                chain.store().retained_transfer_packages().unwrap(),
                vec![held]
            );
            assert_eq!(
                floor,
                held.checked_add(1).unwrap(),
                "pruning reached the exact protected raw tail"
            );
            assert!(policy.target_floor(chain.finalized_head().unwrap().height()) > floor);
            assert_eq!(
                chain
                    .store()
                    .retained_provider_package()
                    .unwrap()
                    .unwrap()
                    .0,
                Q
            );
            return floor;
        }
        if !outcome.pruning_pending() {
            return chain.storage_status().unwrap().body_history_floor;
        }
    }
    panic!("retention did not finish at the fixed fixture head");
}

async fn until(mut condition: impl FnMut() -> bool, message: &str) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < SYNCED, "{message}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct ReleaseOnDrop(Arc<Observation>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.resume();
    }
}

async fn rotate(
    host: NodeHost,
    engine: Arc<EngineLock<CutEngine>>,
    root: PathBuf,
    observed: Arc<Observation>,
    phase: PauseAt,
) -> (Hash384, SegmentDescriptor) {
    let _release_on_failure = ReleaseOnDrop(observed.clone());
    tokio::time::timeout(SYNCED, observed.reached.notified())
        .await
        .unwrap();
    let chain = host.chain_store().unwrap();
    if phase == PauseAt::StablePrefix {
        assert!(
            chain
                .store()
                .retained_transfer_packages()
                .unwrap()
                .is_empty()
        );
    } else {
        assert_eq!(chain.store().retained_transfer_packages().unwrap(), vec![P]);
    }
    // Only the final cut is broadcast, keeping the package lane's real export/reload path active.
    let producing = host.clone();
    tokio::task::spawn_blocking(move || {
        grow(&mut engine.write().unwrap(), Q - 1);
        assert_eq!(producing.produce().unwrap().height(), Q);
    })
    .await
    .unwrap();
    until(
        || {
            chain
                .store()
                .retained_provider_package()
                .unwrap()
                .is_some_and(|(height, _)| height == Q)
        },
        "the live responder never published Q",
    )
    .await;
    for _ in 0..5 {
        host.produce().unwrap();
    }
    prune_published_packages_for_test(&chain, &root).unwrap();
    let floor = match phase {
        PauseAt::StablePrefix => prune(&host),
        PauseAt::MutableState => prune_until_pin(&host, Some(P)),
    };
    match phase {
        PauseAt::StablePrefix => {
            assert!(
                !package(&root, P).exists(),
                "unleased P was physically reclaimed"
            );
            assert!(floor > P + 1, "the old tail is genuinely unavailable");
        }
        PauseAt::MutableState => {
            assert!(
                package(&root, P).is_dir(),
                "the active final phase pins P across Q publication"
            );
            assert!(
                floor <= P + 1,
                "the raw tail needed by the pinned P remains replayable"
            );
        }
    }
    let descriptor = record_segment(&chain, &root, Q);
    observed.resume();
    descriptor
}

fn run(phase: PauseAt) {
    let _exclusive = exclusive();
    trace();
    let run =
        move || {
            let provider = directory("rollover-pruned-provider");
            let client = directory("rollover-fresh-full");
            let packages = provider.join(PACKAGES);
            let mut manifest = private_manifest();
            start_private_with(&mut manifest, true);
            manifest.cuts_per_day = Some(DAY_CUTS);
            let (rules, genesis) = manifest.build().unwrap();
            test_roots::trust(genesis.descriptor().genesis_id());
            let mut source = CutEngine::new(
                ChainStore::open_with_storage_mode(
                    &provider,
                    &manifest,
                    StorageConfig::pruned(1).unwrap(),
                )
                .unwrap(),
                seats(),
            )
            .unwrap();
            source.advance().unwrap();
            let (_, frame) = registration(&source, [0x61; 32]);
            source.admit_private_registration(&frame).unwrap();
            source.advance().unwrap();
            grow(&mut source, P);
            store_bridge(source.chain(), P);
            export_snapshot_package(
                source.chain(),
                source.chain().finalized_head().unwrap(),
                &packages,
                &|| false,
            )
            .unwrap()
            .unwrap();
            grow(&mut source, P + 5);
            let source = Arc::new(EngineLock::new(source));
            let host = NodeHost::new(source.clone());
            let chain = host.chain_store().unwrap();
            chain.store().require_retention_provider().unwrap();
            let responder = load_bootstrap_responder(&host, &packages).unwrap();
            publish_bootstrap_retention_provider(&host, &responder).unwrap();
            drop(responder);
            let floor = prune(&host);
            assert!(
                floor > 0,
                "the provider starts with physically pruned raw history"
            );
            assert_eq!(chain.storage_config().mode, StorageMode::Pruned);
            assert!(!chain.storage_status().unwrap().archive_capable);
            let before = source.read().unwrap().private_records_from(0, 8).unwrap();
            assert_eq!(before.len(), 1);
            let (p_id, p_descriptor) = record_segment(&chain, &packages, P);
            runtime().block_on(async {
            let (listen, dial) = endpoints();
            let peer = peer_entry(&provider, &dial);
            let observed = Observed::new(&client, peer.peer_id, phase);
            let mut settings = config(vec![listen.clone()], Vec::new(), "bootstrap", false);
            settings.serve_snapshot_packages(packages.clone());
            let (serving, dir) = (host.clone(), provider.clone());
            let swarm = tokio::spawn(async move {
                run_public_swarm(serving, dir, settings).await.unwrap();
            });
            listening(&listen).await;
            let controller = tokio::spawn(rotate(
                host.clone(),
                source.clone(),
                packages.clone(),
                observed.0.clone(),
                phase,
            ));
            let started = tokio::time::timeout(
                SYNCED,
                try_start_compiled_mainnet_peer_bootstrap(
                    &client,
                    rules,
                    genesis,
                    StorageConfig::default(),
                    vec![peer.clone()],
                    options(),
                ),
            )
            .await
            .unwrap()
            .unwrap()
            .expect("a Full node bootstraps from a Pruned provider without an archive");
            let (q_id, q_descriptor) = controller.await.unwrap();
            assert_eq!(
                p_descriptor, q_descriptor,
                "the certified stable record prefix is unchanged"
            );
            assert!(observed.0.record_requests(p_id) > 0);
            if phase == PauseAt::StablePrefix {
                assert_eq!(
                    observed.0.record_requests(q_id),
                    0,
                    "Q reuses verified P bytes with new masking rather than downloading them again"
                );
            }
            let engine = started.into_parts().0;
            let node = NodeHost::new(engine.clone());
            let snapshot = node
                .chain_store()
                .unwrap()
                .recovery_snapshot_anchor()
                .unwrap();
            assert_eq!(
                snapshot.height(),
                match phase {
                    PauseAt::StablePrefix => Q,
                    PauseAt::MutableState => P,
                }
            );
            assert_eq!(
                engine.read().unwrap().private_records_from(0, 8).unwrap(),
                before
            );
            let syncing = sync(&node, &client, &peer);
            if phase == PauseAt::MutableState {
                // The Hello ACK tries the store lock without waiting. Allow any cut install to finish.
                tokio::time::timeout(Duration::from_secs(30), until(
                    || chain.store().retained_transfer_packages().unwrap().is_empty(),
                    "canonical durable Hello did not release the old final-phase package pin",
                )).await.unwrap();
                prune_published_packages_for_test(&chain, &packages).unwrap();
                assert!(!package(&packages, P).exists());
            }
            for _ in 0..3 {
                host.produce().unwrap();
            }
            assert!(reach(&node, host.head().unwrap().height(), SYNCED).await);
            let expected = finished(&host);
            let actual = finished(&node);
            assert_eq!((actual.head, actual.roots), (expected.head, expected.roots));
            stop(syncing).await;
            drop((node, engine));
            let reopened = opened(&client, &manifest, StorageConfig::default()).await;
            assert_eq!(finished(&reopened).head, expected.head);
            assert_eq!(
                reopened.chain_store().unwrap().storage_config().mode,
                StorageMode::Full
            );
            let restored = CutEngine::new(reopened.chain_store().unwrap(), Vec::new()).unwrap();
            assert_eq!(
                restored.private_records_from(0, 8).unwrap(),
                before,
                "the private recipient recovery record survives cold restart"
            );
            drop((restored, reopened));
            stop(swarm).await;
        });
            drop((chain, host, source));
            std::fs::remove_dir_all(client).unwrap();
            std::fs::remove_dir_all(provider).unwrap();
        };
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
#[ignore = "acceptance: genuine QC/TCP bootstrap, P-to-Q rollover, physical pruning, cache reuse and restart"]
fn a_full_node_retargets_after_a_pruned_provider_retires_p_and_reuses_its_verified_private_prefix()
{
    run(PauseAt::StablePrefix);
}

#[test]
#[ignore = "acceptance: genuine QC/TCP bootstrap, final-phase package/raw-tail lease and canonical progress ACK"]
fn a_final_phase_download_keeps_p_and_its_raw_tail_while_q_is_published_then_releases_them() {
    run(PauseAt::MutableState);
}
