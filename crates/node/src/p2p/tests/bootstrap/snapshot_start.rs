//! Bootstrap from genesis through certified bridges and catch up to the provider's
//! head. Exercise older packages, interrupted sync, stake payout boundaries and
//! genesis sync when no package is available.
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, seats};
use crate::chain::restart_tests::{FundedManifest, funded_manifest_with, mine_body};
use crate::chain::snapshot_bridge_tests::{
    DAY_CUTS, epoch_ends, genesis_anchor, grow, store_bridge,
};
use crate::chain::snapshot_packages::export_snapshot_package;
use crate::genesis::manifest::GenesisManifest;
use crate::p2p::bootstrap_client::test_roots;
use crate::p2p::bootstrap_provider::load_served_snapshot_bridges;
use crate::p2p::bootstrap_server::BootstrapPackageResponder;
use crate::p2p::bootstrap_wire::{
    BootstrapRequest, BootstrapResponse, BootstrapSnapshotBridgeOffersRequest,
};
use crate::p2p::host::NodeHost;
use crate::p2p::resync_tests::{Resumed, finished, peer_entry, reach, stop};
use crate::p2p::saturated::copy_tree;
use crate::p2p::swarm::{SwarmPeer, run_public_swarm};
use crate::p2p::swarm_socket_tests::{Transport, config, listen_addr, runtime, trace};
use crate::{
    DiskPressureConfig, DiskPressureMode, PeerSnapshotRuntimeOptions, StorageConfig, StorageMode,
    try_start_compiled_mainnet_peer_bootstrap,
};
use libp2p::Multiaddr;
use libp2p::multiaddr::Protocol;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Hash384, SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS};
use tenrai_traidag::transaction::SPEND_CONTEXT;
use tenrai_traidag::{
    NativeOperation, OPERATION_CONTEXT, OutPoint, PosState, StakeAccountingPool,
    StakePositionRecord, TransactionBody, TransactionType, TxOutput, WireTransaction, Witness,
    WorkBody, patricia::WalkLimits, stake_position_id,
};

#[path = "snapshot_start/anchors.rs"]
mod anchors;
#[path = "snapshot_start/busy_provider.rs"]
mod busy_provider;
#[path = "snapshot_start/moved_on.rs"]
mod moved_on;
#[path = "snapshot_start/publication.rs"]
mod publication;
#[path = "snapshot_start/tail_outage.rs"]
mod tail_outage;
#[path = "snapshot_start/unreachable_peer.rs"]
mod unreachable_peer;
const ENDS: u64 = 3;
const HEIGHT: u64 = ENDS * DAY_CUTS + 3;
pub(super) const PACKAGES: &str = "packages";
/// What a cached provider's packages carry; a cache whose marker says otherwise is built anew.
pub(super) const PACKAGES_CARRY: &[u8] =
    b"snapshot-manifest-v8-private-recovery-durable-publication";
const WRITTEN: &str = "written";
/// The smallest delegation the development rules accept.
const DELEGATION: u128 = 100_000_000_000;
const FEES: u128 = 1_000_000_000;
/// In the middle of the second day, whose payout follows the start from the older package.
const EXIT: u64 = DAY_CUTS + DAY_CUTS / 2;
/// Cuts the provider makes while a node starts from it.
const LIVE_CUTS: u64 = 20;
/// Every run reaches its height this soon.
pub(super) const SYNCED: Duration = Duration::from_secs(300);

/// The directory a provider writes the package of the epoch end at `height` to.
fn package(height: u64) -> String {
    format!("height-{height:020}")
}

/// A short-day chain whose genesis funds the delegator.
fn funded() -> FundedManifest {
    let mut funded =
        funded_manifest_with(MlDsa65KeygenSeed::from_bytes([0x6c; 32]), DELEGATION + FEES);
    funded.manifest.cuts_per_day = Some(DAY_CUTS);
    funded
}

/// A provider's data directory: a short-day chain past `ENDS` epoch ends with a stored bridge
/// to each and the packages it kept, written as each end was installed. It is built once per
/// genesis and copied for each run.
fn provider() -> PathBuf {
    // Serialize cache creation across tests.
    // Readers wait for the first complete copy before opening it.
    static BUILDING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _building = BUILDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let funded = funded();
    let (_, genesis) = funded.manifest.build().unwrap();
    let cached = std::env::temp_dir().join(format!(
        "tenrai-snapshot-start-{}-{HEIGHT}",
        &genesis.descriptor().genesis_id().to_hex()[..16]
    ));
    let marker = cached.join("complete");
    if std::fs::read(&marker).is_ok_and(|carried| carried == PACKAGES_CARRY) {
        let path = directory("snapshot-start-provider");
        copy_tree(&cached, &path);
        std::fs::remove_file(path.join("complete")).unwrap();
        // Rebuild the provider fixture after a storage layout change.
        if ChainStore::open(&path, &funded.manifest).is_ok() {
            return path;
        }
        let _ = std::fs::remove_dir_all(&path);
        let _ = std::fs::remove_dir_all(&cached);
    }
    {
        let build = directory("snapshot-start-build");
        {
            let chain = ChainStore::open(&build, &funded.manifest).unwrap();
            let mut engine = CutEngine::new(chain, seats()).unwrap();
            engine.advance().unwrap();
            let (position, change) = delegate(&mut engine, &funded);
            let mut exit = Some(EXIT);
            for end in epoch_ends(engine.chain(), HEIGHT) {
                if let Some(height) = exit.take_if(|height| *height < end) {
                    grow(&mut engine, height);
                    leave(&mut engine, &funded.owner, position, change, end);
                }
                grow(&mut engine, end);
                let chain = engine.chain();
                store_bridge(chain, end);
                let written = export_snapshot_package(
                    chain,
                    chain.finalized_head().unwrap(),
                    &build.join(PACKAGES),
                    &|| false,
                )
                .unwrap()
                .expect("each epoch end gets a package");
                // Copy packages before the provider prunes older exports.
                // Individual tests can then serve an earlier epoch end.
                copy_tree(&written, &build.join(WRITTEN).join(package(end)));
            }
            grow(&mut engine, HEIGHT);
        }
        let _ = std::fs::remove_dir_all(&cached);
        copy_tree(&build, &cached);
        std::fs::write(&marker, PACKAGES_CARRY).unwrap();
        let _ = std::fs::remove_dir_all(&build);
    }
    let path = directory("snapshot-start-provider");
    copy_tree(&cached, &path);
    std::fs::remove_file(path.join("complete")).unwrap();
    path
}

/// Delegates to the genesis validator before the second day's pool takes its source, so that
/// pool counts the position; returns the position and the change that pays for leaving.
fn delegate(engine: &mut CutEngine, funded: &FundedManifest) -> (Hash384, (OutPoint, u128)) {
    let owner = SpendLock::for_mldsa65(funded.owner.public_key().as_bytes());
    let validator_id = engine.successor_committee().unwrap().active()[0].validator_id;
    let bond = signed(
        engine,
        &funded.owner,
        (funded.outpoint, funded.amount),
        NativeOperation::Bond {
            validator_id,
            owner_lock: owner,
            reward_lock: owner,
            amount: DELEGATION,
        },
        DELEGATION,
    );
    assert!(
        execute(engine, &bond) < DAY_CUTS,
        "the delegation is bonded when the second day's pool takes its source"
    );
    let rules = engine.chain().rules().genesis().execution_rules();
    let change = OutPoint {
        transaction_id: bond.transaction_id(),
        output_index: 0,
    };
    (
        stake_position_id(rules.chain_id(), bond.transaction_id(), 0),
        (change, bond.body().outputs()[0].amount),
    )
}

/// Unbonds the delegation after the opening cuts of its day and before the epoch end at `end`,
/// so the pool balance its payout reads lies before the package of that end.
fn leave(
    engine: &mut CutEngine,
    owner: &MlDsa65KeygenSeed,
    position_id: Hash384,
    fee: (OutPoint, u128),
    end: u64,
) {
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let expected_position_nonce = delegation(engine.chain(), lock).position_nonce();
    let unbond = signed(
        engine,
        owner,
        fee,
        NativeOperation::Unbond {
            position_id,
            expected_position_nonce,
        },
        0,
    );
    execute(engine, &unbond);
    let exit = delegation(engine.chain(), lock).reward_exit_height();
    assert!(
        exit.is_some_and(|exit| (DAY_CUTS + 2..=end).contains(&exit)),
        "the delegation leaves inside the second day: {exit:?}"
    );
}

/// The position `owner` holds in the finalized state.
fn delegation(chain: &ChainStore, owner: SpendLock) -> StakePositionRecord {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let state = view.state();
    let limits = chain.rules().widest().epoch_snapshot_limits();
    PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )
    .unwrap()
    .position_records(
        &view.state_nodes(),
        WalkLimits::new(
            limits.max_nodes_per_map() as usize,
            limits.max_stake_positions() as usize,
        ),
    )
    .unwrap()
    .into_iter()
    .find(|position| position.owner_lock() == owner)
    .expect("the delegator holds a position")
}

/// The pool an exit at `exit` is paid from as the cut before the exit holds it, read the way the
/// payout reads it to weigh the exit.
fn pool_before(chain: &ChainStore, exit: u64) -> StakeAccountingPool {
    let (genesis, rules, store) = (chain.genesis(), chain.rules(), chain.store());
    let interval = rules.at(exit).days().interval_of_cut(exit).unwrap();
    let locator = store
        .finalized_locator_at(genesis, rules, exit - 1)
        .unwrap()
        .expect("the cut before the exit is known");
    let view = store
        .finalized_stake_state_at(genesis, rules, locator)
        .unwrap();
    view.settlement_state()
        .unwrap()
        .stake_pool(&view.state_nodes(), interval)
        .unwrap()
        .expect("the pool is open in the cut before the exit")
}

/// A stake operation of `owner` that spends `input` and bonds `bonded` of it; the rest less the
/// fee comes back as one output.
fn signed(
    engine: &CutEngine,
    owner: &MlDsa65KeygenSeed,
    (input, amount): (OutPoint, u128),
    operation: NativeOperation,
    bonded: u128,
) -> WireTransaction {
    let rules = engine.chain().rules().genesis().execution_rules();
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let kind = match operation {
        NativeOperation::Bond { .. } => TransactionType::Bond,
        _ => TransactionType::Unbond,
    };
    let from = engine.chain().finalized_head().unwrap().height() + 1;
    let witness = |message: Hash384, context: &[u8]| {
        let signature = owner.sign(message.as_bytes(), context, [0x3c; 32]).unwrap();
        Witness::inline(owner.public_key().to_bytes(), signature.to_bytes())
    };
    let build = |change| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            kind,
            from,
            from + MAX_TRANSACTION_VALIDITY_CUTS,
            vec![input],
            vec![TxOutput {
                amount: change,
                lock,
            }],
            Some(operation.clone()),
            rules.ledger().transaction_limits(),
        )
        .unwrap();
        let spend = body.spend_message(0, amount, lock).unwrap();
        let authority = body.operation_authorization_message(1);
        WireTransaction::new(
            body,
            vec![
                witness(spend, SPEND_CONTEXT),
                witness(authority, OPERATION_CONTEXT),
            ],
            rules.ledger().transaction_limits(),
        )
        .unwrap()
    };
    let probe = build(amount - bonded - 1);
    let fee = u128::from(rules.ledger().mass_rules().mass(&probe).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    build(amount - bonded - fee)
}

/// Mines `transaction` into a block and installs cuts until it ran; returns that cut's height.
fn execute(engine: &mut CutEngine, transaction: &WireTransaction) -> u64 {
    let id = engine
        .admit_transaction_bytes(&transaction.canonical_bytes())
        .unwrap();
    let template = engine
        .work_template(SpendLock::key_mldsa65([0x72; 40]).unwrap(), 1)
        .unwrap();
    let rules = engine.chain().rules().genesis().execution_rules();
    let body =
        WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body()).unwrap();
    assert_eq!(
        body.transactions()
            .iter()
            .map(WireTransaction::transaction_id)
            .collect::<Vec<_>>(),
        vec![id]
    );
    let registration = engine.chain().finalized_head().unwrap().height() + 1;
    mine_body(engine, registration, body);
    engine.advance().unwrap();
    engine.advance().unwrap().height()
}

pub(super) fn options() -> PeerSnapshotRuntimeOptions {
    PeerSnapshotRuntimeOptions {
        tenq_dataset: None,
        disk_pressure: Some(
            DiskPressureConfig::new(
                DiskPressureMode::Enforce,
                100,
                200,
                300,
                Duration::from_secs(1),
            )
            .unwrap(),
        ),
        replace_existing: false,
    }
}

/// Returns the listen and dial addresses. `TENRAI_SNAPSHOT_WAN` takes
/// `<proxy port>:<provider port>` to route bootstrap and catch-up through
/// a WAN proxy. `TENRAI_SNAPSHOT_WAN_PIDS` identifies the TCP senders.
pub(super) fn endpoints() -> (Multiaddr, Multiaddr) {
    let wan = std::env::var("TENRAI_SNAPSHOT_WAN").ok().and_then(|ports| {
        let (proxy, provider) = ports.split_once(':')?;
        Some((proxy.parse::<u16>().ok()?, provider.parse::<u16>().ok()?))
    });
    if let Ok(file) = std::env::var("TENRAI_SNAPSHOT_WAN_PIDS") {
        std::fs::write(file, format!("{{\"{}\": \"node\"}}", std::process::id())).unwrap();
    }
    match wan {
        Some((proxy, provider)) => (
            format!("/ip4/127.0.0.1/tcp/{provider}").parse().unwrap(),
            format!("/ip4/127.0.0.1/tcp/{proxy}").parse().unwrap(),
        ),
        None => {
            let listen = listen_addr(Transport::Tcp);
            (listen.clone(), listen)
        }
    }
}

/// Waits until something accepts connections on the loopback TCP address `listen`.
pub(super) async fn listening(listen: &Multiaddr) {
    let port = listen
        .iter()
        .find_map(|protocol| match protocol {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .unwrap();
    let started = Instant::now();
    while tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_err()
    {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the provider never listened"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// How one fresh node starts from the provider and how far it goes.
#[derive(Clone, Copy)]
struct Run {
    storage: StorageConfig,
    /// Cuts the provider produces once the node has started; the node takes them live.
    live: u64,
    /// Where the node stops, opens its store again and goes on.
    restart_at: Option<u64>,
    /// Where the node stops; the provider's head when `None`.
    until: Option<u64>,
    /// The provider comes up only this long after the node began to start, as a seed that restarts.
    provider_after: Option<Duration>,
    /// The provider's store holds its install lock this long as the node starts, as the first cut
    /// after a restart of a large state does.
    stalled: Option<Duration>,
    /// The node also knows a peer that nobody can reach.
    unreachable_peer: bool,
}

impl Run {
    const fn to_head(storage: StorageConfig) -> Self {
        Self {
            storage,
            live: 0,
            restart_at: None,
            until: None,
            provider_after: None,
            stalled: None,
            unreachable_peer: false,
        }
    }
}

/// The new node's chain once its run ended, and the head and roots both nodes ended on.
struct Ran {
    chain: ChainStore,
    node: Resumed,
    provider: Resumed,
}

impl Ran {
    /// The node ended on the provider's head with the same state.
    fn matches_the_provider(&self) {
        assert_eq!(
            (self.node.head, self.node.roots),
            (self.provider.head, self.provider.roots),
            "the node ends on the provider's head and state"
        );
    }
}

/// Serves `provider` and starts a fresh node from it the way a mainnet node starts by itself,
/// then lets it sync on like any other. The node runs on a thread with the stack tenraid gives
/// its own.
fn start_from(provider: &Path, label: &str, run: Run) -> (PathBuf, Ran) {
    let provider = provider.to_path_buf();
    let client = directory(label);
    let node_client = client.clone();
    let started = Instant::now();
    let ran = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || run_from(&provider, &node_client, run))
        .unwrap()
        .join()
        .unwrap();
    eprintln!(
        "{label}: at {} after {:.1} s",
        ran.node.head.height(),
        started.elapsed().as_secs_f64()
    );
    (client, ran)
}

fn run_from(provider: &Path, client: &Path, run: Run) -> Ran {
    let manifest = funded().manifest;
    let (rules, genesis) = manifest.build().unwrap();
    runtime().block_on(async {
        let (listen, dial) = endpoints();
        let peer = peer_entry(&provider.to_path_buf(), &dial);
        let served = ChainStore::open(provider, &manifest).unwrap();
        let source = NodeHost::new(Arc::new(EngineLock::new(
            CutEngine::new(served, seats()).unwrap(),
        )));
        let mut settings = config(vec![listen.clone()], Vec::new(), "bootstrap", false);
        settings.serve_snapshot_packages(provider.join(PACKAGES));
        let (serving, dir) = (source.clone(), provider.to_path_buf());
        let delay = run.provider_after.unwrap_or_default();
        let mut swarm = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            run_public_swarm(serving, dir, settings)
                .await
                .expect("the provider swarm remains available");
        });
        if run.provider_after.is_none() {
            listening(&listen).await;
        }
        let stall = run.stalled.map(|hold| stall_installs(&source, hold));
        let mut peers = vec![peer.clone()];
        if run.unreachable_peer {
            let gone = directory("snapshot-start-unreachable-peer");
            peers.push(peer_entry(&gone, &listen_addr(Transport::Tcp)));
            let _ = std::fs::remove_dir_all(gone);
        }
        let started = try_start_compiled_mainnet_peer_bootstrap(
            client,
            rules,
            genesis,
            run.storage,
            peers,
            options(),
        )
        .await
        .unwrap();
        if let Some(stall) = stall {
            tokio::task::spawn_blocking(move || stall.join().unwrap())
                .await
                .unwrap();
        }
        // The start ends a few cuts past the snapshot; the rest comes by the ordinary sync.
        // Without a package the node starts from genesis like any other.
        let mut node = match started {
            Some(started) => NodeHost::new(started.into_parts().0),
            None => opened(client, &manifest, run.storage).await,
        };
        let mut syncing = sync(&node, client, &peer);
        for _ in 0..run.live {
            source.produce().expect("the provider produces");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if let Some(height) = run.restart_at {
            assert!(
                reach(&node, height, SYNCED).await,
                "the node syncs to {height} before it restarts"
            );
            stop(syncing).await;
            drop(node);
            node = opened(client, &manifest, run.storage).await;
            syncing = sync(&node, client, &peer);
        }
        let until = run.until.unwrap_or(source.head().unwrap().height());
        assert!(
            reach(&node, until, SYNCED).await,
            "the node syncs to {until}"
        );
        tokio::select! {
            _ = publication::await_transfer_release(&source) => {},
            result = &mut syncing => panic!("client swarm stopped before its package ACK: {result:?}"),
            result = &mut swarm => panic!("provider swarm stopped before its package ACK: {result:?}"),
        }
        stop(syncing).await;
        stop(swarm).await;
        Ran {
            node: finished(&node),
            provider: finished(&source),
            chain: node.chain_store().unwrap(),
        }
    })
}

/// Holds the install lock of `source`'s store for `hold` from another thread, once it is taken.
fn stall_installs(source: &NodeHost, hold: Duration) -> std::thread::JoinHandle<()> {
    let chain = source.chain_store().unwrap();
    let (taken, holding) = std::sync::mpsc::channel();
    let held = std::thread::spawn(move || {
        chain.store().hold_install_lock_while(|| {
            taken.send(()).unwrap();
            std::thread::sleep(hold);
        });
    });
    holding.recv().unwrap();
    held
}

/// The node's store opened as tenraid opens it, once the swarm before let it go.
pub(super) async fn opened(
    client: &Path,
    manifest: &GenesisManifest,
    storage: StorageConfig,
) -> NodeHost {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match ChainStore::open_with_storage_mode(client, manifest, storage) {
            Ok(chain) => {
                return NodeHost::new(Arc::new(EngineLock::new(
                    CutEngine::new(chain, Vec::new()).unwrap(),
                )));
            }
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("the node's store never opened: {error}"),
        }
    }
}

pub(super) fn sync(
    node: &NodeHost,
    client: &Path,
    peer: &SwarmPeer,
) -> tokio::task::JoinHandle<()> {
    let settings = config(
        vec![listen_addr(Transport::Tcp)],
        vec![peer.clone()],
        "standard",
        true,
    );
    let (node, dir) = (node.clone(), client.to_path_buf());
    tokio::spawn(async move {
        run_public_swarm(node, dir, settings)
            .await
            .expect("the ordinary client swarm starts and remains available");
    })
}

/// The provider's cut at `height`, by its ID and state root.
fn provider_cut_at(provider: &Path, manifest: &GenesisManifest, height: u64) -> (Hash384, Hash384) {
    let chain = ChainStore::open(provider, manifest).unwrap();
    let locator = chain
        .store()
        .finalized_locator_at(chain.genesis(), chain.rules(), height)
        .unwrap()
        .expect("the provider finalized that height");
    (locator.cut_id(), locator.state_root())
}

#[test]
fn a_fresh_node_starts_from_the_newest_snapshot_a_provider_serves() {
    trace();
    let provider = provider();
    let funded = funded();
    let manifest = funded.manifest;
    let (_, genesis) = manifest.build().unwrap();
    test_roots::trust(genesis.descriptor().genesis_id());

    let (ends, exit, checkpoint) = {
        let chain = ChainStore::open(&provider, &manifest).unwrap();
        let served = load_served_snapshot_bridges(&chain, genesis_anchor(&chain)).unwrap();
        let ends = served
            .targets()
            .iter()
            .map(|target| target.head())
            .collect::<Vec<_>>();
        assert_eq!(ends.len(), usize::try_from(ENDS).unwrap());
        let owner = SpendLock::for_mldsa65(funded.owner.public_key().as_bytes());
        let exit = delegation(&chain, owner)
            .reward_exit_height()
            .expect("the delegation left");
        assert!(
            (DAY_CUTS + 2..=ends[1].height()).contains(&exit),
            "the delegation leaves inside the day the older package ends: {exit}"
        );
        let checkpoint = pool_before(&chain, exit);
        // Without packages a provider still serves every link from genesis out of its store.
        let responder =
            BootstrapPackageResponder::without_packages().with_stored_bridges(chain.clone());
        let mut source = chain.genesis().finalized_head();
        for end in &ends {
            let request = BootstrapSnapshotBridgeOffersRequest::new(
                genesis.descriptor().chain_id(),
                genesis.descriptor().genesis_id(),
                source,
                8,
            )
            .unwrap();
            let BootstrapResponse::SnapshotBridgeOffers(offers) =
                responder.respond(BootstrapRequest::SnapshotBridgeOffers(request))
            else {
                panic!("no offer from height {}", source.height());
            };
            assert_eq!(offers.offers().len(), 1);
            assert_eq!(offers.offers()[0].target_head(), *end);
            source = *end;
        }
        (ends, exit, checkpoint)
    };

    // A full node takes the newest package and the cuts the provider makes meanwhile.
    let (client, ran) = start_from(
        &provider,
        "snapshot-start-client",
        Run {
            live: LIVE_CUTS,
            ..Run::to_head(StorageConfig::default())
        },
    );
    assert_eq!(ran.chain.recovery_snapshot_anchor(), Some(ends[2]));
    ran.matches_the_provider();
    drop(ran);
    let _ = std::fs::remove_dir_all(client);

    // Providers write a package a while after the bridge exists; until then the one before
    // serves. A pruned node takes it, restarts on the way and pays the exit's day.
    std::fs::remove_dir_all(provider.join(PACKAGES).join(package(ends[2].height()))).unwrap();
    let (client, ran) = start_from(
        &provider,
        "snapshot-start-older",
        Run {
            restart_at: Some(ends[1].height() + DAY_CUTS / 2),
            ..Run::to_head(StorageConfig::pruned(1).unwrap())
        },
    );
    assert_eq!(ran.chain.recovery_snapshot_anchor(), Some(ends[1]));
    ran.matches_the_provider();
    assert_eq!(
        pool_before(&ran.chain, exit),
        checkpoint,
        "the pool balance that weighs the exit came with the older package"
    );
    drop(ran);
    let _ = std::fs::remove_dir_all(client);

    // The first epoch-end package remains the latest throughout the second day.
    // An archive node bootstrapped from it closes the first accounting day
    // using the pool source at genesis.
    std::fs::remove_dir_all(provider.join(PACKAGES).join(package(ends[1].height()))).unwrap();
    publication::restore_written(&provider, &manifest, ends[0].height());
    let archive = StorageConfig {
        mode: StorageMode::Archive,
        ..StorageConfig::default()
    };
    let (client, ran) = start_from(
        &provider,
        "snapshot-start-first-day",
        Run {
            until: Some(DAY_CUTS + 4),
            ..Run::to_head(archive)
        },
    );
    assert_eq!(ran.chain.recovery_snapshot_anchor(), Some(ends[0]));
    let reached = ran.node.head;
    drop(ran);
    let _ = std::fs::remove_dir_all(client);
    assert!(reached.height() > DAY_CUTS, "the node closed the first day");
    assert_eq!(
        provider_cut_at(&provider, &manifest, reached.height()),
        (reached.cut_id(), reached.state_root()),
        "the node holds the provider's cut at its head"
    );

    // Without any package a fresh node syncs from genesis.
    std::fs::remove_dir_all(provider.join(PACKAGES).join(package(ends[0].height()))).unwrap();
    let (client, ran) = start_from(
        &provider,
        "snapshot-start-fallback",
        Run {
            until: Some(DAY_CUTS + 4),
            ..Run::to_head(StorageConfig::default())
        },
    );
    assert_eq!(ran.chain.recovery_snapshot_anchor(), None);
    let reached = ran.node.head;
    drop(ran);
    let _ = std::fs::remove_dir_all(client);
    assert_eq!(
        provider_cut_at(&provider, &manifest, reached.height()),
        (reached.cut_id(), reached.state_root()),
        "the node synced from genesis to the provider's cut"
    );
    let _ = std::fs::remove_dir_all(provider);
}

#[path = "snapshot_start/stake_retirement.rs"]
mod stake_retirement;
