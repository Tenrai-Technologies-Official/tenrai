//! Full and pruned nodes delete old state while they sync from genesis, catch up from behind,
//! restart, follow live cuts and prune their bodies, from sources that deleted theirs. Every node
//! ends on its source's state, the state at its head is complete, and an archive keeps them all.

use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, seats};
use crate::chain::engine::{CutEngine, CutEngineError};
use crate::chain::restart_tests::{FundedManifest, funded_manifest};
use crate::chain::snapshot_limits::retention_limits;
use crate::chain::work_pool::WorkPoolError;
use crate::p2p::host::NodeHost;
use crate::p2p::resync_tests::{CATCH_UP, finished, peer_entry, reach, stop};
use crate::p2p::swarm::{SwarmPeer, run_public_swarm, trace};
use crate::p2p::swarm_socket_tests::{
    Transport, config, copy_store, exclusive, identity, listen_addr, runtime,
};
use crate::{StorageConfig, StorageMode};
use libp2p::{Multiaddr, PeerId};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS};
use tenrai_traidag::patricia::maps::{BLOCK_STATUS_MAP, UTXO_MAP};
use tenrai_traidag::patricia::released_nodes;
use tenrai_traidag::transaction::SPEND_CONTEXT;
use tenrai_traidag::{
    OutPoint, ParentSet, RewardLock, TransactionBody, TransactionType, TxOutput, UtxoMap,
    WireTransaction, Witness, WorkBody, WorkHeader, WorkRegistrationError,
};
use tenrai_traidag_storage::PruningPolicy;

/// Where a node that fell behind stopped; already past the registration window, so it has
/// deleted old state itself.
const BEHIND_AT: u64 = 112;
const SOURCE_CUTS: u64 = 170;
const LIVE_TAIL: usize = 6;
/// No history window of their own: the nodes keep only what anchors still need.
const KEPT_CUTS: u64 = 0;
/// A state early in the chain, past the genesis outputs, long released on every node that deletes.
const OLD_HEIGHT: u64 = 20;
/// A cut cadence that makes one day of bodies 40 cuts, so a pruned node prunes here.
pub(super) const FORTY_CUTS_A_DAY_MILLIS: u32 = 2_160_000;
/// Bodies below this height are gone from a pruned source.
const PRUNED_SOURCE_FLOOR: u64 = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Validator,
    Full,
    Archive,
    Pruned,
}

#[path = "work_indexes.rs"]
mod work_indexes;

const KINDS: [Kind; 4] = [Kind::Validator, Kind::Full, Kind::Archive, Kind::Pruned];

impl Kind {
    pub(super) fn storage(self) -> StorageConfig {
        match self {
            Self::Validator | Self::Full => StorageConfig::default(),
            Self::Archive => StorageConfig {
                mode: StorageMode::Archive,
                ..StorageConfig::default()
            },
            Self::Pruned => StorageConfig::pruned(1).unwrap(),
        }
    }

    fn deletes(self) -> bool {
        self != Self::Archive
    }
}

/// The owner's change, spendable once a cut has executed the payment that made it.
pub(super) struct Coin {
    pub(super) outpoint: OutPoint,
    pub(super) amount: u128,
    pub(super) spendable: bool,
}

/// One chain with a block in every cut and payments that spend each other's change, so UTXO and
/// block status nodes keep changing. `behind` stops at `BEHIND_AT`, `ahead` goes on.
struct Chain {
    fixture: FundedManifest,
    behind: PathBuf,
    ahead: PathBuf,
}

impl Chain {
    fn build(label: &str) -> Self {
        let fixture = funded_manifest();
        let behind = directory(&format!("{label}-behind"));
        let ahead = directory(&format!("{label}-ahead"));
        let mut coin = Coin {
            outpoint: fixture.outpoint,
            amount: fixture.amount,
            spendable: true,
        };
        let mut node = engine(&behind, &fixture, StorageConfig::default());
        node.advance().unwrap();
        grow(&mut node, &fixture.owner, &mut coin, BEHIND_AT);
        drop(node);
        copy_store(&behind, &ahead);
        let mut node = engine(&ahead, &fixture, StorageConfig::default());
        grow(&mut node, &fixture.owner, &mut coin, SOURCE_CUTS);
        drop(node);
        Self {
            fixture,
            behind,
            ahead,
        }
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.behind);
        let _ = std::fs::remove_dir_all(&self.ahead);
    }
}

pub(super) fn engine(path: &Path, fixture: &FundedManifest, storage: StorageConfig) -> CutEngine {
    let store = ChainStore::open_with_storage_mode(path, &fixture.manifest, storage)
        .expect("the store opens in its storage mode");
    let mut engine = CutEngine::new(store, seats()).expect("the engine opens");
    engine.keep_state_history_cuts(KEPT_CUTS);
    engine
}

fn host(path: &Path, fixture: &FundedManifest, storage: StorageConfig) -> NodeHost {
    NodeHost::new(Arc::new(EngineLock::new(engine(path, fixture, storage))))
}

/// A restarted node waits for the previous process to let go of its store.
async fn reopened(path: &Path, fixture: &FundedManifest, storage: StorageConfig) -> NodeHost {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match ChainStore::open_with_storage_mode(path, &fixture.manifest, storage) {
            Ok(store) => {
                let mut engine = CutEngine::new(store, seats()).expect("the engine reopens");
                engine.keep_state_history_cuts(KEPT_CUTS);
                return NodeHost::new(Arc::new(EngineLock::new(engine)));
            }
            Err(_) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("the store never reopened: {error}"),
        }
    }
}

fn grow(node: &mut CutEngine, owner: &MlDsa65KeygenSeed, coin: &mut Coin, to: u64) {
    while node.chain().finalized_head().unwrap().height() < to {
        if !coin.spendable && holds(node, coin.outpoint) {
            coin.spendable = true;
        }
        let mut transactions = Vec::new();
        if coin.spendable {
            let (payment, change) = pay_back(node, coin, owner);
            transactions.push(payment);
            *coin = change;
        }
        mine(node, transactions);
        node.advance().unwrap();
    }
}

pub(super) fn holds(node: &CutEngine, outpoint: OutPoint) -> bool {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    UtxoMap::from_root(view.state().utxo().root())
        .get(&view.state_nodes(), outpoint)
        .unwrap()
        .is_some()
}

/// Sends the coin back to its owner minus the fee, so its change can be spent again.
fn pay_back(node: &CutEngine, coin: &Coin, owner: &MlDsa65KeygenSeed) -> (WireTransaction, Coin) {
    let rules = node.chain().rules().genesis().execution_rules();
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let from = node.chain().finalized_head().unwrap().height();
    let build = |amount: u128| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            TransactionType::Payment,
            from,
            from + MAX_TRANSACTION_VALIDITY_CUTS,
            vec![coin.outpoint],
            vec![TxOutput { amount, lock }],
            None,
            rules.ledger().transaction_limits(),
        )
        .unwrap();
        let message = body.spend_message(0, coin.amount, lock).unwrap();
        let signature = owner
            .sign(message.as_bytes(), SPEND_CONTEXT, [0x3c; 32])
            .unwrap();
        WireTransaction::new(
            body,
            vec![Witness::inline(
                owner.public_key().to_bytes(),
                signature.to_bytes(),
            )],
            rules.ledger().transaction_limits(),
        )
        .unwrap()
    };
    let probe = build(coin.amount - 1);
    let fee = u128::from(rules.ledger().mass_rules().mass(&probe).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    let payment = build(coin.amount - fee);
    let change = Coin {
        outpoint: OutPoint {
            transaction_id: payment.transaction_id(),
            output_index: 0,
        },
        amount: coin.amount - fee,
        spendable: false,
    };
    (payment, change)
}

pub(super) fn mine(node: &mut CutEngine, transactions: Vec<WireTransaction>) {
    let anchor = node.work_anchor().expect("a cut is installed");
    let rules = node
        .chain()
        .rules()
        .at(anchor.finalized_height() + 1)
        .execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        transactions,
        rules.work_body(),
    )
    .unwrap();
    let payload_length = u32::try_from(body.encode().len()).unwrap();
    let payload_mass = rules.work_mass().payload_mass(&body).unwrap();
    for nonce in 0_u32..4_096 {
        let mut nonce_bytes = [0_u8; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            payload_length,
            payload_mass,
            RewardLock::key_mldsa65([0x71; 40]).unwrap(),
            nonce_bytes,
            [0; 32],
        )
        .unwrap();
        match node.admit_live_work(header, body.clone()) {
            Ok(()) => return,
            Err(CutEngineError::Pool(WorkPoolError::Registration(
                WorkRegistrationError::TenQ(_),
            ))) => {}
            Err(error) => panic!("work admission failed: {error}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

/// Whether every UTXO and block status node of the state at `height` is on disk; the store is
/// opened anew, so no node comes from a cache.
pub(super) fn complete_at(
    path: &Path,
    fixture: &FundedManifest,
    storage: StorageConfig,
    height: u64,
) -> bool {
    let chain = ChainStore::open_with_storage_mode(path, &fixture.manifest, storage).unwrap();
    let store = chain.store();
    let Ok(Some(locator)) = store.finalized_locator_at(chain.genesis(), chain.rules(), height)
    else {
        return false;
    };
    let Ok(view) = store.finalized_state_at(chain.genesis(), chain.rules(), locator) else {
        return false;
    };
    let state = view.state();
    let reader = store.state_nodes();
    released_nodes(
        UTXO_MAP,
        &reader,
        state.utxo().root(),
        UTXO_MAP.empty_root(),
        usize::MAX,
    )
    .is_ok()
        && released_nodes(
            BLOCK_STATUS_MAP,
            &reader,
            state.block_status_root(),
            BLOCK_STATUS_MAP.empty_root(),
            usize::MAX,
        )
        .is_ok()
}

pub(super) fn floor_of(path: &Path, fixture: &FundedManifest, storage: StorageConfig) -> u64 {
    ChainStore::open_with_storage_mode(path, &fixture.manifest, storage)
        .unwrap()
        .store()
        .state_history_floor()
}

/// The old state is gone where the node deletes and kept by an archive, and the head is whole.
fn check_history(
    path: &Path,
    fixture: &FundedManifest,
    kind: Kind,
    head: u64,
) -> Result<(), String> {
    let storage = kind.storage();
    if !complete_at(path, fixture, storage, head) {
        return Err(format!(
            "{kind:?}: the state at its head {head} lost a node"
        ));
    }
    let floor = floor_of(path, fixture, storage);
    let old = complete_at(path, fixture, storage, OLD_HEIGHT);
    match kind.deletes() {
        true if floor <= OLD_HEIGHT || old => Err(format!(
            "{kind:?}: kept old state, floor {floor}, state at {OLD_HEIGHT} complete {old}"
        )),
        false if floor != 0 || !old => Err(format!(
            "{kind:?}: an archive lost old state, floor {floor}, state at {OLD_HEIGHT} complete {old}"
        )),
        _ => Ok(()),
    }
}

/// Prunes bodies to the last 40 cuts the way the retention service does, until nothing is left.
fn prune(path: &Path, fixture: &FundedManifest) -> Result<u64, String> {
    let chain = ChainStore::open_with_storage_mode(path, &fixture.manifest, Kind::Pruned.storage())
        .unwrap();
    let policy = PruningPolicy::new(1, FORTY_CUTS_A_DAY_MILLIS).unwrap();
    let limits = retention_limits().unwrap();
    for _ in 0..200 {
        let outcome = chain
            .store()
            .maintain_retention(chain.genesis(), chain.rules(), policy, limits)
            .map_err(|error| format!("a retention pass failed: {error}"))?;
        if !outcome.pruning_pending() {
            return Ok(chain.storage_status().unwrap().body_history_floor);
        }
    }
    Err("the retention passes never finished".to_string())
}

fn source_store(chain: &Chain, label: &str, kind: Kind) -> PathBuf {
    let path = directory(label);
    copy_store(&chain.ahead, &path);
    if kind == Kind::Pruned {
        let store =
            ChainStore::open_with_storage_mode(&path, &chain.fixture.manifest, kind.storage())
                .unwrap();
        for height in 1..PRUNED_SOURCE_FLOOR {
            assert!(store.store().forget_history_at(height).unwrap());
        }
        store
            .note_unservable_history(PRUNED_SOURCE_FLOOR - 1)
            .unwrap();
    }
    path
}

fn spawn(
    host: NodeHost,
    dir: PathBuf,
    listen: Multiaddr,
    peers: Vec<SwarmPeer>,
    kind: Kind,
) -> tokio::task::JoinHandle<()> {
    let discover = !peers.is_empty();
    let mut config = config(vec![listen], peers, "standard", discover);
    config.validator = kind == Kind::Validator;
    tokio::spawn(async move {
        let _ = run_public_swarm(host, dir, config).await;
    })
}

fn quarantined(peers: &[PeerId]) -> Vec<String> {
    peers
        .iter()
        .flat_map(|peer| trace::verdicts(*peer))
        .filter(|line| line.contains("PeerQuarantined"))
        .collect()
}

/// A client syncs from genesis or from `BEHIND_AT`, restarts halfway and follows a live tail;
/// a pruned client then prunes, follows another tail and prunes again.
fn sync(
    chain: &Chain,
    source_kind: Kind,
    client_kind: Kind,
    from_behind: bool,
) -> Result<(), String> {
    let case = format!(
        "{source_kind:?} -> {client_kind:?} {}",
        if from_behind {
            "from behind"
        } else {
            "from genesis"
        }
    );
    let label = format!(
        "history-{source_kind:?}-{client_kind:?}-{}",
        u8::from(from_behind)
    )
    .to_lowercase();
    let fixture = &chain.fixture;
    let source_path = source_store(chain, &format!("{label}-source"), source_kind);
    let client_path = directory(&format!("{label}-client"));
    if from_behind {
        copy_store(&chain.behind, &client_path);
    }
    let peers = [
        identity(&source_path).peer_id,
        identity(&client_path).peer_id,
    ];
    let transport = if from_behind {
        Transport::Quic
    } else {
        Transport::Tcp
    };
    trace::reset();

    let runtime = runtime();
    let outcome = runtime.block_on(async {
        let client_listen = listen_addr(transport);
        let client_entry = peer_entry(&client_path, &client_listen);
        let source = host(&source_path, fixture, source_kind.storage());
        let source_listen = listen_addr(transport);
        let entry = peer_entry(&source_path, &source_listen);
        let server = spawn(
            source.clone(),
            source_path.clone(),
            source_listen,
            vec![client_entry],
            source_kind,
        );
        tokio::time::sleep(Duration::from_millis(300)).await;

        let client = host(&client_path, fixture, client_kind.storage());
        let start = client.head().unwrap().height();
        let first = spawn(
            client.clone(),
            client_path.clone(),
            client_listen,
            vec![entry.clone()],
            client_kind,
        );
        let halfway = start + (SOURCE_CUTS - start) / 2;
        let got_going = reach(&client, halfway, CATCH_UP).await;
        stop(first).await;
        drop(client);

        let client = reopened(&client_path, fixture, client_kind.storage()).await;
        let second = spawn(
            client.clone(),
            client_path.clone(),
            listen_addr(transport),
            vec![entry.clone()],
            client_kind,
        );
        for _ in 0..LIVE_TAIL {
            source.produce().expect("the source keeps producing");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let expected = finished(&source);
        let reached = reach(&client, expected.head.height(), CATCH_UP).await;
        let follower = finished(&client);
        stop(second).await;
        drop(client);
        (
            got_going, expected, reached, follower, source, server, entry,
        )
    });
    let (got_going, expected, reached, follower, source, server, entry) = outcome;
    let mut result = if !got_going {
        Err(format!("{case}: never got halfway before the restart"))
    } else if !reached {
        Err(format!(
            "{case}: stalled at {} of {}",
            follower.head.height(),
            expected.head.height()
        ))
    } else if follower.head != expected.head || follower.roots != expected.roots {
        Err(format!("{case}: finished on another state than its source"))
    } else {
        check_history(&client_path, fixture, client_kind, follower.head.height())
            .map_err(|failure| format!("{case}: {failure}"))
    };

    if result.is_ok() && client_kind == Kind::Pruned {
        result = (|| {
            let floor = prune(&client_path, fixture)?;
            if floor == 0 {
                return Err("the retention passes pruned no body".to_string());
            }
            let (reached, expected) = runtime.block_on(async {
                let client = reopened(&client_path, fixture, client_kind.storage()).await;
                let third = spawn(
                    client.clone(),
                    client_path.clone(),
                    listen_addr(transport),
                    vec![entry.clone()],
                    client_kind,
                );
                for _ in 0..LIVE_TAIL {
                    source.produce().expect("the source keeps producing");
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                let expected = finished(&source);
                let reached = reach(&client, expected.head.height(), CATCH_UP).await;
                let follower = finished(&client);
                stop(third).await;
                (
                    reached && follower.head == expected.head && follower.roots == expected.roots,
                    expected.head.height(),
                )
            });
            if !reached {
                return Err("did not follow the tail after pruning".to_string());
            }
            prune(&client_path, fixture)
                .map_err(|failure| format!("the next retention pass broke: {failure}"))?;
            check_history(&client_path, fixture, client_kind, expected)
        })()
        .map_err(|failure| format!("{case}: {failure}"));
    }

    runtime.block_on(stop(server));
    drop(source);
    runtime.shutdown_timeout(Duration::from_secs(5));
    let accused = quarantined(&peers);
    let _ = std::fs::remove_dir_all(&source_path);
    let _ = std::fs::remove_dir_all(&client_path);
    eprintln!("{case}: {}", if result.is_ok() { "ok" } else { "failed" });
    if result.is_ok() && !accused.is_empty() {
        result = Err(format!(
            "{case}: an honest peer was quarantined\n{}",
            accused.join("\n")
        ));
    }
    result
}

fn assert_all(failures: Vec<String>) {
    assert!(failures.is_empty(), "\n{}", failures.join("\n\n"));
}

/// A full store that deleted old state cannot claim an archive's history afterwards.
#[test]
fn the_chain_deletes_old_state_while_it_grows_and_never_becomes_an_archive() {
    let _guard = exclusive();
    let chain = Chain::build("history-source");
    let full = StorageConfig::default();
    assert!(complete_at(&chain.ahead, &chain.fixture, full, SOURCE_CUTS));
    assert!(complete_at(&chain.behind, &chain.fixture, full, BEHIND_AT));
    assert!(floor_of(&chain.ahead, &chain.fixture, full) > OLD_HEIGHT);
    assert!(!complete_at(&chain.ahead, &chain.fixture, full, OLD_HEIGHT));
    let archive = Kind::Archive.storage();
    assert!(
        ChainStore::open_with_storage_mode(&chain.behind, &chain.fixture.manifest, archive)
            .is_err()
    );
}

#[test]
fn every_node_syncs_from_genesis_from_nodes_that_deleted_old_state() {
    let _guard = exclusive();
    let chain = Chain::build("history-genesis");
    let mut failures = Vec::new();
    for source in [Kind::Validator, Kind::Full] {
        for client in KINDS {
            if let Err(failure) = sync(&chain, source, client, false) {
                eprintln!("{failure}");
                failures.push(failure);
            }
        }
    }
    assert_all(failures);
}

#[test]
fn every_node_that_fell_behind_catches_up_while_old_state_goes() {
    let _guard = exclusive();
    let chain = Chain::build("history-behind");
    let mut failures = Vec::new();
    for source in [Kind::Validator, Kind::Full, Kind::Pruned] {
        for client in [Kind::Validator, Kind::Full, Kind::Pruned] {
            if let Err(failure) = sync(&chain, source, client, true) {
                eprintln!("{failure}");
                failures.push(failure);
            }
        }
    }
    assert_all(failures);
}
