//! Measure large-state snapshot export, verification, serving and bootstrap.
//! Run each ignored test step in its own process with `TENRAI_SCALE_DIR` set to a
//! scratch directory. `TENRAI_SCALE_UTXOS` sets the growth target. The tests reuse
//! the store and package between steps and append measurements to `results.txt`.

use super::*;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngineError;
use crate::chain::engine::tests::prepare_signer;
use crate::chain::private_tests::{
    ACTIVATION, STATEMENT_ACCOUNTS, discover_sponsor_coins, funded_sponsor_lanes,
    known_sponsor_coins, proven_enter_of, proven_exit, proven_transfer, proven_transfer_of,
    registration, remember_sponsor_coins, retained_sponsor_changes, statement_notes,
};
use crate::chain::snapshot_bridge_tests::store_bridge;
use crate::chain::snapshot_limits::{bootstrap_package_limits, snapshot_semantic_limits};
use crate::chain::snapshot_packages::export_snapshot_package;
use crate::p2p::bootstrap_client::test_roots;
use crate::p2p::host::NodeHost;
use crate::p2p::payments::{MAX_OUTPUTS, fan_out, fan_out_at, outputs_of};
use crate::p2p::resync_tests::{finished, peer_entry, reach, stop};
use crate::p2p::snapshot_start_tests::{listening, opened, options, sync};
use crate::p2p::swarm::run_public_swarm;
use crate::p2p::swarm_socket_tests::{config, runtime, trace};
use crate::{StorageConfig, StorageMode, try_start_compiled_mainnet_peer_bootstrap};
use libp2p::Multiaddr;
use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use tenrai_primitives::Hash384;
use tenrai_primitives::params::consensus::WORK_TRANSACTIONS;
use tenrai_traidag::tsp2::cut_items::{Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId};
use tenrai_traidag::tsp2::private_pool::Tsp2PoolError;
use tenrai_traidag::{
    ActiveCommittee, CertifiedSnapshotBridgeLimits, FinalizedHead, GENESIS_PROTOCOL_VERSION,
    ManifestUpgrade, OutPoint, SegmentDescriptor, SnapshotFrame, SnapshotFrameKind,
    SnapshotNamespace, SnapshotSegment, SnapshotSegmentError, StateSnapshotManifest,
    TrustedFinalizedCheckpoint, UtxoMap, next_snapshot_bridge_anchor_height, visit_segment_frames,
};
use tenrai_traidag_storage::{
    BootstrapBundlePackage, BootstrapRecoveryStreamVerifier, RocksSnapshotStateNodeSink,
    RocksSnapshotStateNodeSinkLimits,
};

#[path = "snapshot_scale/coin_pool.rs"]
mod coin_pool;
use coin_pool::*;
#[path = "snapshot_scale/workload.rs"]
mod workload;
use workload::*;

#[path = "snapshot_scale/grow_and_export.rs"]
mod grow_and_export;
use grow_and_export::*;
#[path = "snapshot_scale/api_reads.rs"]
mod api_reads;
#[path = "snapshot_scale/beside.rs"]
mod beside;
#[path = "snapshot_scale/serve_and_start.rs"]
mod serve_and_start;
use beside::*;
#[path = "snapshot_scale/columns.rs"]
mod columns;
#[path = "snapshot_scale/paths.rs"]
mod paths;
use columns::*;

const STORE: &str = "store";
const COINS: &str = "coins.txt";
/// The registration sponsors' coins the last process knew, so the next one need not look for them.
const SPONSORS: &str = "sponsors.txt";
const RESULTS: &str = "results.txt";
const PACKAGES: &str = "packages";
const EXIT_FRAME: &str = "exit-frame";
const DOUBLE_FRAME: &str = "double-frame";
const VERIFY_NODES: &str = "verify-nodes";
const HEADS: &str = "heads.txt";
const EXPECTED: &str = "expected.txt";
const EXIT_DIGEST: &str = "exit-digest.txt";
const FINAL_HEAD: &str = "final-head.txt";
/// The head a serve must find its store at, as FINAL_HEAD names one; a serve of a copy has it.
const START_HEAD: &str = "start-head.txt";
const STOP_SERVING: &str = "stop-serving";
const STOP_GROWING: &str = "stop-growing";
const SERVING: &str = "serving.txt";
/// In a fresh node's directory: its package and what the first cut above it released, as its
/// first start found them, for a start that opens the store again once that record is gone.
const INSTALLED: &str = "scale-start-installed.txt";

/// The shortest day the stake payouts fit into: a package every 4.5 million outputs at full load,
/// and a bridge path from genesis as a chain of that many days has.
const DAY_CUTS: u64 = 512;
const SPENDERS: usize = 1_000;
const FUNDS: u128 = 1_000_000_000_000;
const DUST: u128 = 1_000;
/// Fans out into coins for this many cuts of payments while each waits for its change.
const SPEND_GAP_CUTS: u64 = 5;
const REGISTRATIONS_PER_CUT: u64 = 4;
/// Statements proven this far below the last epoch end and run or refused above it.
const BELOW_THE_END: u64 = 8;
/// A mainnet cut.
const CUT_PACE: Duration = Duration::from_millis(2_500);
/// Outputs and spent coins a fresh node checks one by one.
const SAMPLES: usize = 4_096;
/// Cuts between two lines of what the columns hold.
const COLUMNS_EVERY_CUTS: u64 = 128;

/// Outputs of a payment once its coin has fanned out: eight, the most a transaction holds, or as
/// many as `TENRAI_SCALE_OUTPUTS` names from two up; two is a payment with its change.
fn payment_outputs() -> usize {
    static OUTPUTS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *OUTPUTS.get_or_init(|| {
        std::env::var("TENRAI_SCALE_OUTPUTS")
            .ok()
            .and_then(|value| value.parse().ok())
            .filter(|outputs| (2..=MAX_OUTPUTS).contains(outputs))
            .unwrap_or(MAX_OUTPUTS)
    })
}

/// RocksDB's counters as `rocksdb.options-statistics` prints them, when the store keeps them
/// (`TENRAI_ROCKS_STATISTICS`): a ticker's COUNT, a histogram's COUNT and SUM.
fn rocks_counters(store: &tenrai_traidag_storage::TraiDagStore) -> BTreeMap<String, (f64, f64)> {
    store
        .rocks_property("rocksdb.options-statistics")
        .map_or_else(BTreeMap::new, |text| counters_of(&text))
}

/// The counters of a `rocksdb.options-statistics` text.
fn counters_of(text: &str) -> BTreeMap<String, (f64, f64)> {
    let mut counters = BTreeMap::new();
    for line in text.lines() {
        let words = line.split_whitespace().collect::<Vec<_>>();
        let Some((name, rest)) = words.split_first() else {
            continue;
        };
        let value = |key: &str| {
            rest.windows(3)
                .find(|window| window[0] == key && window[1] == ":")
                .and_then(|window| window[2].parse::<f64>().ok())
        };
        if let Some(count) = value("COUNT") {
            counters.insert((*name).to_string(), (count, value("SUM").unwrap_or(0.0)));
        }
    }
    counters
}

fn scale_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("TENRAI_SCALE_DIR").expect("TENRAI_SCALE_DIR names a directory"))
}

fn packages_dir(dir: &Path) -> PathBuf {
    std::env::var_os("TENRAI_SCALE_PACKAGES").map_or_else(|| dir.join(PACKAGES), PathBuf::from)
}

fn fixture() -> FundedGenesis {
    let mut fixture = funded(SPENDERS, FUNDS);
    crate::chain::private_tests::fund_registration_sponsors(&mut fixture.manifest);
    fixture.manifest.upgrades = vec![ManifestUpgrade {
        height: ACTIVATION,
        protocol_version: GENESIS_PROTOCOL_VERSION + 1,
        params: "development-private".into(),
    }];
    fixture.manifest.cuts_per_day = Some(DAY_CUTS);
    fixture
}

/// What one step used, from the start of the process on.
fn report(dir: &Path, step: &str, started: Instant, lines: &[String]) {
    let used = process_stats::sample().unwrap_or_default();
    let mut text = format!(
        "== {step}: {:.1} s; cpu {:.1} s; peak memory {:.0} MiB, peak commit {:.0} MiB; \
         read {:.1} GiB in {} calls, wrote {:.1} GiB in {} calls\n",
        started.elapsed().as_secs_f64(),
        used.cpu_millis as f64 / 1000.0,
        used.peak_rss_bytes as f64 / 1_048_576.0,
        used.peak_commit_bytes as f64 / 1_048_576.0,
        used.read_bytes as f64 / 1_073_741_824.0,
        used.read_operations,
        used.write_bytes as f64 / 1_073_741_824.0,
        used.write_operations,
    );
    for line in lines {
        text.push_str("   ");
        text.push_str(line);
        text.push('\n');
    }
    print!("{text}");
    let mut results = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(RESULTS))
        .unwrap();
    results.write_all(text.as_bytes()).unwrap();
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / 1_073_741_824.0
}

/// Spendable payer coin and its first eligible height.
struct Coin {
    payer: Payer,
    ready_at: u64,
}

/// State retained between workload cuts.
struct Grower {
    fixture: FundedGenesis,
    deposit: Funded,
    coins: VecDeque<Coin>,
    created: u64,
    fee: u128,
    payments: usize,
    refused: u64,
    paid: u64,
    /// Outputs paid lately and coins spent lately, by the height they were paid or spent at.
    paid_outputs: VecDeque<(OutPoint, u128, SpendLock)>,
    spent_coins: VecDeque<OutPoint>,
    /// Time spent registering, signing and admitting the previous round's transactions.
    round: [Duration; 3],
    rounds: u64,
    payments_offered: u64,
    short_rounds: u64,
    payment_retries: u64,
    lost_coins: u64,
    /// Saved coins absent from the UTXO set at their expected height.
    never_made: u64,
    refusal_reasons: BTreeMap<String, u64>,
    blocks: BlockTally,
    /// Store path used to locate the cached sponsor coins.
    store: std::path::PathBuf,
}
