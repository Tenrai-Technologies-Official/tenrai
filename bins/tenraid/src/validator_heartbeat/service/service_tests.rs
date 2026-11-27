use super::*;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tenrai_node::EngineLock;
use tenrai_node::{CutEngine, TraiDagChainStore, TraiDagManifest, development_seats};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn directory() -> PathBuf {
    let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenraid-heartbeat-initialize-{}-{sequence}",
        std::process::id()
    ))
}

fn service(
    directory: &Path,
    fee_reserve_outpoint: Option<OutPoint>,
) -> (ValidatorHeartbeatService, NodeHost) {
    let manifest = TraiDagManifest::from_json(include_bytes!(
        "../../../../../config/development.traidag.json"
    ))
    .unwrap();
    let consensus_key = MlDsa65KeygenSeed::from_bytes([0x44; 32]);
    let chain = TraiDagChainStore::open(directory, &manifest).unwrap();
    chain
        .prepare_genesis_validator_signer_continuity(consensus_key.public_key().as_bytes())
        .unwrap();
    let engine = Arc::new(EngineLock::new(
        CutEngine::new(chain.clone(), development_seats(&chain).unwrap()).unwrap(),
    ));
    let node = NodeHost::new(engine);
    let settings = ValidatorHeartbeatFiles {
        validator_id: Hash384([0xa1; 48]),
        fee_key_file: PathBuf::new(),
        fee_key_password_file: PathBuf::new(),
        fee_reserve_outpoint,
        max_fee_atoms: u128::MAX,
        fee_rate_per_mass: None,
    };
    let service = ValidatorHeartbeatService::new(
        node.clone(),
        directory.to_path_buf(),
        settings,
        consensus_key,
        MlDsa65KeygenSeed::from_bytes([0x72; 32]),
    )
    .unwrap();
    (service, node)
}

#[test]
fn initialization_writes_no_pending_heartbeat_or_transaction() {
    let directory = directory();
    let _ = std::fs::remove_dir_all(&directory);
    let (mut service, node) = service(
        &directory,
        Some(OutPoint {
            transaction_id: Hash384([0x71; 48]),
            output_index: 0,
        }),
    );
    let mut transactions = node.subscribe_transactions();

    service.initialize().unwrap();

    assert!(service.journal().unwrap().pending().is_none());
    assert!(matches!(
        transactions.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));

    drop(service);
    drop(transactions);
    drop(node);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn an_empty_fee_address_leaves_the_journal_unwritten() {
    let directory = directory();
    let _ = std::fs::remove_dir_all(&directory);
    let (mut service, node) = service(&directory, None);
    let mut transactions = node.subscribe_transactions();

    service.initialize().unwrap();
    service.drive().unwrap();

    assert!(service.journal.is_none());
    assert!(service.unfunded_noted, "the empty fee address is reported");
    assert!(matches!(
        transactions.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
    assert!(
        !directory.join("validator-heartbeat.state.json").exists(),
        "nothing is kept before a coin arrives"
    );

    drop(service);
    drop(transactions);
    drop(node);
    let _ = std::fs::remove_dir_all(directory);
}

/// The fee of a mainnet heartbeat at the fee floor, measured in the wallet's tests.
const MAINNET_HEARTBEAT_FEE: u128 = 11_165;

#[test]
fn a_fee_address_is_reported_low_three_months_before_it_runs_dry() {
    let fee = MAINNET_HEARTBEAT_FEE;

    assert_eq!(heartbeats_left_when_low(100 * 100_000_000, fee), None);
    // Exactly the threshold left after this heartbeat is not low yet; one fewer is.
    assert_eq!(
        heartbeats_left_when_low((LOW_RESERVE_HEARTBEATS + 1) * fee, fee),
        None
    );
    assert_eq!(
        heartbeats_left_when_low(LOW_RESERVE_HEARTBEATS * fee, fee),
        Some(LOW_RESERVE_HEARTBEATS - 1)
    );

    assert_eq!(heartbeats_left_when_low(fee, fee), Some(0));
    assert_eq!(heartbeats_left_when_low(fee - 1, fee), Some(0));
    // A higher fee rate brings the warning earlier for the same coins.
    let held = (LOW_RESERVE_HEARTBEATS + 1) * fee;
    assert!(heartbeats_left_when_low(held, 2 * fee).is_some());
    // Use the actual heartbeat fee. The 100 TRAI cover 895 heartbeats
    // at 1,000 times the fee floor. At 100,000 times they cover 8 and trigger a warning.
    let genesis = 100 * 100_000_000;
    assert_eq!(heartbeats_left_when_low(genesis, 1_000 * fee), None);
    assert_eq!(heartbeats_left_when_low(genesis, 100_000 * fee), Some(7));
}

/// The warning is driven by the fee of the heartbeat the service plans, at the configured
/// `fee_rate_per_mass`, not by the floor: the same coins warn sooner when the rate is raised.
#[test]
fn the_low_reserve_count_uses_the_planned_fee() {
    let floor = MAINNET_HEARTBEAT_FEE;
    let held = 200 * floor;
    let left = |rate: u128| heartbeats_left_when_low(held, rate * floor);
    assert_eq!(left(1), None);
    assert_eq!(left(2), None);
    assert_eq!(left(3), Some(65));
    assert_eq!(left(200), Some(0));
}
