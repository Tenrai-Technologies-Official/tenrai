use super::*;
use crate::chain::bootstrap::{ChainStore, ChainStoreError};
use crate::chain::engine::CutEngineError;
use crate::chain::engine::EngineLock;
use crate::chain::engine::tests::{directory, engine, manifest, mine_to};
use crate::chain::follow::FollowError;
use crate::chain::heartbeat_snapshot::ValidatorHeartbeatSnapshotError;
use crate::chain::mempool::MempoolError;
use crate::chain::restart_tests::{
    funded_manifest, reopen_with_manifest, signed_payment, signed_payment_at, signed_payment_to,
};
use crate::chain::work_pool::WorkPoolError;
use std::sync::Arc;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;
use tenrai_traidag::{ParentSet, RewardLock, WireTransaction, WorkBodyLimits};
use tenrai_traidag_storage::{FinalizedStateStoreError, RetentionStoreError};

#[path = "host/fetching.rs"]
mod fetching;
#[path = "host/invalid_data.rs"]
mod invalid_data;
#[path = "host/lease_parking.rs"]
mod lease_parking;

/// A node one cut on, and `count` spends of its funded coin to different recipients, all
/// valid at once.
fn competing_spends(
    label: &str,
    count: u8,
) -> (NodeHost, Vec<WireTransaction>, OutPoint, std::path::PathBuf) {
    let path = directory(label);
    let fixture = funded_manifest();
    let mut engine = reopen_with_manifest(&path, &fixture.manifest).unwrap();
    engine.advance().unwrap();
    let spends = (0..count)
        .map(|marker| {
            signed_payment_to(
                &engine,
                fixture.outpoint,
                fixture.amount,
                &fixture.owner,
                1,
                SpendLock::key_mldsa65([0x90 + marker; 40]).unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let ids = spends
        .iter()
        .map(WireTransaction::transaction_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        ids.len(),
        spends.len(),
        "the spends are different transactions"
    );
    (
        NodeHost::new(Arc::new(EngineLock::new(engine))),
        spends,
        fixture.outpoint,
        path,
    )
}

fn pooled(host: &NodeHost, spends: &[WireTransaction]) -> Vec<Hash384> {
    spends
        .iter()
        .map(WireTransaction::transaction_id)
        .filter(|id| host.transaction_bytes(*id).unwrap().is_some())
        .collect()
}
