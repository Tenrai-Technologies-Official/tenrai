//! A pruned node keeps no snapshot of its own: under load its old state goes like a full node's,
//! its passes hold nothing back, and a package of its head restores and runs the work queued in it.

use super::state_history_tests::{
    Coin, FORTY_CUTS_A_DAY_MILLIS, Kind, complete_at, engine, floor_of, holds, mine,
};
use crate::chain::bootstrap::{AutomaticSnapshotRecoveryTarget, ChainStore};
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, seats};
use crate::chain::recovery_journal::RecoveryTarget;
use crate::chain::restart_tests::{FundedManifest, funded_manifest};
use crate::chain::snapshot_bridge_tests::DAY_CUTS;
use crate::chain::snapshot_limits::{
    bootstrap_package_limits, retention_limits, snapshot_semantic_limits,
};
use crate::chain::snapshot_packages::{export_snapshot_package, restored_from_new_package};
use crate::p2p::swarm_socket_tests::exclusive;
use std::path::Path;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS};
use tenrai_traidag::transaction::SPEND_CONTEXT;
use tenrai_traidag::{
    OutPoint, TransactionBody, TransactionType, TrustedFinalizedCheckpoint, TxOutput,
    WireTransaction, Witness,
};
use tenrai_traidag_storage::{
    BootstrapBundlePackage, FinalizedStateLocator, PruningPolicy, RetentionLimits,
};

#[path = "pruned_state_history/retirement.rs"]
mod retirement;
use retirement::*;
#[path = "pruned_state_history/crashes.rs"]
mod crashes;
#[path = "pruned_state_history/export_beside_release.rs"]
mod export_beside_release;
#[path = "pruned_state_history/extended_committee.rs"]
mod extended_committee;
