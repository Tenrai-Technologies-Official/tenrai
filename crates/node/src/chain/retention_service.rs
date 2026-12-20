use super::{
    bootstrap::{ChainStore, ChainStoreError},
    engine::{CutEngineError, SharedCutEngine},
    events::NodeEvent,
    snapshot_limits::retention_limits,
};
use crate::{DiskPressureMonitor, StorageConfig, StorageConfigError, StorageMode};
use std::time::{Duration, Instant};
use tenrai_primitives::params::node::RETENTION_CHECKPOINT_INTERVAL_MILLIS;
use tenrai_traidag::ConsensusProfile;
use tenrai_traidag_storage::{
    PruningPolicy, PruningPolicyError, RetentionLimits, RetentionMaintenanceError,
    RetentionMaintenanceOutcome,
};
use thiserror::Error;
use tokio::{
    sync::broadcast::{Receiver, error::RecvError},
    task::JoinError,
    time::{MissedTickBehavior, interval},
};

const RETENTION_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Error)]
pub enum PrunedRetentionServiceError {
    #[error(transparent)]
    StorageConfig(#[from] StorageConfigError),
    #[error(transparent)]
    Policy(#[from] PruningPolicyError),
    #[error("local snapshot limits are invalid")]
    Limits,
    #[error(transparent)]
    Engine(#[from] CutEngineError),
    #[error("the cut engine lock was poisoned")]
    LockPoisoned,
    #[error("the bootstrap retention gate could not be enabled: {0}")]
    Provider(#[from] tenrai_traidag_storage::StoreError),
}

#[derive(Debug, Error)]
enum RetentionPassError {
    #[error(transparent)]
    Chain(#[from] ChainStoreError),
    #[error(transparent)]
    Policy(#[from] PruningPolicyError),
    #[error(transparent)]
    Maintenance(#[from] RetentionMaintenanceError),
    #[error("the retention worker stopped unexpectedly")]
    WorkerStopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetentionWork {
    Full,
    ReclaimOnly,
    Paused,
}

/// Starts bounded local history retention for full and pruned nodes.
pub fn spawn_retention_service(
    engine: SharedCutEngine,
    storage_config: StorageConfig,
) -> Result<Option<tokio::task::JoinHandle<()>>, PrunedRetentionServiceError> {
    spawn_retention_service_with_disk_pressure(engine, storage_config, None)
}

/// Starts bounded local body retention with optional disk-pressure backpressure.
pub fn spawn_retention_service_with_disk_pressure(
    engine: SharedCutEngine,
    storage_config: StorageConfig,
    disk_pressure: Option<DiskPressureMonitor>,
) -> Result<Option<tokio::task::JoinHandle<()>>, PrunedRetentionServiceError> {
    storage_config.validate()?;
    let Some(days) = storage_config.body_history_days() else {
        return Ok(None);
    };

    let (chain, events) = {
        let engine = engine
            .read()
            .map_err(|_| PrunedRetentionServiceError::LockPoisoned)?;
        let (_, events) = engine.subscribe_events()?;
        (engine.chain().clone(), events)
    };
    pruning_policy(chain.rules().genesis(), days)?;
    chain.store().require_retention_provider()?;
    chain.store().configure_retention_transfer_policy(
        chain.genesis(),
        chain.rules(),
        pruning_policy(chain.rules().genesis(), days)?,
        pruning_policy(
            chain.rules().genesis(),
            storage_config.prune_days().unwrap_or(days),
        )?,
    )?;
    let limits = RetentionLimits {
        kept_height: chain.trusted_checkpoint_height(),
        keep_private_rows: storage_config.keeps_private_rows(),
        compact_history_days: storage_config.prune_days(),
        ..retention_limits().map_err(|_| PrunedRetentionServiceError::Limits)?
    };
    if storage_config.mode == StorageMode::Pruned
        && let Err(error) = chain.store().enable_pruned_work_body_blob_gc()
    {
        tracing::warn!(%error, "could not enable background blob reclamation for work bodies");
    }
    Ok(Some(tokio::spawn(async move {
        run(chain, events, days, limits, disk_pressure).await;
    })))
}

fn pruning_policy(
    profile: ConsensusProfile,
    days: u16,
) -> Result<PruningPolicy, PruningPolicyError> {
    PruningPolicy::new(
        days,
        profile.operating_work().rate().target_cut_interval_millis(),
    )
}

/// The days to keep, counted in cuts of the cadence the next cut follows. The horizon is local,
/// so a cadence an upgrade changes only moves where the next pass prunes to.
fn pass_policy(chain: &ChainStore, days: u16) -> Result<PruningPolicy, RetentionPassError> {
    let next = chain.finalized_head()?.height().saturating_add(1);
    Ok(pruning_policy(chain.rules().at(next), days)?)
}

async fn run(
    chain: ChainStore,
    mut events: Receiver<NodeEvent>,
    days: u16,
    limits: RetentionLimits,
    disk_pressure: Option<DiskPressureMonitor>,
) {
    let mut next_height = 0;
    let mut due = true;
    let mut sweep_due = false;
    let mut last_warning: Option<Instant> = None;
    let stopping = chain.store().whole_state_walk_stop();
    let mut sweep = interval(RETENTION_POLL_INTERVAL);
    sweep.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut timer = interval(RETENTION_POLL_INTERVAL);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            event = events.recv() => match event {
                Ok(NodeEvent::CutFinalized(event)) => {
                    sweep_due = true;
                    sweep.reset();
                    if event.cut.height >= next_height {
                        due = true;
                    }
                }
                Ok(_) => {}
                Err(RecvError::Lagged(_)) => {
                    due = true;
                    sweep_due = true;
                    sweep.reset();
                }
                Err(RecvError::Closed) => return,
            },
            _ = sweep.tick(), if sweep_due => {
                if retention_work(disk_pressure.as_ref()) == RetentionWork::Paused {
                    sweep_due = false;
                    continue;
                }
                let chain = chain.clone();
                let pressure = disk_pressure.clone();
                let result = tokio::task::spawn_blocking(move || {
                    chain.store().sweep_work_indexes(chain.genesis(), chain.rules(), || {
                        retention_work(pressure.as_ref()) != RetentionWork::Paused
                    })
                }).await;
                sweep_due = matches!(result, Ok(Ok(false)));
                if !stopping.load(std::sync::atomic::Ordering::Acquire)
                    && last_warning.is_none_or(|at| at.elapsed() >= Duration::from_secs(300))
                {
                    let error = match result {
                        Ok(Ok(_)) => None,
                        Ok(Err(error)) => Some(error.to_string()),
                        Err(error) => Some(error.to_string()),
                    };
                    if let Some(error) = error {
                        last_warning = Some(Instant::now());
                        tracing::warn!(%error, "skipping work index cleanup");
                    }
                }
                sweep.reset();
            }
            _ = timer.tick(), if due => {
                let policy = match pass_policy(&chain, days) {
                    Ok(policy) => policy,
                    Err(error) => {
                        tracing::warn!(%error, "pruned retention could not size its horizon; retrying");
                        continue;
                    }
                };
                let result = match retention_work(disk_pressure.as_ref()) {
                    RetentionWork::Full => {
                        maintain(&chain, policy, limits, disk_pressure.clone()).await
                    }
                    RetentionWork::ReclaimOnly => {
                        reclaim(&chain, limits, disk_pressure.clone()).await
                    }
                    RetentionWork::Paused => continue,
                };
                // Leave a poll interval between maintenance passes.
                timer.reset();
                match result {
                    Ok(outcome) => match schedule_next(&chain, policy, outcome) {
                        Ok((height, pending)) => {
                            next_height = height;
                            due = pending;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "pruned retention could not read the finalized head; retrying");
                            due = true;
                        }
                    },
                    Err(error) => {
                        tracing::warn!(%error, "pruned retention pass failed; retrying");
                        due = true;
                    }
                }
            }
        }
    }
}

fn retention_work(disk_pressure: Option<&DiskPressureMonitor>) -> RetentionWork {
    let Some(monitor) = disk_pressure else {
        return RetentionWork::Full;
    };
    if !monitor.pauses_optional_background_work() {
        return RetentionWork::Full;
    }
    if monitor.allows_durable_commit() {
        RetentionWork::ReclaimOnly
    } else {
        RetentionWork::Paused
    }
}

async fn maintain(
    chain: &ChainStore,
    policy: PruningPolicy,
    limits: RetentionLimits,
    disk_pressure: Option<DiskPressureMonitor>,
) -> Result<RetentionMaintenanceOutcome, RetentionPassError> {
    let chain = chain.clone();
    tokio::task::spawn_blocking(move || {
        chain.store().maintain_retention_with_admission(
            chain.genesis(),
            chain.rules(),
            policy,
            limits,
            || retention_work(disk_pressure.as_ref()) == RetentionWork::Full,
        )
    })
    .await
    .map_err(worker_stopped)?
    .map_err(RetentionPassError::from)
}

async fn reclaim(
    chain: &ChainStore,
    limits: RetentionLimits,
    disk_pressure: Option<DiskPressureMonitor>,
) -> Result<RetentionMaintenanceOutcome, RetentionPassError> {
    let chain = chain.clone();
    tokio::task::spawn_blocking(move || {
        chain.store().reclaim_retention_with_admission(
            chain.genesis(),
            chain.rules(),
            limits,
            || {
                disk_pressure
                    .as_ref()
                    .is_none_or(DiskPressureMonitor::allows_durable_commit)
            },
        )
    })
    .await
    .map_err(worker_stopped)?
    .map_err(RetentionPassError::from)
}

fn worker_stopped(_: JoinError) -> RetentionPassError {
    RetentionPassError::WorkerStopped
}

fn checkpoint_interval_cuts(target_cut_interval_millis: u32) -> u64 {
    RETENTION_CHECKPOINT_INTERVAL_MILLIS
        .div_ceil(u64::from(target_cut_interval_millis).max(1))
        .max(1)
}

fn schedule_next(
    chain: &ChainStore,
    policy: PruningPolicy,
    outcome: RetentionMaintenanceOutcome,
) -> Result<(u64, bool), ChainStoreError> {
    let height = chain.finalized_head()?.height();
    if outcome.deferred() {
        return Ok((height, true));
    }
    if outcome.pruning_pending() {
        return Ok((height, true));
    }
    if policy.target_floor(height) == 0 {
        return Ok((policy.retained_cuts(), false));
    }
    let profile = chain.rules().at(height.saturating_add(1));
    let cuts =
        checkpoint_interval_cuts(profile.operating_work().rate().target_cut_interval_millis());
    Ok((height.saturating_add(cuts), false))
}

#[cfg(test)]
#[path = "tests/history/retention_service.rs"]
mod tests;
