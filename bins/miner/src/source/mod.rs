pub(crate) mod node;
pub(crate) mod stratum;
mod wire;

use crate::job::Work;
use anyhow::Result;
use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tenrai_mining::{TenQContext, epoch_for_height};

const EPOCH_RETIRE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn build_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |count| count.get())
}

pub(crate) async fn prepare(
    mut tenq: TenQContext,
    registration_height: u64,
) -> Result<TenQContext> {
    let epoch = epoch_for_height(registration_height)?;
    let building = tenq.epoch() != Some(epoch);
    let started = Instant::now();
    let tenq = tokio::task::spawn_blocking(move || {
        tenq.prepare_height(registration_height)?;
        Ok::<_, anyhow::Error>(tenq)
    })
    .await??;
    if building {
        tracing::info!(
            "TenQ epoch {epoch} ready after {:.1}s",
            started.elapsed().as_secs_f64()
        );
    }
    Ok(tenq)
}

/// Stops old work and waits for the devices to let go of it before the next epoch is built.
pub(crate) async fn retire_epoch(work: &Work) {
    let Some(retired) = work.retire() else {
        return;
    };
    if !wait_for_retirement(retired, EPOCH_RETIRE_TIMEOUT).await {
        tracing::warn!(
            "a device still holds the last job after {}s; carrying on",
            EPOCH_RETIRE_TIMEOUT.as_secs()
        );
    }
}

/// Drops a context of another chain and waits until no device holds its dataset.
pub(crate) async fn release(tenq: TenQContext) {
    let Some(dataset) = tenq.dataset().map(Arc::downgrade) else {
        return;
    };
    drop(tenq);
    if !wait_for_retirement(dataset, EPOCH_RETIRE_TIMEOUT).await {
        tracing::warn!(
            "a device still holds the last TenQ dataset after {}s; carrying on",
            EPOCH_RETIRE_TIMEOUT.as_secs()
        );
    }
}

async fn wait_for_retirement<T>(retired: Weak<T>, limit: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while retired.strong_count() > 0 {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    true
}

pub(crate) fn short(id: &str) -> &str {
    &id[..id.len().min(16)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_stuck_device_cannot_block_epoch_retirement_forever() {
        let retained = Arc::new(());
        let retired = Arc::downgrade(&retained);
        assert!(!wait_for_retirement(retired.clone(), Duration::from_millis(1)).await);
        drop(retained);
        assert!(wait_for_retirement(retired, Duration::from_millis(1)).await);
    }
}
