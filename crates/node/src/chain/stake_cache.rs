use std::sync::{Arc, RwLock};
use tenrai_primitives::Hash384;
use tenrai_traidag::{StakeAccountingPool, StakePositionShare};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct StakePayoutCacheKey {
    interval: u64,
    source_state_root: Hash384,
    source_height: u64,
    accrued_atoms: u128,
    rules_hash: Hash384,
}

impl StakePayoutCacheKey {
    pub(super) fn from_pool(pool: StakeAccountingPool, rules_hash: Hash384) -> Self {
        Self {
            interval: pool.interval(),
            source_state_root: pool.source_state_root(),
            source_height: pool.source_height(),
            accrued_atoms: pool.accrued_atoms(),
            rules_hash,
        }
    }
}

#[derive(Clone)]
struct Entry {
    key: StakePayoutCacheKey,
    shares: Option<Arc<[StakePositionShare]>>,
}

/// Source allocation for the pool being settled.
#[derive(Clone, Default)]
pub(super) struct StakePayoutCache {
    entry: Arc<RwLock<Option<Entry>>>,
}

impl StakePayoutCache {
    pub(super) fn shares(
        &self,
        key: StakePayoutCacheKey,
    ) -> Option<Option<Arc<[StakePositionShare]>>> {
        let entry = self
            .entry
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entry
            .as_ref()
            .filter(|entry| entry.key == key)
            .map(|entry| entry.shares.clone())
    }

    pub(super) fn store(
        &self,
        key: StakePayoutCacheKey,
        shares: Option<Arc<[StakePositionShare]>>,
    ) {
        let mut entry = self
            .entry
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *entry = Some(Entry { key, shares });
    }
}
