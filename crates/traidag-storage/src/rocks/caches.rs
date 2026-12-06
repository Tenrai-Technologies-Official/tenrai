//! Memory budgets for the RocksDB block cache and the decoded state cache.

use std::sync::OnceLock;
use thiserror::Error;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Memory left free at start that the defaults never give to caches.
const UNSCALED_MEMORY: u64 = 8 * GIB;
/// Maximum cache allocation above the base budget.
const MAX_SCALED_EXTRA: u64 = 7 * GIB;
/// The deepest level the defaults keep; each level below doubles the nodes it holds.
const MAX_DEFAULT_DEPTH: u16 = 22;
/// Maximum share of available memory for explicit cache settings.
const MAX_SHARE_OF_FREE: u64 = 80;

const SIZE_RANGE_MIB: (u64, u64) = (16, 256 * 1024);
const SHALLOW_RANGE_MIB: (u64, u64) = (0, 256 * 1024);
const DEPTH_RANGE: (u16, u16) = (0, 30);

/// Cache sizes for the stores a process opens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreCaches {
    pub block_cache_bytes: u64,
    pub decoded_state_cache_bytes: u64,
    pub shallow_trie_cache_bytes: u64,
    /// Branches and extensions down to this depth go to the shallow part.
    pub shallow_trie_depth: u16,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum StoreCachesError {
    #[error("{name} of {mib} MiB is outside {min} to {max} MiB")]
    Size {
        name: &'static str,
        mib: u64,
        min: u64,
        max: u64,
    },
    #[error("shallow_trie_depth {depth} is outside {min} to {max}")]
    Depth { depth: u16, min: u16, max: u16 },
    #[error(
        "the caches take {total_mib} MiB, more than {limit_mib} MiB of the {free_mib} MiB free at start; the system and the node's other work need the rest"
    )]
    TooLarge {
        total_mib: u64,
        limit_mib: u64,
        free_mib: u64,
    },
    #[error("the store caches are set already")]
    AlreadySet,
    #[error("a store opened before the caches were set")]
    StoreOpened,
}

impl StoreCaches {
    /// Cache budgets used when additional memory is limited.
    pub const BASE: Self = Self {
        block_cache_bytes: 512 * MIB,
        decoded_state_cache_bytes: 64 * MIB,
        shallow_trie_cache_bytes: 384 * MIB,
        shallow_trie_depth: 18,
    };

    /// Allocate up to one third of the available memory above 8 GiB to caches.
    pub fn scaled_to(free: u64) -> Self {
        let extra = (free.saturating_sub(UNSCALED_MEMORY) / 3).min(MAX_SCALED_EXTRA);
        let base = Self::BASE;
        let shallow = whole_mib(base.shallow_trie_cache_bytes + extra / 2);
        Self {
            block_cache_bytes: whole_mib(base.block_cache_bytes + extra / 4),
            decoded_state_cache_bytes: whole_mib(base.decoded_state_cache_bytes + extra / 4),
            shallow_trie_cache_bytes: shallow,
            shallow_trie_depth: depth_for(shallow),
        }
    }

    /// The depth the defaults give a shallow part of `bytes`.
    pub fn depth_for_shallow(bytes: u64) -> u16 {
        depth_for(bytes)
    }

    pub const fn total_bytes(self) -> u64 {
        self.block_cache_bytes
            .saturating_add(self.decoded_state_cache_bytes)
            .saturating_add(self.shallow_trie_cache_bytes)
    }

    /// Validate each setting and the combined budget when available memory is known.
    pub fn validate(self, free: Option<u64>) -> Result<Self, StoreCachesError> {
        check_size("block_cache_mib", self.block_cache_bytes, SIZE_RANGE_MIB)?;
        check_size(
            "decoded_state_cache_mib",
            self.decoded_state_cache_bytes,
            SIZE_RANGE_MIB,
        )?;
        check_size(
            "shallow_trie_cache_mib",
            self.shallow_trie_cache_bytes,
            SHALLOW_RANGE_MIB,
        )?;
        let (min, max) = DEPTH_RANGE;
        if !(min..=max).contains(&self.shallow_trie_depth) {
            return Err(StoreCachesError::Depth {
                depth: self.shallow_trie_depth,
                min,
                max,
            });
        }
        if let Some(free) = free {
            let limit = free / 100 * MAX_SHARE_OF_FREE;
            if self.total_bytes() > limit {
                return Err(StoreCachesError::TooLarge {
                    total_mib: self.total_bytes() / MIB,
                    limit_mib: limit / MIB,
                    free_mib: free / MIB,
                });
            }
        }
        Ok(self)
    }
}

const fn whole_mib(bytes: u64) -> u64 {
    bytes / MIB * MIB
}

/// One level below the base depth for each doubling of the shallow part over the base size.
fn depth_for(shallow: u64) -> u16 {
    let base = StoreCaches::BASE;
    let mut depth = base.shallow_trie_depth;
    let mut room = base.shallow_trie_cache_bytes;
    while depth < MAX_DEFAULT_DEPTH && room.saturating_mul(2) <= shallow {
        room = room.saturating_mul(2);
        depth += 1;
    }
    depth
}

fn check_size(
    name: &'static str,
    bytes: u64,
    (min, max): (u64, u64),
) -> Result<(), StoreCachesError> {
    let mib = bytes / MIB;
    if !bytes.is_multiple_of(MIB) || !(min..=max).contains(&mib) {
        return Err(StoreCachesError::Size {
            name,
            mib,
            min,
            max,
        });
    }
    Ok(())
}

static CONFIGURED: OnceLock<StoreCaches> = OnceLock::new();

/// Sets the caches of every store this process opens from now on; once, before the first store.
pub fn configure_store_caches(caches: StoreCaches) -> Result<(), StoreCachesError> {
    if super::schema::block_cache_created() {
        return Err(StoreCachesError::StoreOpened);
    }
    CONFIGURED
        .set(caches)
        .map_err(|_| StoreCachesError::AlreadySet)
}

/// The configured caches, or the base sizes in a process that set none, as tests and tools do.
pub(super) fn store_caches() -> StoreCaches {
    CONFIGURED.get().copied().unwrap_or(StoreCaches::BASE)
}

/// Bytes as `usize`, which holds any size a 64-bit node can allocate.
pub(super) fn size(bytes: u64) -> usize {
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

#[cfg(test)]
#[path = "tests/caches.rs"]
mod tests;
