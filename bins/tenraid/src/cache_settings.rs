//! Resolve the node's storage cache settings at startup.

use anyhow::{Context, Result};
use serde::Deserialize;
use tenrai_node::StoreCaches;

const MIB: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CacheSettings {
    #[serde(default)]
    pub(crate) block_cache_mib: Option<u64>,
    #[serde(default)]
    pub(crate) decoded_state_cache_mib: Option<u64>,
    #[serde(default)]
    pub(crate) shallow_trie_cache_mib: Option<u64>,
    #[serde(default)]
    pub(crate) shallow_trie_depth: Option<u16>,
    #[serde(default)]
    pub(crate) shallow_trie_preload: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StoreCacheChoice {
    pub(crate) caches: StoreCaches,
    /// At least one value was set explicitly.
    pub(crate) configured: bool,
    pub(crate) preload: bool,
}

/// Scale defaults to available memory and apply explicit overrides.
pub(crate) fn resolve(
    settings: Option<&CacheSettings>,
    free: Option<u64>,
) -> Result<StoreCacheChoice> {
    let settings = settings.copied().unwrap_or_default();
    let defaults = free.map_or(StoreCaches::BASE, StoreCaches::scaled_to);
    let bytes = |mib: Option<u64>, default: u64| mib.map_or(default, |mib| mib.saturating_mul(MIB));
    let shallow = bytes(
        settings.shallow_trie_cache_mib,
        defaults.shallow_trie_cache_bytes,
    );
    let caches = StoreCaches {
        block_cache_bytes: bytes(settings.block_cache_mib, defaults.block_cache_bytes),
        decoded_state_cache_bytes: bytes(
            settings.decoded_state_cache_mib,
            defaults.decoded_state_cache_bytes,
        ),
        shallow_trie_cache_bytes: shallow,
        shallow_trie_depth: settings
            .shallow_trie_depth
            .unwrap_or_else(|| StoreCaches::depth_for_shallow(shallow)),
    };
    let configured = settings.block_cache_mib.is_some()
        || settings.decoded_state_cache_mib.is_some()
        || settings.shallow_trie_cache_mib.is_some()
        || settings.shallow_trie_depth.is_some();
    let caches = caches
        .validate(free.filter(|_| configured))
        .context("storage.cache configuration is invalid")?;
    Ok(StoreCacheChoice {
        caches,
        configured,
        preload: shallow > 0 && settings.shallow_trie_preload.unwrap_or(true),
    })
}

#[cfg(test)]
#[path = "tests/cache_settings.rs"]
mod tests;
