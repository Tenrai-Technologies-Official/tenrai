//! The public finality anchor this wallet verified, sealed with its operational key beside the
//! wallet file, so a new session goes on from it instead of from Genesis. A file that does not
//! open under the key, names another Genesis or does not hold together is left aside, and the
//! session starts from the trusted Genesis again.
use anyhow::{Result, anyhow};
use rand_core::OsRng;
use std::path::{Path, PathBuf};
use tenrai_auth::WalletOperationsKey;
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalityTracker, TrustedGenesisFinalityBundle};

/// Sets these records apart from the others the operational key seals.
const MAGIC: &[u8] = b"TRAI-PUBLIC-FINALITY-1";

pub(super) fn path(wallet_file: &Path, chain_id: Hash384) -> PathBuf {
    let chain = &hex::encode(chain_id.as_bytes())[..16];
    crate::home::beside(wallet_file, &format!(".public-finality-{chain}"))
}

/// The anchor kept at `path`, when it opens under `key` and belongs to `trust`.
pub(super) fn load(
    path: &Path,
    key: &WalletOperationsKey,
    trust: TrustedGenesisFinalityBundle,
) -> Option<FinalityTracker> {
    let sealed = std::fs::read(path).ok()?;
    let opened = key.open(&sealed).ok()?;
    let record = opened.strip_prefix(MAGIC)?;
    FinalityTracker::from_authenticated_record(trust, record).ok()
}

pub(super) fn save(
    path: &Path,
    key: &WalletOperationsKey,
    finality: &FinalityTracker,
) -> Result<()> {
    let mut record = MAGIC.to_vec();
    record.extend_from_slice(&finality.anchor_record());
    let sealed = key
        .seal(&record, &mut OsRng)
        .map_err(|error| anyhow!("cannot seal the public finality anchor: {error}"))?;
    crate::private_scan::write_atomic(path, &sealed)
}

#[cfg(test)]
#[path = "tests/finality_store.rs"]
mod tests;
