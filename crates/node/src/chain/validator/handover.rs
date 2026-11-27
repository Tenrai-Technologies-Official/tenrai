//! Carries a validator key's signing floor across a verified store replacement.
//! The restored node needs a finalized head beyond the old journal's signing
//! range before it creates a new journal.

use super::bootstrap::{ChainStore, ChainStoreError};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES;
use tenrai_primitives::sha384_domain_hash;

const HANDOVER_FILE: &str = "validator-signing-handover";
const HANDOVER_FORMAT: &str = "TRAI_VALIDATOR_SIGNING_HANDOVER_V1";
const KEY_DOMAIN: &[u8] = b"TRAI_VALIDATOR_SIGNING_HANDOVER";
/// How far above its finalized head a key may have signed: the votes of the next cut and of the
/// few that run ahead of it.
const SIGNED_AHEAD_CUTS: u64 = 16;

fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(HANDOVER_FILE)
}

fn key_digest(public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES]) -> String {
    sha384_domain_hash(KEY_DOMAIN, &[public_key.as_slice()]).to_hex()
}

fn note_prefix(chain: &ChainStore, public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES]) -> String {
    let genesis = chain.genesis();
    format!(
        "{HANDOVER_FORMAT} {} {} {} ",
        genesis.chain_id().to_hex(),
        genesis.genesis_id().to_hex(),
        key_digest(public_key),
    )
}

/// Notes, before the store of this validator is replaced, how far it had come. Only a store that
/// holds the journal of the key can say so. The note applies only to this chain and genesis.
pub fn note_signing_handover(
    chain: &ChainStore,
    data_dir: &Path,
    public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
) -> Result<(), ChainStoreError> {
    if !chain.store().has_validator_signer_continuity(public_key)? {
        return Ok(());
    }
    let text = format!(
        "{}{}\n",
        note_prefix(chain, public_key),
        chain.finalized_head()?.height()
    );
    let write = || -> io::Result<()> {
        let target = path(data_dir);
        let temporary = data_dir.join(format!("{HANDOVER_FILE}.tmp"));
        let _ = fs::remove_file(&temporary);
        let mut file = fs::File::create_new(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        match fs::symlink_metadata(&target) {
            Ok(_) => tenrai_platform::replace_file_atomically(&temporary, &target),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                tenrai_platform::install_file_atomically(&temporary, &target)
            }
            Err(error) => Err(error),
        }
    };
    write().map_err(|error| ChainStoreError::DataDirectory(error.to_string()))
}

/// Starts the journal of the key on the store that replaced the noted one, once its head is past
/// all the key may have signed. Runs at each start of a validator: until then the key stays
/// refused, and on a store that was not replaced the file has done its work.
pub fn finish_signing_handover(
    chain: &ChainStore,
    data_dir: &Path,
    public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
) -> Result<(), ChainStoreError> {
    let failed = |error: io::Error| ChainStoreError::DataDirectory(error.to_string());
    let target = path(data_dir);
    let text = match fs::read_to_string(&target) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(failed(error)),
    };
    let prefix = note_prefix(chain, public_key);
    let noted = text
        .strip_suffix('\n')
        .and_then(|line| line.strip_prefix(prefix.as_str()))
        .and_then(|height| {
            height
                .parse::<u64>()
                .ok()
                .filter(|parsed| parsed.to_string() == height)
        });
    let store = chain.store();
    let Some(height) = noted else {
        // A legacy, damaged or foreign-context note cannot authorize this signer.
        return fs::remove_file(&target).map_err(failed);
    };
    if store.has_validator_signer_continuity(public_key)? {
        return fs::remove_file(&target).map_err(failed);
    }
    let past_all_signed =
        chain.finalized_head()?.height() > height.saturating_add(SIGNED_AHEAD_CUTS);
    if store.recovered_snapshot_marker()?.is_some() && past_all_signed {
        store.require_validator_signer_continuity(public_key, true)?;
        fs::remove_file(&target).map_err(failed)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/finality/signer_handover.rs"]
mod tests;
