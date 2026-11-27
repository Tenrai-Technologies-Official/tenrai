//! Root-bound local records; the page supplies an exact id, never encryption key material.

use rand_core::OsRng;
use tenrai_auth::{
    WALLET_STORE_RECORD_MAX_BYTES, WALLET_STORE_RECORD_MAX_SEALED_BYTES,
    WALLET_STORE_RECORD_OVERHEAD_BYTES, WalletRoot, WalletStoreRecordError,
};
use zeroize::Zeroizing;

use crate::{error::ApiError, private_scan::trust_root};

fn store_error(error: WalletStoreRecordError) -> ApiError {
    match error {
        WalletStoreRecordError::Size => ApiError::Range("wallet store record"),
        WalletStoreRecordError::RecordId => ApiError::Field("wallet store record id"),
        WalletStoreRecordError::Derivation(_) => ApiError::Derivation,
        WalletStoreRecordError::Authentication => ApiError::Unlock,
    }
}

pub(crate) fn seal(
    root: &WalletRoot,
    network: &str,
    manifest: Option<&str>,
    account: u32,
    record_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, ApiError> {
    if plaintext.len() > WALLET_STORE_RECORD_MAX_BYTES {
        return Err(ApiError::Range("wallet store record"));
    }
    let bundle = trust_root(network, manifest)?;
    tenrai_auth::seal_wallet_store_record(
        root,
        bundle.rules().chain_id().as_bytes(),
        bundle.descriptor().genesis_id().as_bytes(),
        account,
        record_id,
        plaintext,
        &mut OsRng,
    )
    .map_err(store_error)
}

pub(crate) fn open(
    root: &WalletRoot,
    network: &str,
    manifest: Option<&str>,
    account: u32,
    record_id: &str,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    if !(WALLET_STORE_RECORD_OVERHEAD_BYTES..=WALLET_STORE_RECORD_MAX_SEALED_BYTES)
        .contains(&sealed.len())
    {
        return Err(ApiError::Range("wallet store record"));
    }
    let bundle = trust_root(network, manifest)?;
    tenrai_auth::open_wallet_store_record(
        root,
        bundle.rules().chain_id().as_bytes(),
        bundle.descriptor().genesis_id().as_bytes(),
        account,
        record_id,
        sealed,
    )
    .map_err(store_error)
}

#[cfg(test)]
mod tests;
