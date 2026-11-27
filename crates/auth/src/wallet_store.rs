//! Secret-root encryption for exact account records kept by a wallet.

use rand_core::{CryptoRng, RngCore};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use zeroize::Zeroizing;

use crate::{
    Mldsa65DerivationError, SEALED_STATE_KEY_BYTES, WalletRoot,
    derivation::{HARDENED_COMPONENT_LIMIT, TENRAI_COIN_TYPE},
    open_state, seal_state,
};

mod coin_cache;
mod operations;
pub use coin_cache::{WalletCoinCacheKey, derive_wallet_coin_cache_key};
pub use operations::{WalletOperationsKey, derive_wallet_operations_key};

pub const WALLET_STORE_ID_BYTES: usize = 48;
pub const WALLET_STORE_RECORD_ID_MAX_BYTES: usize = 512;
pub const WALLET_STORE_RECORD_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const WALLET_STORE_RECORD_OVERHEAD_BYTES: usize = 24 + 16;
pub const WALLET_STORE_RECORD_MAX_SEALED_BYTES: usize =
    WALLET_STORE_RECORD_MAX_BYTES + WALLET_STORE_RECORD_OVERHEAD_BYTES;

// Disjoint from address (44), messenger (0x544D), and private-account (0x5450) paths.
const STORE_PURPOSE: u32 = 0x5354;
const CONTEXT_DOMAIN: &[u8] = b"TENRAI-WALLET-STORE-RECORD";
const KEY_DOMAIN: &[u8] = b"TENRAI-WALLET-STORE-KEY";
const FORMAT: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WalletStoreRecordError {
    #[error("wallet store record exceeds the supported size")]
    Size,
    #[error("wallet store record id must contain 1..512 printable ASCII bytes")]
    RecordId,
    #[error(transparent)]
    Derivation(#[from] Mldsa65DerivationError),
    #[error("wallet store record does not authenticate under this wallet and context")]
    Authentication,
}

fn context(
    chain_id: &[u8; WALLET_STORE_ID_BYTES],
    genesis_id: &[u8; WALLET_STORE_ID_BYTES],
    account: u32,
    record_id: &str,
) -> Result<Vec<u8>, WalletStoreRecordError> {
    if record_id.is_empty()
        || record_id.len() > WALLET_STORE_RECORD_ID_MAX_BYTES
        || !record_id.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    {
        return Err(WalletStoreRecordError::RecordId);
    }
    if account >= HARDENED_COMPONENT_LIMIT {
        return Err(Mldsa65DerivationError::PathComponent.into());
    }
    let mut context = Vec::with_capacity(
        CONTEXT_DOMAIN.len() + 1 + 2 * WALLET_STORE_ID_BYTES + 4 + 2 + record_id.len(),
    );
    context.extend_from_slice(CONTEXT_DOMAIN);
    context.push(FORMAT);
    context.extend_from_slice(chain_id);
    context.extend_from_slice(genesis_id);
    context.extend_from_slice(&account.to_be_bytes());
    context.extend_from_slice(&(record_id.len() as u16).to_be_bytes());
    context.extend_from_slice(record_id.as_bytes());
    Ok(context)
}

fn key(
    root: &WalletRoot,
    account: u32,
    context: &[u8],
) -> Result<Zeroizing<[u8; SEALED_STATE_KEY_BYTES]>, WalletStoreRecordError> {
    let secret = root.hardened_secret(&[STORE_PURPOSE, TENRAI_COIN_TYPE, account])?;
    let mut xof = Shake256::default();
    xof.update(KEY_DOMAIN);
    xof.update(&[FORMAT]);
    xof.update(&(context.len() as u32).to_be_bytes());
    xof.update(context);
    xof.update(&*secret);
    let mut output = Zeroizing::new([0; SEALED_STATE_KEY_BYTES]);
    xof.finalize_xof().read(&mut *output);
    Ok(output)
}

/// Seals one record under the full wallet secret and its exact trusted identity and record id.
pub fn seal_wallet_store_record(
    root: &WalletRoot,
    chain_id: &[u8; WALLET_STORE_ID_BYTES],
    genesis_id: &[u8; WALLET_STORE_ID_BYTES],
    account: u32,
    record_id: &str,
    plaintext: &[u8],
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<Vec<u8>, WalletStoreRecordError> {
    if plaintext.len() > WALLET_STORE_RECORD_MAX_BYTES {
        return Err(WalletStoreRecordError::Size);
    }
    let context = context(chain_id, genesis_id, account, record_id)?;
    let key = key(root, account, &context)?;
    Ok(seal_state(&key, &context, plaintext, rng))
}

/// Opens only an authenticated record. Key and native plaintext storage are zeroized on drop.
pub fn open_wallet_store_record(
    root: &WalletRoot,
    chain_id: &[u8; WALLET_STORE_ID_BYTES],
    genesis_id: &[u8; WALLET_STORE_ID_BYTES],
    account: u32,
    record_id: &str,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletStoreRecordError> {
    if !(WALLET_STORE_RECORD_OVERHEAD_BYTES..=WALLET_STORE_RECORD_MAX_SEALED_BYTES)
        .contains(&sealed.len())
    {
        return Err(WalletStoreRecordError::Size);
    }
    let context = context(chain_id, genesis_id, account, record_id)?;
    let key = key(root, account, &context)?;
    open_state(&key, &context, sealed).ok_or(WalletStoreRecordError::Authentication)
}

#[cfg(test)]
mod tests;

mod finality_guard;
pub use finality_guard::{open_wallet_finality_guard, seal_wallet_finality_guard};
