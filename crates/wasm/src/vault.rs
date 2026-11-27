use tenrai_auth::sealed_secret::{self, SealedSecretError, WALLET_SEED_FORMAT};

use crate::error::ApiError;

const ENTROPY_BYTES: usize = 32;
const MAX_PASSWORD_BYTES: usize = 4_096;

pub(crate) fn seal(entropy: &[u8], password: &[u8]) -> Result<Vec<u8>, ApiError> {
    if entropy.len() != ENTROPY_BYTES {
        return Err(ApiError::Mnemonic);
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::Vault);
    }
    sealed_secret::seal(password, WALLET_SEED_FORMAT, entropy).map_err(|_| ApiError::Vault)
}

pub(crate) fn open(sealed: &[u8], password: &[u8]) -> Result<Vec<u8>, ApiError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ApiError::Unlock);
    }
    match sealed_secret::open(sealed, password, WALLET_SEED_FORMAT) {
        Ok(entropy) => Ok(entropy.to_vec()),
        Err(SealedSecretError::Unlock) => Err(ApiError::Unlock),
        Err(_) => Err(ApiError::WalletFile),
    }
}
