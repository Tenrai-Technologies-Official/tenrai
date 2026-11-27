use bip39::{Language, Mnemonic};
use tenrai_auth::{
    ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65PublicKey, Mldsa65DerivationPath, WalletRoot,
    derive_mldsa65_keygen_seed,
};
use tenrai_wire::{
    OPERATION_CONTEXT, POSSESSION_CONTEXT, SPEND_CONTEXT, TransactionBody,
    VALIDATOR_HEARTBEAT_CONTEXT,
};
use zeroize::Zeroize;

use crate::error::ApiError;

const MAX_PHRASE_BYTES: usize = 512;
const AUTHORIZATION_MESSAGE_BYTES: usize = 48;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SigningPurpose {
    Spend,
    Operation,
    Possession,
    Validator,
}

impl SigningPurpose {
    pub(crate) fn parse(value: &str) -> Result<Self, ApiError> {
        match value {
            "spend" => Ok(Self::Spend),
            "operation" => Ok(Self::Operation),
            "possession" => Ok(Self::Possession),
            "validator" => Ok(Self::Validator),
            _ => Err(ApiError::Field("purpose")),
        }
    }

    const fn context(self) -> &'static [u8] {
        match self {
            Self::Spend => SPEND_CONTEXT,
            Self::Operation => OPERATION_CONTEXT,
            Self::Possession => POSSESSION_CONTEXT,
            Self::Validator => VALIDATOR_HEARTBEAT_CONTEXT,
        }
    }
}

pub fn mnemonic_from_entropy(entropy: &[u8]) -> Result<String, ApiError> {
    validate_entropy(entropy)?;
    Mnemonic::from_entropy_in(Language::English, entropy)
        .map(|mnemonic| mnemonic.to_string())
        .map_err(|_| ApiError::Mnemonic)
}

pub fn mnemonic_word_list() -> String {
    Language::English.word_list().join(" ")
}

pub fn mnemonic_entropy(phrase: &str) -> Result<Vec<u8>, ApiError> {
    if phrase.is_empty() || phrase.len() > MAX_PHRASE_BYTES {
        return Err(ApiError::Mnemonic);
    }
    let mnemonic = Mnemonic::parse_in(Language::English, phrase).map_err(|_| ApiError::Mnemonic)?;
    let entropy = mnemonic.to_entropy();
    validate_entropy(&entropy)?;
    Ok(entropy)
}

pub fn wallet_root(entropy: &[u8], passphrase: &str) -> Result<WalletRoot, ApiError> {
    validate_entropy(entropy)?;
    WalletRoot::new(entropy, passphrase).map_err(|_| ApiError::Derivation)
}

pub fn wallet_fingerprint(root: &WalletRoot) -> Result<String, ApiError> {
    let public_key = derive_wallet_public_key(root, "0", "receive", "0")?;
    Ok(tenrai_auth::wallet_fingerprint(&public_key))
}

pub fn derive_wallet_public_key(
    root: &WalletRoot,
    account: &str,
    branch: &str,
    index: &str,
) -> Result<MlDsa65PublicKey, ApiError> {
    let seed = wallet_seed(root, account, branch, index)?;
    Ok(seed.public_key())
}

pub(crate) fn sign_wallet_authorization(
    root: &WalletRoot,
    account: &str,
    branch: &str,
    index: &str,
    message: &[u8],
    purpose: SigningPurpose,
) -> Result<Vec<u8>, ApiError> {
    if message.len() != AUTHORIZATION_MESSAGE_BYTES {
        return Err(ApiError::Field("authorization_message"));
    }
    let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
    getrandom::getrandom(&mut randomness).map_err(|_| ApiError::Authorization)?;
    let seed = wallet_seed(root, account, branch, index)?;
    let signature = seed.sign(message, purpose.context(), randomness);
    randomness.zeroize();
    signature
        .map(|signature| signature.to_bytes().to_vec())
        .map_err(|_| ApiError::Authorization)
}

pub(crate) fn sign_possession(
    root: &WalletRoot,
    account: &str,
    branch: &str,
    index: &str,
    body: &TransactionBody,
) -> Result<Vec<u8>, ApiError> {
    let expected_key = body
        .operation()
        .and_then(|operation| operation.possession_public_key())
        .ok_or(ApiError::Operation)?;
    let public_key = derive_wallet_public_key(root, account, branch, index)?;
    if public_key.as_bytes() != expected_key {
        return Err(ApiError::Authorization);
    }
    let message = body.proof_of_possession_message();
    sign_wallet_authorization(
        root,
        account,
        branch,
        index,
        message.as_bytes(),
        SigningPurpose::Possession,
    )
}

#[cfg(test)]
fn sign_wallet_authorization_with_randomness(
    root: &WalletRoot,
    account: &str,
    branch: &str,
    index: &str,
    message: &[u8],
    purpose: SigningPurpose,
    randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
) -> Result<Vec<u8>, ApiError> {
    if message.len() != AUTHORIZATION_MESSAGE_BYTES {
        return Err(ApiError::Field("authorization_message"));
    }
    let seed = wallet_seed(root, account, branch, index)?;
    seed.sign(message, purpose.context(), randomness)
        .map(|signature| signature.to_bytes().to_vec())
        .map_err(|_| ApiError::Authorization)
}

pub(crate) fn wallet_seed(
    root: &WalletRoot,
    account: &str,
    branch: &str,
    index: &str,
) -> Result<tenrai_auth::MlDsa65KeygenSeed, ApiError> {
    let account = parse_path_component(account)?;
    let index = parse_path_component(index)?;
    let branch = match branch {
        "receive" => 0,
        "change" => 1,
        _ => return Err(ApiError::Derivation),
    };
    let path =
        Mldsa65DerivationPath::new(account, branch, index).map_err(|_| ApiError::Derivation)?;
    derive_mldsa65_keygen_seed(root, path).map_err(|_| ApiError::Derivation)
}

fn validate_entropy(entropy: &[u8]) -> Result<(), ApiError> {
    if entropy.len() == 32 {
        Ok(())
    } else {
        Err(ApiError::Mnemonic)
    }
}

fn parse_path_component(value: &str) -> Result<u32, ApiError> {
    if value.is_empty()
        || value.len() > 10
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(ApiError::Derivation);
    }
    let value = value.parse::<u32>().map_err(|_| ApiError::Derivation)?;
    if value >= tenrai_auth::HARDENED_COMPONENT_LIMIT {
        return Err(ApiError::Derivation);
    }
    Ok(value)
}

#[cfg(test)]
#[path = "tests/hd.rs"]
mod tests;
