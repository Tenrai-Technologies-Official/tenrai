use super::{bootstrap::ChainStore, engine::CommitteeSeat};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
};
use tenrai_auth::{
    MlDsa65KeygenSeed, SealedSecretError, read_heartbeat_fee_key_file, read_validator_key_file,
};
use tenrai_traidag_storage::FinalizedStateStoreError;
use thiserror::Error;
use zeroize::Zeroizing;

const MAX_VALIDATOR_KEY_FILE_BYTES: u64 = 1_024;
const MAX_VALIDATOR_PASSWORD_FILE_BYTES: u64 = 4_096;

/// Loads one local validator key and binds it to the current successor committee.
pub fn load_validator_seat(
    chain: &ChainStore,
    key_path: impl AsRef<Path>,
    password_path: impl AsRef<Path>,
) -> Result<CommitteeSeat, ValidatorKeyError> {
    let seed = load_validator_seed(key_path, password_path)?;
    committee_seat(chain, seed)
}

/// Reads an encrypted validator signing key and its local password file.
pub fn load_validator_seed(
    key_path: impl AsRef<Path>,
    password_path: impl AsRef<Path>,
) -> Result<MlDsa65KeygenSeed, ValidatorKeyError> {
    let key = open_private_regular(
        key_path.as_ref(),
        MAX_VALIDATOR_KEY_FILE_BYTES,
        "validator key file",
    )?;
    let password = read_password_file(password_path.as_ref(), "validator key password file")?;
    read_validator_key_file(key, &password).map_err(ValidatorKeyError::Key)
}

/// Reads the dedicated hot key that pays validator heartbeat fees.
pub fn load_heartbeat_fee_seed(
    key_path: impl AsRef<Path>,
    password_path: impl AsRef<Path>,
) -> Result<MlDsa65KeygenSeed, ValidatorKeyError> {
    let key = open_private_regular(
        key_path.as_ref(),
        MAX_VALIDATOR_KEY_FILE_BYTES,
        "heartbeat fee key file",
    )?;
    let password = read_password_file(password_path.as_ref(), "heartbeat fee key password file")?;
    read_heartbeat_fee_key_file(key, &password).map_err(ValidatorKeyError::HeartbeatFeeKey)
}

/// Matches one private key to the committee that signs the next cut.
pub fn committee_seat(
    chain: &ChainStore,
    seed: MlDsa65KeygenSeed,
) -> Result<CommitteeSeat, ValidatorKeyError> {
    let key = seed.public_key();
    let committee = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())?
        .successor_committee()?;
    let mut matches = committee
        .active()
        .iter()
        .enumerate()
        .filter(|(_, validator)| validator.consensus_public_key == *key.as_bytes());
    let Some((index, _)) = matches.next() else {
        return Err(ValidatorKeyError::NoActiveSeat);
    };
    if matches.next().is_some() {
        return Err(ValidatorKeyError::MultipleActiveSeats);
    }
    let signer_index = u32::try_from(index).map_err(|_| ValidatorKeyError::SignerIndex)?;
    Ok(CommitteeSeat { signer_index, seed })
}

fn open_private_regular(
    path: &Path,
    maximum: u64,
    name: &'static str,
) -> Result<File, ValidatorKeyError> {
    let linked = fs::symlink_metadata(path)
        .map_err(|source| ValidatorKeyError::Metadata { name, source })?;
    if !linked.file_type().is_file() {
        return Err(ValidatorKeyError::NotRegularFile { name });
    }
    let file = tenrai_platform::open_private_read_file(path)
        .map_err(|source| ValidatorKeyError::Open { name, source })?;
    let metadata = file
        .metadata()
        .map_err(|source| ValidatorKeyError::Metadata { name, source })?;
    if !metadata.is_file() {
        return Err(ValidatorKeyError::NotRegularFile { name });
    }
    let actual = metadata.len();
    if actual > maximum {
        return Err(ValidatorKeyError::Length {
            name,
            maximum,
            actual,
        });
    }
    tenrai_platform::validate_private_file(&file)
        .map_err(|source| ValidatorKeyError::InsecurePermissions { name, source })?;
    Ok(file)
}

fn read_password_file(
    path: &Path,
    name: &'static str,
) -> Result<Zeroizing<Vec<u8>>, ValidatorKeyError> {
    let file = open_private_regular(path, MAX_VALIDATOR_PASSWORD_FILE_BYTES, name)?;
    let mut bytes = Zeroizing::new(Vec::new());
    let mut bounded = file.take(MAX_VALIDATOR_PASSWORD_FILE_BYTES.saturating_add(1));
    bounded
        .read_to_end(&mut bytes)
        .map_err(|source| ValidatorKeyError::Read { name, source })?;
    if bytes.len() > MAX_VALIDATOR_PASSWORD_FILE_BYTES as usize {
        return Err(ValidatorKeyError::Length {
            name,
            maximum: MAX_VALIDATOR_PASSWORD_FILE_BYTES,
            actual: bytes.len() as u64,
        });
    }
    if bytes.ends_with(b"\r\n") {
        let length = bytes.len();
        bytes.truncate(length - 2);
    } else if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    (!bytes.is_empty())
        .then_some(bytes)
        .ok_or(ValidatorKeyError::EmptyPassword { name })
}

#[derive(Debug, Error)]
pub enum ValidatorKeyError {
    #[error("cannot inspect {name}: {source}")]
    Metadata {
        name: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("{name} must identify a regular file")]
    NotRegularFile { name: &'static str },
    #[error("{name} has unsafe local access controls: {source}")]
    InsecurePermissions {
        name: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("{name} exceeds {maximum} bytes, found {actual}")]
    Length {
        name: &'static str,
        maximum: u64,
        actual: u64,
    },
    #[error("cannot open {name}: {source}")]
    Open {
        name: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("cannot read {name}: {source}")]
    Read {
        name: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("{name} is empty")]
    EmptyPassword { name: &'static str },
    #[error("cannot unlock the validator key")]
    Key(#[source] SealedSecretError),
    #[error("cannot unlock the heartbeat fee key")]
    HeartbeatFeeKey(#[source] SealedSecretError),
    #[error("the validator key does not match an active committee seat")]
    NoActiveSeat,
    #[error("the validator key matches more than one active committee seat")]
    MultipleActiveSeats,
    #[error("the committee seat index exceeds the wire format")]
    SignerIndex,
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
}

#[cfg(test)]
#[path = "../tests/finality/validator_key.rs"]
mod tests;
