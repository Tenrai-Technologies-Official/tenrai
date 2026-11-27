use super::private_file::{
    install_private_file, open_private_file, validate_private_file, validate_private_metadata,
};
use rand_core::{OsRng, RngCore};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};
use tenrai_auth::{ML_DSA65_KEYGEN_SEED_BYTES, MlDsa65KeygenSeed};
use zeroize::Zeroizing;

const NETWORK_DIRECTORY: &str = "network";
const MLDSA_IDENTITY_FILE: &str = "mldsa65.seed";
const VALIDATOR_OVERLAY_DIRECTORY: &str = "validator-overlay";

/// Loads the node authentication seed or creates it once with OS randomness.
pub fn load_or_create_mldsa_identity(data_dir: &Path) -> io::Result<MlDsa65KeygenSeed> {
    load_or_create_mldsa_identity_for_role(data_dir, NodeAuthIdentityRole::Public)
}

pub(crate) fn load_or_create_validator_overlay_mldsa_identity(
    data_dir: &Path,
) -> io::Result<MlDsa65KeygenSeed> {
    load_or_create_mldsa_identity_for_role(data_dir, NodeAuthIdentityRole::ValidatorOverlay)
}

fn load_or_create_mldsa_identity_for_role(
    data_dir: &Path,
    role: NodeAuthIdentityRole,
) -> io::Result<MlDsa65KeygenSeed> {
    let path = role.path(data_dir);
    match load_mldsa_identity(&path, role.label()) {
        Ok(seed) => Ok(seed),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            create_mldsa_identity(&path, role.label())
        }
        Err(error) => Err(error),
    }
}

pub fn mldsa_identity_path(data_dir: &Path) -> PathBuf {
    NodeAuthIdentityRole::Public.path(data_dir)
}

#[cfg(test)]
fn validator_overlay_mldsa_identity_path(data_dir: &Path) -> PathBuf {
    NodeAuthIdentityRole::ValidatorOverlay.path(data_dir)
}

fn load_mldsa_identity(path: &Path, label: &'static str) -> io::Result<MlDsa65KeygenSeed> {
    validate_identity_metadata(&fs::symlink_metadata(path)?, label)?;
    let mut file = open_private_file(path)?;
    validate_open_identity(&file, &file.metadata()?, label)?;
    validate_identity_metadata(&fs::symlink_metadata(path)?, label)?;

    let mut bytes = Zeroizing::new([0_u8; ML_DSA65_KEYGEN_SEED_BYTES]);
    file.read_exact(&mut *bytes)?;
    let mut trailing = [0_u8; 1];
    if file.read(&mut trailing)? != 0 {
        return Err(invalid_data("ML-DSA node identity has an invalid length"));
    }
    Ok(MlDsa65KeygenSeed::from_bytes(*bytes))
}

fn create_mldsa_identity(path: &Path, label: &'static str) -> io::Result<MlDsa65KeygenSeed> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid_data(format!("{label} has no parent directory")))?;
    fs::create_dir_all(parent)?;

    let mut bytes = Zeroizing::new([0_u8; ML_DSA65_KEYGEN_SEED_BYTES]);
    OsRng
        .try_fill_bytes(&mut *bytes)
        .map_err(|_| io::Error::other("operating system randomness is unavailable"))?;

    if !install_private_file(path, &bytes[..])? {
        return load_mldsa_identity(path, label);
    }
    Ok(MlDsa65KeygenSeed::from_bytes(*bytes))
}

#[derive(Clone, Copy)]
enum NodeAuthIdentityRole {
    Public,
    ValidatorOverlay,
}

impl NodeAuthIdentityRole {
    fn path(self, data_dir: &Path) -> PathBuf {
        let network = data_dir.join(NETWORK_DIRECTORY);
        match self {
            Self::Public => network.join(MLDSA_IDENTITY_FILE),
            Self::ValidatorOverlay => network
                .join(VALIDATOR_OVERLAY_DIRECTORY)
                .join(MLDSA_IDENTITY_FILE),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Public => "ML-DSA node identity",
            Self::ValidatorOverlay => "validator overlay ML-DSA node identity",
        }
    }
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn validate_identity_metadata(metadata: &fs::Metadata, label: &'static str) -> io::Result<()> {
    validate_private_metadata(metadata, label)?;
    if metadata.len() != ML_DSA65_KEYGEN_SEED_BYTES as u64 {
        return Err(invalid_data(format!("{label} has an invalid length")));
    }
    Ok(())
}

fn validate_open_identity(
    file: &File,
    metadata: &fs::Metadata,
    label: &'static str,
) -> io::Result<()> {
    if metadata.len() != ML_DSA65_KEYGEN_SEED_BYTES as u64 {
        return Err(invalid_data(format!("{label} has an invalid length")));
    }
    validate_private_file(file, metadata, label)
}

#[cfg(test)]
mod tests;
