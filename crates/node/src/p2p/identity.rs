use crate::identity::private_file::{
    install_private_file, open_private_file, validate_private_file, validate_private_metadata,
};
use libp2p::{
    PeerId,
    identity::{KeyType, Keypair},
};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const NETWORK_DIRECTORY: &str = "network";
const HOST_KEY_FILE: &str = "host.key";
const VALIDATOR_OVERLAY_DIRECTORY: &str = "validator-overlay";
const MAX_HOST_KEY_BYTES: u64 = 4 * 1024;

pub(super) fn load_or_create_host_key(data_dir: &Path) -> io::Result<Keypair> {
    load_or_create_host_key_for_role(data_dir, HostKeyRole::Public)
}

pub(super) fn load_or_create_validator_overlay_host_key(data_dir: &Path) -> io::Result<Keypair> {
    load_or_create_host_key_for_role(data_dir, HostKeyRole::ValidatorOverlay)
}

fn load_or_create_host_key_for_role(data_dir: &Path, role: HostKeyRole) -> io::Result<Keypair> {
    let path = role.path(data_dir);
    match load_host_key(&path, role.label()) {
        Ok(key) => Ok(key),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            create_host_key(&path, role.label())
        }
        Err(error) => Err(error),
    }
}

pub(super) fn validator_overlay_directory(data_dir: &Path) -> PathBuf {
    data_dir
        .join(NETWORK_DIRECTORY)
        .join(VALIDATOR_OVERLAY_DIRECTORY)
}

pub(super) fn peer_id(key: &Keypair) -> PeerId {
    PeerId::from(key.public())
}

pub fn host_key_path(data_dir: &Path) -> PathBuf {
    HostKeyRole::Public.path(data_dir)
}

#[cfg(test)]
fn validator_overlay_host_key_path(data_dir: &Path) -> PathBuf {
    HostKeyRole::ValidatorOverlay.path(data_dir)
}

fn load_host_key(path: &Path, label: &'static str) -> io::Result<Keypair> {
    validate_private_metadata(&fs::symlink_metadata(path)?, label)?;
    let mut file = open_private_file(path)?;
    let metadata = file.metadata()?;
    validate_private_file(&file, &metadata, label)?;
    validate_private_metadata(&fs::symlink_metadata(path)?, label)?;
    if metadata.len() == 0 || metadata.len() > MAX_HOST_KEY_BYTES {
        return Err(invalid_data(format!("{label} has an invalid length")));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)?;
    let key = Keypair::from_protobuf_encoding(&bytes)
        .map_err(|_| invalid_data(format!("{label} is malformed")))?;
    ensure_ed25519(&key, label)?;
    Ok(key)
}

fn create_host_key(path: &Path, label: &'static str) -> io::Result<Keypair> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid_data(format!("{label} has no parent directory")))?;
    fs::create_dir_all(parent)?;
    let key = Keypair::generate_ed25519();
    let bytes = key
        .to_protobuf_encoding()
        .map_err(|_| invalid_data(format!("could not encode {label}")))?;
    if !install_private_file(path, &bytes)? {
        return load_host_key(path, label);
    }
    Ok(key)
}

#[derive(Clone, Copy)]
enum HostKeyRole {
    Public,
    ValidatorOverlay,
}

impl HostKeyRole {
    fn path(self, data_dir: &Path) -> PathBuf {
        let network = data_dir.join(NETWORK_DIRECTORY);
        match self {
            Self::Public => network.join(HOST_KEY_FILE),
            Self::ValidatorOverlay => network
                .join(VALIDATOR_OVERLAY_DIRECTORY)
                .join(HOST_KEY_FILE),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Public => "network host key",
            Self::ValidatorOverlay => "validator overlay host key",
        }
    }
}

fn ensure_ed25519(key: &Keypair, label: &'static str) -> io::Result<()> {
    (key.key_type() == KeyType::Ed25519)
        .then_some(())
        .ok_or_else(|| invalid_data(format!("{label} must use ed25519")))
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

#[cfg(test)]
#[path = "tests/transport/identity.rs"]
mod tests;
