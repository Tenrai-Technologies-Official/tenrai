use crate::{
    MlDsa65KeygenSeed,
    sealed_mldsa_key::{read_seed, read_seed_file, write_seed},
    sealed_secret::{SealedSecretError, SealedSecretFormat},
};
use std::{fs::File, path::Path};

const HEARTBEAT_FEE_KEY_FORMAT: SealedSecretFormat =
    SealedSecretFormat::new(b"TRAIHBF1", 32, 1_024);

/// Writes the dedicated hot key used to fund validator heartbeats.
pub fn write_heartbeat_fee_key(
    path: impl AsRef<Path>,
    password: &[u8],
    seed: &MlDsa65KeygenSeed,
) -> Result<(), SealedSecretError> {
    write_seed(path, password, HEARTBEAT_FEE_KEY_FORMAT, seed)
}

/// Reads the dedicated hot key used to fund validator heartbeats.
pub fn read_heartbeat_fee_key(
    path: impl AsRef<Path>,
    password: &[u8],
) -> Result<MlDsa65KeygenSeed, SealedSecretError> {
    read_seed(path, password, HEARTBEAT_FEE_KEY_FORMAT)
}

pub fn read_heartbeat_fee_key_file(
    file: File,
    password: &[u8],
) -> Result<MlDsa65KeygenSeed, SealedSecretError> {
    read_seed_file(file, password, HEARTBEAT_FEE_KEY_FORMAT)
}

#[cfg(test)]
mod tests;
