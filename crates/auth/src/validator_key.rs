use crate::{
    MlDsa65KeygenSeed,
    sealed_mldsa_key::{read_seed, read_seed_file, write_seed},
    sealed_secret::{SealedSecretError, SealedSecretFormat},
};
use std::{fs::File, path::Path};

const VALIDATOR_KEY_FORMAT: SealedSecretFormat = SealedSecretFormat::new(b"TRAIVAL1", 32, 1_024);

/// Writes a password-protected ML-DSA validator signing seed.
pub fn write_validator_key(
    path: impl AsRef<Path>,
    password: &[u8],
    seed: &MlDsa65KeygenSeed,
) -> Result<(), SealedSecretError> {
    write_seed(path, password, VALIDATOR_KEY_FORMAT, seed)
}

/// Reads a password-protected ML-DSA validator signing seed.
pub fn read_validator_key(
    path: impl AsRef<Path>,
    password: &[u8],
) -> Result<MlDsa65KeygenSeed, SealedSecretError> {
    read_seed(path, password, VALIDATOR_KEY_FORMAT)
}

pub fn read_validator_key_file(
    file: File,
    password: &[u8],
) -> Result<MlDsa65KeygenSeed, SealedSecretError> {
    read_seed_file(file, password, VALIDATOR_KEY_FORMAT)
}

#[cfg(test)]
mod tests;
