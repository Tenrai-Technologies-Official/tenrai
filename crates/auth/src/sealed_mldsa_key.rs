use crate::{
    MlDsa65KeygenSeed,
    sealed_secret::{SealedSecretError, SealedSecretFormat, read_file, write_new},
};
use std::{fs::File, path::Path};

pub(crate) fn write_seed(
    path: impl AsRef<Path>,
    password: &[u8],
    format: SealedSecretFormat,
    seed: &MlDsa65KeygenSeed,
) -> Result<(), SealedSecretError> {
    write_new(path, password, format, seed.as_bytes())
}

pub(crate) fn read_seed(
    path: impl AsRef<Path>,
    password: &[u8],
    format: SealedSecretFormat,
) -> Result<MlDsa65KeygenSeed, SealedSecretError> {
    read_seed_file(
        tenrai_platform::open_private_read_file(path.as_ref())?,
        password,
        format,
    )
}

pub(crate) fn read_seed_file(
    file: File,
    password: &[u8],
    format: SealedSecretFormat,
) -> Result<MlDsa65KeygenSeed, SealedSecretError> {
    let bytes = read_file(file, password, format)?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| SealedSecretError::Malformed)?;
    Ok(MlDsa65KeygenSeed::from_bytes(seed))
}
