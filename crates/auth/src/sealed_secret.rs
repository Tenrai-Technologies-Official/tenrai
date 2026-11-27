use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand_core::{OsRng, RngCore};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const MIN_SECRET_PASSWORD_BYTES: usize = 12;
pub const ARGON2ID_MEMORY_KIB: u32 = 65_536;
pub const ARGON2ID_ITERATIONS: u32 = 3;
pub const ARGON2ID_PARALLELISM: u32 = 1;
pub const ARGON2ID_SALT_BYTES: usize = 16;
pub const ARGON2ID_KEY_BYTES: usize = 32;

/// The wallet seed file shared by the command-line wallet and the web wallet.
pub const WALLET_SEED_FORMAT: SealedSecretFormat = SealedSecretFormat::new(b"TRAISEED1", 32, 1_024);

const VERSION: u16 = 1;
const SALT_BYTES: usize = ARGON2ID_SALT_BYTES;
const NONCE_BYTES: usize = 24;
const AEAD_TAG_BYTES: usize = 16;

/// Format binding for a small encrypted local secret.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealedSecretFormat {
    magic: &'static [u8],
    plaintext_bytes: usize,
    maximum_file_bytes: usize,
}

impl SealedSecretFormat {
    pub const fn new(
        magic: &'static [u8],
        plaintext_bytes: usize,
        maximum_file_bytes: usize,
    ) -> Self {
        Self {
            magic,
            plaintext_bytes,
            maximum_file_bytes,
        }
    }
}

#[derive(Debug, Error)]
pub enum SealedSecretError {
    #[error("secret file already exists")]
    Exists,
    #[error("secret file is malformed or uses an unsupported format")]
    Malformed,
    #[error("secret password is incorrect or the file was modified")]
    Unlock,
    #[error("secret file cryptography failed")]
    Crypto,
    #[error("new secret passwords must contain at least {MIN_SECRET_PASSWORD_BYTES} bytes")]
    WeakPassword,
    #[error("secret file I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

pub fn validate_password(password: &[u8]) -> Result<(), SealedSecretError> {
    (password.len() >= MIN_SECRET_PASSWORD_BYTES)
        .then_some(())
        .ok_or(SealedSecretError::WeakPassword)
}

pub fn read(
    path: impl AsRef<Path>,
    password: &[u8],
    format: SealedSecretFormat,
) -> Result<Zeroizing<Vec<u8>>, SealedSecretError> {
    read_file(
        tenrai_platform::open_private_read_file(path.as_ref())?,
        password,
        format,
    )
}

pub fn read_file(
    file: File,
    password: &[u8],
    format: SealedSecretFormat,
) -> Result<Zeroizing<Vec<u8>>, SealedSecretError> {
    validate_format(format)?;
    let metadata = file.metadata()?;
    tenrai_platform::validate_private_file(&file)?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > format.maximum_file_bytes as u64
    {
        return Err(SealedSecretError::Malformed);
    }
    let capacity = usize::try_from(metadata.len()).map_err(|_| SealedSecretError::Malformed)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    let maximum =
        u64::try_from(format.maximum_file_bytes).map_err(|_| SealedSecretError::Malformed)?;
    let mut bounded = file.take(maximum.saturating_add(1));
    bounded.read_to_end(&mut bytes)?;
    if bytes.len() > format.maximum_file_bytes {
        return Err(SealedSecretError::Malformed);
    }
    open(&bytes, password, format)
}

pub fn write_new(
    path: impl AsRef<Path>,
    password: &[u8],
    format: SealedSecretFormat,
    plaintext: &[u8],
) -> Result<(), SealedSecretError> {
    let sealed = seal(password, format, plaintext)?;
    let mut file = create_private_file(path.as_ref())?;
    file.write_all(&sealed)?;
    file.sync_all()?;
    Ok(())
}

pub fn seal(
    password: &[u8],
    format: SealedSecretFormat,
    plaintext: &[u8],
) -> Result<Vec<u8>, SealedSecretError> {
    validate_format(format)?;
    validate_password(password)?;
    if plaintext.len() != format.plaintext_bytes {
        return Err(SealedSecretError::Malformed);
    }

    let ciphertext_bytes = plaintext
        .len()
        .checked_add(AEAD_TAG_BYTES)
        .ok_or(SealedSecretError::Malformed)?;
    let mut salt = [0_u8; SALT_BYTES];
    let mut nonce = [0_u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let mut output = Vec::with_capacity(header_bytes(format.magic.len()) + ciphertext_bytes);
    output.extend_from_slice(format.magic);
    output.extend_from_slice(&VERSION.to_le_bytes());
    output.extend_from_slice(&salt);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(
        &u32::try_from(ciphertext_bytes)
            .map_err(|_| SealedSecretError::Malformed)?
            .to_le_bytes(),
    );
    let key = derive_argon2id_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &output,
            },
        )
        .map_err(|_| SealedSecretError::Crypto)?;
    output.extend_from_slice(&ciphertext);
    (output.len() <= format.maximum_file_bytes)
        .then_some(output)
        .ok_or(SealedSecretError::Malformed)
}

pub fn open(
    bytes: &[u8],
    password: &[u8],
    format: SealedSecretFormat,
) -> Result<Zeroizing<Vec<u8>>, SealedSecretError> {
    validate_format(format)?;
    let minimum = header_bytes(format.magic.len());
    if bytes.len() < minimum || !bytes.starts_with(format.magic) {
        return Err(SealedSecretError::Malformed);
    }

    let mut offset = format.magic.len();
    let version = u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or(SealedSecretError::Malformed)?
            .try_into()
            .map_err(|_| SealedSecretError::Malformed)?,
    );
    offset += 2;
    if version != VERSION {
        return Err(SealedSecretError::Malformed);
    }
    let salt: [u8; SALT_BYTES] = bytes
        .get(offset..offset + SALT_BYTES)
        .ok_or(SealedSecretError::Malformed)?
        .try_into()
        .map_err(|_| SealedSecretError::Malformed)?;
    offset += SALT_BYTES;
    let nonce: [u8; NONCE_BYTES] = bytes
        .get(offset..offset + NONCE_BYTES)
        .ok_or(SealedSecretError::Malformed)?
        .try_into()
        .map_err(|_| SealedSecretError::Malformed)?;
    offset += NONCE_BYTES;
    let ciphertext_bytes = u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or(SealedSecretError::Malformed)?
            .try_into()
            .map_err(|_| SealedSecretError::Malformed)?,
    ) as usize;
    offset += 4;
    let expected = format
        .plaintext_bytes
        .checked_add(AEAD_TAG_BYTES)
        .ok_or(SealedSecretError::Malformed)?;
    if ciphertext_bytes != expected || offset.checked_add(ciphertext_bytes) != Some(bytes.len()) {
        return Err(SealedSecretError::Malformed);
    }

    let key = derive_argon2id_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &bytes[offset..],
                aad: &bytes[..offset],
            },
        )
        .map_err(|_| SealedSecretError::Unlock)?;
    (plaintext.len() == format.plaintext_bytes)
        .then_some(Zeroizing::new(plaintext))
        .ok_or(SealedSecretError::Malformed)
}

fn validate_format(format: SealedSecretFormat) -> Result<(), SealedSecretError> {
    let header = header_bytes(format.magic.len());
    let minimum = format
        .plaintext_bytes
        .checked_add(AEAD_TAG_BYTES)
        .and_then(|ciphertext| header.checked_add(ciphertext))
        .ok_or(SealedSecretError::Malformed)?;
    (!format.magic.is_empty()
        && format.plaintext_bytes != 0
        && format.maximum_file_bytes >= minimum)
        .then_some(())
        .ok_or(SealedSecretError::Malformed)
}

fn header_bytes(magic_bytes: usize) -> usize {
    magic_bytes + 2 + SALT_BYTES + NONCE_BYTES + 4
}

fn create_private_file(path: &Path) -> Result<File, SealedSecretError> {
    tenrai_platform::create_private_file(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            SealedSecretError::Exists
        } else {
            SealedSecretError::Io(error)
        }
    })
}

/// Derives the fixed Argon2id profile used for password-protected secrets.
pub fn derive_argon2id_key(
    password: &[u8],
    salt: &[u8; SALT_BYTES],
) -> Result<Zeroizing<[u8; ARGON2ID_KEY_BYTES]>, SealedSecretError> {
    let params = Params::new(
        ARGON2ID_MEMORY_KIB,
        ARGON2ID_ITERATIONS,
        ARGON2ID_PARALLELISM,
        Some(ARGON2ID_KEY_BYTES),
    )
    .map_err(|_| SealedSecretError::Crypto)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = Zeroizing::new([0_u8; ARGON2ID_KEY_BYTES]);
    argon
        .hash_password_into(password, salt, &mut *output)
        .map_err(|_| SealedSecretError::Crypto)?;
    Ok(output)
}

#[cfg(test)]
mod tests;
