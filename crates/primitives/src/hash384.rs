use sha2::{Digest, Sha384};
use thiserror::Error;

/// A fixed 384-bit protocol identifier or commitment.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Hash384(pub [u8; 48]);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Hash384ParseError {
    #[error("hash must be 48 bytes encoded as 96 hexadecimal characters")]
    WrongLength,
    #[error("hash is not valid hexadecimal")]
    InvalidHex,
}

impl Hash384 {
    pub const ZERO: Self = Self([0; 48]);

    pub fn from_hex(value: &str) -> Result<Self, Hash384ParseError> {
        if value.len() != 96 {
            return Err(Hash384ParseError::WrongLength);
        }
        let bytes = hex::decode(value).map_err(|_| Hash384ParseError::InvalidHex)?;
        let mut result = [0; 48];
        result.copy_from_slice(&bytes);
        Ok(Self(result))
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    pub const fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
}

impl Default for Hash384 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl core::fmt::Display for Hash384 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

/// Hashes canonical fields under one literal ASCII domain.
pub fn sha384_domain_hash(domain: &[u8], parts: &[&[u8]]) -> Hash384 {
    const _: () = assert!(usize::BITS <= u64::BITS);
    let domain_length =
        u16::try_from(domain.len()).expect("commitment domains are literals below 64 KiB");
    let mut digest = Sha384::new();
    digest.update(domain_length.to_be_bytes());
    digest.update(domain);
    digest.update((parts.len() as u64).to_be_bytes());
    for part in parts {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    Hash384(digest.finalize().into())
}

#[cfg(test)]
mod tests;
