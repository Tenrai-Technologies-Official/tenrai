use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::{fmt, str::FromStr};
use tenrai_primitives::{
    Hash384, Hash384ParseError, MLDSA65_PUBLIC_KEY_BYTES, SPEND_LOCK_COMMITMENT_BYTES,
};
use thiserror::Error;

pub const HASH384_HEX_LENGTH: usize = 96;
pub const NODE_IDENTITY_HEX_LENGTH: usize = 64;
pub const MLDSA65_PUBLIC_KEY_HEX_LENGTH: usize = MLDSA65_PUBLIC_KEY_BYTES * 2;
pub const SPEND_LOCK_COMMITMENT_HEX_LENGTH: usize = SPEND_LOCK_COMMITMENT_BYTES * 2;

/// Canonical lowercase hexadecimal bytes with a fixed protocol length.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalHex<const BYTE_LENGTH: usize>(Box<[u8; BYTE_LENGTH]>);

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum CanonicalHexError {
    #[error("hex value has the wrong length")]
    WrongLength,
    #[error("hex value contains invalid characters")]
    InvalidHex,
    #[error("hex value must use canonical lowercase hexadecimal")]
    NonCanonical,
}

pub type NodeIdentityHex = CanonicalHex<32>;
pub type Mldsa65PublicKeyHex = CanonicalHex<MLDSA65_PUBLIC_KEY_BYTES>;
pub type SpendLockCommitmentHex = CanonicalHex<SPEND_LOCK_COMMITMENT_BYTES>;

impl<const BYTE_LENGTH: usize> CanonicalHex<BYTE_LENGTH> {
    pub fn from_bytes(bytes: [u8; BYTE_LENGTH]) -> Self {
        Self(Box::new(bytes))
    }

    pub fn parse(value: &str) -> Result<Self, CanonicalHexError> {
        let expected = BYTE_LENGTH
            .checked_mul(2)
            .ok_or(CanonicalHexError::WrongLength)?;
        if value.len() != expected {
            return Err(CanonicalHexError::WrongLength);
        }
        let mut bytes = Box::new([0_u8; BYTE_LENGTH]);
        hex::decode_to_slice(value, bytes.as_mut()).map_err(|_| CanonicalHexError::InvalidHex)?;
        if hex::encode(bytes.as_ref()) != value {
            return Err(CanonicalHexError::NonCanonical);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; BYTE_LENGTH] {
        self.0.as_ref()
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0.as_ref())
    }
}

impl<const BYTE_LENGTH: usize> FromStr for CanonicalHex<BYTE_LENGTH> {
    type Err = CanonicalHexError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl<const BYTE_LENGTH: usize> fmt::Debug for CanonicalHex<BYTE_LENGTH> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalHex")
            .field("bytes", &BYTE_LENGTH)
            .finish_non_exhaustive()
    }
}

impl<const BYTE_LENGTH: usize> fmt::Display for CanonicalHex<BYTE_LENGTH> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl<const BYTE_LENGTH: usize> Serialize for CanonicalHex<BYTE_LENGTH> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de, const BYTE_LENGTH: usize> Deserialize<'de> for CanonicalHex<BYTE_LENGTH> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(D::Error::custom)
    }
}

/// A canonical lowercase hexadecimal Hash384 identifier.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Hash384Hex(Hash384);

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum Hash384HexError {
    #[error("Hash384 IDs must be exactly 96 hexadecimal characters")]
    WrongLength,
    #[error("Hash384 IDs contain invalid hexadecimal characters")]
    InvalidHex,
    #[error("Hash384 IDs must use canonical lowercase hexadecimal")]
    NonCanonical,
}

impl Hash384Hex {
    pub const fn new(hash: Hash384) -> Self {
        Self(hash)
    }

    pub fn parse(value: &str) -> Result<Self, Hash384HexError> {
        if value.len() != HASH384_HEX_LENGTH {
            return Err(Hash384HexError::WrongLength);
        }
        let hash = Hash384::from_hex(value).map_err(map_parse_error)?;
        if hash.to_hex() != value {
            return Err(Hash384HexError::NonCanonical);
        }
        Ok(Self(hash))
    }

    pub const fn hash(self) -> Hash384 {
        self.0
    }

    pub fn to_hex(self) -> String {
        self.0.to_hex()
    }
}

impl From<Hash384> for Hash384Hex {
    fn from(value: Hash384) -> Self {
        Self::new(value)
    }
}

impl From<Hash384Hex> for Hash384 {
    fn from(value: Hash384Hex) -> Self {
        value.hash()
    }
}

impl FromStr for Hash384Hex {
    type Err = Hash384HexError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl fmt::Debug for Hash384Hex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Hash384Hex")
            .field(&self.to_hex())
            .finish()
    }
}

impl fmt::Display for Hash384Hex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl Serialize for Hash384Hex {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash384Hex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(D::Error::custom)
    }
}

const fn map_parse_error(error: Hash384ParseError) -> Hash384HexError {
    match error {
        Hash384ParseError::WrongLength => Hash384HexError::WrongLength,
        Hash384ParseError::InvalidHex => Hash384HexError::InvalidHex,
    }
}

#[cfg(test)]
#[path = "tests/identifiers.rs"]
mod tests;
