use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use tenrai_primitives::is_miner_tag;
use thiserror::Error;

/// A block's miner tag, checked again wherever a document is parsed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MinerTag(String);

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[error("a miner tag holds 1 to 20 letters, digits, spaces or . _ - / : + @ # ( ) !")]
pub struct MinerTagError;

impl MinerTag {
    pub fn new(value: impl Into<String>) -> Result<Self, MinerTagError> {
        let value = value.into();
        if is_miner_tag(value.as_bytes()) {
            Ok(Self(value))
        } else {
            Err(MinerTagError)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for MinerTag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for MinerTag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}
