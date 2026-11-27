use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use thiserror::Error;

pub const API_VERSION: u16 = 1;

/// Upper bound for a signed public API response.
pub const MAX_SIGNED_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// The version shared by all public client DTOs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApiVersion;

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ApiVersionError {
    #[error("unsupported client API version {0}")]
    Unsupported(u16),
}

impl ApiVersion {
    pub const V1: Self = Self;

    pub const fn number(self) -> u16 {
        API_VERSION
    }
}

impl TryFrom<u16> for ApiVersion {
    type Error = ApiVersionError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        (value == API_VERSION)
            .then_some(Self::V1)
            .ok_or(ApiVersionError::Unsupported(value))
    }
}

impl Serialize for ApiVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u16(API_VERSION)
    }
}

impl<'de> Deserialize<'de> for ApiVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::try_from(u16::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}
