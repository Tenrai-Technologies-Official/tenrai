use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::{fmt, str::FromStr};
use thiserror::Error;

/// An atom amount encoded as a canonical decimal JSON string.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AtomAmount(u128);

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum AtomAmountError {
    #[error("atom amount is empty")]
    Empty,
    #[error("atom amount is not a decimal integer")]
    Invalid,
    #[error("atom amount is not canonically encoded")]
    NonCanonical,
}

impl AtomAmount {
    pub const fn new(atoms: u128) -> Self {
        Self(atoms)
    }

    pub const fn atoms(self) -> u128 {
        self.0
    }
}

impl From<u128> for AtomAmount {
    fn from(value: u128) -> Self {
        Self::new(value)
    }
}

impl FromStr for AtomAmount {
    type Err = AtomAmountError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty() {
            return Err(AtomAmountError::Empty);
        }
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(AtomAmountError::Invalid);
        }
        let atoms: u128 = value.parse().map_err(|_| AtomAmountError::Invalid)?;
        if atoms.to_string() != value {
            return Err(AtomAmountError::NonCanonical);
        }
        Ok(Self(atoms))
    }
}

impl fmt::Display for AtomAmount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Serialize for AtomAmount {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AtomAmount {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(D::Error::custom)
    }
}
