use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};
use tenrai_primitives::AddressNetwork;
use thiserror::Error;

/// Network names exposed by the public client API.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Development,
    Testnet,
    #[serde(rename = "testnet100")]
    Testnet100,
    Mainnet,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[error("unknown Tenrai network")]
pub struct NetworkParseError;

impl Network {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Testnet => "testnet",
            Self::Testnet100 => "testnet100",
            Self::Mainnet => "mainnet",
        }
    }

    /// Both test networks share the test address prefix.
    pub const fn address_network(self) -> AddressNetwork {
        match self {
            Self::Mainnet => AddressNetwork::Mainnet,
            Self::Testnet | Self::Testnet100 => AddressNetwork::Testnet,
            Self::Development => AddressNetwork::Development,
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Network {
    type Err = NetworkParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "development" => Ok(Self::Development),
            "testnet" => Ok(Self::Testnet),
            "testnet100" => Ok(Self::Testnet100),
            "mainnet" => Ok(Self::Mainnet),
            _ => Err(NetworkParseError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn testnet100_uses_its_canonical_name() {
        assert_eq!(Network::Testnet100.to_string(), "testnet100");
        assert_eq!("testnet100".parse(), Ok(Network::Testnet100));
        assert_eq!(
            serde_json::to_string(&Network::Testnet100).unwrap(),
            "\"testnet100\""
        );
    }
}
