use super::descriptor::GenesisDescriptor;
use crate::Network;
use std::fmt;
use tenrai_primitives::Hash384;
use thiserror::Error;

const MAINNET_GENESIS_ID: &str = include_str!("../../../../config/mainnet.genesis-id");
const MAINNET_CHAIN_ID: &str = include_str!("../../../../config/mainnet.chain-id");

#[derive(Debug, Error, Eq, PartialEq)]
pub enum MainnetAnchorError {
    #[error(
        "this build has no compiled mainnet {kind}; use a release built after the genesis ceremony"
    )]
    Unset { kind: MainnetAnchorKind },
    #[error("compiled mainnet {kind} is malformed")]
    Malformed { kind: MainnetAnchorKind },
    #[error("mainnet {kind} does not match this build's compiled anchor")]
    Mismatch { kind: MainnetAnchorKind },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MainnetAnchorKind {
    ChainId,
    Genesis,
}

impl fmt::Display for MainnetAnchorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChainId => formatter.write_str("chain ID anchor"),
            Self::Genesis => formatter.write_str("genesis anchor"),
        }
    }
}

pub fn require_mainnet_genesis_anchor(
    descriptor: GenesisDescriptor,
) -> Result<(), MainnetAnchorError> {
    require_mainnet_anchors(descriptor, MAINNET_GENESIS_ID, MAINNET_CHAIN_ID)
}

/// Check a mainnet descriptor against the compiled genesis and chain ID pins.
pub(crate) fn require_mainnet_anchors(
    descriptor: GenesisDescriptor,
    genesis_source: &str,
    chain_source: &str,
) -> Result<(), MainnetAnchorError> {
    require_anchor(
        descriptor.network(),
        descriptor.genesis_id(),
        genesis_source,
        MainnetAnchorKind::Genesis,
    )?;
    require_anchor(
        descriptor.network(),
        descriptor.chain_id(),
        chain_source,
        MainnetAnchorKind::ChainId,
    )
}

pub fn require_mainnet_chain_anchor(
    network: Network,
    chain_id: Hash384,
) -> Result<(), MainnetAnchorError> {
    require_anchor(
        network,
        chain_id,
        MAINNET_CHAIN_ID,
        MainnetAnchorKind::ChainId,
    )
}

fn require_anchor(
    network: Network,
    actual: Hash384,
    source: &str,
    kind: MainnetAnchorKind,
) -> Result<(), MainnetAnchorError> {
    if network != Network::Mainnet {
        return Ok(());
    }

    let value = source.trim();
    if value == "UNSET" {
        return Err(MainnetAnchorError::Unset { kind });
    }
    let expected = Hash384::from_hex(value).map_err(|_| MainnetAnchorError::Malformed { kind })?;
    if expected.to_hex() != value {
        return Err(MainnetAnchorError::Malformed { kind });
    }
    if actual != expected {
        return Err(MainnetAnchorError::Mismatch { kind });
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/anchor.rs"]
mod tests;
