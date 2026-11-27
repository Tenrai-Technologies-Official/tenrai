use crate::{
    FeeRules, LedgerRules, LedgerRulesError, Network, TransactionLimits, TransactionMassRules,
    consensus_profile::canonical, require_mainnet_chain_anchor,
};
use tenrai_primitives::{
    Hash384,
    params::consensus::{MAX_TRANSACTION_VALIDITY_CUTS, MAX_TRANSPARENT_PAYLOAD_BYTES},
};
use thiserror::Error;

/// The ledger part of a node's transaction manifest, as a client receives it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientLedgerManifest {
    pub network: Network,
    pub chain_id: Hash384,
    pub limits: TransactionLimits,
    pub mass: TransactionMassRules,
    pub minimum_fee_per_mass: u128,
    pub ledger_rules_hash: Hash384,
    pub max_transaction_mass: u64,
    pub max_transparent_payload_bytes: u32,
    pub max_validity_cuts: u64,
}

/// Checks the transaction rules a client receives before it signs.
pub fn validate_client_ledger_rules(
    manifest: ClientLedgerManifest,
) -> Result<LedgerRules, ClientRulesError> {
    let ClientLedgerManifest {
        network,
        chain_id,
        limits,
        mass,
        minimum_fee_per_mass,
        ledger_rules_hash,
        max_transaction_mass,
        max_transparent_payload_bytes,
        max_validity_cuts,
    } = manifest;
    if chain_id == Hash384::ZERO {
        return Err(ClientRulesError::ZeroChainId);
    }
    if max_transparent_payload_bytes
        != u32::try_from(MAX_TRANSPARENT_PAYLOAD_BYTES).expect("payload limit fits")
    {
        return Err(ClientRulesError::PayloadLimit);
    }
    if max_validity_cuts != MAX_TRANSACTION_VALIDITY_CUTS {
        return Err(ClientRulesError::ValidityWindow);
    }

    let ledger = LedgerRules::new(
        limits,
        mass,
        FeeRules {
            minimum_fee_per_mass,
        },
    )?;
    if ledger.hash() != ledger_rules_hash {
        return Err(ClientRulesError::LedgerHash);
    }
    if network == Network::Development {
        return Ok(ledger);
    }
    if ledger != canonical::ledger()? {
        return Err(ClientRulesError::PublicLedger);
    }
    if max_transaction_mass != canonical::maximum_transaction_mass() {
        return Err(ClientRulesError::TransactionMass);
    }
    if network == Network::Mainnet {
        require_mainnet_chain_anchor(network, chain_id)?;
    }
    Ok(ledger)
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ClientRulesError {
    #[error("client manifest uses a zero chain ID")]
    ZeroChainId,
    #[error("client manifest payload limit differs from consensus")]
    PayloadLimit,
    #[error("client manifest validity window differs from consensus")]
    ValidityWindow,
    #[error("client manifest ledger hash does not match its rules")]
    LedgerHash,
    #[error("a public network requires the canonical ledger rules")]
    PublicLedger,
    #[error("a public network requires the canonical transaction mass limit")]
    TransactionMass,
    #[error(transparent)]
    Ledger(#[from] LedgerRulesError),
    #[error(transparent)]
    MainnetAnchor(#[from] crate::MainnetAnchorError),
}

#[cfg(test)]
#[path = "tests/client_rules.rs"]
mod tests;
