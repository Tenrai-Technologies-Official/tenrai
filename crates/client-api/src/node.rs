use crate::{ApiVersion, AtomAmount, Hash384Hex, Mldsa65PublicKeyHex, Network, NodeIdentityHex};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use tenrai_wire::{TransactionLimits, TransactionMassError, TransactionMassRules};
use thiserror::Error;

/// Public identity material for one node endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeIdentity {
    pub api_version: ApiVersion,
    pub network: Network,
    pub chain_id: Hash384Hex,
    pub identity: NodeIdentityHex,
    pub public_key: Mldsa65PublicKeyHex,
    pub key_scheme: NodeKeyScheme,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKeyScheme {
    Mldsa65,
}

/// A finalized cut reference exposed to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizedCut {
    pub height: u64,
    pub cut_id: Hash384Hex,
    pub state_root: Hash384Hex,
    pub validator_set_id: Hash384Hex,
}

/// Finalized node status, never speculative. The protocol version and parameters are those the
/// next cut follows.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeStatus {
    pub api_version: ApiVersion,
    pub network: Network,
    pub chain_id: Hash384Hex,
    pub protocol_version: u16,
    pub params_hash: Hash384Hex,
    pub finalized: FinalizedCut,
    /// The next rule change this node's release schedules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_upgrade: Option<RuleChange>,
    /// Rules the network follows that this release does not know; the node stopped there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_required: Option<UnknownRules>,
    /// Rules a peer claims to run that this release does not know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_announced: Option<UnknownRules>,
}

/// The protocol version and parameters that apply from a height on.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleChange {
    pub height: u64,
    pub protocol_version: u16,
    pub params_hash: Hash384Hex,
}

/// A protocol version, from a height on, of a release newer than this node's.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnknownRules {
    pub height: u64,
    pub protocol_version: u16,
}

/// Transaction limits encoded without platform-sized integers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionLimitsDto {
    pub max_wire_bytes: u32,
    pub max_inputs: u32,
    pub max_outputs: u32,
    pub max_operation_bytes: u32,
    pub max_witnesses: u32,
    pub max_signature_checks: u32,
}

/// The consensus mass coefficients a client must use for fee estimation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionMassRulesDto {
    pub wire_byte_mass: u64,
    pub input_mass: u64,
    pub output_mass: u64,
    pub witness_mass: u64,
    pub operation_byte_mass: u64,
    pub payload_byte_mass: u64,
}

/// The transaction construction parameters active at a finalized height.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TransactionManifest {
    pub api_version: ApiVersion,
    pub network: Network,
    pub chain_id: Hash384Hex,
    pub protocol_version: u16,
    pub params_hash: Hash384Hex,
    pub ledger_rules_hash: Hash384Hex,
    pub finalized: FinalizedCut,
    pub transaction_limits: TransactionLimitsDto,
    pub transaction_mass_rules: TransactionMassRulesDto,
    pub minimum_fee_per_mass: AtomAmount,
    pub max_transaction_mass: u64,
    pub max_transparent_payload_bytes: u32,
    pub max_validity_cuts: u64,
}

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("a transaction limit cannot be represented on this platform")]
    LimitOutOfRange,
    #[error("transaction limits must be positive")]
    ZeroTransactionLimit,
    #[error("transaction mass rules are invalid: {0}")]
    Mass(#[from] TransactionMassError),
    #[error("the minimum fee per mass must be positive")]
    ZeroMinimumFee,
    #[error("the maximum transaction mass must be positive")]
    ZeroMaximumMass,
    #[error("the transparent payload limit must be positive")]
    ZeroPayloadLimit,
    #[error("the transaction validity window must be positive")]
    ZeroValidityWindow,
}

impl TransactionLimitsDto {
    pub fn to_wire(self) -> Result<TransactionLimits, ManifestError> {
        if self.max_wire_bytes == 0
            || self.max_inputs == 0
            || self.max_outputs == 0
            || self.max_operation_bytes == 0
            || self.max_witnesses == 0
            || self.max_signature_checks == 0
        {
            return Err(ManifestError::ZeroTransactionLimit);
        }
        Ok(TransactionLimits {
            max_wire_bytes: usize::try_from(self.max_wire_bytes)
                .map_err(|_| ManifestError::LimitOutOfRange)?,
            max_inputs: self.max_inputs,
            max_outputs: self.max_outputs,
            max_operation_bytes: usize::try_from(self.max_operation_bytes)
                .map_err(|_| ManifestError::LimitOutOfRange)?,
            max_witnesses: self.max_witnesses,
            max_signature_checks: self.max_signature_checks,
        })
    }

    pub fn try_from_wire(value: TransactionLimits) -> Result<Self, ManifestError> {
        Ok(Self {
            max_wire_bytes: u32::try_from(value.max_wire_bytes)
                .map_err(|_| ManifestError::LimitOutOfRange)?,
            max_inputs: value.max_inputs,
            max_outputs: value.max_outputs,
            max_operation_bytes: u32::try_from(value.max_operation_bytes)
                .map_err(|_| ManifestError::LimitOutOfRange)?,
            max_witnesses: value.max_witnesses,
            max_signature_checks: value.max_signature_checks,
        })
    }
}

impl TransactionMassRulesDto {
    pub const fn to_wire(self) -> TransactionMassRules {
        TransactionMassRules {
            wire_byte_mass: self.wire_byte_mass,
            input_mass: self.input_mass,
            output_mass: self.output_mass,
            witness_mass: self.witness_mass,
            operation_byte_mass: self.operation_byte_mass,
            payload_byte_mass: self.payload_byte_mass,
        }
    }

    pub const fn from_wire(value: TransactionMassRules) -> Self {
        Self {
            wire_byte_mass: value.wire_byte_mass,
            input_mass: value.input_mass,
            output_mass: value.output_mass,
            witness_mass: value.witness_mass,
            operation_byte_mass: value.operation_byte_mass,
            payload_byte_mass: value.payload_byte_mass,
        }
    }
}

impl TransactionManifest {
    pub fn wire_limits(&self) -> Result<TransactionLimits, ManifestError> {
        self.transaction_limits.to_wire()
    }

    pub fn mass_rules(&self) -> Result<TransactionMassRules, ManifestError> {
        let rules = self.transaction_mass_rules.to_wire();
        rules.validate()?;
        Ok(rules)
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        self.wire_limits()?;
        self.mass_rules()?;
        if self.minimum_fee_per_mass.atoms() == 0 {
            return Err(ManifestError::ZeroMinimumFee);
        }
        if self.max_transaction_mass == 0 {
            return Err(ManifestError::ZeroMaximumMass);
        }
        if self.max_transparent_payload_bytes == 0 {
            return Err(ManifestError::ZeroPayloadLimit);
        }
        if self.max_validity_cuts == 0 {
            return Err(ManifestError::ZeroValidityWindow);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransactionManifestDocument {
    api_version: ApiVersion,
    network: Network,
    chain_id: Hash384Hex,
    protocol_version: u16,
    params_hash: Hash384Hex,
    ledger_rules_hash: Hash384Hex,
    finalized: FinalizedCut,
    transaction_limits: TransactionLimitsDto,
    transaction_mass_rules: TransactionMassRulesDto,
    minimum_fee_per_mass: AtomAmount,
    max_transaction_mass: u64,
    max_transparent_payload_bytes: u32,
    max_validity_cuts: u64,
}

impl<'de> Deserialize<'de> for TransactionManifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let document = TransactionManifestDocument::deserialize(deserializer)?;
        let manifest = Self {
            api_version: document.api_version,
            network: document.network,
            chain_id: document.chain_id,
            protocol_version: document.protocol_version,
            params_hash: document.params_hash,
            ledger_rules_hash: document.ledger_rules_hash,
            finalized: document.finalized,
            transaction_limits: document.transaction_limits,
            transaction_mass_rules: document.transaction_mass_rules,
            minimum_fee_per_mass: document.minimum_fee_per_mass,
            max_transaction_mass: document.max_transaction_mass,
            max_transparent_payload_bytes: document.max_transparent_payload_bytes,
            max_validity_cuts: document.max_validity_cuts,
        };
        manifest.validate().map_err(D::Error::custom)?;
        Ok(manifest)
    }
}

#[cfg(test)]
#[path = "tests/node.rs"]
mod tests;
