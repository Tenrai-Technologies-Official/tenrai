use crate::{DerivationPath, SigningPurpose, Wallet, WalletError};
pub use merge::{Merge, plan_merge, plan_merge_limited};
use rand_core::{OsRng, RngCore};
use selection::{fill, input_fees, select};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_client_api::TransactionManifest;
use tenrai_primitives::{
    AddressNetwork, Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock,
    params::consensus::{MAX_TRANSACTION_VALIDITY_CUTS, MAX_TRANSPARENT_PAYLOAD_BYTES},
};
use tenrai_traidag::{
    ClientLedgerManifest, ClientRulesError, ConsensusProfile, FeeRules, LedgerRules,
    MainnetAnchorError, validate_client_ledger_rules,
};
use tenrai_wire::{
    AnchorInput, EquivocationEvidence, MLDSA65_SIGNATURE_BYTES, Mldsa65KeyResolver,
    NativeOperation, OpaquePayload, OperationAuthorityTarget, OutPoint, SPEND_CONTEXT,
    TransactionBody, TransactionError, TransactionLimits, TransactionMassRules, TransactionType,
    TxOutput, VALIDATOR_HEARTBEAT_CONTEXT, WireTransaction, Witness, operation_authority_count,
    verify_input_authorizations_with_resolver, verify_operation_authorizations,
};
use thiserror::Error;
use zeroize::Zeroize;

mod source;
pub use source::CoinSource;
mod compound;
pub use compound::*;
mod stake;
pub use stake::*;

const MAX_FEE_ROUNDS: usize = 12;

#[derive(Debug, Error)]
pub enum SpendError {
    #[error("the node's transaction rules are unusable")]
    Manifest,
    #[error(transparent)]
    MainnetAnchor(#[from] MainnetAnchorError),
    #[error("not enough spendable funds: {available} atoms available, {required} needed")]
    Insufficient { available: u128, required: u128 },
    #[error("the amount needs more inputs than one transaction may carry; compound them first")]
    CompoundNeeded,
    #[error("the fee is below the node minimum of {minimum} atoms for this transaction")]
    FeeTooLow { minimum: u128 },
    #[error("a payment is too small to carry its share of the fee")]
    FeeAbovePayment,
    #[error("too many outputs for one transaction")]
    TooManyOutputs,
    #[error("the payload is larger than the {0} bytes this network accepts")]
    Payload(usize),
    #[error("the fee did not settle")]
    Unsettled,
    #[error("the transaction is heavier than the node accepts")]
    TooHeavy,
    #[error("the transaction is invalid: {0}")]
    Transaction(#[from] tenrai_wire::TransactionError),
    #[error("the transaction mass cannot be computed")]
    Mass,
    #[error("the local coin source is incomplete, unordered or exceeds wallet bounds")]
    CoinSource,
    #[error("the transaction values exceed the supported range")]
    Arithmetic,
    #[error(transparent)]
    Wallet(#[from] WalletError),
    #[error("the signed transaction failed its own verification")]
    Verification,
    #[error("the automatic validator heartbeat is not a heartbeat transaction")]
    HeartbeatOperation,
    #[error("the equivocation report is not an evidence transaction")]
    EvidenceOperation,
    #[error("a transaction of the heartbeat fee key uses an input or output outside that key")]
    HeartbeatFeeKey,
    #[error("a transaction of the heartbeat fee key must keep its one fee reserve")]
    HeartbeatReserve,
    #[error("a transaction of the heartbeat fee key cannot use referenced witnesses")]
    HeartbeatReferencedWitness,
}

#[derive(Clone, Copy, Debug)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub amount: u128,
    pub lock: SpendLock,
    pub path: DerivationPath,
}

/// A locally verified UTXO available to the validator heartbeat fee key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeartbeatFeeCoin {
    pub outpoint: OutPoint,
    pub amount: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeePolicy {
    PerMass(u128),
    Total(u128),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WitnessProfile {
    Inline,
    Referenced,
}

pub struct Rules {
    protocol_version: u16,
    chain_id: Hash384,
    rules_hash: Hash384,
    limits: TransactionLimits,
    mass: TransactionMassRules,
    minimum_fee_per_mass: u128,
    max_mass: u64,
    max_payload: usize,
    validity_cuts: u64,
    pub network: AddressNetwork,
    pub finalized_height: u64,
}

impl Rules {
    pub fn from_manifest(manifest: &TransactionManifest) -> Result<Self, SpendError> {
        let limits = manifest.wire_limits().map_err(|_| SpendError::Manifest)?;
        let mass = manifest.mass_rules().map_err(|_| SpendError::Manifest)?;
        let network = tenrai_traidag::Network::parse(manifest.network.as_str())
            .ok_or(SpendError::Manifest)?;
        let ledger = validate_client_ledger_rules(ClientLedgerManifest {
            network,
            chain_id: manifest.chain_id.hash(),
            limits,
            mass,
            minimum_fee_per_mass: manifest.minimum_fee_per_mass.atoms(),
            ledger_rules_hash: manifest.ledger_rules_hash.hash(),
            max_transaction_mass: manifest.max_transaction_mass,
            max_transparent_payload_bytes: manifest.max_transparent_payload_bytes,
            max_validity_cuts: manifest.max_validity_cuts,
        })
        .map_err(Self::map_client_rules_error)?;
        Ok(Self {
            protocol_version: manifest.protocol_version,
            chain_id: manifest.chain_id.hash(),
            rules_hash: ledger.hash(),
            limits: ledger.transaction_limits(),
            mass: ledger.mass_rules(),
            minimum_fee_per_mass: ledger.fee_rules().minimum_fee_per_mass,
            max_mass: manifest.max_transaction_mass,
            max_payload: MAX_TRANSPARENT_PAYLOAD_BYTES,
            validity_cuts: MAX_TRANSACTION_VALIDITY_CUTS,
            network: manifest.network.address_network(),
            finalized_height: manifest.finalized.height,
        })
    }

    /// Builds rules from the node's locally verified consensus profile.
    pub fn from_profile(
        profile: ConsensusProfile,
        finalized_height: u64,
    ) -> Result<Self, SpendError> {
        let execution = profile.execution_rules();
        let ledger = execution.ledger();
        let max_mass = execution
            .work_mass()
            .maximum_single_transaction_mass()
            .map_err(|_| SpendError::Mass)?;
        Ok(Self {
            protocol_version: execution.protocol_version(),
            chain_id: execution.chain_id(),
            rules_hash: ledger.hash(),
            limits: ledger.transaction_limits(),
            mass: ledger.mass_rules(),
            minimum_fee_per_mass: ledger.fee_rules().minimum_fee_per_mass,
            max_mass,
            max_payload: execution.work_body().max_transparent_payload_bytes,
            validity_cuts: MAX_TRANSACTION_VALIDITY_CUTS,
            network: execution.network().address_network(),
            finalized_height,
        })
    }

    /// Rebuilds the consensus commitment carried by a transaction manifest.
    pub fn expected_ledger_rules_hash(
        manifest: &TransactionManifest,
    ) -> Result<Hash384, SpendError> {
        Ok(Self::ledger_rules(manifest)?.hash())
    }

    fn ledger_rules(manifest: &TransactionManifest) -> Result<LedgerRules, SpendError> {
        LedgerRules::new(
            manifest.wire_limits().map_err(|_| SpendError::Manifest)?,
            manifest.mass_rules().map_err(|_| SpendError::Manifest)?,
            FeeRules {
                minimum_fee_per_mass: manifest.minimum_fee_per_mass.atoms(),
            },
        )
        .map_err(|_| SpendError::Manifest)
    }

    fn map_client_rules_error(error: ClientRulesError) -> SpendError {
        match error {
            ClientRulesError::MainnetAnchor(error) => SpendError::MainnetAnchor(error),
            _ => SpendError::Manifest,
        }
    }

    pub const fn minimum_fee_per_mass(&self) -> u128 {
        self.minimum_fee_per_mass
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub const fn max_outputs(&self) -> u32 {
        self.limits.max_outputs
    }

    pub(crate) const fn wire_limits(&self) -> TransactionLimits {
        self.limits
    }

    pub(crate) const fn mass_rules(&self) -> TransactionMassRules {
        self.mass
    }

    pub const fn max_transaction_mass(&self) -> u64 {
        self.max_mass
    }

    pub const fn max_payload_bytes(&self) -> usize {
        self.max_payload
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn rules_hash(&self) -> Hash384 {
        self.rules_hash
    }

    pub(crate) fn valid_until(&self, valid_from: u64) -> Result<u64, SpendError> {
        valid_from
            .checked_add(self.validity_cuts)
            .ok_or(SpendError::Arithmetic)
    }

    pub fn input_limit(&self, authorities: u32) -> usize {
        let witnesses = self.limits.max_witnesses.saturating_sub(authorities);
        usize::try_from(self.limits.max_inputs.min(witnesses)).unwrap_or(usize::MAX)
    }
}

pub struct Request<'a> {
    pub coins: &'a [Coin],
    pub payments: Vec<TxOutput>,
    pub reserved: u128,
    pub released: u128,
    pub change: SpendLock,
    pub policy: FeePolicy,
    pub payload: Vec<u8>,
    pub operation: Option<NativeOperation>,
    pub valid_from: u64,
    pub sweep: Option<SpendLock>,
    /// The payments carry the fee in equal shares instead of the change.
    pub subtract_fee: bool,
}

pub struct Plan {
    pub body: TransactionBody,
    pub inputs: Vec<Coin>,
    pub fee: u128,
    pub mass: u64,
    pub reserved: u128,
    pub released: u128,
    input_witness_profiles: Vec<WitnessProfile>,
}

impl Plan {
    pub fn input_witness_profiles(&self) -> &[WitnessProfile] {
        &self.input_witness_profiles
    }

    pub fn referenced_input_count(&self) -> usize {
        self.input_witness_profiles
            .iter()
            .filter(|profile| matches!(profile, WitnessProfile::Referenced))
            .count()
    }
}

pub struct Signed {
    pub transaction: WireTransaction,
    pub bytes: Vec<u8>,
    pub id: Hash384,
    pub mass: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OperationSigners {
    owner: Option<(DerivationPath, SpendLock)>,
    possession: Option<DerivationPath>,
    validator: Option<DerivationPath>,
}

impl OperationSigners {
    pub const fn none() -> Self {
        Self {
            owner: None,
            possession: None,
            validator: None,
        }
    }

    pub const fn owner(path: DerivationPath, lock: SpendLock) -> Self {
        Self {
            owner: Some((path, lock)),
            possession: None,
            validator: None,
        }
    }

    pub const fn owner_and_possession(
        owner_path: DerivationPath,
        owner_lock: SpendLock,
        possession_path: DerivationPath,
    ) -> Self {
        Self {
            owner: Some((owner_path, owner_lock)),
            possession: Some(possession_path),
            validator: None,
        }
    }

    pub const fn validator(path: DerivationPath) -> Self {
        Self {
            owner: None,
            possession: None,
            validator: Some(path),
        }
    }
}

pub fn plan(rules: &Rules, request: &Request<'_>) -> Result<Plan, SpendError> {
    plan_with_registered_locks(rules, request, &BTreeSet::new())
}

pub fn plan_with_registered_locks(
    rules: &Rules,
    request: &Request<'_>,
    registered_locks: &BTreeSet<SpendLock>,
) -> Result<Plan, SpendError> {
    if request.payload.len() > rules.max_payload {
        return Err(SpendError::Payload(rules.max_payload));
    }
    match rounds(rules, request, registered_locks, false) {
        Err(error @ (SpendError::Insufficient { .. } | SpendError::CompoundNeeded))
            if request.sweep.is_none() && !request.subtract_fee =>
        {
            // Omit change if the inputs cannot cover its output fee.
            // The remaining value goes to the fee.
            rounds(rules, request, registered_locks, true).map_err(|_| error)
        }
        other => other,
    }
}

pub fn plan_with_coin_source(
    rules: &Rules,
    request: &Request<'_>,
    registered: &BTreeSet<SpendLock>,
    source: &dyn CoinSource,
) -> Result<Plan, SpendError> {
    if request.payload.len() > rules.max_payload {
        return Err(SpendError::Payload(rules.max_payload));
    }
    match rounds_from_source(rules, request, registered, false, Some(source)) {
        Err(error @ (SpendError::Insufficient { .. } | SpendError::CompoundNeeded))
            if request.sweep.is_none() && !request.subtract_fee =>
        {
            rounds_from_source(rules, request, registered, true, Some(source)).map_err(|_| error)
        }
        result => result,
    }
}

#[cfg(test)]
mod fill_tests;
mod merge;
#[cfg(test)]
mod merge_tests;
mod selection;
#[cfg(test)]
mod selection_tests;
#[cfg(test)]
mod selection_vectors;
#[cfg(test)]
mod size_tests;
#[cfg(test)]
mod tests;
