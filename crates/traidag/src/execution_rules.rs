use crate::{
    LedgerRules, ResolvedWorkAnchor, TENQ_EPOCH_HEIGHTS, TENQ_SPEC_REVISION, TenQAnchor, TenQError,
    TenQProfile, WorkBodyLimits, WorkMassError, WorkMassRules,
};
use tenrai_primitives::{
    AddressNetwork, Hash384,
    params::{
        consensus::{self, ConsensusParams, ScheduledUpgrade},
        rule_set::RuleSetParameters,
    },
    sha384_domain_hash,
};
use thiserror::Error;

pub(crate) const EXECUTION_RULES_DOMAIN: &[u8] = b"TRAI_EXECUTION_RULES_V1";
/// The protocol version a chain starts with; each upgrade raises it.
pub const GENESIS_PROTOCOL_VERSION: u16 = 2;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Network {
    Development = 0,
    Testnet = 1,
    Mainnet = 2,
    Testnet100 = 3,
}

impl Network {
    /// The address family this network's funds are formatted for.
    pub const fn address_network(self) -> AddressNetwork {
        match self {
            Self::Development => AddressNetwork::Development,
            Self::Testnet | Self::Testnet100 => AddressNetwork::Testnet,
            Self::Mainnet => AddressNetwork::Mainnet,
        }
    }

    /// The parameters the network starts with.
    pub const fn params(self) -> ConsensusParams {
        match self {
            Self::Development => consensus::DEVELOPMENT,
            Self::Testnet => consensus::TESTNET,
            Self::Testnet100 => consensus::TESTNET_100,
            Self::Mainnet => consensus::MAINNET,
        }
    }

    /// Native state-transition rules the network starts with.
    pub const fn rule_set_parameters(self) -> RuleSetParameters {
        RuleSetParameters::v1().for_committee(self.params().max_active_validators)
    }

    /// Every parameter set a rule set of this network may run: its genesis set and those its
    /// upgrades take over with. Development chains may switch to Testnet100 timing for tests.
    pub const fn known_params(self) -> &'static [ConsensusParams] {
        match self {
            Self::Development => &[consensus::DEVELOPMENT, consensus::DEVELOPMENT_100],
            Self::Testnet => &[consensus::TESTNET],
            Self::Testnet100 => &[consensus::TESTNET_100],
            Self::Mainnet => &[consensus::MAINNET],
        }
    }

    /// The upgrades this release schedules for the network. Development chains name theirs in
    /// the genesis manifest.
    pub const fn upgrades(self) -> &'static [ScheduledUpgrade] {
        match self {
            Self::Development => &[],
            Self::Testnet => consensus::TESTNET_UPGRADES,
            Self::Testnet100 => consensus::TESTNET_100_UPGRADES,
            Self::Mainnet => consensus::MAINNET_UPGRADES,
        }
    }

    /// The name this network is written as in a deployment manifest.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Testnet => "testnet",
            Self::Testnet100 => "testnet100",
            Self::Mainnet => "mainnet",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "development" => Some(Self::Development),
            "testnet" => Some(Self::Testnet),
            "testnet100" => Some(Self::Testnet100),
            "mainnet" => Some(Self::Mainnet),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ExecutionIdentity {
    network: Network,
    chain_id: Hash384,
    protocol_version: u16,
    tenq_profile: TenQProfile,
    work_profile_id: Hash384,
}

impl ExecutionIdentity {
    pub const fn new(
        network: Network,
        chain_id: Hash384,
        protocol_version: u16,
        tenq_profile: TenQProfile,
        work_profile_id: Hash384,
    ) -> Self {
        Self {
            network,
            chain_id,
            protocol_version,
            tenq_profile,
            work_profile_id,
        }
    }

    pub const fn network(self) -> Network {
        self.network
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn tenq_profile(self) -> TenQProfile {
        self.tenq_profile
    }

    pub const fn work_profile_id(self) -> Hash384 {
        self.work_profile_id
    }
}

/// A protocol version whose transactions later rules still take, with the ledger rules they were
/// signed for.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TransactionEra {
    protocol_version: u16,
    ledger_hash: Hash384,
}

impl TransactionEra {
    pub const fn new(protocol_version: u16, ledger_hash: Hash384) -> Self {
        Self {
            protocol_version,
            ledger_hash,
        }
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn ledger_hash(self) -> Hash384 {
        self.ledger_hash
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionRules {
    identity: ExecutionIdentity,
    ledger: LedgerRules,
    work_body: WorkBodyLimits,
    work_mass: WorkMassRules,
    earlier_transactions: &'static [TransactionEra],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ExecutionRulesError {
    #[error("chain ID must not be zero")]
    ZeroChainId,
    #[error("unsupported protocol version")]
    ProtocolVersion,
    #[error("public networks require the production TenQ profile")]
    NonProductionTenQ,
    #[error("work profile ID must not be zero")]
    ZeroWorkProfile,
    #[error("resolved work anchor belongs to another chain")]
    WorkAnchorChain,
    #[error("resolved work anchor selects another work profile")]
    WorkAnchorProfile,
    #[error("work body limits do not match the active transaction limits")]
    InconsistentTransactionLimits,
    #[error("work mass rules do not match the active transaction mass rules")]
    InconsistentMassRules,
    #[error("work body limits must be positive")]
    InvalidWorkLimits,
    #[error("work body limit exceeds the canonical wire range")]
    WorkLimitOutOfRange,
    #[error(transparent)]
    WorkMass(#[from] WorkMassError),
    #[error(transparent)]
    TenQ(#[from] TenQError),
}

impl ExecutionRules {
    pub fn new(
        identity: ExecutionIdentity,
        ledger: LedgerRules,
        work_body: WorkBodyLimits,
        work_mass: WorkMassRules,
    ) -> Result<Self, ExecutionRulesError> {
        if identity.chain_id == Hash384::ZERO {
            return Err(ExecutionRulesError::ZeroChainId);
        }
        if identity.protocol_version == 0 {
            return Err(ExecutionRulesError::ProtocolVersion);
        }
        if matches!(
            identity.network,
            Network::Testnet | Network::Testnet100 | Network::Mainnet
        ) && identity.tenq_profile != TenQProfile::Production2GiB
        {
            return Err(ExecutionRulesError::NonProductionTenQ);
        }
        if identity.work_profile_id == Hash384::ZERO {
            return Err(ExecutionRulesError::ZeroWorkProfile);
        }
        if work_body.max_body_bytes == 0
            || work_body.max_transactions == 0
            || work_body.max_authorizations == 0
            || work_body.max_transparent_payload_bytes == 0
        {
            return Err(ExecutionRulesError::InvalidWorkLimits);
        }
        if work_body.max_body_bytes > u32::MAX as usize
            || work_body.max_transparent_payload_bytes > u32::MAX as usize
        {
            return Err(ExecutionRulesError::WorkLimitOutOfRange);
        }
        if work_body.transaction_limits != ledger.transaction_limits() {
            return Err(ExecutionRulesError::InconsistentTransactionLimits);
        }
        if work_mass.transaction != ledger.mass_rules() {
            return Err(ExecutionRulesError::InconsistentMassRules);
        }
        work_mass.validate()?;
        Ok(Self {
            identity,
            ledger,
            work_body,
            work_mass,
            earlier_transactions: &[],
        })
    }

    /// The same rules after the rule sets whose transactions they still take.
    pub(crate) const fn after(self, earlier_transactions: &'static [TransactionEra]) -> Self {
        Self {
            earlier_transactions,
            ..self
        }
    }

    /// Transactions signed for an earlier protocol version stay valid under these rules.
    pub const fn earlier_transactions(self) -> &'static [TransactionEra] {
        self.earlier_transactions
    }

    pub const fn network(self) -> Network {
        self.identity.network()
    }

    pub const fn chain_id(self) -> Hash384 {
        self.identity.chain_id()
    }

    pub const fn protocol_version(self) -> u16 {
        self.identity.protocol_version()
    }

    pub const fn tenq_profile(self) -> TenQProfile {
        self.identity.tenq_profile()
    }

    pub const fn work_profile_id(self) -> Hash384 {
        self.identity.work_profile_id()
    }

    pub const fn identity(self) -> ExecutionIdentity {
        self.identity
    }

    pub const fn ledger(self) -> LedgerRules {
        self.ledger
    }

    pub const fn work_body(self) -> WorkBodyLimits {
        self.work_body
    }

    pub const fn work_mass(self) -> WorkMassRules {
        self.work_mass
    }

    pub fn configuration_fingerprint(self) -> Hash384 {
        let ledger_hash = self.ledger.hash();
        let mut earlier = Vec::with_capacity(2 + self.earlier_transactions.len() * 50);
        earlier.extend_from_slice(
            &u16::try_from(self.earlier_transactions.len())
                .expect("protocol versions are 16 bits")
                .to_be_bytes(),
        );
        for era in self.earlier_transactions {
            earlier.extend_from_slice(&era.protocol_version.to_be_bytes());
            earlier.extend_from_slice(era.ledger_hash.as_bytes());
        }
        sha384_domain_hash(
            EXECUTION_RULES_DOMAIN,
            &[
                &[self.identity.network as u8],
                self.identity.chain_id.as_bytes(),
                &self.identity.protocol_version.to_be_bytes(),
                &self.identity.tenq_profile.id().to_be_bytes(),
                self.identity.work_profile_id.as_bytes(),
                &TENQ_SPEC_REVISION.to_be_bytes(),
                &TENQ_EPOCH_HEIGHTS.to_be_bytes(),
                ledger_hash.as_bytes(),
                &u32::try_from(self.work_body.max_body_bytes)
                    .expect("validated work limit")
                    .to_be_bytes(),
                &self.work_body.max_transactions.to_be_bytes(),
                &self.work_body.max_authorizations.to_be_bytes(),
                &u32::try_from(self.work_body.max_transparent_payload_bytes)
                    .expect("validated work limit")
                    .to_be_bytes(),
                &self.work_mass.base_body_mass.to_be_bytes(),
                &self.work_mass.parent_mass.to_be_bytes(),
                &self.work_mass.max_payload_mass.to_be_bytes(),
                &earlier,
            ],
        )
    }

    pub fn tenq_anchor(
        self,
        anchor: ResolvedWorkAnchor,
    ) -> Result<TenQAnchor, ExecutionRulesError> {
        if anchor.chain_id() != self.identity.chain_id {
            return Err(ExecutionRulesError::WorkAnchorChain);
        }
        if anchor.work_profile_id() != self.identity.work_profile_id {
            return Err(ExecutionRulesError::WorkAnchorProfile);
        }
        TenQAnchor::new(
            self.identity.chain_id,
            anchor.work_ref(),
            anchor.finalized_height(),
            self.identity.tenq_profile,
            anchor.daa_target(),
        )
        .map_err(ExecutionRulesError::from)
    }
}

#[cfg(test)]
#[path = "tests/execution_rules.rs"]
mod tests;
