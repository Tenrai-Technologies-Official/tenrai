use crate::consensus_profile::canonical::{NetworkIdentity, committee};
use crate::genesis::allocation::{GenesisAllocation, GenesisAllocationManifest};
use crate::{
    DifficultyCalibrationError, GenesisState, GenesisValidator, Network, RuleSchedule, Target,
    ValidatorOverlayEndpoint, build_genesis_state, calibrated_initial_target,
};
use serde::Deserialize;
use tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES;
use tenrai_primitives::params::{
    consensus::{self, ScheduledUpgrade},
    rule_set::RuleSetParameters,
};
use tenrai_primitives::{Address, Hash384, SpendLock};
use thiserror::Error;

pub const GENESIS_MANIFEST_FORMAT: &str = "traidag-v1";

/// The canonical, human-auditable source for a network's height-zero state.
///
/// Nodes and client-side trust anchors use the same parser so a compiled
/// genesis cannot acquire a second, subtly different interpretation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisManifest {
    pub format: String,
    pub network: String,
    pub chain_id: String,
    pub work_profile_id: String,
    pub registration_profile_id: String,
    pub controller_segment_id: String,
    pub initial_target: String,
    pub pow_limit: String,
    pub difficulty_calibration: DifficultyCalibrationManifest,
    pub allocations: Vec<ManifestAllocation>,
    pub validators: Vec<ManifestValidator>,
    /// Rule changes of a development chain; public networks take theirs from the release.
    #[serde(default)]
    pub upgrades: Vec<ManifestUpgrade>,
    /// The parameter set a development chain's genesis runs, by name as in `upgrades`; public
    /// networks run their own.
    #[serde(default)]
    pub params: Option<String>,
    /// Test chains only: days, and so epochs, of this many cuts. Never read from a file.
    #[cfg(any(test, feature = "test-support"))]
    #[serde(skip)]
    pub cuts_per_day: Option<u64>,
}

/// A parameter set the chain takes over with from `height`, by name, such as `development100`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestUpgrade {
    pub height: u64,
    pub protocol_version: u16,
    pub params: String,
}

/// Inputs for the genesis target check; they do not prove the measured hashrate.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DifficultyCalibrationManifest {
    pub starting_bps: u32,
    pub aggregate_hashes_per_second: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestAllocation {
    pub address: String,
    pub amount: u128,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestValidator {
    pub validator_id: String,
    pub owner_address: String,
    pub reward_address: String,
    pub consensus_public_key: String,
    pub overlay_endpoint_hex: String,
    pub self_bond_address: String,
    pub commission_bps: u16,
}

#[derive(Debug, Error)]
pub enum GenesisManifestError {
    #[error("genesis manifest is not valid JSON: {0}")]
    Json(String),
    #[error("genesis manifest format must be {GENESIS_MANIFEST_FORMAT}")]
    Format,
    #[error("unknown network `{0}`")]
    Network(String),
    #[error("field `{field}` is not {expected} hex bytes")]
    Hex {
        field: &'static str,
        expected: usize,
    },
    #[error("address in `{field}` is not valid for this network: {reason}")]
    Address { field: &'static str, reason: String },
    #[error("validator `{0}` bonds an address the allocations do not fund")]
    UnknownBond(String),
    #[error("field `overlay_endpoint_hex` is not a canonical validator-overlay endpoint")]
    OverlayEndpoint,
    #[error("field `commission_bps` is outside the consensus range")]
    CommissionBps,
    #[error("initial target fails deterministic difficulty-calibration consistency validation")]
    InitialTargetCalibration,
    #[error("upgrade parameter set `{0}` is unknown")]
    UpgradeParams(String),
    #[error("genesis parameter set `{0}` is unknown")]
    GenesisParams(String),
    #[error(transparent)]
    Upgrade(#[from] tenrai_primitives::params::consensus::ScheduledUpgradeError),
    #[error(transparent)]
    Schedule(#[from] crate::RuleScheduleError),
    #[error(transparent)]
    Profile(#[from] crate::ConsensusProfileError),
    #[error(transparent)]
    Allocation(#[from] crate::GenesisAllocationError),
    #[error(transparent)]
    Build(#[from] crate::GenesisBuildError),
    #[error(transparent)]
    Target(#[from] crate::DaaError),
    #[error(transparent)]
    DifficultyCalibration(#[from] DifficultyCalibrationError),
}

impl GenesisManifest {
    pub fn from_json(bytes: &[u8]) -> Result<Self, GenesisManifestError> {
        serde_json::from_slice(bytes).map_err(|error| GenesisManifestError::Json(error.to_string()))
    }

    pub fn network(&self) -> Result<Network, GenesisManifestError> {
        Network::parse(&self.network)
            .ok_or_else(|| GenesisManifestError::Network(self.network.clone()))
    }

    /// Resolves the manifest into the chain's rules and its height-zero state.
    pub fn build(&self) -> Result<(RuleSchedule, GenesisState), GenesisManifestError> {
        if self.format != GENESIS_MANIFEST_FORMAT {
            return Err(GenesisManifestError::Format);
        }
        let network = self.network()?;
        let initial_target = target(&self.initial_target, "initial_target")?;
        let pow_limit = target(&self.pow_limit, "pow_limit")?;
        let calibrated = calibrated_initial_target(
            crate::consensus_profile::canonical::operating_work(network).rate(),
            self.difficulty_calibration.starting_bps,
            self.difficulty_calibration.aggregate_hashes_per_second,
            pow_limit,
        )?;
        if initial_target != calibrated {
            return Err(GenesisManifestError::InitialTargetCalibration);
        }
        let upgrades = self
            .upgrades
            .iter()
            .map(|upgrade| {
                ScheduledUpgrade::new(
                    upgrade.height,
                    upgrade.protocol_version,
                    consensus::named(&upgrade.params).ok_or_else(|| {
                        GenesisManifestError::UpgradeParams(upgrade.params.clone())
                    })?,
                    RuleSetParameters::v1(),
                )
                .map_err(GenesisManifestError::Upgrade)
            })
            .collect::<Result<Vec<_>, GenesisManifestError>>()?;
        let identity = NetworkIdentity {
            chain_id: hash(&self.chain_id, "chain_id")?,
            work_profile_id: hash(&self.work_profile_id, "work_profile_id")?,
            registration_profile_id: hash(
                &self.registration_profile_id,
                "registration_profile_id",
            )?,
            controller_segment_id: hash(&self.controller_segment_id, "controller_segment_id")?,
            initial_target,
            pow_limit,
        };
        let genesis_params = match &self.params {
            Some(name) => consensus::named(name)
                .ok_or_else(|| GenesisManifestError::GenesisParams(name.clone()))?,
            None => network.params(),
        };
        let rules = self.rule_schedule(network, identity, genesis_params, &upgrades)?;
        let profile = rules.genesis();

        let mut allocations = Vec::with_capacity(self.allocations.len());
        for allocation in &self.allocations {
            let lock = lock(&allocation.address, network, "allocations")?;
            allocations.push(GenesisAllocation::new(lock, allocation.amount)?);
        }
        let allocations = GenesisAllocationManifest::new(profile.emission(), allocations)?;

        let mut validators = Vec::with_capacity(self.validators.len());
        for validator in &self.validators {
            if !profile
                .stake_admission_policy()
                .valid_validator_commission_bps(validator.commission_bps)
            {
                return Err(GenesisManifestError::CommissionBps);
            }
            let bond = lock(&validator.self_bond_address, network, "self_bond_address")?;
            let self_bond_allocation = allocations
                .allocations()
                .iter()
                .position(|allocation| allocation.lock == bond)
                .ok_or_else(|| GenesisManifestError::UnknownBond(validator.validator_id.clone()))?;
            validators.push(GenesisValidator {
                validator_id: hash(&validator.validator_id, "validator_id")?,
                owner_lock: lock(&validator.owner_address, network, "owner_address")?,
                reward_lock: lock(&validator.reward_address, network, "reward_address")?,
                consensus_public_key: consensus_key(&validator.consensus_public_key)?,
                endpoint: overlay_endpoint(&validator.overlay_endpoint_hex)?,
                self_bond_allocation,
                commission_bps: validator.commission_bps,
            });
        }

        let state = build_genesis_state(profile, &allocations, &validators)?;
        Ok((rules, state))
    }

    fn rule_schedule(
        &self,
        network: Network,
        identity: NetworkIdentity,
        genesis_params: consensus::ConsensusParams,
        upgrades: &[ScheduledUpgrade],
    ) -> Result<RuleSchedule, GenesisManifestError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(cuts) = self.cuts_per_day {
            return Ok(RuleSchedule::for_network_with_day_for_test(
                network,
                identity,
                committee(network),
                genesis_params,
                cuts,
                upgrades,
            )?);
        }
        Ok(RuleSchedule::for_network_from(
            network,
            identity,
            committee(network),
            genesis_params,
            upgrades,
        )?)
    }
}

fn hash(value: &str, field: &'static str) -> Result<Hash384, GenesisManifestError> {
    let bytes = hex::decode(value).map_err(|_| GenesisManifestError::Hex {
        field,
        expected: 48,
    })?;
    let bytes: [u8; 48] = bytes.try_into().map_err(|_| GenesisManifestError::Hex {
        field,
        expected: 48,
    })?;
    Ok(Hash384(bytes))
}

fn target(value: &str, field: &'static str) -> Result<Target, GenesisManifestError> {
    let bytes = hex::decode(value).map_err(|_| GenesisManifestError::Hex {
        field,
        expected: 32,
    })?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| GenesisManifestError::Hex {
        field,
        expected: 32,
    })?;
    Ok(Target::from_be_bytes(bytes)?)
}

fn consensus_key(value: &str) -> Result<[u8; ML_DSA65_PUBLIC_KEY_BYTES], GenesisManifestError> {
    let bytes = hex::decode(value).map_err(|_| GenesisManifestError::Hex {
        field: "consensus_public_key",
        expected: ML_DSA65_PUBLIC_KEY_BYTES,
    })?;
    bytes.try_into().map_err(|_| GenesisManifestError::Hex {
        field: "consensus_public_key",
        expected: ML_DSA65_PUBLIC_KEY_BYTES,
    })
}

fn overlay_endpoint(value: &str) -> Result<ValidatorOverlayEndpoint, GenesisManifestError> {
    let bytes = hex::decode(value).map_err(|_| GenesisManifestError::OverlayEndpoint)?;
    let endpoint = ValidatorOverlayEndpoint::from_canonical_bytes(&bytes)
        .map_err(|_| GenesisManifestError::OverlayEndpoint)?;
    if endpoint.canonical_bytes() != bytes {
        return Err(GenesisManifestError::OverlayEndpoint);
    }
    Ok(endpoint)
}

fn lock(
    value: &str,
    network: Network,
    field: &'static str,
) -> Result<SpendLock, GenesisManifestError> {
    Address::parse_for_network(value, network.address_network())
        .map(|address| address.lock())
        .map_err(|error| GenesisManifestError::Address {
            field,
            reason: error.to_string(),
        })
}

#[cfg(test)]
#[path = "tests/manifest.rs"]
mod tests;
