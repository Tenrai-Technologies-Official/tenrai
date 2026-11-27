use crate::{ApiVersion, AtomAmount, Hash384Hex, UtxoCursor};
use serde::{Deserialize, Serialize};

pub const MAX_VALIDATOR_PAGE_LIMIT: u16 = 256;
pub const MAX_STAKE_POSITION_PAGE_LIMIT: u16 = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidatorState {
    Eligible,
    ExitRequested,
}

/// Why a validator is not active at the response's finalized epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidatorInactiveReason {
    ExitRequested,
    ActivationPending,
    HeartbeatExpired,
    Jailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPendingCommission {
    pub bps: u16,
    pub activate_after_epoch: u64,
    /// First finalized height where the scheduled rate applies.
    pub activate_after_height: u64,
}

/// An overlay endpoint replacement that becomes active at a fixed epoch boundary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPendingEndpoint {
    pub overlay_endpoint_hex: String,
    pub activate_after_epoch: u64,
    /// First finalized height where the scheduled endpoint applies.
    pub activate_after_height: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorView {
    pub validator_id: Hash384Hex,
    pub owner_address: String,
    pub owner_nonce: u64,
    /// Registry lifecycle; current eligibility is reported separately below.
    pub state: ValidatorState,
    /// Finalized cut that began a validator exit, if one is underway.
    pub exit_request_height: Option<u64>,
    /// Whether this validator is active at the response's finalized epoch.
    pub is_active: bool,
    /// Deterministic reasons this validator is not currently active.
    pub inactive_reasons: Vec<ValidatorInactiveReason>,
    pub self_bond_position_id: Hash384Hex,
    /// Maximum live positions the active rules permit for this validator.
    pub position_capacity: u32,
    pub live_positions: u32,
    /// Positions still available for new delegations under the active rules.
    pub available_position_slots: u32,
    /// Whether the finalized registry currently accepts a new delegation for this validator.
    pub accepting_delegations: bool,
    pub consensus_key_version: u64,
    pub consensus_public_key: String,
    /// Canonical validator-overlay endpoint for the active consensus key.
    pub overlay_endpoint_hex: String,
    /// A replacement endpoint awaiting its deterministic activation boundary.
    pub pending_endpoint: Option<ValidatorPendingEndpoint>,
    pub commission_bps: u16,
    pub pending_commission: Option<ValidatorPendingCommission>,
    pub last_heartbeat_epoch: u64,
    /// The last closed attendance epoch, or `None` before attendance was recorded.
    pub last_attendance_epoch: Option<u64>,
    /// The first epoch after the jail term, or `None` when no jail has been imposed.
    pub jailed_until_epoch: Option<u64>,
    pub activation_epoch: u64,
    /// First finalized height where this validator can become active.
    pub activation_height: u64,
    pub penalty_generation: u64,
    pub pending_key_activation_epoch: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorDetail {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub validator: ValidatorView,
    pub self_bond: Option<StakePositionView>,
}

/// Slash data retained while its evidence window remains open.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorSlashForfeiture {
    pub self_bond_position_id: Hash384Hex,
    pub evidence_id: Hash384Hex,
    pub evidence_height: u64,
    pub applied_height: u64,
    pub retire_height: u64,
    pub position_count: u32,
    pub burned_principal: AtomAmount,
}

/// Active slash state; absent after the retention window expires.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorSlashStatus {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub validator_id: Hash384Hex,
    pub active_forfeiture: Option<ValidatorSlashForfeiture>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorList {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub total_bonded: AtomAmount,
    /// The least a delegation may bond.
    pub minimum_delegation: AtomAmount,
    /// The least a validator registers with.
    pub minimum_self_bond: AtomAmount,
    /// Maximum validator records the active rules permit.
    pub validator_capacity: u32,
    /// Validator records still available under the active rules.
    pub available_validator_slots: u32,
    /// Maximum live stake positions the active rules permit.
    pub position_capacity: u32,
    /// Live stake positions across the registry.
    pub live_positions: u32,
    /// Stake positions still available under the active rules.
    pub available_position_slots: u32,
    pub validators: Vec<ValidatorView>,
    pub next_cursor: Option<UtxoCursor>,
}

/// How often one validator signed the certificates of the cuts its committee finalized.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorUptime {
    pub validator_id: Hash384Hex,
    pub committee_cuts: u32,
    pub signed_cuts: u32,
    pub first_signed_height: Option<u64>,
    pub last_signed_height: Option<u64>,
}

/// Certificate participation over the recent cuts from `from_height` to `finalized_height`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorUptimeList {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub from_height: u64,
    pub cuts: u32,
    pub target_cut_interval_millis: u32,
    pub validators: Vec<ValidatorUptime>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StakePositionKindName {
    SelfBond,
    Delegated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StakePositionState {
    Bonded,
    ExitRequested,
    Unbonding,
    Withdrawable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakePositionView {
    pub position_id: Hash384Hex,
    pub validator_id: Hash384Hex,
    pub owner_address: String,
    pub reward_address: String,
    pub principal: AtomAmount,
    pub position_nonce: u64,
    pub kind: StakePositionKindName,
    pub state: StakePositionState,
    /// Whether this position remains bonded for a future stake-reward snapshot.
    /// The source validator must still qualify through certified participation.
    pub future_rewards_eligible: bool,
    /// Finalized cut where this position left future reward snapshots.
    pub exit_request_height: Option<u64>,
    pub withdrawable_after_height: Option<u64>,
    pub cuts_until_withdrawable: Option<u64>,
    pub estimated_millis_until_withdrawable: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakePositionDetail {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub position: StakePositionView,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnbondingPositions {
    pub api_version: ApiVersion,
    pub address: String,
    pub finalized_height: u64,
    pub target_cut_interval_millis: u32,
    pub unbonding_delay_cuts: u64,
    pub estimated_unbonding_millis: u64,
    pub unbonding: AtomAmount,
    pub withdrawable: AtomAmount,
    pub positions: Vec<StakePositionView>,
    pub next_cursor: Option<UtxoCursor>,
}

/// One page of positions matching the requested owner or reward addresses.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakePositionList {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub positions: Vec<StakePositionView>,
    pub next_cursor: Option<UtxoCursor>,
}
