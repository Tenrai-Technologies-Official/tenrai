use crate::{ApiVersion, AtomAmount, Hash384Hex, StakePositionView, UtxoCursor};
use serde::{Deserialize, Serialize};

/// One page of live positions. Totals cover bonded and exit-requested principal.
/// `stakers` counts distinct owners, including the validator's owner.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorPositionList {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub validator_id: Hash384Hex,
    pub total_bonded: AtomAmount,
    pub self_bonded: AtomAmount,
    pub delegated: AtomAmount,
    pub stakers: u32,
    pub position_capacity: u32,
    pub live_positions: u32,
    pub available_position_slots: u32,
    pub positions: Vec<StakePositionView>,
    pub next_cursor: Option<UtxoCursor>,
}
