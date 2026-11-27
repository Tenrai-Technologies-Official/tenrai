use crate::{ApiVersion, AtomAmount, FinalizedCut, Hash384Hex, TransactionStatus};
use serde::{Deserialize, Serialize};

pub const NODE_EVENT_PROTOCOL: &str = "tenrai.node-events.v1";
pub const TRANSACTION_STATUS_PROTOCOL: &str = "tenrai.transaction-status.v1";

/// First frame of every event stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventCheckpoint {
    pub api_version: ApiVersion,
    pub finalized: FinalizedCut,
}

/// `GET /v1/events?after_height=h` first replays the stored cuts above `h`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventStreamQuery {
    pub after_height: Option<u64>,
}

/// One settled work reward claim and its deterministic outpoint.
/// Zero claims and protocol-2 burn claims do not create a spendable UTXO.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RewardReference {
    pub block_id: Hash384Hex,
    pub transaction_id: Hash384Hex,
    pub output_index: u32,
    pub amount: AtomAmount,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutFinalizedEvent {
    pub api_version: ApiVersion,
    pub cut: FinalizedCut,
    pub registered_work: u32,
    pub executed_work: u32,
    pub rewards: Vec<RewardReference>,
    /// What the staking pool received from this cut; `None` in replays of older cuts.
    pub stake_rewards: Option<AtomAmount>,
    /// Positions paid from a closed staking pool in this cut.
    #[serde(default)]
    pub stake_payouts: Vec<StakePayoutReference>,
}

/// One settled stake reward claim and its deterministic outpoint.
/// A protocol-2 burn claim creates no UTXO; this is a settlement receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakePayoutReference {
    pub position_id: Hash384Hex,
    pub transaction_id: Hash384Hex,
    pub output_index: u32,
    pub amount: AtomAmount,
}

/// Frames sent by a transaction-specific status websocket.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum TransactionStatusStreamFrame {
    Snapshot(TransactionStatus),
    Update(TransactionStatus),
    ResyncRequired(TransactionStatusResyncRequired),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionStatusResyncRequired {
    pub api_version: ApiVersion,
    pub transaction_id: Hash384Hex,
    pub reason: EventResyncReason,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventResyncReason {
    StreamLagged,
    StreamRestarted,
    HistoryUnavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResyncRequiredEvent {
    pub api_version: ApiVersion,
    pub reason: EventResyncReason,
}

/// JSON frames carried by the node event websocket.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum NodeEvent {
    Checkpoint(EventCheckpoint),
    CutFinalized(CutFinalizedEvent),
    ResyncRequired(ResyncRequiredEvent),
}

#[cfg(test)]
#[path = "tests/events.rs"]
mod tests;
