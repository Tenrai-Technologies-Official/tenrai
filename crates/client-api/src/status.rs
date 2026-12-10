use crate::{ApiVersion, AtomAmount, FinalizedCut, Hash384Hex, Network, NodeIdentityHex};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageModeName {
    Full,
    Archive,
    Pruned,
}

/// Retained history available from this node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageInfo {
    pub api_version: ApiVersion,
    pub mode: StorageModeName,
    pub finalized_height: u64,
    pub body_history_floor: u64,
    /// The actual compact-query boundary; absent on older nodes. Snapshot bootstrap or recovery
    /// can leave a shorter history than the configured horizon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_history_floor: Option<u64>,
    /// The oldest height whose finalized state this node keeps whole, so UTXO proofs work from
    /// there to the head; 0 on an archive.
    pub state_history_floor: u64,
    pub archive_capable: bool,
    /// Whether it holds every cut and block from genesis.
    pub complete_history: bool,
    /// The configured total query-history horizon; none for an archive.
    pub history_days: Option<u16>,
    /// Canonical transaction/witness horizon for replay, which may be shorter than query history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_history_days: Option<u16>,
    /// Configured compact-query horizon. Actual availability starts at compact_history_floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_history_days: Option<u16>,
    /// The height of the snapshot it started from, below which it holds nothing of its own.
    pub started_from_snapshot: Option<u64>,
    /// The first leaf of the note log and the first height of the private spends it holds.
    pub private_notes_from: u64,
    pub private_spends_from_height: u64,
    /// The check of the history below the snapshot this node started from; none for a node
    /// that holds its full history or keeps only recent cuts.
    pub history_check: Option<HistoryCheck>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryCheckPhase {
    /// The history is replayed from genesis, with every check of a normal sync.
    Replaying,
    /// The replay reached the snapshot with exactly its cut; the node serves this history
    /// from its next start.
    Verified,
    /// The replay disagreed with the snapshot; the node keeps its snapshot and never serves
    /// that history.
    Failed,
}

/// A node that started from a snapshot serves no history below it until a replay from genesis
/// arrives at the same cut.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryCheck {
    pub phase: HistoryCheckPhase,
    pub snapshot_height: u64,
    /// Height the replay has checked; none once the check failed.
    pub checked_height: Option<u64>,
}

/// Work admitted by the local node but not yet finalized.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkPoolInfo {
    pub api_version: ApiVersion,
    pub held_work: u32,
    pub queued_work: u32,
    pub open_anchors: u32,
}

/// Mining values derived from the active work anchor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkMiningInfo {
    pub api_version: ApiVersion,
    pub work_ref: Option<Hash384Hex>,
    pub target: Option<String>,
    pub registration_height: Option<u64>,
    pub registration_window_end: Option<u64>,
    pub work_blocks_per_second: u32,
    pub target_cut_interval_millis: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeInfo {
    pub api_version: ApiVersion,
    pub network: Network,
    pub chain_id: Hash384Hex,
    pub protocol_version: u16,
    pub params_hash: Hash384Hex,
    pub node_version: String,
    pub identity: NodeIdentityHex,
    pub storage_mode: StorageModeName,
    pub history_floor: u64,
    pub address_index_height: Option<u64>,
    pub finalized: FinalizedCut,
    pub started_at_millis: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncStatus {
    pub api_version: ApiVersion,
    pub synced: bool,
    pub finalized_height: u64,
    /// Highest locally verified successor QC, same-committee cut beyond sync grace, or rooted bridge tip.
    pub best_peer_height: Option<u64>,
    /// Unapplied distance proven by that certificate, not the network's claimed maximum.
    pub behind_by: u64,
    pub peers: u32,
}

/// Advisory that no currently connected authenticated peer advertises a direct
/// retained-history bridge from the local head. Advertisements are checked again
/// before a sync source is used.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistorySyncBlocker {
    pub local_height: u64,
    /// Highest height advertised by any blocking peer in the current set.
    ///
    /// This and `lowest_advertised_floor` are independent set-wide extrema; they
    /// do not identify one source.
    pub best_peer_height: u64,
    /// Lowest retained-history floor advertised by any blocking peer in the
    /// current set.
    pub lowest_advertised_floor: u64,
}

/// Operational history-sync advice from authenticated peer advertisements.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistorySyncStatus {
    pub api_version: ApiVersion,
    pub blocker: Option<HistorySyncBlocker>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerInfo {
    pub peer_id: String,
    pub address: Option<String>,
    pub outbound: Option<bool>,
    pub authenticated: bool,
    pub finalized_height: Option<u64>,
    pub connected_seconds: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerList {
    pub api_version: ApiVersion,
    pub peers: Vec<PeerInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochInfo {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub epoch: u64,
    pub cuts_per_epoch: u64,
    pub first_height: u64,
    pub last_height: u64,
    pub cuts_remaining: u64,
    pub estimated_millis_remaining: u64,
    pub validator_set_id: Hash384Hex,
    pub active_validators: u32,
    pub bonded: AtomAmount,
}

/// Difficulty state of the work-block controller at the finalized head.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaaInfo {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub target: String,
    pub expected_hashes_per_block: f64,
    pub target_blocks_per_second: u32,
    pub target_cut_interval_millis: u32,
    pub registration_window_heights: u64,
    pub half_life_blocks: u64,
    pub work_ref: Option<Hash384Hex>,
    pub registration_height: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateWindow {
    pub seconds: u32,
    pub received_blocks_per_second: f64,
    pub registered_blocks_per_second: f64,
    pub executed_blocks_per_second: f64,
    pub transactions_per_second: f64,
    pub cuts_per_second: f64,
}

/// Rates observed by this node over the last 1, 10, 30 and 60 seconds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainRates {
    pub api_version: ApiVersion,
    pub sampled_at_millis: u64,
    pub windows: Vec<RateWindow>,
    pub network_hashes_per_second: f64,
    pub average_cut_interval_millis: Option<f64>,
}
