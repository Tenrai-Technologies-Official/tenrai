use crate::{ApiVersion, AtomAmount, Hash384Hex};
use serde::{Deserialize, Serialize};

pub const MAX_MEMPOOL_PAGE_LIMIT: u16 = 512;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MempoolInfo {
    pub api_version: ApiVersion,
    pub transactions: u32,
    pub mass: u64,
    pub wire_bytes: u64,
    pub max_transactions: u32,
    pub max_mass: u64,
    pub max_wire_bytes: u64,
    pub held_blocks: u32,
    pub queued_blocks: u32,
    pub lowest_fee_per_mass: Option<AtomAmount>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MempoolEntry {
    pub transaction_id: Hash384Hex,
    pub mass: u64,
    pub wire_bytes: u32,
    pub fee: AtomAmount,
    pub fee_per_mass: AtomAmount,
}

/// The highest-priority pooled transactions, in the order miners select them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MempoolEntries {
    pub api_version: ApiVersion,
    pub total: u32,
    pub entries: Vec<MempoolEntry>,
}
