//! Mempool data is node-local and never part of a spendable balance.

use crate::{ApiVersion, AtomAmount, Hash384Hex};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingOutput {
    pub output_index: u32,
    pub amount: AtomAmount,
}

/// A mempool transaction that pays one watched address.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MempoolTxSeen {
    pub address: String,
    pub transaction_id: Hash384Hex,
    pub outputs: Vec<PendingOutput>,
    pub seen_at_millis: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MempoolRemovalReason {
    Finalized,
    Expired,
    Evicted,
    Conflict,
    Rejected,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MempoolTxRemoved {
    pub address: String,
    pub transaction_id: Hash384Hex,
    pub reason: MempoolRemovalReason,
    pub finalized_height: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MempoolOutput {
    pub output_index: u32,
    pub address: String,
    pub amount: AtomAmount,
}

/// Every transaction the node admits, for gateways and explorers that match addresses themselves.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MempoolTransaction {
    pub transaction_id: Hash384Hex,
    pub outputs: Vec<MempoolOutput>,
    pub seen_at_millis: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MempoolTransactionRemoved {
    pub transaction_id: Hash384Hex,
    pub reason: MempoolRemovalReason,
    pub finalized_height: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingPayment {
    pub address: String,
    pub transaction_id: Hash384Hex,
    pub outputs: Vec<PendingOutput>,
}

/// The mempool entries for a set of addresses; resync from here after a reconnect.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingPayments {
    pub api_version: ApiVersion,
    pub finalized_height: u64,
    pub entries: Vec<PendingPayment>,
}
