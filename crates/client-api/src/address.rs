use crate::{ApiVersion, AtomAmount, Hash384Hex, OutPointDto, UtxoCursor, UtxoRecord, UtxoSource};

pub const MAX_CUT_CHANGE_PAGE: u32 = 4_096;
use serde::{Deserialize, Serialize};

pub const MAX_ADDRESS_BATCH: usize = 64;
pub const MAX_BATCH_UTXOS_PER_ADDRESS: usize = 256;
pub const MAX_HISTORY_PAGE_LIMIT: u16 = 256;
pub const MAX_CHANGE_EVENTS_PER_ADDRESS: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressBatchRequest {
    pub api_version: ApiVersion,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressWords {
    pub api_version: ApiVersion,
    pub address: String,
    pub verification_words: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressBalance {
    pub api_version: ApiVersion,
    pub address: String,
    pub balance: AtomAmount,
    pub utxos: u64,
    pub indexed_height: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BalanceEntry {
    pub address: String,
    pub balance: AtomAmount,
    pub utxos: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressBalances {
    pub api_version: ApiVersion,
    pub indexed_height: u64,
    pub balances: Vec<BalanceEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressUtxos {
    pub address: String,
    pub utxos: Vec<UtxoRecord>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressUtxoBatch {
    pub api_version: ApiVersion,
    pub indexed_height: u64,
    pub addresses: Vec<AddressUtxos>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressEventKind {
    Received,
    Spent,
}

/// One output entering or leaving an address. `transaction_id` is the spender for `spent`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressEvent {
    pub finalized_height: u64,
    pub kind: AddressEventKind,
    pub outpoint: OutPointDto,
    pub amount: AtomAmount,
    pub source: UtxoSource,
    pub transaction_id: Option<Hash384Hex>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressHistoryPage {
    pub api_version: ApiVersion,
    pub address: String,
    pub indexed_height: u64,
    /// The first cut this node holds the history of; a page that ends says nothing about what lies
    /// before it. Zero when it holds all of it.
    pub history_from: u64,
    pub events: Vec<AddressEvent>,
    pub next_cursor: Option<UtxoCursor>,
}

/// What one finalized cut changed for a watched address.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressChange {
    pub address: String,
    pub finalized_height: u64,
    pub received: Vec<UtxoRecord>,
    pub spent: Vec<OutPointDto>,
    pub balance: AtomAmount,
    pub utxos: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressChangesRequest {
    pub api_version: ApiVersion,
    pub addresses: Vec<String>,
    pub after_height: u64,
}

/// One output entering or leaving an address in a cut; `transaction_id` is the spender.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutChange {
    pub address: String,
    pub kind: AddressEventKind,
    pub outpoint: OutPointDto,
    pub amount: AtomAmount,
    pub source: UtxoSource,
    pub created_finalized_height: u64,
    pub transaction_id: Option<Hash384Hex>,
}

/// One page of a cut's output changes, ordered by address, kind and outpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutChanges {
    pub api_version: ApiVersion,
    pub height: u64,
    pub changes: Vec<CutChange>,
    pub next_cursor: Option<u32>,
}

/// Every address whose outputs changed in one finalized cut.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutAddresses {
    pub api_version: ApiVersion,
    pub height: u64,
    pub addresses: Vec<String>,
}

/// Changes above `after_height`, oldest first; `resync` lists addresses with too many to carry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressChanges {
    pub api_version: ApiVersion,
    pub after_height: u64,
    pub indexed_height: u64,
    pub changes: Vec<AddressChange>,
    /// Addresses to read anew: their changes are too many to carry, or part of them lie before the
    /// first cut this node holds. Never an address that nothing ever happened on.
    pub resync: Vec<String>,
}
