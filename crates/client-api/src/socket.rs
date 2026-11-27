use crate::{
    AddressChange, ApiError, BlockSummary, ChainRates, CutSummary, EventResyncReason, Hash384Hex,
    MAX_ADDRESS_BATCH, MempoolInfo, MempoolTransaction, MempoolTransactionRemoved,
    MempoolTxRemoved, MempoolTxSeen, SyncStatus, TransactionStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub const NODE_API_PROTOCOL: &str = "tenrai.node-api.v1";
pub const MAX_SOCKET_SUBSCRIPTIONS: usize = 64;
pub const MAX_SOCKET_ADDRESSES: usize = 512;
pub const MAX_SOCKET_PATH_BYTES: usize = 1024;

/// One read route carried over the socket; the answer is the route's JSON body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketRequest {
    pub id: u64,
    pub path: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketTopic {
    Cuts,
    Blocks,
    Mempool,
    Rates,
    Sync,
    Transaction,
    MempoolTransactions,
    Addresses,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribeRequest {
    pub id: u64,
    pub topic: SocketTopic,
    #[serde(default)]
    pub transaction_id: Option<Hash384Hex>,
    #[serde(default)]
    pub addresses: Vec<String>,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum SubscribeRequestError {
    #[error("the transaction topic needs exactly one transaction_id")]
    TransactionId,
    #[error("the addresses topic needs between one and {MAX_ADDRESS_BATCH} addresses")]
    Addresses,
    #[error("this topic takes no parameters")]
    UnexpectedParameters,
}

impl SubscribeRequest {
    pub fn validate(&self) -> Result<(), SubscribeRequestError> {
        match self.topic {
            SocketTopic::Transaction => {
                if self.transaction_id.is_none() || !self.addresses.is_empty() {
                    return Err(SubscribeRequestError::TransactionId);
                }
            }
            SocketTopic::Addresses => {
                if self.transaction_id.is_some()
                    || self.addresses.is_empty()
                    || self.addresses.len() > MAX_ADDRESS_BATCH
                {
                    return Err(SubscribeRequestError::Addresses);
                }
            }
            _ => {
                if self.transaction_id.is_some() || !self.addresses.is_empty() {
                    return Err(SubscribeRequestError::UnexpectedParameters);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsubscribeRequest {
    pub id: u64,
    pub subscription: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingRequest {
    pub id: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ClientFrame {
    Request(SocketRequest),
    Subscribe(SubscribeRequest),
    Unsubscribe(UnsubscribeRequest),
    Ping(PingRequest),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketResponse {
    pub id: u64,
    pub status: u16,
    pub body: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscribed {
    pub id: u64,
    pub subscription: u64,
    pub topic: SocketTopic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unsubscribed {
    pub id: u64,
    pub subscription: u64,
}

#[allow(
    clippy::large_enum_variant,
    reason = "wire documents mirror their JSON form and are moved, not stored in bulk"
)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum SocketEvent {
    CutFinalized(CutSummary),
    BlockAccepted(BlockSummary),
    Mempool(MempoolInfo),
    Rates(ChainRates),
    Sync(SyncStatus),
    TransactionStatus(TransactionStatus),
    AddressChanged(AddressChange),
    MempoolTxSeen(MempoolTxSeen),
    MempoolTxRemoved(MempoolTxRemoved),
    MempoolTransaction(MempoolTransaction),
    MempoolTransactionRemoved(MempoolTransactionRemoved),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketNotification {
    pub subscription: u64,
    pub event: SocketEvent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionResync {
    pub subscription: u64,
    pub reason: EventResyncReason,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketFailure {
    pub id: Option<u64>,
    pub error: ApiError,
}

#[expect(
    clippy::large_enum_variant,
    reason = "wire documents mirror their JSON form and are moved, not stored in bulk"
)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ServerFrame {
    Response(SocketResponse),
    Subscribed(Subscribed),
    Unsubscribed(Unsubscribed),
    Notification(SocketNotification),
    ResyncRequired(SubscriptionResync),
    Pong(PingRequest),
    Error(SocketFailure),
}
