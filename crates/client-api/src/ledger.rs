use crate::{
    ApiVersion, AtomAmount, FinalizedCut, Hash384Hex, MinerTag, RewardReference,
    SpendLockCommitmentHex, StakePayoutReference, TransactionFailure, TransactionLifecycle,
    TransactionStatus, UtxoSource,
};

/// A signed cut-transaction response remains within the public response budget.
pub const MAX_CUT_TRANSACTION_PAGE: usize = 64;
use serde::{Deserialize, Serialize};
use tenrai_primitives::{Address, AddressNetwork, SpendLock};
use tenrai_wire::{EquivocationKind, NativeOperation, TransactionType};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionKind {
    Payment,
    Register,
    Bond,
    Exit,
    Unbond,
    Withdraw,
    Rotate,
    RewardLock,
    Evidence,
    Heartbeat,
    Commission,
    Endpoint,
    /// Transparent value entering the private notes of a TSP-2 ENTER.
    PrivateEnter,
    /// Transparent funding of an atomic recipient registration.
    PrivateRegister,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputView {
    pub index: u32,
    pub amount: AtomAmount,
    pub address: String,
    pub lock: String,
}

/// The native operation carried by a staking transaction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum OperationView {
    Register {
        consensus_public_key: String,
        overlay_endpoint_hex: String,
        owner_address: String,
        reward_address: String,
        self_bond: AtomAmount,
        commission_bps: u16,
    },
    Bond {
        validator_id: Hash384Hex,
        owner_address: String,
        reward_address: String,
        amount: AtomAmount,
    },
    Exit {
        validator_id: Hash384Hex,
        expected_owner_nonce: u64,
    },
    Unbond {
        position_id: Hash384Hex,
        expected_position_nonce: u64,
    },
    Withdraw {
        position_id: Hash384Hex,
        expected_position_nonce: u64,
    },
    Rotate {
        validator_id: Hash384Hex,
        expected_owner_nonce: u64,
        new_consensus_public_key: String,
        overlay_endpoint_hex: String,
    },
    RewardLock {
        position_id: Hash384Hex,
        expected_position_nonce: u64,
        new_reward_address: String,
    },
    Evidence {
        kind: EvidenceKind,
        first_message_bytes: u32,
        second_message_bytes: u32,
    },
    Heartbeat {
        validator_id: Hash384Hex,
        expected_consensus_key_version: u64,
        expected_heartbeat_epoch: u64,
    },
    Commission {
        validator_id: Hash384Hex,
        expected_owner_nonce: u64,
        commission_bps: u16,
    },
    Endpoint {
        validator_id: Hash384Hex,
        expected_owner_nonce: u64,
        expected_consensus_key_version: u64,
        consensus_public_key: String,
        overlay_endpoint_hex: String,
    },
    PrivateEnter {
        statement_digest: Hash384Hex,
    },
    PrivateRegister {
        authorization_id: Hash384Hex,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Vote,
}

impl From<EquivocationKind> for EvidenceKind {
    fn from(value: EquivocationKind) -> Self {
        match value {
            EquivocationKind::Vote => Self::Vote,
        }
    }
}

impl From<TransactionType> for TransactionKind {
    fn from(value: TransactionType) -> Self {
        match value {
            TransactionType::Payment => Self::Payment,
            TransactionType::Register => Self::Register,
            TransactionType::Bond => Self::Bond,
            TransactionType::Exit => Self::Exit,
            TransactionType::Unbond => Self::Unbond,
            TransactionType::Withdraw => Self::Withdraw,
            TransactionType::Rotate => Self::Rotate,
            TransactionType::RewardLock => Self::RewardLock,
            TransactionType::Evidence => Self::Evidence,
            TransactionType::Heartbeat => Self::Heartbeat,
            TransactionType::Commission => Self::Commission,
            TransactionType::Endpoint => Self::Endpoint,
            TransactionType::PrivateEnter => Self::PrivateEnter,
            TransactionType::PrivateRegister => Self::PrivateRegister,
        }
    }
}

impl OperationView {
    pub fn from_operation(operation: &NativeOperation, network: AddressNetwork) -> Self {
        let address = |lock: SpendLock| Address::new(lock).to_text(network);
        match operation {
            NativeOperation::Register {
                consensus_public_key,
                endpoint,
                owner_lock,
                reward_lock,
                self_bond_amount,
                commission_bps,
            } => Self::Register {
                consensus_public_key: hex::encode(consensus_public_key),
                overlay_endpoint_hex: hex::encode(endpoint.canonical_bytes()),
                owner_address: address(*owner_lock),
                reward_address: address(*reward_lock),
                self_bond: AtomAmount::new(*self_bond_amount),
                commission_bps: *commission_bps,
            },
            NativeOperation::Bond {
                validator_id,
                owner_lock,
                reward_lock,
                amount,
            } => Self::Bond {
                validator_id: Hash384Hex::new(*validator_id),
                owner_address: address(*owner_lock),
                reward_address: address(*reward_lock),
                amount: AtomAmount::new(*amount),
            },
            NativeOperation::Exit {
                validator_id,
                expected_owner_nonce,
            } => Self::Exit {
                validator_id: Hash384Hex::new(*validator_id),
                expected_owner_nonce: *expected_owner_nonce,
            },
            NativeOperation::Unbond {
                position_id,
                expected_position_nonce,
            } => Self::Unbond {
                position_id: Hash384Hex::new(*position_id),
                expected_position_nonce: *expected_position_nonce,
            },
            NativeOperation::Withdraw {
                position_id,
                expected_position_nonce,
            } => Self::Withdraw {
                position_id: Hash384Hex::new(*position_id),
                expected_position_nonce: *expected_position_nonce,
            },
            NativeOperation::Rotate {
                validator_id,
                expected_owner_nonce,
                new_consensus_public_key,
                endpoint,
            } => Self::Rotate {
                validator_id: Hash384Hex::new(*validator_id),
                expected_owner_nonce: *expected_owner_nonce,
                new_consensus_public_key: hex::encode(new_consensus_public_key),
                overlay_endpoint_hex: hex::encode(endpoint.canonical_bytes()),
            },
            NativeOperation::RewardLock {
                position_id,
                expected_position_nonce,
                new_reward_lock,
            } => Self::RewardLock {
                position_id: Hash384Hex::new(*position_id),
                expected_position_nonce: *expected_position_nonce,
                new_reward_address: address(*new_reward_lock),
            },
            NativeOperation::Evidence { evidence } => Self::Evidence {
                kind: evidence.kind().into(),
                first_message_bytes: u32::try_from(evidence.first_message().len())
                    .unwrap_or(u32::MAX),
                second_message_bytes: u32::try_from(evidence.second_message().len())
                    .unwrap_or(u32::MAX),
            },
            NativeOperation::Heartbeat {
                validator_id,
                expected_consensus_key_version,
                expected_heartbeat_epoch,
            } => Self::Heartbeat {
                validator_id: Hash384Hex::new(*validator_id),
                expected_consensus_key_version: *expected_consensus_key_version,
                expected_heartbeat_epoch: *expected_heartbeat_epoch,
            },
            NativeOperation::Commission {
                validator_id,
                expected_owner_nonce,
                commission_bps,
            } => Self::Commission {
                validator_id: Hash384Hex::new(*validator_id),
                expected_owner_nonce: *expected_owner_nonce,
                commission_bps: *commission_bps,
            },
            NativeOperation::Endpoint {
                validator_id,
                expected_owner_nonce,
                expected_consensus_key_version,
                consensus_public_key,
                endpoint,
            } => Self::Endpoint {
                validator_id: Hash384Hex::new(*validator_id),
                expected_owner_nonce: *expected_owner_nonce,
                expected_consensus_key_version: *expected_consensus_key_version,
                consensus_public_key: hex::encode(consensus_public_key),
                overlay_endpoint_hex: hex::encode(endpoint.canonical_bytes()),
            },
            NativeOperation::PrivateEnter { statement_digest } => Self::PrivateEnter {
                statement_digest: Hash384Hex::new(*statement_digest),
            },
            NativeOperation::PrivateRegister { authorization_id } => Self::PrivateRegister {
                authorization_id: Hash384Hex::new(*authorization_id),
            },
        }
    }
}

/// One input and, while the node still knows it, the output it spends.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputView {
    pub transaction_id: Hash384Hex,
    pub output_index: u32,
    pub spends: Option<SpentOutput>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpentOutput {
    pub address: String,
    pub lock: String,
    pub amount: AtomAmount,
    pub source: UtxoSource,
    pub created_finalized_height: u64,
    /// The work block a work reward paid, while the node keeps that cut's reward list.
    pub block_id: Option<Hash384Hex>,
}

/// The completed authorization for one transaction input, without signer material.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "profile", rename_all = "snake_case", deny_unknown_fields)]
pub enum InputAuthorizationView {
    DirectMldsa65 {
        input_index: u32,
        signature_count: u8,
        lock_commitment: SpendLockCommitmentHex,
    },
    ThresholdMldsa65 {
        input_index: u32,
        threshold: u8,
        member_count: u8,
        signature_count: u8,
        lock_commitment: SpendLockCommitmentHex,
    },
    NativeLock {
        input_index: u32,
        signature_count: u8,
        lock_commitment: SpendLockCommitmentHex,
        lock_type: NativeLockType,
        branch: NativeLockBranch,
        descriptor_hex: String,
        preimage_hex: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLockType {
    Timelock,
    Hashlock,
    Htlc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLockBranch {
    Claim,
    Refund,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionView {
    pub api_version: ApiVersion,
    pub transaction_id: Hash384Hex,
    pub witness_id: Hash384Hex,
    pub kind: TransactionKind,
    pub protocol_version: u16,
    pub rules_hash: Hash384Hex,
    pub valid_from_height: u64,
    pub valid_until_height: u64,
    pub inputs: Vec<InputView>,
    pub outputs: Vec<OutputView>,
    pub payload_hex: Option<String>,
    pub operation: Option<OperationView>,
    pub witnesses: u32,
    #[serde(default)]
    pub authorizations: Vec<InputAuthorizationView>,
    pub wire_bytes: u32,
    pub mass: u64,
    /// `None` while any input's output is unknown to the node.
    pub input_total: Option<AtomAmount>,
    pub output_total: AtomAmount,
    /// What execution charged, or the pool's quote while pending; `None` when unknown.
    pub fee: Option<AtomAmount>,
    pub wire_hex: String,
    pub status: TransactionStatus,
    pub block_id: Option<Hash384Hex>,
    pub confirmations: u64,
    /// Work blocks registered since the finalizing cut, up to [`crate::MAX_WORK_CONFIRMATIONS`].
    pub work_confirmations: Option<u64>,
    /// When the finalizing cut was finalized, as this node saw it.
    pub finalized_at_millis: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionSummary {
    pub transaction_id: Hash384Hex,
    pub lifecycle: TransactionLifecycle,
    pub failure: Option<TransactionFailure>,
    pub finalized_height: Option<u64>,
    pub block_id: Option<Hash384Hex>,
    pub seen_at_millis: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionList {
    pub api_version: ApiVersion,
    pub transactions: Vec<TransactionSummary>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockState {
    Pooled,
    Registered,
    Executed,
    Retained,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockRewardState {
    /// The anchor's registration window is open, so the subsidy share can still change.
    Pending,
    /// Final, waiting for its payout.
    Queued,
    /// Settled once; zero and protocol-2 burn claims create no spendable UTXO.
    Paid,
}

/// Fees are known once the block executed, its subsidy share once its anchor closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockReward {
    pub state: BlockRewardState,
    pub fees: AtomAmount,
    pub subsidy: Option<AtomAmount>,
    /// The first cut that may pay it; payouts per cut are capped, so it can come a little later.
    pub payable_from_height: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockView {
    pub api_version: ApiVersion,
    pub block_id: Hash384Hex,
    pub protocol_version: u16,
    pub work_ref: Hash384Hex,
    pub parents: Vec<Hash384Hex>,
    pub payload_length: u32,
    pub payload_mass: u64,
    pub reward_address: String,
    pub nonce: String,
    pub extranonce: String,
    pub miner_tag: Option<MinerTag>,
    pub transaction_ids: Vec<Hash384Hex>,
    pub state: BlockState,
    pub registration_height: Option<u64>,
    pub execution_height: Option<u64>,
    pub confirmations: u64,
    /// Work blocks registered since the executing cut, up to [`crate::MAX_WORK_CONFIRMATIONS`].
    pub work_confirmations: Option<u64>,
    /// When the executing cut was finalized, as this node saw it.
    pub finalized_at_millis: Option<u64>,
    /// `None` until the block executed.
    pub reward: Option<BlockReward>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockSummary {
    pub block_id: Hash384Hex,
    pub parents: Vec<Hash384Hex>,
    pub transactions: u32,
    pub reward_address: String,
    pub miner_tag: Option<MinerTag>,
    pub seen_at_millis: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockList {
    pub api_version: ApiVersion,
    pub blocks: Vec<BlockSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutSummary {
    pub cut: FinalizedCut,
    pub registered_blocks: u32,
    pub executed_blocks: u32,
    pub rewards: Option<AtomAmount>,
    /// What the staking pool received from this cut; `None` when the node keeps no such summary.
    pub stake_rewards: Option<AtomAmount>,
    pub finalized_at_millis: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutView {
    pub api_version: ApiVersion,
    pub cut: FinalizedCut,
    pub epoch: u64,
    pub protocol_version: u16,
    pub registered_blocks: Vec<Hash384Hex>,
    pub executed_blocks: Vec<Hash384Hex>,
    pub transactions: u32,
    pub confirmations: u64,
    /// Work blocks registered from this cut on, up to [`crate::MAX_WORK_CONFIRMATIONS`].
    pub work_confirmations: Option<u64>,
    /// `None` when the node keeps no summary for this cut.
    pub rewards: Option<Vec<RewardReference>>,
    /// What the staking pool received from this cut; `None` when the node keeps no such summary.
    pub stake_rewards: Option<AtomAmount>,
    /// Positions paid from a closed staking pool in this cut; `None` when the node keeps no summary.
    pub stake_payouts: Option<Vec<StakePayoutReference>>,
    pub finalized_at_millis: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutBlocks {
    pub api_version: ApiVersion,
    pub height: u64,
    pub blocks: Vec<BlockView>,
}

/// One page of the transactions a cut finalized, in identifier order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutTransactions {
    pub api_version: ApiVersion,
    pub height: u64,
    pub transactions: Vec<TransactionView>,
    pub next_cursor: Option<Hash384Hex>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutList {
    pub api_version: ApiVersion,
    pub cuts: Vec<CutSummary>,
    pub next_before: Option<u64>,
}

#[cfg(test)]
mod tests;
