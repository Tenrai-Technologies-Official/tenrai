use super::{
    feed::Feed,
    indexer::source_dto,
    spends::{Spends, Spent},
    state::ApiState,
};
use crate::chain::bootstrap::ChainStore;
use std::sync::Arc;
use tenrai_client_api::{
    ApiVersion, AtomAmount, BlockReward, BlockRewardState, BlockState, BlockView, Hash384Hex,
    InputAuthorizationView, InputView, MinerTag, NativeLockBranch, NativeLockType, OperationView,
    OutputView, SpendLockCommitmentHex, SpentOutput, TransactionKind, TransactionStatus,
    TransactionView,
};
use tenrai_primitives::{Address, AddressNetwork, AuthProfile, SpendLock};
use tenrai_traidag::{BlockStatusRecord, WireTransaction, WorkBody, WorkHeader, miner_tag};
use tenrai_traidag_storage::CutReward;

pub(crate) struct BlockPlacement {
    pub(crate) state: BlockState,
    pub(crate) registration_height: Option<u64>,
    pub(crate) execution_height: Option<u64>,
    pub(crate) reward: Option<BlockReward>,
}

/// Returns reward information only after the block executes.
pub(crate) fn block_reward(record: BlockStatusRecord) -> Option<BlockReward> {
    record.execution_height()?;
    let state = if record.is_paid() {
        BlockRewardState::Paid
    } else if record.is_anchor_closed() {
        BlockRewardState::Queued
    } else {
        BlockRewardState::Pending
    };
    Some(BlockReward {
        state,
        fees: AtomAmount::new(record.work_fee_claim()),
        subsidy: record
            .is_anchor_closed()
            .then(|| AtomAmount::new(record.work_subsidy_claim())),
        payable_from_height: record.readiness_height(),
    })
}

pub(crate) fn paid_block_reward(reward: CutReward) -> BlockReward {
    BlockReward {
        state: BlockRewardState::Paid,
        fees: AtomAmount::new(reward.fee_claim),
        subsidy: Some(AtomAmount::new(reward.subsidy_claim)),
        payable_from_height: Some(reward.payable_from_height),
    }
}

/// The finalized head that cut and work confirmations count up to.
#[derive(Clone)]
pub(crate) struct Depth {
    head: u64,
    feed: Arc<Feed>,
    chain: ChainStore,
}

impl Depth {
    pub(crate) fn of(state: &ApiState, head: u64) -> Self {
        Self {
            head,
            feed: Arc::clone(&state.feed),
            chain: state.chain.clone(),
        }
    }

    /// Recent cuts come from memory; older ones are a storage read, so call this off the async workers.
    pub(crate) fn finalized_at(&self, height: Option<u64>) -> Option<u64> {
        let height = height?;
        self.feed.finalized_at(height).or_else(|| {
            let summary = self.chain.store().cut_summary(height).ok().flatten()?;
            Some(summary.finalized_at_millis())
        })
    }

    pub(crate) fn below(&self, height: Option<u64>) -> (u64, Option<u64>) {
        height.map_or((0, None), |height| {
            (
                confirmations(height, self.head),
                self.feed.work_confirmations(height),
            )
        })
    }
}

pub(crate) struct Settlement<'a> {
    pub(crate) spends: &'a Spends,
    pub(crate) fee: Option<u128>,
}

pub(crate) fn spent_output(spent: &Spent, network: AddressNetwork) -> SpentOutput {
    SpentOutput {
        address: address(spent.record.lock(), network),
        lock: hex::encode(spent.record.lock().as_bytes()),
        amount: AtomAmount::new(spent.record.amount()),
        source: source_dto(spent.record.source()),
        created_finalized_height: spent.record.created_finalized_height(),
        block_id: spent.block.map(Hash384Hex::new),
    }
}

pub(crate) fn transaction_view(
    transaction: &WireTransaction,
    network: AddressNetwork,
    mass: u64,
    status: TransactionStatus,
    block_id: Option<Hash384Hex>,
    depth: &Depth,
    settlement: Settlement<'_>,
) -> TransactionView {
    let body = transaction.body();
    let wire = transaction.canonical_bytes();
    let finalized = status.finalized_cut.map(|cut| cut.height);
    let (confirmations, work_depth) = depth.below(finalized);
    let work_confirmations = block_id.and(work_depth);
    let finalized_at_millis = depth.finalized_at(finalized);
    TransactionView {
        api_version: ApiVersion::V1,
        transaction_id: Hash384Hex::new(transaction.transaction_id()),
        witness_id: Hash384Hex::new(transaction.witness_id()),
        kind: TransactionKind::from(body.transaction_type()),
        protocol_version: body.protocol_version(),
        rules_hash: Hash384Hex::new(body.rules_hash()),
        valid_from_height: body.valid_from_height(),
        valid_until_height: body.valid_until_height(),
        inputs: body
            .inputs()
            .iter()
            .map(|input| InputView {
                transaction_id: Hash384Hex::new(input.transaction_id),
                output_index: input.output_index,
                spends: settlement
                    .spends
                    .get(input)
                    .map(|spent| spent_output(spent, network)),
            })
            .collect(),
        outputs: body
            .outputs()
            .iter()
            .enumerate()
            .map(|(index, output)| OutputView {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                amount: AtomAmount::new(output.amount),
                address: address(output.lock, network),
                lock: hex::encode(output.lock.as_bytes()),
            })
            .collect(),
        payload_hex: (!body.payload().is_empty()).then(|| hex::encode(body.payload().as_bytes())),
        operation: body
            .operation()
            .map(|operation| OperationView::from_operation(operation, network)),
        witnesses: u32::try_from(transaction.witnesses().len()).unwrap_or(u32::MAX),
        authorizations: input_authorizations(transaction, settlement.spends),
        wire_bytes: u32::try_from(wire.len()).unwrap_or(u32::MAX),
        mass,
        input_total: body
            .inputs()
            .iter()
            .map(|input| {
                settlement
                    .spends
                    .get(input)
                    .map(|spent| spent.record.amount())
            })
            .try_fold(0_u128, |total, amount| {
                amount.map(|amount| total.saturating_add(amount))
            })
            .map(AtomAmount::new),
        output_total: AtomAmount::new(
            body.outputs()
                .iter()
                .fold(0_u128, |total, output| total.saturating_add(output.amount)),
        ),
        fee: settlement.fee.map(AtomAmount::new),
        wire_hex: hex::encode(&wire),
        status,
        block_id,
        confirmations,
        work_confirmations,
        finalized_at_millis,
    }
}

fn input_authorizations(
    transaction: &WireTransaction,
    spends: &Spends,
) -> Vec<InputAuthorizationView> {
    transaction
        .body()
        .inputs()
        .iter()
        .zip(transaction.witnesses())
        .enumerate()
        .filter_map(|(index, (input, witness))| {
            let lock = spends.get(input)?.record.lock();
            input_authorization_view(
                u32::try_from(index).expect("input count is bounded"),
                witness,
                lock,
            )
        })
        .collect()
}

fn input_authorization_view(
    input_index: u32,
    witness: &tenrai_traidag::Witness,
    lock: SpendLock,
) -> Option<InputAuthorizationView> {
    let lock_commitment = SpendLockCommitmentHex::from_bytes(lock.commitment());
    match lock.auth_profile() {
        AuthProfile::MlDsa65 if witness.direct_signature().is_some() => {
            Some(InputAuthorizationView::DirectMldsa65 {
                input_index,
                signature_count: 1,
                lock_commitment,
            })
        }
        AuthProfile::ThresholdMlDsa65 => {
            let policy = witness
                .threshold_inline_descriptor()
                .map(|descriptor| descriptor.policy())
                .or_else(|| {
                    witness
                        .threshold_referenced_members()
                        .map(|(policy, _)| policy)
                })?;
            Some(InputAuthorizationView::ThresholdMldsa65 {
                input_index,
                threshold: policy.threshold(),
                member_count: u8::try_from(policy.member_count())
                    .expect("threshold member count fits"),
                signature_count: u8::try_from(witness.signature_count())
                    .expect("threshold signature count fits"),
                lock_commitment,
            })
        }
        AuthProfile::NativeV1 => {
            let tenrai_traidag::Witness::Native {
                descriptor,
                branch,
                preimage,
                ..
            } = witness
            else {
                return None;
            };
            if descriptor.lock() != lock {
                return None;
            }
            Some(InputAuthorizationView::NativeLock {
                input_index,
                signature_count: 1,
                lock_commitment,
                lock_type: match descriptor {
                    tenrai_primitives::NativeLock::Timelock { .. } => NativeLockType::Timelock,
                    tenrai_primitives::NativeLock::Hashlock { .. } => NativeLockType::Hashlock,
                    tenrai_primitives::NativeLock::Htlc { .. } => NativeLockType::Htlc,
                },
                branch: match branch {
                    tenrai_primitives::NativeBranch::Claim => NativeLockBranch::Claim,
                    tenrai_primitives::NativeBranch::Refund => NativeLockBranch::Refund,
                },
                descriptor_hex: hex::encode(descriptor.canonical_bytes()),
                preimage_hex: hex::encode(preimage),
            })
        }
        _ => None,
    }
}

pub(crate) fn block_view(
    header: &WorkHeader,
    body: &WorkBody,
    network: AddressNetwork,
    placement: BlockPlacement,
    depth: &Depth,
) -> BlockView {
    block_view_parts(
        header,
        body.parents().ids(),
        body.transactions()
            .iter()
            .map(WireTransaction::transaction_id)
            .collect(),
        network,
        placement,
        depth,
    )
}

pub(crate) fn block_view_parts(
    header: &WorkHeader,
    parents: &[tenrai_primitives::Hash384],
    transaction_ids: Vec<tenrai_primitives::Hash384>,
    network: AddressNetwork,
    placement: BlockPlacement,
    depth: &Depth,
) -> BlockView {
    let (confirmations, work_confirmations) = depth.below(placement.execution_height);
    let finalized_at_millis = depth.finalized_at(placement.execution_height);
    BlockView {
        api_version: ApiVersion::V1,
        block_id: Hash384Hex::new(header.block_id()),
        protocol_version: header.version(),
        work_ref: Hash384Hex::new(header.work_ref()),
        parents: parents.iter().copied().map(Hash384Hex::new).collect(),
        payload_length: header.payload_length(),
        payload_mass: header.payload_mass(),
        reward_address: address(header.reward_lock(), network),
        nonce: hex::encode(header.nonce()),
        extranonce: hex::encode(header.extranonce()),
        miner_tag: miner_tag(&header.extranonce()).and_then(|tag| MinerTag::new(tag).ok()),
        transaction_ids: transaction_ids.into_iter().map(Hash384Hex::new).collect(),
        state: placement.state,
        registration_height: placement.registration_height,
        execution_height: placement.execution_height,
        confirmations,
        work_confirmations,
        finalized_at_millis,
        reward: placement.reward,
    }
}

pub(crate) fn address(lock: SpendLock, network: AddressNetwork) -> String {
    Address::new(lock).to_text(network)
}

pub(crate) const fn confirmations(height: u64, head_height: u64) -> u64 {
    if height > head_height {
        0
    } else {
        head_height - height + 1
    }
}

#[cfg(test)]
#[path = "tests/ledger_view.rs"]
mod tests;
