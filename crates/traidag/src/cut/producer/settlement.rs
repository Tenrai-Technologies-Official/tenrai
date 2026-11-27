use super::outcome::ProducedCutError;
use crate::ordered_index::OrderedIndexNodeReader;
use crate::patricia::NodeReader;
use crate::settlement::{StakeShare, apply_stake_share_commissions_with_rules};
use crate::state::StagedNodeReader;
use crate::{
    BLOCK_STATUS_CUT_UPDATE_NODES, BlockStatus, BlockStatusOverlayLimits, BlockStatusRecord,
    BlockStatusRecordError, ClosedDaaAnchor, ConsensusProfile, EmissionAccounting,
    FinalizedAnchorDescriptor, OutPoint, PaidWorkReceipt, ReadyPayment, RegisteredWork,
    SettlementState, SlashForfeitureRecord, UtxoMap, UtxoRecord, UtxoSource, WorkSubsidyClaim,
    validator_position_index_contains,
};
use std::collections::BTreeMap;
use tenrai_primitives::{Hash384, SpendLock, sha384_domain_hash};

pub const WORK_REWARD_DOMAIN: &[u8] = b"TRAI_WORK_REWARD_V1";
pub const STAKE_REWARD_DOMAIN: &[u8] = b"TRAI_STAKE_REWARD_V1";
const REWARD_BURN_MIN_PROTOCOL_VERSION: u16 = 2;

/// The deterministic outpoint of a work reward claim; zero and burned claims create no UTXO.
pub fn work_reward_outpoint(chain_id: Hash384, block_id: Hash384) -> OutPoint {
    OutPoint {
        transaction_id: sha384_domain_hash(
            WORK_REWARD_DOMAIN,
            &[chain_id.as_bytes(), block_id.as_bytes()],
        ),
        output_index: 0,
    }
}

/// One settled stake reward. From protocol 2 a burn claim creates no UTXO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaidStake {
    pub position_id: Hash384,
    pub outpoint: OutPoint,
    pub amount: u128,
}

/// The deterministic outpoint of a stake claim; protocol-2 burned claims create no UTXO.
pub fn stake_reward_outpoint(chain_id: Hash384, interval: u64, position_id: Hash384) -> OutPoint {
    OutPoint {
        transaction_id: sha384_domain_hash(
            STAKE_REWARD_DOMAIN,
            &[
                chain_id.as_bytes(),
                &interval.to_be_bytes(),
                position_id.as_bytes(),
            ],
        ),
        output_index: 0,
    }
}

/// Stake-pool credits and payouts in this cut.
pub struct StakePhase {
    pub income_interval: u64,
    pub source_state_root: Hash384,
    pub source_height: u64,
    /// Opens an empty interval so the close cursor cannot stall after emission.
    pub opens_pool: bool,
    pub income_atoms: u128,
    /// Set on the final cut of an accounting interval.
    pub closing: Option<super::inputs::StakePoolClosure>,
    /// A frozen pool paid by this cut.
    pub payout_interval: Option<u64>,
    pub payout_rule_set: Option<tenrai_primitives::params::rule_set::RuleSetParameters>,
    /// The bounded payout prefix this cut materialises, already ordered.
    pub payouts: Vec<StakeShare>,
    /// Source positions consumed by this payout step, including zero shares.
    pub payout_positions: u32,
    /// True when `payouts` finishes the pool it draws from.
    pub settles_pool: Option<u64>,
}

pub struct SettlementPhase<'a, R> {
    pub profile: ConsensusProfile,
    pub height: u64,
    pub reader: &'a R,
    pub anchor: FinalizedAnchorDescriptor,
    pub scheduled_work_atoms: u128,
    pub registrations: &'a [RegisteredWork],
    pub closed: Option<ClosedDaaAnchor>,
    pub executed: &'a [Hash384],
    /// Slash records committed with this candidate before stake payouts run.
    pub slash_forfeitures: &'a [SlashForfeitureRecord],
    pub stake: StakePhase,
}

pub struct SettledCut {
    pub settlement: SettlementState,
    pub block_status: BlockStatus,
    pub accounting: EmissionAccounting,
    pub utxos: UtxoMap,
    pub nodes: Vec<(Hash384, Vec<u8>)>,
    pub paid: Vec<PaidWork>,
    pub paid_stake: Vec<PaidStake>,
}

/// One settled miner reward. Zero and protocol-2 burn claims create no UTXO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaidWork {
    pub block_id: Hash384,
    pub outpoint: OutPoint,
    pub amount: u128,
    pub fee_claim: u128,
    pub subsidy_claim: u128,
    pub execution_height: u64,
    pub payable_from_height: u64,
}

pub(super) fn validate_stake_phase(stake: &StakePhase) -> Result<(), ProducedCutError> {
    match stake.payout_interval {
        None if stake.payout_rule_set.is_some()
            || !stake.payouts.is_empty()
            || stake.payout_positions != 0
            || stake.settles_pool.is_some() =>
        {
            return Err(ProducedCutError::StakePayoutPoolMissing);
        }
        Some(_) if stake.payout_rule_set.is_none() => {
            return Err(ProducedCutError::StakePayoutPoolMissing);
        }
        Some(interval)
            if stake.payout_positions != u32::try_from(stake.payouts.len()).unwrap_or(u32::MAX)
                && !(stake.payouts.is_empty()
                    && stake.payout_positions != 0
                    && stake.settles_pool == Some(interval)) =>
        {
            return Err(ProducedCutError::StakePayoutPoolMissing);
        }
        _ => {}
    }
    if let Some(rule_set) = stake.payout_rule_set
        && !stake.payouts.is_empty()
        && stake.payouts.len() > rule_set.max_stake_payout_records() as usize
    {
        return Err(ProducedCutError::StakePayoutRecordLimit);
    }
    if let Some(closing) = stake.closing {
        if closing.interval != stake.income_interval {
            return Err(ProducedCutError::StakePoolCloseMismatch);
        }
        if (closing.total_weight == 0) != (closing.position_count == 0) {
            return Err(ProducedCutError::StakePoolCloseMismatch);
        }
        if stake.payout_interval.is_some() {
            return Err(ProducedCutError::StakePayoutBoundaryMix);
        }
    }
    if let Some(interval) = stake.settles_pool
        && stake.payout_interval != Some(interval)
    {
        return Err(ProducedCutError::StakePayoutPoolMismatch);
    }
    Ok(())
}

/// Runs the cut's reward settlement: schedule, register, close, enqueue, then pay a bounded prefix.
pub fn settle<R>(
    phase: SettlementPhase<'_, R>,
    settlement: SettlementState,
    block_status: BlockStatus,
    accounting: EmissionAccounting,
    utxos: UtxoMap,
) -> Result<SettledCut, ProducedCutError>
where
    R: NodeReader + OrderedIndexNodeReader,
{
    validate_stake_phase(&phase.stake)?;
    validate_slash_forfeitures(&phase)?;

    let mut staged: BTreeMap<Hash384, Vec<u8>> = BTreeMap::new();
    let mut settlement = settlement;
    let mut accounting = accounting;

    let retirement = {
        let reader = StagedNodeReader::new(phase.reader, &staged);
        settlement.retire_due_slash_forfeitures(
            &reader,
            phase.height,
            phase
                .profile
                .rule_set_parameters()
                .max_slash_forfeiture_retirements_per_cut() as usize,
        )?
    };
    if let Some(update) = retirement.update() {
        staged.extend(update.nodes());
        settlement = settlement.apply(update)?;
    }
    for forfeiture in phase.slash_forfeitures {
        let update = {
            let reader = StagedNodeReader::new(phase.reader, &staged);
            settlement.record_slash_forfeiture(&reader, *forfeiture)?
        };
        staged.extend(update.nodes());
        settlement = settlement.apply(&update)?;
    }

    let update = {
        let reader = StagedNodeReader::new(phase.reader, &staged);
        settlement.schedule_anchor(&reader, phase.anchor, phase.scheduled_work_atoms)?
    };
    staged.extend(update.nodes());
    settlement = settlement.apply(&update)?;

    for registered in phase.registrations {
        let update = {
            let reader = StagedNodeReader::new(phase.reader, &staged);
            settlement.register_work(&reader, *registered)?
        };
        staged.extend(update.nodes());
        settlement = settlement.apply(&update)?;
    }

    let mut claims = Vec::new();
    if let Some(closed) = phase.closed {
        let closure = {
            let reader = StagedNodeReader::new(phase.reader, &staged);
            settlement.close_anchor(&reader, closed, &accounting)?
        };
        staged.extend(closure.update().nodes());
        settlement = settlement.apply(closure.update())?;
        accounting = closure.accounting().clone();
        claims = closure
            .claims()
            .iter()
            .map(|claim| (closure.closed_bucket_index(), *claim))
            .collect();
    }

    let (block_status, ready) = mark_closed_and_collect_ready(
        block_status,
        phase.reader,
        &claims,
        phase.executed,
        phase.height,
        &mut staged,
    )?;

    let block_status = mark_queued(block_status, phase.reader, &ready, &mut staged)?;
    for entry in &ready {
        let update = {
            let reader = StagedNodeReader::new(phase.reader, &staged);
            settlement.enqueue_ready_payment(&reader, entry.1, entry.0)?
        };
        staged.extend(update.nodes());
        settlement = settlement.apply(&update)?;
    }

    let batch = {
        let reader = StagedNodeReader::new(phase.reader, &staged);
        settlement.dequeue_ready_payments(&reader, phase.height)?
    };
    if let Some(update) = batch.update() {
        staged.extend(update.nodes());
        settlement = settlement.apply(update)?;
    }

    let chain_id = phase.profile.execution_rules().chain_id();
    let protocol_version = phase.profile.execution_rules().protocol_version();
    let mut utxos = utxos;
    let mut paid = Vec::new();
    let mut settled_blocks = Vec::new();
    let mut rewards = Vec::new();
    let mut receipts = Vec::new();
    for payment in batch.payments() {
        let record = {
            let reader = StagedNodeReader::new(phase.reader, &staged);
            block_status
                .record(&reader, payment.block_id())?
                .ok_or(ProducedCutError::MissingBlockStatus)?
        };
        let (receipt, reward, paid_work) =
            materialize_work_reward(chain_id, phase.height, *payment, record, protocol_version)?;
        receipts.push(receipt);
        if paid_work.amount != 0 {
            accounting.debit_work_reserve(paid_work.amount)?;
            if reward_is_burn(protocol_version, record.reward_lock()) {
                accounting.burn_outputs(paid_work.amount)?;
            }
        }
        if let Some(reward) = reward {
            rewards.push(reward);
        }
        paid.push(paid_work);
        settled_blocks.push(payment.block_id());
    }
    if !receipts.is_empty() {
        let update = settlement.append_paid_work_receipts(chain_id, &receipts)?;
        settlement = settlement.apply(&update)?;
    }
    utxos = insert_rewards(utxos, phase.reader, &mut staged, &rewards)?;

    let block_status = retire_paid(block_status, phase.reader, &settled_blocks, &mut staged)?;

    // A frozen pool pays out before the following interval can close.
    if phase.stake.opens_pool
        || phase.stake.income_atoms > 0
        || settlement.record().stake_carry_atoms() > 0
    {
        let update = {
            let reader = StagedNodeReader::new(phase.reader, &staged);
            settlement.credit_stake_income(
                &reader,
                phase.stake.income_interval,
                phase.stake.source_state_root,
                phase.stake.source_height,
                phase.stake.income_atoms,
            )?
        };
        staged.extend(update.nodes());
        settlement = settlement.apply(&update)?;
    }

    if let Some(closing) = phase.stake.closing {
        let update = {
            let reader = StagedNodeReader::new(phase.reader, &staged);
            settlement.close_accounting_pool(
                &reader,
                closing.interval,
                closing.total_weight,
                closing.position_count,
            )?
        };
        staged.extend(update.nodes());
        settlement = settlement.apply(&update)?;
    }

    let mut paid_stake = Vec::new();
    if let Some(interval) = phase.stake.payout_interval {
        let mut payouts = phase.stake.payouts.clone();
        let mut total = 0_u128;
        let mut burned = 0_u128;
        let mut rewards = Vec::with_capacity(payouts.len());
        {
            let reader = StagedNodeReader::new(phase.reader, &staged);
            suppress_slashed_commissions(&settlement, &reader, &mut payouts)?;
            let payout_rules = phase
                .stake
                .payout_rule_set
                .ok_or(ProducedCutError::StakePayoutPoolMissing)?;
            apply_stake_share_commissions_with_rules(&mut payouts, payout_rules)?;
            for share in &payouts {
                if share.atoms == 0 || stake_share_is_forfeited(&settlement, &reader, *share)? {
                    continue;
                }
                let outpoint = stake_reward_outpoint(chain_id, interval, share.position_id);
                if reward_is_burn(protocol_version, share.reward_lock) {
                    burned = burned
                        .checked_add(share.atoms)
                        .ok_or(ProducedCutError::StakeArithmetic)?;
                } else {
                    rewards.push(UtxoRecord::new(
                        outpoint,
                        share.atoms,
                        share.reward_lock,
                        phase.height,
                        UtxoSource::StakeReward,
                    )?);
                }
                total = total
                    .checked_add(share.atoms)
                    .ok_or(ProducedCutError::StakeArithmetic)?;
                paid_stake.push(PaidStake {
                    position_id: share.position_id,
                    outpoint,
                    amount: share.atoms,
                });
            }
        }
        utxos = insert_rewards(utxos, phase.reader, &mut staged, &rewards)?;
        if total > 0 {
            accounting.debit_stake_reserve(total)?;
        }
        if burned > 0 {
            accounting.burn_outputs(burned)?;
        }
        let update = {
            let reader = StagedNodeReader::new(phase.reader, &staged);
            settlement.advance_stake_pool(
                &reader,
                interval,
                total,
                phase.stake.payout_positions,
                phase.stake.settles_pool == Some(interval),
            )?
        };
        staged.extend(update.nodes());
        settlement = settlement.apply(&update)?;
    }

    Ok(SettledCut {
        settlement,
        block_status,
        accounting,
        utxos,
        nodes: staged.into_iter().collect(),
        paid,
        paid_stake,
    })
}

fn materialize_work_reward(
    chain_id: Hash384,
    settlement_height: u64,
    payment: ReadyPayment,
    record: BlockStatusRecord,
    protocol_version: u16,
) -> Result<(PaidWorkReceipt, Option<UtxoRecord>, PaidWork), ProducedCutError> {
    let execution_height = record
        .execution_height()
        .ok_or(BlockStatusRecordError::NotExecuted)?;
    let fee_claim = record.work_fee_claim();
    let subsidy_claim = record.work_subsidy_claim();
    let amount = record.total_work_claim()?;
    let outpoint = work_reward_outpoint(chain_id, payment.block_id());
    let receipt = PaidWorkReceipt::new(
        chain_id,
        settlement_height,
        execution_height,
        payment.readiness_height(),
        payment.block_id(),
        outpoint,
        amount,
        fee_claim,
        subsidy_claim,
        record.reward_lock(),
    )?;
    let reward = (amount != 0 && !reward_is_burn(protocol_version, record.reward_lock()))
        .then(|| {
            UtxoRecord::new(
                outpoint,
                amount,
                record.reward_lock(),
                settlement_height,
                UtxoSource::WorkReward,
            )
        })
        .transpose()?;
    Ok((
        receipt,
        reward,
        PaidWork {
            block_id: payment.block_id(),
            outpoint,
            amount,
            fee_claim,
            subsidy_claim,
            execution_height,
            payable_from_height: payment.readiness_height(),
        },
    ))
}

fn reward_is_burn(protocol_version: u16, lock: SpendLock) -> bool {
    protocol_version >= REWARD_BURN_MIN_PROTOCOL_VERSION && lock == SpendLock::BURN
}

fn validate_slash_forfeitures<R>(phase: &SettlementPhase<'_, R>) -> Result<(), ProducedCutError> {
    let mut previous = None;
    for record in phase.slash_forfeitures {
        if record.applied_height() != phase.height
            || previous.is_some_and(|validator_id| validator_id >= record.validator_id())
        {
            return Err(ProducedCutError::SlashForfeiturePhase);
        }
        previous = Some(record.validator_id());
    }
    Ok(())
}

pub(super) fn stake_share_is_forfeited<R>(
    settlement: &SettlementState,
    reader: &R,
    share: StakeShare,
) -> Result<bool, ProducedCutError>
where
    R: NodeReader + OrderedIndexNodeReader,
{
    let Some(forfeiture) = settlement.slash_forfeiture(reader, share.validator_id)? else {
        return Ok(false);
    };
    if share.position_id == forfeiture.self_bond_position_id() {
        return Ok(true);
    }
    if !validator_position_index_contains(
        reader,
        share.validator_id,
        forfeiture.position_index_root(),
        share.position_id,
    )? {
        return Err(ProducedCutError::SlashForfeiturePhase);
    }
    Ok(false)
}

fn suppress_slashed_commissions<R>(
    settlement: &SettlementState,
    reader: &R,
    shares: &mut [StakeShare],
) -> Result<(), ProducedCutError>
where
    R: NodeReader + OrderedIndexNodeReader,
{
    for share in shares {
        let Some(forfeiture) = settlement.slash_forfeiture(reader, share.validator_id)? else {
            continue;
        };
        if !validator_position_index_contains(
            reader,
            share.validator_id,
            forfeiture.position_index_root(),
            share.position_id,
        )? {
            return Err(ProducedCutError::SlashForfeiturePhase);
        }
        share.suppress_commission();
    }
    Ok(())
}

/// Records closed-bucket claims, then reports every block that just became ready.
fn mark_closed_and_collect_ready<R: NodeReader>(
    status: BlockStatus,
    reader: &R,
    claims: &[(u32, WorkSubsidyClaim)],
    executed: &[Hash384],
    height: u64,
    staged: &mut BTreeMap<Hash384, Vec<u8>>,
) -> Result<(BlockStatus, Vec<(Hash384, u64)>), ProducedCutError> {
    if claims.is_empty() {
        let reader = StagedNodeReader::new(reader, staged);
        let ready = ready_from(&status, &reader, executed, height)?;
        return Ok((status, ready));
    }
    let update = {
        let staged_reader = StagedNodeReader::new(reader, staged);
        let mut overlay = status.overlay(
            &staged_reader,
            BlockStatusOverlayLimits {
                max_nodes: BLOCK_STATUS_CUT_UPDATE_NODES,
                max_changes: claims.len(),
            },
        )?;
        for (bucket, claim) in claims {
            overlay.mark_anchor_closed(claim.block_id(), *bucket, claim.subsidy_atoms())?;
        }
        overlay.finish()?
    };
    staged.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    let status = status.apply(&update)?;

    let mut candidates: Vec<_> = claims.iter().map(|(_, claim)| claim.block_id()).collect();
    candidates.extend_from_slice(executed);
    candidates.sort_unstable();
    candidates.dedup();
    let reader = StagedNodeReader::new(reader, staged);
    let ready = ready_from(&status, &reader, &candidates, height)?;
    Ok((status, ready))
}

fn ready_from<R: NodeReader>(
    status: &BlockStatus,
    reader: &R,
    candidates: &[Hash384],
    height: u64,
) -> Result<Vec<(Hash384, u64)>, ProducedCutError> {
    let mut ready = Vec::new();
    for block_id in candidates {
        let Some(record) = status.record(reader, *block_id)? else {
            continue;
        };
        if record.is_ready() && !record.is_payment_queued() {
            ready.push((*block_id, height));
        }
    }
    Ok(ready)
}

fn mark_queued<R: NodeReader>(
    status: BlockStatus,
    reader: &R,
    ready: &[(Hash384, u64)],
    staged: &mut BTreeMap<Hash384, Vec<u8>>,
) -> Result<BlockStatus, ProducedCutError> {
    if ready.is_empty() {
        return Ok(status);
    }
    let update = {
        let staged_reader = StagedNodeReader::new(reader, staged);
        let mut overlay = status.overlay(
            &staged_reader,
            BlockStatusOverlayLimits {
                max_nodes: BLOCK_STATUS_CUT_UPDATE_NODES,
                max_changes: ready.len(),
            },
        )?;
        for (block_id, readiness_height) in ready {
            overlay.enqueue_payment(*block_id, *readiness_height)?;
        }
        overlay.finish()?
    };
    staged.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    Ok(status.apply(&update)?)
}

fn retire_paid<R: NodeReader>(
    status: BlockStatus,
    reader: &R,
    block_ids: &[Hash384],
    staged: &mut BTreeMap<Hash384, Vec<u8>>,
) -> Result<BlockStatus, ProducedCutError> {
    if block_ids.is_empty() {
        return Ok(status);
    }
    let update = {
        let staged_reader = StagedNodeReader::new(reader, staged);
        let mut overlay = status.overlay(
            &staged_reader,
            BlockStatusOverlayLimits {
                max_nodes: BLOCK_STATUS_CUT_UPDATE_NODES,
                max_changes: block_ids.len(),
            },
        )?;
        for block_id in block_ids {
            overlay.retire_payment(*block_id)?;
        }
        overlay.finish()?
    };
    staged.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    Ok(status.apply(&update)?)
}

/// Writes all rewards through one overlay, so shared key prefixes reuse interior nodes.
fn insert_rewards<R>(
    utxos: UtxoMap,
    base: &R,
    staged: &mut BTreeMap<Hash384, Vec<u8>>,
    rewards: &[UtxoRecord],
) -> Result<UtxoMap, ProducedCutError>
where
    R: NodeReader + OrderedIndexNodeReader,
{
    if rewards.is_empty() {
        return Ok(utxos);
    }
    let update = {
        let reader = StagedNodeReader::new(base, staged);
        let mut overlay = utxos.overlay(&reader);
        for reward in rewards {
            overlay.insert(*reward)?;
        }
        overlay.finish()?
    };
    staged.extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    Ok(utxos.apply(&update)?)
}

#[cfg(test)]
#[path = "tests/payout_bench.rs"]
mod payout_bench;

#[cfg(test)]
#[path = "tests/work_rewards.rs"]
mod work_rewards;

#[cfg(test)]
#[path = "tests/burn_rewards.rs"]
mod burn_rewards;
