use super::{
    CutReward, EmissionError, EmissionPolicy, EmissionState, EmissionStateRecord,
    EmissionStateRecordError,
};
use crate::{CanonicalDecodeError, Decoder, Encoder, RuleSchedule};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const EMISSION_ACCOUNTING_DOMAIN: &[u8] = b"TRAI_EMISSION_ACCOUNTING_V1";
pub const EMISSION_ACCOUNTING_RECORD_VERSION: u16 = 1;
pub const EMISSION_ACCOUNTING_RECORD_BYTES: usize = 170;

#[cfg(test)]
const ACCOUNTING_HEADER_BYTES: usize = 2 + 48 + 8;

/// Values held outside the emission-accounting record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValueDomain {
    utxo_atoms: u128,
    confidential_atoms: u128,
    bonded_atoms: u128,
    unbonding_atoms: u128,
}

impl ValueDomain {
    pub const fn new(
        utxo_atoms: u128,
        confidential_atoms: u128,
        bonded_atoms: u128,
        unbonding_atoms: u128,
    ) -> Self {
        Self {
            utxo_atoms,
            confidential_atoms,
            bonded_atoms,
            unbonding_atoms,
        }
    }

    pub const fn utxo_atoms(self) -> u128 {
        self.utxo_atoms
    }

    pub const fn confidential_atoms(self) -> u128 {
        self.confidential_atoms
    }

    pub const fn bonded_atoms(self) -> u128 {
        self.bonded_atoms
    }

    pub const fn unbonding_atoms(self) -> u128 {
        self.unbonding_atoms
    }
}

/// Result of one deterministic fee split.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeeCredit {
    work_atoms: u128,
    stake_atoms: u128,
}

impl FeeCredit {
    pub const fn work_atoms(self) -> u128 {
        self.work_atoms
    }

    pub const fn stake_atoms(self) -> u128 {
        self.stake_atoms
    }
}

/// Executor-bound work budget; zero remains valid after schedule exhaustion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WorkBudget {
    id: Hash384,
    scheduled_atoms: u128,
}

impl WorkBudget {
    pub(crate) fn new(id: Hash384, scheduled_atoms: u128) -> Result<Self, EmissionAccountingError> {
        if id == Hash384::ZERO {
            return Err(EmissionAccountingError::ZeroWorkBudgetId);
        }
        Ok(Self {
            id,
            scheduled_atoms,
        })
    }

    pub(crate) const fn id(self) -> Hash384 {
        self.id
    }

    pub(crate) const fn scheduled_atoms(self) -> u128 {
        self.scheduled_atoms
    }
}

/// Result of closing a previously scheduled work budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WorkBudgetClosure {
    budget_id: Hash384,
    scheduled_atoms: u128,
    work_reserve_credit_atoms: u128,
}

impl WorkBudgetClosure {
    pub(crate) const fn budget_id(self) -> Hash384 {
        self.budget_id
    }

    pub(crate) const fn scheduled_atoms(self) -> u128 {
        self.scheduled_atoms
    }

    pub(crate) const fn work_reserve_credit_atoms(self) -> u128 {
        self.work_reserve_credit_atoms
    }
}

/// Canonical value-accounting state separate from the subsidy schedule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmissionAccounting {
    policy: EmissionPolicy,
    chain_id: Hash384,
    manifest_id: Hash384,
    last_applied_schedule_height: u64,
    minted_atoms: u128,
    burned_atoms: u128,
    work_reserve_atoms: u128,
    stake_reserve_atoms: u128,
    outstanding_scheduled_work_atoms: u128,
    unminted_work_carry_atoms: u128,
    fee_split_residue: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmissionAccountingRecord {
    bytes: [u8; EMISSION_ACCOUNTING_RECORD_BYTES],
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EmissionAccountingError {
    #[error("emission accounting was built for another policy")]
    PolicyMismatch,
    #[error("emission accounting does not match the active network manifest")]
    ManifestMismatch,
    #[error("emission schedule height does not follow the accounting state")]
    ScheduleHeight,
    #[error("work budget identifier is empty")]
    ZeroWorkBudgetId,
    #[error("work budget exceeds outstanding scheduled work")]
    WorkBudgetExceeded,
    #[error("work reserve cannot cover the payout")]
    WorkReserveInsufficient,
    #[error("stake reserve cannot cover the payout")]
    StakeReserveInsufficient,
    #[error("emission accounting arithmetic overflowed")]
    Overflow,
    #[error("minted supply exceeds the network supply cap")]
    SupplyCap,
    #[error("scheduled emission exceeds the emission budget")]
    EmissionBudgetExceeded,
    #[error("accounting reserves and burns exceed minted supply")]
    AccountedValueExceedsMinted,
    #[error("fee split residue is outside the active policy denominator")]
    FeeResidue,
    #[error("value-domain arithmetic overflowed")]
    ValueDomainOverflow,
    #[error("value-domain total does not equal minted supply")]
    ValueDomainMismatch,
    #[error(transparent)]
    Policy(#[from] EmissionError),
    #[error(transparent)]
    Schedule(#[from] EmissionStateRecordError),
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EmissionAccountingRecordError {
    #[error("emission-accounting record has the wrong length")]
    WrongLength,
    #[error("emission-accounting record has an unsupported version")]
    UnsupportedVersion,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
    #[error(transparent)]
    Accounting(#[from] EmissionAccountingError),
}

impl EmissionAccounting {
    pub fn new(policy: EmissionPolicy, chain_id: Hash384) -> Result<Self, EmissionAccountingError> {
        let accounting = Self {
            policy,
            chain_id,
            manifest_id: policy.manifest_id(chain_id),
            last_applied_schedule_height: 0,
            minted_atoms: policy.developer_allocation_atoms(),
            burned_atoms: 0,
            work_reserve_atoms: 0,
            stake_reserve_atoms: 0,
            outstanding_scheduled_work_atoms: 0,
            unminted_work_carry_atoms: 0,
            fee_split_residue: 0,
        };
        accounting.validate()?;
        Ok(accounting)
    }

    /// The accounting the cut after `predecessor_height` starts from: as its predecessor
    /// committed it, under the emission policy of the rules that take over when an upgrade
    /// activates with that cut.
    pub fn entering(
        rules: RuleSchedule,
        predecessor_height: u64,
        record: EmissionAccountingRecord,
    ) -> Result<Self, EmissionAccountingRecordError> {
        let chain_id = rules.chain_id();
        let mut accounting =
            Self::from_record(rules.at(predecessor_height).emission(), chain_id, record)?;
        if let Some(upgrade) = rules.upgrade_at(predecessor_height.saturating_add(1)) {
            accounting.policy = upgrade.profile().emission();
            accounting.manifest_id = accounting.policy.manifest_id(chain_id);
            accounting.validate()?;
        }
        Ok(accounting)
    }

    pub fn from_record(
        policy: EmissionPolicy,
        chain_id: Hash384,
        record: EmissionAccountingRecord,
    ) -> Result<Self, EmissionAccountingRecordError> {
        let fields = record.fields()?;
        let accounting = Self {
            policy,
            chain_id,
            manifest_id: fields.manifest_id,
            last_applied_schedule_height: fields.last_applied_schedule_height,
            minted_atoms: fields.minted_atoms,
            burned_atoms: fields.burned_atoms,
            work_reserve_atoms: fields.work_reserve_atoms,
            stake_reserve_atoms: fields.stake_reserve_atoms,
            outstanding_scheduled_work_atoms: fields.outstanding_scheduled_work_atoms,
            unminted_work_carry_atoms: fields.unminted_work_carry_atoms,
            fee_split_residue: fields.fee_split_residue,
        };
        accounting.validate()?;
        Ok(accounting)
    }

    pub const fn manifest_id(&self) -> Hash384 {
        self.manifest_id
    }

    pub const fn last_applied_schedule_height(&self) -> u64 {
        self.last_applied_schedule_height
    }

    pub const fn minted_atoms(&self) -> u128 {
        self.minted_atoms
    }

    pub const fn burned_atoms(&self) -> u128 {
        self.burned_atoms
    }

    pub const fn work_reserve_atoms(&self) -> u128 {
        self.work_reserve_atoms
    }

    pub const fn stake_reserve_atoms(&self) -> u128 {
        self.stake_reserve_atoms
    }

    pub const fn outstanding_scheduled_work_atoms(&self) -> u128 {
        self.outstanding_scheduled_work_atoms
    }

    pub const fn unminted_work_carry_atoms(&self) -> u128 {
        self.unminted_work_carry_atoms
    }

    pub const fn fee_split_residue(&self) -> u128 {
        self.fee_split_residue
    }

    pub fn record(&self) -> EmissionAccountingRecord {
        EmissionAccountingRecord::from_accounting(self)
    }

    pub fn commitment(&self) -> Hash384 {
        self.record().commitment()
    }

    /// Applies one exact subsidy schedule step to value accounting.
    pub fn apply_schedule_successor(
        &mut self,
        previous: &EmissionState,
        successor: EmissionStateRecord,
    ) -> Result<CutReward, EmissionAccountingError> {
        self.validate()?;
        if previous.policy() != self.policy {
            return Err(EmissionAccountingError::PolicyMismatch);
        }
        if previous.height() != self.last_applied_schedule_height {
            return Err(EmissionAccountingError::ScheduleHeight);
        }
        let reward = successor.require_successor_of(previous)?;
        let expected_height = self
            .last_applied_schedule_height
            .checked_add(1)
            .ok_or(EmissionAccountingError::Overflow)?;
        if reward.height != expected_height {
            return Err(EmissionAccountingError::ScheduleHeight);
        }

        let mut next = self.clone();
        next.last_applied_schedule_height = reward.height;
        next.minted_atoms = next
            .minted_atoms
            .checked_add(reward.scheduled_stake_atoms)
            .ok_or(EmissionAccountingError::Overflow)?;
        next.stake_reserve_atoms = next
            .stake_reserve_atoms
            .checked_add(reward.scheduled_stake_atoms)
            .ok_or(EmissionAccountingError::Overflow)?;
        next.outstanding_scheduled_work_atoms = next
            .outstanding_scheduled_work_atoms
            .checked_add(reward.scheduled_work_atoms)
            .ok_or(EmissionAccountingError::Overflow)?;
        next.validate()?;
        *self = next;
        Ok(reward)
    }

    /// Splits already-collected transaction fees without changing minted supply.
    pub(crate) fn credit_transaction_fees(
        &mut self,
        fee_atoms: u128,
    ) -> Result<FeeCredit, EmissionAccountingError> {
        self.validate()?;
        let (work_atoms, stake_atoms, residue) = self
            .policy
            .split_reward(fee_atoms, self.fee_split_residue)?;
        let mut next = self.clone();
        next.work_reserve_atoms = next
            .work_reserve_atoms
            .checked_add(work_atoms)
            .ok_or(EmissionAccountingError::Overflow)?;
        next.stake_reserve_atoms = next
            .stake_reserve_atoms
            .checked_add(stake_atoms)
            .ok_or(EmissionAccountingError::Overflow)?;
        next.fee_split_residue = residue;
        next.validate()?;
        *self = next;
        Ok(FeeCredit {
            work_atoms,
            stake_atoms,
        })
    }

    /// Takes the fees of the private lane: they left the private notes in this cut. There is no
    /// mining block to pay, so what is not burned goes to the stake pool.
    pub(crate) fn credit_private_fees(
        &mut self,
        burned_atoms: u128,
        distributable_atoms: u128,
    ) -> Result<(), EmissionAccountingError> {
        self.validate()?;
        let mut next = self.clone();
        next.burned_atoms = next
            .burned_atoms
            .checked_add(burned_atoms)
            .ok_or(EmissionAccountingError::Overflow)?;
        next.stake_reserve_atoms = next
            .stake_reserve_atoms
            .checked_add(distributable_atoms)
            .ok_or(EmissionAccountingError::Overflow)?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Closes one executor-bound work budget. The executor supplies one-use guards.
    pub(crate) fn close_work_budget(
        &mut self,
        budget: WorkBudget,
        has_work: bool,
    ) -> Result<WorkBudgetClosure, EmissionAccountingError> {
        self.validate()?;
        let outstanding = self
            .outstanding_scheduled_work_atoms
            .checked_sub(budget.scheduled_atoms())
            .ok_or(EmissionAccountingError::WorkBudgetExceeded)?;
        let mut next = self.clone();
        next.outstanding_scheduled_work_atoms = outstanding;
        let work_reserve_credit_atoms = if has_work {
            let credit = budget
                .scheduled_atoms()
                .checked_add(next.unminted_work_carry_atoms)
                .ok_or(EmissionAccountingError::Overflow)?;
            next.minted_atoms = next
                .minted_atoms
                .checked_add(credit)
                .ok_or(EmissionAccountingError::Overflow)?;
            next.work_reserve_atoms = next
                .work_reserve_atoms
                .checked_add(credit)
                .ok_or(EmissionAccountingError::Overflow)?;
            next.unminted_work_carry_atoms = 0;
            credit
        } else {
            next.unminted_work_carry_atoms = next
                .unminted_work_carry_atoms
                .checked_add(budget.scheduled_atoms())
                .ok_or(EmissionAccountingError::Overflow)?;
            0
        };
        next.validate()?;
        *self = next;
        Ok(WorkBudgetClosure {
            budget_id: budget.id(),
            scheduled_atoms: budget.scheduled_atoms(),
            work_reserve_credit_atoms,
        })
    }

    pub(crate) fn debit_work_reserve(
        &mut self,
        payout_atoms: u128,
    ) -> Result<(), EmissionAccountingError> {
        self.validate()?;
        let mut next = self.clone();
        next.work_reserve_atoms = next
            .work_reserve_atoms
            .checked_sub(payout_atoms)
            .ok_or(EmissionAccountingError::WorkReserveInsufficient)?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    pub(crate) fn debit_stake_reserve(
        &mut self,
        payout_atoms: u128,
    ) -> Result<(), EmissionAccountingError> {
        self.validate()?;
        let mut next = self.clone();
        next.stake_reserve_atoms = next
            .stake_reserve_atoms
            .checked_sub(payout_atoms)
            .ok_or(EmissionAccountingError::StakeReserveInsufficient)?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Principal slashed from a self-bond; the stake state removed it in the same cut.
    pub(crate) fn burn_slashed_principal(
        &mut self,
        amount: u128,
    ) -> Result<(), EmissionAccountingError> {
        self.burn(amount)
    }

    /// Amounts paid to the burn lock; the UTXO stage created no outputs for them in the same cut.
    pub(crate) fn burn_outputs(&mut self, amount: u128) -> Result<(), EmissionAccountingError> {
        self.burn(amount)
    }

    fn burn(&mut self, amount: u128) -> Result<(), EmissionAccountingError> {
        self.validate()?;
        let mut next = self.clone();
        next.burned_atoms = next
            .burned_atoms
            .checked_add(amount)
            .ok_or(EmissionAccountingError::Overflow)?;
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Verifies the full issued-value equation against externally committed domains.
    pub fn validate_value_domain(
        &self,
        values: ValueDomain,
    ) -> Result<(), EmissionAccountingError> {
        self.validate()?;
        let total = values
            .utxo_atoms()
            .checked_add(values.confidential_atoms())
            .and_then(|value| value.checked_add(values.bonded_atoms()))
            .and_then(|value| value.checked_add(values.unbonding_atoms()))
            .and_then(|value| value.checked_add(self.work_reserve_atoms))
            .and_then(|value| value.checked_add(self.stake_reserve_atoms))
            .and_then(|value| value.checked_add(self.burned_atoms))
            .ok_or(EmissionAccountingError::ValueDomainOverflow)?;
        if total != self.minted_atoms {
            return Err(EmissionAccountingError::ValueDomainMismatch);
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), EmissionAccountingError> {
        if self.manifest_id != self.policy.manifest_id(self.chain_id) {
            return Err(EmissionAccountingError::ManifestMismatch);
        }
        if self.minted_atoms > self.policy.total_supply_atoms() {
            return Err(EmissionAccountingError::SupplyCap);
        }
        let emitted_atoms = self
            .minted_atoms
            .checked_sub(self.policy.developer_allocation_atoms())
            .ok_or(EmissionAccountingError::AccountedValueExceedsMinted)?;
        let scheduled_atoms = emitted_atoms
            .checked_add(self.outstanding_scheduled_work_atoms)
            .and_then(|value| value.checked_add(self.unminted_work_carry_atoms))
            .ok_or(EmissionAccountingError::Overflow)?;
        if scheduled_atoms > self.policy.emission_budget_atoms() {
            return Err(EmissionAccountingError::EmissionBudgetExceeded);
        }
        let accounted_atoms = self
            .burned_atoms
            .checked_add(self.work_reserve_atoms)
            .and_then(|value| value.checked_add(self.stake_reserve_atoms))
            .ok_or(EmissionAccountingError::Overflow)?;
        if accounted_atoms > self.minted_atoms {
            return Err(EmissionAccountingError::AccountedValueExceedsMinted);
        }
        if self.fee_split_residue >= self.policy.share_denominator() {
            return Err(EmissionAccountingError::FeeResidue);
        }
        Ok(())
    }
}

impl EmissionAccountingRecord {
    fn from_accounting(accounting: &EmissionAccounting) -> Self {
        let mut encoder = Encoder::default();
        encoder.u16(EMISSION_ACCOUNTING_RECORD_VERSION);
        encoder.hash384(accounting.manifest_id);
        encoder.u64(accounting.last_applied_schedule_height);
        encoder.u128(accounting.minted_atoms);
        encoder.u128(accounting.burned_atoms);
        encoder.u128(accounting.work_reserve_atoms);
        encoder.u128(accounting.stake_reserve_atoms);
        encoder.u128(accounting.outstanding_scheduled_work_atoms);
        encoder.u128(accounting.unminted_work_carry_atoms);
        encoder.u128(accounting.fee_split_residue);
        let bytes: [u8; EMISSION_ACCOUNTING_RECORD_BYTES] = encoder
            .finish()
            .try_into()
            .expect("fixed emission-accounting encoding length");
        Self { bytes }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EmissionAccountingRecordError> {
        let bytes: [u8; EMISSION_ACCOUNTING_RECORD_BYTES] = bytes
            .try_into()
            .map_err(|_| EmissionAccountingRecordError::WrongLength)?;
        let record = Self { bytes };
        record.fields()?;
        Ok(record)
    }

    pub const fn as_bytes(&self) -> &[u8; EMISSION_ACCOUNTING_RECORD_BYTES] {
        &self.bytes
    }

    pub fn commitment(self) -> Hash384 {
        sha384_domain_hash(EMISSION_ACCOUNTING_DOMAIN, &[&self.bytes])
    }

    pub fn accounting(
        self,
        policy: EmissionPolicy,
        chain_id: Hash384,
    ) -> Result<EmissionAccounting, EmissionAccountingRecordError> {
        EmissionAccounting::from_record(policy, chain_id, self)
    }

    fn fields(self) -> Result<EmissionAccountingFields, EmissionAccountingRecordError> {
        let mut decoder = Decoder::new(&self.bytes);
        if decoder.u16()? != EMISSION_ACCOUNTING_RECORD_VERSION {
            return Err(EmissionAccountingRecordError::UnsupportedVersion);
        }
        let fields = EmissionAccountingFields {
            manifest_id: decoder.hash384()?,
            last_applied_schedule_height: decoder.u64()?,
            minted_atoms: decoder.u128()?,
            burned_atoms: decoder.u128()?,
            work_reserve_atoms: decoder.u128()?,
            stake_reserve_atoms: decoder.u128()?,
            outstanding_scheduled_work_atoms: decoder.u128()?,
            unminted_work_carry_atoms: decoder.u128()?,
            fee_split_residue: decoder.u128()?,
        };
        decoder.ensure_finished()?;
        Ok(fields)
    }
}

#[derive(Clone, Copy)]
struct EmissionAccountingFields {
    manifest_id: Hash384,
    last_applied_schedule_height: u64,
    minted_atoms: u128,
    burned_atoms: u128,
    work_reserve_atoms: u128,
    stake_reserve_atoms: u128,
    outstanding_scheduled_work_atoms: u128,
    unminted_work_carry_atoms: u128,
    fee_split_residue: u128,
}

#[cfg(test)]
pub(crate) const fn minted_offset() -> usize {
    ACCOUNTING_HEADER_BYTES
}
