use super::layout::{
    ANCHOR_MAP_CONFIG, FORFEITURE_EXPIRY_INDEX_CONFIG, FORFEITURE_MAP_CONFIG, MEMBER_INDEX_CONFIG,
    READY_INDEX_CONFIG, STAKE_POOL_MAP_CONFIG, anchor_map_key, anchor_map_value,
    decode_anchor_record, decode_anchor_record_at_key, decode_ready_entry, decode_slash_forfeiture,
    decode_slash_forfeiture_at_key, decode_slash_forfeiture_expiry, decode_stake_pool_at_key,
    member_entries, member_index_empty_root, put_stake_pool, ready_payment_key,
    replace_anchor_record, slash_forfeiture_expiry_key, slash_forfeiture_key,
    slash_forfeiture_map_value, stake_pool_map_key, validate_work_budget_closure, work_budget_id,
};
use super::pool::StakeAccountingPool;
use super::receipt::append_paid_work_receipt_id;
use super::{
    AnchorSettlementRecord, AnchorSettlementRecordError, ClosedAnchorSettlement, PaidWorkReceipt,
    ReadyPaymentBatch, SettlementLimits, SettlementLimitsError, SettlementMemoryNodeStore,
    SettlementStateRecord, SettlementStateRecordError, SettlementUpdate, SlashForfeitureRecord,
    SlashForfeitureRetirement, WorkSubsidyClaim,
};
use crate::economics::WorkBudget;
use crate::ordered_index::{
    OrderedIndex, OrderedIndexError, OrderedIndexNodeReader, OrderedIndexOverlayLimits,
};
use crate::patricia::{MapError, NodeReader, OverlayLimits, StateMap};
use crate::pos::ValidatorPositionIndex;
use crate::state::StateNodeClosureSink;
use crate::{
    ClosedDaaAnchor, EmissionAccounting, EmissionAccountingError, FinalizedAnchorDescriptor,
    RegisteredWork, ValidatorPositionIndexError,
};
use tenrai_primitives::Hash384;
use thiserror::Error;

mod payments;

/// A reader that can resolve every authenticated settlement store.
pub trait SettlementNodeReader: NodeReader + OrderedIndexNodeReader {}

impl<T> SettlementNodeReader for T where T: NodeReader + OrderedIndexNodeReader {}

/// Authenticated settlement roots plus monotonic anchor and payout cursors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettlementState {
    limits: SettlementLimits,
    anchors: StateMap,
    ready_queue: OrderedIndex,
    stake_pools: StateMap,
    slash_forfeitures: StateMap,
    slash_forfeiture_expiry: OrderedIndex,
    record: SettlementStateRecord,
}

/// One retirement transition may remove at most this many tombstones.
pub const MAX_SLASH_FORFEITURE_RETIREMENTS_PER_CUT: usize = 8;

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SettlementError {
    #[error("settlement state was built for another limits profile")]
    LimitsMismatch,
    #[error("settlement anchor schedule cursor is out of order")]
    ScheduleOrder,
    #[error("settlement anchor close cursor is out of order")]
    CloseOrder,
    #[error("settlement has reached its open-anchor bound")]
    OpenAnchorLimit,
    #[error("settlement anchor cursor overflowed")]
    AnchorCursorOverflow,
    #[error("settlement closed-bucket index is exhausted")]
    ClosedBucketIndexExhausted,
    #[error("settlement anchor is not scheduled")]
    MissingAnchor,
    #[error("settlement member index already contains this block")]
    DuplicateMember,
    #[error("settlement anchor member count exceeds its profile limit")]
    MemberLimit,
    #[error("settlement DAA closure count does not match its member index")]
    ClosureCountMismatch,
    #[error("settlement work budget does not bind the finalized anchor")]
    WorkBudgetBinding,
    #[error("settlement work budget does not match the scheduled anchor amount")]
    WorkBudgetSchedule,
    #[error("settlement member index is not canonical")]
    MemberIndex,
    #[error("settlement ready payment has an invalid key")]
    ReadyKey,
    #[error("settlement ready queue contains a nonempty value")]
    ReadyValue,
    #[error("settlement ready queue is full")]
    ReadyQueueLimit,
    #[error("settlement ready queue count is inconsistent")]
    ReadyQueueCount,
    #[error("settlement update does not start at the active state")]
    StaleUpdate,
    #[error("settlement update roots do not match its successor state")]
    UpdateRoots,
    #[error("settlement paid-work receipt transition is invalid")]
    ReceiptAccumulator,
    #[error("settlement paid-work receipt batch is empty")]
    EmptyReceiptBatch,
    #[error("settlement paid-work receipt order is not canonical")]
    ReceiptOrder,
    #[error("settlement member-index update is not bound to its anchor record")]
    MemberUpdateBinding,
    #[error("settlement anchor map value is not canonical")]
    AnchorMapValue,
    #[error("settlement anchor map key does not bind its height")]
    AnchorMapKey,
    #[error(transparent)]
    Limits(#[from] SettlementLimitsError),
    #[error(transparent)]
    Record(#[from] AnchorSettlementRecordError),
    #[error(transparent)]
    StateRecord(#[from] SettlementStateRecordError),
    #[error(transparent)]
    Accounting(#[from] EmissionAccountingError),
    #[error(transparent)]
    PaidWorkReceipt(#[from] super::PaidWorkReceiptError),
    #[error(transparent)]
    StateMap(#[from] MapError),
    #[error("a stake pool already holds income for another source state")]
    StakePoolSource,
    #[error("accounting intervals must close in order")]
    StakePoolCloseOrder,
    #[error("the named accounting pool does not exist")]
    MissingStakePool,
    #[error("an open accounting pool cannot pay out")]
    StakePoolStillOpen,
    #[error("an accounting pool may only be removed after every snapshot position is processed")]
    StakePoolNotSettled,
    #[error("the accounting pool cursor overflowed")]
    StakePoolLimit,
    #[error("stake pool map value is not canonical")]
    StakePoolValue,
    #[error("stake pool map key does not bind its interval")]
    StakePoolKey,
    #[error("stake pool count is inconsistent with settlement state")]
    StakePoolCount,
    #[error("stake pool lifecycle does not match the close cursor")]
    StakePoolLifecycle,
    #[error("deferred stake rewards exceed the accounting range")]
    StakeCarryOverflow,
    #[error("slash-forfeiture state count is inconsistent")]
    SlashForfeitureCount,
    #[error("a slash-forfeiture record already exists for this validator")]
    DuplicateSlashForfeiture,
    #[error("slash-forfeiture expiry state is inconsistent")]
    SlashForfeitureExpiry,
    #[error("slash-forfeiture count overflowed")]
    SlashForfeitureCountOverflow,
    #[error("slash-forfeiture state reached its active-record capacity")]
    SlashForfeitureCapacity,
    #[error("slash-forfeiture retirement exceeds the fixed cut limit")]
    SlashForfeitureRetirementLimit,
    #[error("slash-forfeiture map and expiry updates must move together")]
    SlashForfeitureUpdateBinding,
    #[error("slash-forfeiture map value is not canonical")]
    SlashForfeitureValue,
    #[error(transparent)]
    StakePool(#[from] super::StakePoolError),
    #[error(transparent)]
    SlashForfeiture(#[from] super::SlashForfeitureRecordError),
    #[error(transparent)]
    ValidatorPositionIndex(#[from] ValidatorPositionIndexError),
    #[error(transparent)]
    OrderedIndex(#[from] OrderedIndexError),
}

impl SettlementState {
    pub fn empty(limits: SettlementLimits, origin_anchor: u64) -> Result<Self, SettlementError> {
        limits.validate()?;
        let anchors = StateMap::new(ANCHOR_MAP_CONFIG);
        let ready_queue = OrderedIndex::new(READY_INDEX_CONFIG)?;
        let stake_pools = StateMap::new(STAKE_POOL_MAP_CONFIG);
        let slash_forfeitures = StateMap::new(FORFEITURE_MAP_CONFIG);
        let slash_forfeiture_expiry = OrderedIndex::new(FORFEITURE_EXPIRY_INDEX_CONFIG)?;
        let record = SettlementStateRecord::new(
            limits.id(),
            anchors.root(),
            ready_queue.root(),
            stake_pools.root(),
            slash_forfeitures.root(),
            slash_forfeiture_expiry.root(),
            origin_anchor,
            origin_anchor,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(Self {
            limits,
            anchors,
            ready_queue,
            stake_pools,
            slash_forfeitures,
            slash_forfeiture_expiry,
            record,
        })
    }

    pub fn from_record(
        limits: SettlementLimits,
        record: SettlementStateRecord,
    ) -> Result<Self, SettlementError> {
        limits.validate()?;
        record.validate()?;
        if record.limits_id() != limits.id() {
            return Err(SettlementError::LimitsMismatch);
        }
        let open_anchors = record
            .next_anchor_to_schedule()
            .checked_sub(record.next_anchor_to_close())
            .ok_or(SettlementError::ScheduleOrder)?;
        if open_anchors > limits.max_open_anchors() {
            return Err(SettlementError::OpenAnchorLimit);
        }
        if record.ready_payment_count() > limits.max_ready_queue_entries() {
            return Err(SettlementError::ReadyQueueLimit);
        }
        if record.slash_forfeiture_count() > limits.max_active_slash_forfeitures() {
            return Err(SettlementError::SlashForfeitureCapacity);
        }
        let slash_forfeitures =
            StateMap::from_root(FORFEITURE_MAP_CONFIG, record.slash_forfeiture_map_root());
        let slash_forfeiture_expiry = OrderedIndex::from_root(
            FORFEITURE_EXPIRY_INDEX_CONFIG,
            record.slash_forfeiture_expiry_root(),
        )?;
        if (record.slash_forfeiture_count() == 0)
            != (slash_forfeitures.is_empty() && slash_forfeiture_expiry.is_empty())
        {
            return Err(SettlementError::SlashForfeitureCount);
        }
        Ok(Self {
            limits,
            anchors: StateMap::from_root(ANCHOR_MAP_CONFIG, record.anchor_map_root()),
            ready_queue: OrderedIndex::from_root(READY_INDEX_CONFIG, record.ready_queue_root())?,
            stake_pools: StateMap::from_root(STAKE_POOL_MAP_CONFIG, record.stake_pool_map_root()),
            slash_forfeitures,
            slash_forfeiture_expiry,
            record,
        })
    }

    /// The settlement state the cut after `predecessor_height` starts from: as its predecessor
    /// committed it, under the limits of the rules that take over when an upgrade activates with
    /// that cut. An upgrade never lowers them, so what is open or queued still fits.
    pub fn entering(
        rules: crate::RuleSchedule,
        predecessor_height: u64,
        record: SettlementStateRecord,
    ) -> Result<Self, SettlementError> {
        let committed = Self::from_record(
            SettlementLimits::from_profile(rules.at(predecessor_height))?,
            record,
        )?;
        let Some(upgrade) = rules.upgrade_at(predecessor_height.saturating_add(1)) else {
            return Ok(committed);
        };
        let limits = SettlementLimits::from_profile(upgrade.profile())?;
        Self::from_record(limits, committed.record.with_limits_id(limits.id()))
    }

    pub const fn limits(&self) -> SettlementLimits {
        self.limits
    }

    pub const fn record(&self) -> SettlementStateRecord {
        self.record
    }

    pub fn root(&self) -> Hash384 {
        self.record.commitment()
    }

    pub const fn anchor_map_root(&self) -> Hash384 {
        self.record.anchor_map_root()
    }

    pub const fn ready_queue_root(&self) -> Hash384 {
        self.record.ready_queue_root()
    }

    pub const fn slash_forfeiture_map_root(&self) -> Hash384 {
        self.record.slash_forfeiture_map_root()
    }

    pub const fn slash_forfeiture_expiry_root(&self) -> Hash384 {
        self.record.slash_forfeiture_expiry_root()
    }

    pub const fn next_anchor_to_schedule(&self) -> u64 {
        self.record.next_anchor_to_schedule()
    }

    pub const fn next_anchor_to_close(&self) -> u64 {
        self.record.next_anchor_to_close()
    }

    pub const fn ready_payment_count(&self) -> u32 {
        self.record.ready_payment_count()
    }

    pub const fn slash_forfeiture_count(&self) -> u32 {
        self.record.slash_forfeiture_count()
    }

    pub const fn paid_work_receipt_root(&self) -> Hash384 {
        self.record.paid_work_receipt_root()
    }

    pub const fn paid_work_receipt_count(&self) -> u64 {
        self.record.paid_work_receipt_count()
    }

    /// Commits a nonempty canonical payment batch without retaining paid status records.
    pub fn append_paid_work_receipts(
        &self,
        chain_id: Hash384,
        receipts: &[PaidWorkReceipt],
    ) -> Result<SettlementUpdate, SettlementError> {
        if receipts.is_empty() {
            return Err(SettlementError::EmptyReceiptBatch);
        }
        let mut root = self.record.paid_work_receipt_root();
        let mut count = self.record.paid_work_receipt_count();
        let mut previous = None;
        for receipt in receipts {
            receipt.validate(chain_id)?;
            let key = (receipt.readiness_height(), receipt.block_id());
            if previous.is_some_and(|previous| previous >= key) {
                return Err(SettlementError::ReceiptOrder);
            }
            previous = Some(key);
            (root, count) = append_paid_work_receipt_id(root, count, receipt.id(chain_id))?;
        }
        let next = self.record.with_paid_work_receipts(root, count)?;
        Ok(SettlementUpdate::paid_work_receipts(
            self.record,
            next,
            receipts,
            chain_id,
        ))
    }

    /// Looks up the active settlement tombstone for one validator.
    pub fn slash_forfeiture<R: SettlementNodeReader>(
        &self,
        reader: &R,
        validator_id: Hash384,
    ) -> Result<Option<SlashForfeitureRecord>, SettlementError> {
        if validator_id == Hash384::ZERO {
            return Err(SettlementError::SlashForfeitureValue);
        }
        self.slash_forfeitures
            .get(reader, slash_forfeiture_key(validator_id))?
            .map(|value| decode_slash_forfeiture(validator_id, &value))
            .transpose()
    }

    pub fn anchor_record<R: SettlementNodeReader>(
        &self,
        reader: &R,
        anchor_height: u64,
    ) -> Result<Option<AnchorSettlementRecord>, SettlementError> {
        self.anchors
            .get(reader, anchor_map_key(anchor_height))?
            .map(|value| decode_anchor_record(anchor_height, &value))
            .transpose()
    }

    /// The blocks registered against an open anchor.
    pub fn anchor_members<R: SettlementNodeReader>(
        &self,
        reader: &R,
        anchor_height: u64,
    ) -> Result<Vec<Hash384>, SettlementError> {
        match self.anchor_record(reader, anchor_height)? {
            Some(record) => member_entries(reader, record, self.limits.max_members_per_anchor()),
            None => Ok(Vec::new()),
        }
    }

    /// Schedules exactly the next finalized anchor's work subsidy.
    pub fn schedule_anchor<R: SettlementNodeReader>(
        &self,
        reader: &R,
        anchor: FinalizedAnchorDescriptor,
        scheduled_work_atoms: u128,
    ) -> Result<SettlementUpdate, SettlementError> {
        if anchor.finalized_height() != self.record.next_anchor_to_schedule() {
            return Err(SettlementError::ScheduleOrder);
        }
        let open_anchors = self
            .record
            .next_anchor_to_schedule()
            .checked_sub(self.record.next_anchor_to_close())
            .ok_or(SettlementError::ScheduleOrder)?;
        if open_anchors >= self.limits.max_open_anchors() {
            return Err(SettlementError::OpenAnchorLimit);
        }

        let record =
            AnchorSettlementRecord::open(anchor, scheduled_work_atoms, member_index_empty_root()?)?;
        let key = anchor_map_key(record.anchor_height());
        if self.anchors.get(reader, key)?.is_some() {
            return Err(SettlementError::ScheduleOrder);
        }
        let anchor_update = self.anchors.insert(reader, key, anchor_map_value(record))?;
        let next_schedule = self
            .record
            .next_anchor_to_schedule()
            .checked_add(1)
            .ok_or(SettlementError::AnchorCursorOverflow)?;
        let next = self.successor_record(
            anchor_update.root(),
            self.ready_queue.root(),
            next_schedule,
            self.record.next_anchor_to_close(),
            self.record.next_closed_bucket_index(),
            self.record.ready_payment_count(),
        )?;
        Ok(SettlementUpdate::new(
            self.record,
            next,
            Some(anchor_update),
            None,
            None,
        ))
    }

    /// Adds a registered block to its anchor's authenticated member set.
    pub fn register_work<R: SettlementNodeReader>(
        &self,
        reader: &R,
        work: RegisteredWork,
    ) -> Result<SettlementUpdate, SettlementError> {
        let record = self
            .anchor_record(reader, work.anchor_height())?
            .ok_or(SettlementError::MissingAnchor)?;
        record.check_registration(work)?;
        if record.member_count() >= self.limits.max_members_per_anchor() {
            return Err(SettlementError::MemberLimit);
        }

        let member_index = OrderedIndex::from_root(MEMBER_INDEX_CONFIG, record.member_root())?;
        let block_key = work.block_id().as_bytes().to_vec();
        if member_index.get(reader, &block_key)?.is_some() {
            return Err(SettlementError::DuplicateMember);
        }
        let member_update = member_index.insert(reader, block_key, Vec::new())?;
        let next_count = record
            .member_count()
            .checked_add(1)
            .ok_or(AnchorSettlementRecordError::MemberCountOverflow)?;
        let next_record = record.with_member(member_update.root(), next_count)?;
        let anchor_update = replace_anchor_record(&self.anchors, reader, next_record)?;
        let next = self.successor_record(
            anchor_update.root(),
            self.ready_queue.root(),
            self.record.next_anchor_to_schedule(),
            self.record.next_anchor_to_close(),
            self.record.next_closed_bucket_index(),
            self.record.ready_payment_count(),
        )?;
        Ok(SettlementUpdate::new(
            self.record,
            next,
            Some(anchor_update),
            Some(member_update),
            None,
        ))
    }

    /// Closes exactly the next DAA anchor and returns its ordered subsidy claims.
    pub fn close_anchor<R: SettlementNodeReader>(
        &self,
        reader: &R,
        closed: ClosedDaaAnchor,
        accounting: &EmissionAccounting,
    ) -> Result<ClosedAnchorSettlement, SettlementError> {
        if closed.height() != self.record.next_anchor_to_close() {
            return Err(SettlementError::CloseOrder);
        }
        if self.record.next_closed_bucket_index() == u32::MAX {
            return Err(SettlementError::ClosedBucketIndexExhausted);
        }
        let record = self
            .anchor_record(reader, closed.height())?
            .ok_or(SettlementError::MissingAnchor)?;
        if record.member_count() != closed.registered_blocks() {
            return Err(SettlementError::ClosureCountMismatch);
        }

        let members = member_entries(reader, record, self.limits.max_members_per_anchor())?;
        let budget = WorkBudget::new(
            work_budget_id(record.anchor_id()),
            record.scheduled_work_atoms(),
        )?;
        let mut next_accounting = accounting.clone();
        let closure = next_accounting.close_work_budget(budget, !members.is_empty())?;
        validate_work_budget_closure(record, closure)?;
        let closed_record = record.close(
            member_index_empty_root()?,
            self.record.next_closed_bucket_index(),
            closed.registered_blocks(),
            closure.work_reserve_credit_atoms(),
        )?;
        let claims = members
            .into_iter()
            .enumerate()
            .map(|(rank, block_id)| {
                let rank = u32::try_from(rank).expect("bounded settlement member rank");
                Ok(WorkSubsidyClaim::new(
                    block_id,
                    closed_record.subsidy_claim_for_rank(rank)?,
                ))
            })
            .collect::<Result<Vec<_>, SettlementError>>()?;

        let key = anchor_map_key(closed.height());
        let anchor_update = self.anchors.remove(reader, key)?;
        let next_close = self
            .record
            .next_anchor_to_close()
            .checked_add(1)
            .ok_or(SettlementError::AnchorCursorOverflow)?;
        let next_bucket_index = self
            .record
            .next_closed_bucket_index()
            .checked_add(1)
            .ok_or(SettlementError::ClosedBucketIndexExhausted)?;
        let next = self.successor_record(
            anchor_update.root(),
            self.ready_queue.root(),
            self.record.next_anchor_to_schedule(),
            next_close,
            next_bucket_index,
            self.record.ready_payment_count(),
        )?;
        Ok(ClosedAnchorSettlement::new(
            SettlementUpdate::new(self.record, next, Some(anchor_update), None, None),
            closed_record
                .closed_bucket_index()
                .expect("closed settlement record"),
            claims,
            next_accounting,
        ))
    }
}
