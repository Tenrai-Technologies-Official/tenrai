use super::served::{ServedHandle, ServedIndex};
use super::template_stats::{TemplateSnapshot, TemplateStats};
use rand_core::{OsRng, RngCore};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tenrai_primitives::{
    Hash384, SpendLock,
    params::node::{
        MIN_POOLED_TRANSACTION_BYTES, MIN_POOLED_TRANSACTION_MASS, MIN_POOLED_TRANSACTIONS,
        POOLED_BYTES_PER_TRANSACTION, POOLED_MASS_PER_TRANSACTION, POOLED_SECONDS,
        TEMPLATE_LEASE_TTL, TEMPLATE_RELAYED_WAIT_CUTS, TEMPLATE_SAMPLE_CUTS,
    },
};
use tenrai_traidag::{
    FinalizedAnchorDescriptor, OperatingWorkProfile, OutPoint, ParentSet, TransactionType,
    WireTransaction, WorkBody, WorkBodyError, WorkBodyLimits, WorkMassError, WorkMassRules,
    daa_int::U256, work::MAX_PARENTS,
};
use thiserror::Error;

mod admission;
pub use admission::*;
mod evictions;
mod lingering;
mod slots;
use slots::{SlotState, Tier, tier};
pub(crate) use slots::{TemplateSlot, TemplateSlotContext};

const MAX_STATEFUL_TRANSACTIONS: usize = 128;
const MAX_STATEFUL_SIGNATURE_CHECKS: u32 = 128;

/// Returns the number of concurrent jobs needed to cover one lease interval.
pub(crate) fn template_lease_capacity(
    operating_work: OperatingWorkProfile,
) -> Result<usize, MempoolError> {
    let capacity = u64::from(operating_work.rate().work_blocks_per_second())
        .checked_mul(TEMPLATE_LEASE_TTL.as_secs())
        .ok_or(MempoolError::AccountingOverflow)?;
    usize::try_from(capacity).map_err(|_| MempoolError::AccountingOverflow)
}

/// How many templates may hold transactions at once, from how many candidates one draws, and
/// how long a relayed transaction waits behind those submitted here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TemplateScheduling {
    pub(crate) leases: usize,
    pub(crate) sample: usize,
    pub(crate) relayed_wait: Duration,
}

pub(crate) fn template_scheduling(
    operating_work: OperatingWorkProfile,
) -> Result<TemplateScheduling, MempoolError> {
    Ok(TemplateScheduling {
        leases: template_lease_capacity(operating_work)?,
        sample: template_sample_window(operating_work)?,
        relayed_wait: Duration::from_millis(
            u64::from(operating_work.rate().target_cut_interval_millis())
                * TEMPLATE_RELAYED_WAIT_CUTS,
        ),
    })
}

/// Other nodes' templates pick from the same transactions. A template draws at random from
/// what the network includes in a few cut intervals, so that blocks mined at the same time
/// carry different transactions, and none waits much longer than in strict order.
pub(crate) fn template_sample_window(
    operating_work: OperatingWorkProfile,
) -> Result<usize, MempoolError> {
    let per_cut = operating_work
        .expected_transactions_per_cut()
        .map_err(|_| MempoolError::AccountingOverflow)?;
    let window = per_cut
        .numerator()
        .checked_mul(TEMPLATE_SAMPLE_CUTS)
        .ok_or(MempoolError::AccountingOverflow)?
        .div_ceil(per_cut.denominator());
    usize::try_from(window).map_err(|_| MempoolError::AccountingOverflow)
}

/// Resource floor for one full template lease window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TemplateWindowCapacity {
    pub(crate) entries: usize,
    pub(crate) wire_bytes: usize,
    pub(crate) mass: u64,
}

pub(crate) fn template_window_capacity(
    operating_work: OperatingWorkProfile,
    transactions_per_template: u32,
    max_body_bytes: usize,
    max_payload_mass: u64,
) -> Result<TemplateWindowCapacity, MempoolError> {
    let leases = template_lease_capacity(operating_work)?;
    let entries = leases
        .checked_mul(
            usize::try_from(transactions_per_template)
                .map_err(|_| MempoolError::AccountingOverflow)?,
        )
        .ok_or(MempoolError::AccountingOverflow)?;
    let wire_bytes = leases
        .checked_mul(max_body_bytes)
        .ok_or(MempoolError::AccountingOverflow)?;
    let mass = u64::try_from(leases)
        .map_err(|_| MempoolError::AccountingOverflow)?
        .checked_mul(max_payload_mass)
        .ok_or(MempoolError::AccountingOverflow)?;
    Ok(TemplateWindowCapacity {
        entries,
        wire_bytes,
        mass,
    })
}

/// Pool capacity at the target rate for `POOLED_SECONDS`, with a lower bound
/// of one template window and the configured floors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PoolCapacity {
    pub(crate) entries: usize,
    pub(crate) wire_bytes: usize,
    pub(crate) mass: u64,
}

pub(crate) fn pool_capacity(
    operating_work: OperatingWorkProfile,
    window: TemplateWindowCapacity,
) -> Result<PoolCapacity, MempoolError> {
    let rate = operating_work
        .target_transactions_per_second()
        .map_err(|_| MempoolError::AccountingOverflow)?;
    let held = rate
        .checked_mul(POOLED_SECONDS)
        .and_then(|held| usize::try_from(held).ok())
        .ok_or(MempoolError::AccountingOverflow)?;
    let entries = held.max(window.entries).max(MIN_POOLED_TRANSACTIONS);
    let wire_bytes = entries
        .checked_mul(POOLED_BYTES_PER_TRANSACTION)
        .ok_or(MempoolError::AccountingOverflow)?
        .max(window.wire_bytes)
        .max(MIN_POOLED_TRANSACTION_BYTES);
    let mass = u64::try_from(entries)
        .ok()
        .and_then(|entries| entries.checked_mul(POOLED_MASS_PER_TRANSACTION))
        .ok_or(MempoolError::AccountingOverflow)?
        .max(window.mass)
        .max(MIN_POOLED_TRANSACTION_MASS);
    Ok(PoolCapacity {
        entries,
        wire_bytes,
        mass,
    })
}

/// Largest transaction that fits a body with the most parents.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct TransactionFit {
    pub(crate) wire_bytes: usize,
    pub(crate) mass: u64,
}

pub(crate) fn transaction_fit(
    body_limits: WorkBodyLimits,
    mass_rules: WorkMassRules,
) -> Result<TransactionFit, MempoolError> {
    let wire_bytes = empty_body_bytes(MAX_PARENTS)
        .and_then(|bytes| bytes.checked_add(4))
        .and_then(|bytes| body_limits.max_body_bytes.checked_sub(bytes))
        .ok_or(MempoolError::AccountingOverflow)?;
    let mass = empty_body_mass(MAX_PARENTS, mass_rules)
        .and_then(|mass| mass_rules.max_payload_mass.checked_sub(mass))
        .ok_or(MempoolError::AccountingOverflow)?;
    Ok(TransactionFit { wire_bytes, mass })
}

fn empty_body_bytes(parents: usize) -> Option<usize> {
    parents.checked_mul(48)?.checked_add(1 + 4)
}

fn empty_body_mass(parents: usize, rules: WorkMassRules) -> Option<u64> {
    u64::try_from(parents)
        .ok()?
        .checked_mul(rules.parent_mass)?
        .checked_add(rules.base_body_mass)
}

/// Fee information derived from one finalized-state admission check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MempoolFee {
    total_atoms: u128,
    mass: u64,
}

impl MempoolFee {
    pub(crate) const fn new(total_atoms: u128, mass: u64) -> Self {
        Self { total_atoms, mass }
    }

    pub(crate) const fn mass(self) -> u64 {
        self.mass
    }

    fn density_cmp(self, other: Self) -> Ordering {
        let left = U256::from(self.total_atoms).mul_u64(other.mass);
        let right = U256::from(other.total_atoms).mul_u64(self.mass);
        left.cmp(&right)
    }

    #[cfg(test)]
    const fn for_test(total_atoms: u128, mass: u64) -> Self {
        Self::new(total_atoms, mass)
    }
}

/// One pooled transaction as the node API reports it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PooledEntry {
    pub(crate) transaction_id: Hash384,
    pub(crate) mass: u64,
    pub(crate) wire_bytes: usize,
    pub(crate) fee_atoms: u128,
}

/// Local pool order, outside consensus: fee per mass, then arrival.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PoolPriority {
    fee: MempoolFee,
    arrival: u64,
    transaction_id: Hash384,
}

impl PoolPriority {
    fn new(fee: MempoolFee, arrival: u64, transaction_id: Hash384) -> Self {
        Self {
            fee,
            arrival,
            transaction_id,
        }
    }
}

impl Ord for PoolPriority {
    fn cmp(&self, other: &Self) -> Ordering {
        // Higher fee density is selected first.
        other
            .fee
            .density_cmp(self.fee)
            .then_with(|| self.arrival.cmp(&other.arrival))
            .then_with(|| self.transaction_id.cmp(&other.transaction_id))
    }
}

impl PartialOrd for PoolPriority {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Transactions waiting for a miner to place them in a work body.
pub struct Mempool {
    max_entries: usize,
    max_wire_bytes: usize,
    max_mass: u64,
    fit: TransactionFit,
    wire_bytes: usize,
    mass: u64,
    entries: BTreeMap<Hash384, PooledTransaction>,
    priority: BTreeSet<PoolPriority>,
    next_arrival: u64,
    reserved_inputs: BTreeMap<OutPoint, Hash384>,
    /// Pooled transactions by the locks they pay, so a wallet's pending payments need no scan.
    paying: BTreeMap<SpendLock, BTreeSet<Hash384>>,
    stateful_ids: BTreeSet<Hash384>,
    stateful_signature_checks: u32,
    templates: TemplateBook,
    served: ServedHandle,
}

struct PooledTransaction {
    /// Shared with the served index.
    transaction: Arc<WireTransaction>,
    wire_bytes: usize,
    mass: u64,
    inputs: Vec<OutPoint>,
    priority: PoolPriority,
    signature_checks: u32,
    stateful_anchor: Option<Hash384>,
    arrival: Arrival,
}

/// When a transaction reached this node, and whether a client submitted it here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Arrival {
    pub(crate) at: Instant,
    pub(crate) submitted_here: bool,
}

impl Arrival {
    pub(crate) fn now(submitted_here: bool) -> Self {
        Self {
            at: Instant::now(),
            submitted_here,
        }
    }
}

fn is_stateful(transaction: &WireTransaction) -> bool {
    transaction.body().transaction_type() != TransactionType::Payment
}

/// Result of a local pool admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MempoolAdmission {
    transaction_id: Hash384,
    evicted: Vec<Hash384>,
}

impl MempoolAdmission {
    pub(crate) const fn transaction_id(&self) -> Hash384 {
        self.transaction_id
    }

    pub(crate) fn evicted(&self) -> impl Iterator<Item = Hash384> + '_ {
        self.evicted.iter().copied()
    }
}

pub(crate) struct TemplateRequest<'a> {
    pub(crate) parents: &'a ParentSet,
    pub(crate) limit: usize,
    pub(crate) body_limits: WorkBodyLimits,
    pub(crate) mass_rules: WorkMassRules,
    pub(crate) scheduling: TemplateScheduling,
    /// This node's committee seat, which decides the waiting transactions it takes first.
    pub(crate) slot: Option<TemplateSlot>,
}

/// Anchor, rules, parents and committee seat from one engine view.
#[derive(Clone, Debug)]
pub(crate) struct TemplateBase {
    pub(crate) version: u64,
    pub(crate) anchor: FinalizedAnchorDescriptor,
    pub(crate) chain_id: Hash384,
    pub(crate) body_limits: WorkBodyLimits,
    pub(crate) mass_rules: WorkMassRules,
    pub(crate) scheduling: TemplateScheduling,
    pub(crate) parents: ParentSet,
    pub(crate) seat: TemplateSeat,
}

/// Local committee seat at publication time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TemplateSeat {
    Known(Option<TemplateSlot>),
    /// Only empty templates are available until the seat is known.
    Unverified,
}

/// One lock keeps the base, candidates and leases consistent without locking the engine.
#[derive(Clone)]
pub(crate) struct TemplateBook(Arc<Mutex<TemplateLeases>>);

impl TemplateBook {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(TemplateLeases {
            next_issue: 1,
            active: BTreeMap::new(),
            assigned: BTreeMap::new(),
            ready: BTreeSet::new(),
            candidates: BTreeMap::new(),
            held: BTreeMap::new(),
            base: None,
            next_version: 1,
            moving: false,
            stalled: false,
            random: SplitMix::seeded(),
            stats: TemplateStats::default(),
            slots: SlotState::default(),
        })))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, TemplateLeases>, MempoolError> {
        self.0.lock().map_err(|_| MempoolError::TemplateScheduler)
    }

    /// Preserve engine write access after a poisoned lock.
    fn write(&self) -> std::sync::MutexGuard<'_, TemplateLeases> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Publish a new base unless a failed install requires recovery.
    pub(crate) fn publish(&self, base: TemplateBase) -> Option<u64> {
        let mut leases = self.write();
        (!leases.stalled).then(|| leases.replace_base(base))
    }

    /// Suspend templates until the next successful install or restart.
    pub(crate) fn stall(&self) {
        let mut leases = self.write();
        leases.moving = false;
        leases.stalled = true;
        leases.base = None;
        tracing::warn!(
            "an installed cut did not reach memory; work templates stop until a cut completes"
        );
    }

    /// No anchor is open: templates wait for the next base.
    pub(crate) fn withdraw(&self) {
        self.write().base = None;
    }

    /// Pause leases while the in-memory pools and anchor change together.
    pub(crate) fn move_to_new_cut(&self) -> TemplateMove {
        self.write().moving = true;
        TemplateMove {
            book: self.clone(),
            completed: false,
        }
    }

    /// Lease without the engine lock. Return the base and whether the mempool was empty.
    pub(crate) fn lease(
        &self,
        max_transactions: usize,
    ) -> Result<Option<(Arc<TemplateBase>, TemplateLease, bool)>, MempoolError> {
        let mut leases = self.lock()?;
        if leases.moving {
            return Err(MempoolError::TemplateMoving);
        }
        let Some(base) = leases.base.clone() else {
            return Ok(None);
        };
        let limit = max_transactions.min(base.body_limits.max_transactions as usize);
        let slot = if limit == 0 || leases.candidates.is_empty() {
            None
        } else {
            match base.seat {
                TemplateSeat::Known(slot) => slot,
                TemplateSeat::Unverified => return Err(MempoolError::SeatUnverified),
            }
        };
        let lease = leases.lease(
            TemplateRequest {
                parents: &base.parents,
                limit,
                body_limits: base.body_limits,
                mass_rules: base.mass_rules,
                scheduling: base.scheduling,
                slot,
            },
            Some(base.anchor.work_ref()),
            Instant::now(),
        )?;
        let empty = leases.candidates.is_empty();
        Ok(Some((base, lease, empty)))
    }

    /// The pool's blocks carry these transactions now.
    pub(crate) fn hold(&self, ids: impl IntoIterator<Item = Hash384>) {
        let mut leases = self.write();
        for id in ids {
            let count = leases.held.entry(id).or_default();
            *count = count.saturating_add(1);
        }
    }

    /// One block fewer carries each of these transactions.
    pub(crate) fn release_held(&self, ids: impl IntoIterator<Item = Hash384>) {
        let mut leases = self.write();
        for id in ids {
            let Some(count) = leases.held.get_mut(&id) else {
                continue;
            };
            *count = count.saturating_sub(1);
            if *count == 0 {
                leases.held.remove(&id);
            }
        }
    }

    /// Initialize block counts when attaching the work pool.
    pub(crate) fn replace_held(&self, held: &BTreeMap<Hash384, usize>) {
        self.write().held.clone_from(held);
    }

    #[cfg(test)]
    pub(crate) fn held_for_test(&self) -> BTreeMap<Hash384, usize> {
        self.write().held.clone()
    }

    #[cfg(test)]
    pub(crate) fn base_for_test(&self) -> Option<Arc<TemplateBase>> {
        self.write().base.clone()
    }

    /// Whether some thread, this one included, holds the book.
    #[cfg(test)]
    pub(crate) fn is_held_for_test(&self) -> bool {
        self.0.try_lock().is_err()
    }
}

#[cfg(test)]
thread_local! {
    static BETWEEN_EVICTION_AND_REMOVAL: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run once on this thread between eviction selection and removal.
#[cfg(test)]
pub(crate) fn between_eviction_and_removal_for_test(hook: impl FnOnce() + 'static) {
    BETWEEN_EVICTION_AND_REMOVAL.with(|slot| {
        assert!(slot.replace(Some(Box::new(hook))).is_none());
    });
}

#[cfg(test)]
fn run_between_eviction_and_removal() {
    if let Some(hook) = BETWEEN_EVICTION_AND_REMOVAL.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
}

/// Dropping an incomplete install blocks leases until recovery.
#[must_use]
pub(crate) struct TemplateMove {
    book: TemplateBook,
    completed: bool,
}

impl TemplateMove {
    pub(crate) fn complete(mut self, base: Option<TemplateBase>) {
        let mut leases = self.book.write();
        leases.moving = false;
        leases.stalled = false;
        match base {
            Some(base) => {
                leases.replace_base(base);
            }
            None => leases.base = None,
        }
        self.completed = true;
    }
}

impl Drop for TemplateMove {
    fn drop(&mut self) {
        if !self.completed {
            self.book.stall();
        }
    }
}

/// Only the canonical work pool updates the book. Trial copies are detached.
#[derive(Default)]
pub(crate) struct TemplateHandle(Option<TemplateBook>);

impl Clone for TemplateHandle {
    fn clone(&self) -> Self {
        Self(None)
    }
}

impl TemplateHandle {
    pub(crate) const fn new(book: TemplateBook) -> Self {
        Self(Some(book))
    }

    pub(crate) fn hold(&self, ids: impl IntoIterator<Item = Hash384>) {
        if let Some(book) = &self.0 {
            book.hold(ids);
        }
    }

    pub(crate) fn release(&self, ids: impl IntoIterator<Item = Hash384>) {
        if let Some(book) = &self.0 {
            book.release_held(ids);
        }
    }
}

/// Transaction data needed for template selection.
struct TemplateCandidate {
    transaction: Arc<WireTransaction>,
    wire_bytes: usize,
    mass: u64,
    priority: PoolPriority,
    stateful_anchor: Option<Hash384>,
    arrival: Arrival,
}

/// A non-consensus assignment for one locally issued mining template.
#[derive(Clone, Debug)]
pub(crate) struct TemplateLease {
    pub(crate) issue: u64,
    pub(crate) body: WorkBody,
    pub(crate) payload_mass: u64,
}

struct LeaseEntry {
    expires_at: Instant,
    transaction_ids: BTreeSet<Hash384>,
    /// Its block is in the work pool: it still excludes its transactions, but no longer counts
    /// against the cap.
    parked: bool,
}

struct TemplateLeases {
    next_issue: u64,
    active: BTreeMap<u64, LeaseEntry>,
    assigned: BTreeMap<Hash384, u64>,
    ready: BTreeSet<PoolPriority>,
    /// Every pooled transaction, as templates take it.
    candidates: BTreeMap<Hash384, TemplateCandidate>,
    /// How many blocks in the canonical work pool carry each transaction.
    held: BTreeMap<Hash384, usize>,
    base: Option<Arc<TemplateBase>>,
    next_version: u64,
    /// An installed cut is being applied in memory.
    moving: bool,
    /// A cut was durably written but not applied in memory.
    stalled: bool,
    random: SplitMix,
    stats: TemplateStats,
    slots: SlotState,
}

/// Spreads template choices across nodes; nothing depends on it being unpredictable.
struct SplitMix(u64);

impl SplitMix {
    fn seeded() -> Self {
        Self(OsRng.next_u64())
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// Templates take a higher fee rate before a lower one, counted in whole atoms per mass as
/// wallets offer them.
fn fee_level(fee: MempoolFee) -> u128 {
    fee.total_atoms / u128::from(fee.mass.max(1))
}

/// What one template has taken so far, within the limits of a work body.
struct TemplateFill<'a> {
    requested: usize,
    body_limits: WorkBodyLimits,
    max_payload_mass: u64,
    chosen: Vec<&'a TemplateCandidate>,
    body_bytes: usize,
    payload_mass: u64,
    signature_checks: u32,
    transparent_payload_bytes: usize,
    /// Consensus admits one evidence transaction per work body.
    carries_evidence: bool,
    /// Offers turned down for a work body limit, choices from waited transactions of other
    /// seats, and from relayed transactions that still wait behind local ones.
    refused: usize,
    other: usize,
    young: usize,
}

impl<'a> TemplateFill<'a> {
    fn is_full(&self) -> bool {
        self.chosen.len() == self.requested
    }

    /// Draws one fee level: this node's own candidates, then the waited ones of other seats,
    /// then relayed ones still in the scheduling's `relayed_wait` after this node received them.
    fn draw_level(
        &mut self,
        level: &mut Vec<&'a TemplateCandidate>,
        later: &mut Vec<&'a TemplateCandidate>,
        (now, wait, slot): (Instant, Duration, Option<TemplateSlot>),
        random: &mut SplitMix,
    ) {
        let mut others = Vec::new();
        level.retain(|entry| {
            match tier(
                entry.arrival,
                &entry.priority.transaction_id,
                (now, wait),
                slot,
            ) {
                Tier::Own => return true,
                Tier::Other => others.push(*entry),
                Tier::Young => later.push(*entry),
            }
            false
        });
        self.draw(level, random);
        let before = self.chosen.len();
        self.draw(&mut others, random);
        self.other += self.chosen.len() - before;
        let before = self.chosen.len();
        self.draw(later, random);
        self.young += self.chosen.len() - before;
    }

    /// Offers the candidates of one fee level in random order and empties the level.
    fn draw(&mut self, level: &mut Vec<&'a TemplateCandidate>, random: &mut SplitMix) {
        let mut left = level.len();
        while left > 0 && !self.is_full() {
            level.swap(random.below(left), left - 1);
            left -= 1;
            self.offer(level[left]);
        }
        level.clear();
    }

    fn offer(&mut self, entry: &'a TemplateCandidate) {
        let transaction = &entry.transaction;
        let evidence = transaction.body().transaction_type() == TransactionType::Evidence;
        if evidence && self.carries_evidence {
            self.refused += 1;
            return;
        }
        let (Some(signature_checks), Some(payload_bytes), Some(body_bytes), Some(payload_mass)) = (
            self.signature_checks
                .checked_add(transaction.signature_check_count()),
            self.transparent_payload_bytes
                .checked_add(transaction.body().payload().len()),
            entry
                .wire_bytes
                .checked_add(4)
                .and_then(|bytes| self.body_bytes.checked_add(bytes)),
            self.payload_mass.checked_add(entry.mass),
        ) else {
            self.refused += 1;
            return;
        };
        if signature_checks > self.body_limits.max_authorizations
            || payload_bytes > self.body_limits.max_transparent_payload_bytes
            || body_bytes > self.body_limits.max_body_bytes
            || payload_mass > self.max_payload_mass
        {
            self.refused += 1;
            return;
        }
        self.chosen.push(entry);
        self.carries_evidence |= evidence;
        self.signature_checks = signature_checks;
        self.transparent_payload_bytes = payload_bytes;
        self.body_bytes = body_bytes;
        self.payload_mass = payload_mass;
    }
}

#[cfg(test)]
#[path = "tests/execution/mempool.rs"]
mod tests;
