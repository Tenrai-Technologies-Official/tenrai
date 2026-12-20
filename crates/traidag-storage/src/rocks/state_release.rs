use super::{
    FinalizedStateLocator, FinalizedStateStoreError, ReadView, RetentionStoreError,
    SnapshotArtifactStoreError, StateNodeReader, StateReleaseMemory, StateWrite, StoreError,
    TraiDagStore,
    history_retirement::NamedHeights,
    lock_index::stored_lock_index_height,
    package_export_hold::held_export_floor,
    pending_releases::PendingReleases,
    schema,
    tsp2_rows::{tsp2_anchor_height, tsp2_anchor_key},
};
use rocksdb::{DB, Direction, IteratorMode, ReadOptions, ReadTier, WriteBatch};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use tenrai_primitives::Hash384;
use tenrai_primitives::params::consensus::MAX_TRANSACTION_VALIDITY_CUTS;
use tenrai_traidag::{
    AnchorChange, CutCandidate, DecodedFinalizedHeadRecord, GenesisDescriptor, RuleSchedule,
    StateCommitment, disabled_compute_root,
    patricia::{
        MapError, NodeReader, PatriciaConfig,
        maps::{BLOCK_STATUS_MAP, KEY_REGISTRY_MAP, UTXO_MAP},
        released_nodes,
    },
};
use thiserror::Error;

mod changes;
mod deferred;
mod plan;
mod private_values;
pub(in crate::rocks) mod provider;
mod release_walk;
mod taken_back;
mod work;
use changes::*;
pub use deferred::DeferredExpiryJob;
use plan::{decode_height, decode_height_key, decode_ids, encode_ids, height_key, node_key};
pub(in crate::rocks) use private_values::value_use_key;
use release_walk::{InstallNodeReader, ReleaseWalkError};

/// The nodes one cut released, by height.
const RELEASED: u8 = b'r';
/// The newest height that wrote a node again while a release may still have named it.
const TAKEN_BACK: u8 = b't';
/// The nodes whose take-back a cut recorded, by height, so the records go once done with.
const TAKEN_BACK_AT: u8 = b'T';
/// The newest height that wrote a state value, by its root.
const VALUE_WRITTEN: u8 = b'v';
/// Anchor-map changes keyed by the predecessor height.
const ANCHOR_CHANGES: u8 = b'c';
/// Cuts until a retention pass reads again which old heights the head still names.
const NAMED_HEIGHT_CUTS: u64 = 256;
const HEIGHT_KEY_BYTES: usize = 1 + 8;
const NODE_KEY_BYTES: usize = 1 + 48;
const ID_BYTES: usize = 48;
const STATE_HISTORY_FLOOR_KEY: &[u8] = b"state-history-floor/v1";
const STATE_RELEASE_CURSOR_KEY: &[u8] = b"state-release-cursor/v1";
const ANCHOR_CHANGE_CURSOR_KEY: &[u8] = b"anchor-change-cursor/v1";
const PRIVATE_VALUE_CURSOR_KEY: &[u8] = b"private-value-cursor/v1";
/// One install goes through the private values of at most this many cuts.
const MAX_PRIVATE_VALUE_CUTS_PER_INSTALL: usize = 16;
/// Release old state in whole heights. Cap each install's batch to spread
/// reclamation work across cuts.
const MAX_EXPIRED_PER_INSTALL: usize = 196_608;
/// Heights the floor rises at most per install where releases wait: twice the usual pace.
const FLOOR_STEP: u64 = 2;
/// The walk over a cut's changed paths reads its written nodes, what they replace and a margin
/// for removed subtrees; past this the cut's releases are skipped and its old nodes stay.
const RELEASE_WALK_NODES_PER_WRITE: usize = 8;
const RELEASE_WALK_SLACK: usize = 65_536;

/// What an install retires of the private values, and of the rows a snapshot brought.
#[derive(Default)]
struct PrivateRetirement {
    values: Vec<Hash384>,
    rows: Vec<u64>,
    cursor: Option<u64>,
}

/// The maps whose old nodes are released. Their roots are read from every state commitment;
/// the private maps follow, whose roots private values hold.
const RELEASED_MAPS: [PatriciaConfig; 3] = [UTXO_MAP, BLOCK_STATUS_MAP, KEY_REGISTRY_MAP];

#[derive(Debug, Error)]
pub enum StateHistoryError {
    #[error(
        "the finalized state at height {height} is no longer kept; the oldest one kept is at height {floor}"
    )]
    Released { height: u64, floor: u64 },
    #[error("the state history lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    FinalizedState(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Retention(#[from] RetentionStoreError),
    #[error(transparent)]
    SnapshotArtifact(#[from] SnapshotArtifactStoreError),
}

/// What installs may drop from the state history and what has to stay.
pub(super) struct StateHistory {
    bounds: Mutex<HistoryBounds>,
    /// A newly opened process must revalidate its immutable bootstrap provider before pruning.
    provider: Mutex<provider::ProviderGate>,
    /// Serializes immutable package publication with filesystem cleanup and its database records.
    provider_packages: Mutex<()>,
    /// Serializes the writes of a package export's hold, so a release never takes a newer one.
    holding: Mutex<()>,
    /// Built from the stored releases at the first plan after opening, then kept up to date by
    /// every install.
    pending: Mutex<Option<PendingReleases>>,
    /// Which nodes a take-back record may name, by the height that wrote it; built from the
    /// stored take-back lists at the first expiry after opening, then kept up to date by every
    /// install.
    taken: Mutex<Option<PendingReleases>>,
    /// Pending and completed state checks for cut installation.
    prechecked: Mutex<Prechecks>,
    /// Wakes an install that waits for the check run ahead of it.
    prechecked_ready: Condvar,
    /// The job that expires old releases between installs, if one runs.
    deferred: deferred::Deferred,
    /// Committed batches that deleted state nodes, counted under the install lock right after
    /// each commit. A check that found a node stored lets an install skip writing it again only
    /// while this count stays as it was before the check read it.
    node_deletions: AtomicU64,
    work: Mutex<work::History>,
}

struct PrecheckInput {
    head: Vec<u8>,
    after: Vec<u8>,
    writes: Arc<[StateWrite]>,
}

impl PrecheckInput {
    fn matches(&self, head: &[u8], after: &[u8], writes: &[StateWrite]) -> bool {
        self.head == head
            && self.after == after
            && (std::ptr::eq(self.writes.as_ref(), writes) || self.writes.as_ref() == writes)
    }
}

#[derive(Default)]
struct Prechecks {
    ready: Option<(PrecheckInput, PrecheckedState)>,
    running: Option<PrecheckInput>,
    /// Skip late work after the installer has already requested this state.
    asked: Option<(Vec<u8>, Vec<u8>)>,
}

/// Clear the running check and wake the installer on exit.
pub(super) struct RunningPrecheck<'a> {
    history: &'a StateHistory,
    result: Option<PrecheckedState>,
}

impl RunningPrecheck<'_> {
    pub(super) fn finish(mut self, checked: PrecheckedState) {
        self.result = Some(checked);
    }
}

impl Drop for RunningPrecheck<'_> {
    fn drop(&mut self) {
        if let Ok(mut prechecks) = self.history.prechecked.lock()
            && let Some(input) = prechecks.running.take()
            && let Some(checked) = self.result.take()
        {
            prechecks.ready = Some((input, checked));
        }
        self.history.prechecked_ready.notify_all();
    }
}

/// Single-use collision and release precheck for a specific head and candidate state.
pub(super) struct PrecheckedState {
    released: Option<Vec<Hash384>>,
    changes: Option<Vec<AnchorChange>>,
    stored: Option<StoredNodes>,
}

impl PrecheckedState {
    pub(super) fn new(released: Option<Vec<Hash384>>, changes: Option<Vec<AnchorChange>>) -> Self {
        Self {
            released,
            changes,
            stored: None,
        }
    }

    /// What the check found stored under the keys of the new state nodes.
    pub(super) fn with_stored(mut self, stored: StoredNodes) -> Self {
        self.stored = Some(stored);
        self
    }

    pub(super) fn take_stored(&mut self) -> Option<StoredNodes> {
        self.stored.take()
    }

    pub(super) fn into_parts(self) -> (Option<Vec<Hash384>>, Option<Vec<AnchorChange>>) {
        (self.released, self.changes)
    }
}

/// Which of a cut's new state nodes the store held byte for byte when a check read them, and
/// how many node deletions had been committed when it began reading. The install still names
/// every node for the release bookkeeping; only the physical write of a held node may go, and
/// only while no deletion was committed since.
#[derive(Clone, Debug)]
pub(super) struct StoredNodes {
    deletions: u64,
    same: Arc<[bool]>,
}

impl StoredNodes {
    pub(super) fn new(deletions: u64, same: Arc<[bool]>) -> Self {
        Self { deletions, same }
    }

    /// Per node whether its write may be skipped, for `nodes` writes when `deletions` node
    /// deletions are committed now; none when a deletion came in between or the writes differ.
    pub(super) fn skippable(&self, deletions: u64, nodes: usize) -> Option<&[bool]> {
        (self.deletions == deletions && self.same.len() == nodes).then_some(&self.same[..])
    }
}

struct HistoryBounds {
    /// Installs release old state only when the node keeps recent history; an archive keeps all.
    recent: bool,
    /// This node deletes old cuts, so it records which state last wrote each value.
    retires_cuts: bool,
    /// History references cached at the given head height.
    named_heights: Option<(u64, NamedHeights)>,
    /// How many cuts below the head private values stay: the heights a statement may anchor to.
    private_value_cuts: u64,
    /// The oldest state the cut engine still reads, for anchors and its own window.
    retain_from: u64,
    /// The address index has applied the cut at this height and reads the states above it.
    index: Option<u64>,
    /// An address index further behind than this no longer holds any state.
    holds_from: u64,
    /// The oldest state the local retention snapshot and unfinished exports still read.
    retention: Option<u64>,
    /// The oldest state a package export that reads the live store still reads.
    export_hold: Option<u64>,
    /// Every state from here on is complete; below it nodes may be gone.
    floor: u64,
    pins: BTreeMap<u64, usize>,
    /// The store checks the genesis state each time it opens, so its nodes are never released.
    genesis: BTreeSet<Hash384>,
}

impl StateHistory {
    pub(super) fn open(db: &DB) -> Self {
        let floor = db
            .cf_handle(schema::CF_META)
            .and_then(|meta| db.get_cf(&meta, STATE_HISTORY_FLOOR_KEY).ok().flatten())
            .and_then(|bytes| decode_height(&bytes))
            .unwrap_or(0);
        Self {
            provider: Mutex::new(provider::ProviderGate::default()),
            provider_packages: Mutex::new(()),
            holding: Mutex::new(()),
            bounds: Mutex::new(HistoryBounds {
                recent: false,
                retires_cuts: false,
                named_heights: None,
                private_value_cuts: MAX_TRANSACTION_VALIDITY_CUTS,
                retain_from: 0,
                index: stored_lock_index_height(db),
                holds_from: 0,
                retention: None,
                export_hold: held_export_floor(db, floor),
                floor,
                pins: BTreeMap::new(),
                genesis: BTreeSet::new(),
            }),
            pending: Mutex::new(None),
            taken: Mutex::new(None),
            prechecked: Mutex::default(),
            prechecked_ready: Condvar::new(),
            deferred: deferred::Deferred::default(),
            node_deletions: AtomicU64::new(0),
            work: Mutex::default(),
        }
    }

    /// Committed batches that deleted state nodes so far.
    pub(super) fn node_deletions(&self) -> u64 {
        self.node_deletions.load(Ordering::Acquire)
    }

    /// Counts a committed batch that deleted state nodes. Called under the install lock, after
    /// the commit and before the lock is released.
    pub(super) fn note_node_deletions(&self) {
        self.node_deletions.fetch_add(1, Ordering::AcqRel);
    }

    fn lock(&self) -> Result<MutexGuard<'_, HistoryBounds>, StateHistoryError> {
        self.bounds
            .lock()
            .map_err(|_| StateHistoryError::LockPoisoned)
    }

    /// Keeps every state from `floor` on, and from the floor held before where that is lower, and
    /// returns the floor held before; fails when the state at `floor` is no longer complete.
    pub(super) fn hold_export_from(&self, floor: u64) -> Result<Option<u64>, StateHistoryError> {
        let mut bounds = self.lock()?;
        if floor < bounds.floor {
            return Err(StateHistoryError::Released {
                height: floor,
                floor: bounds.floor,
            });
        }
        let previous = bounds.export_hold;
        bounds.export_hold = Some(previous.map_or(floor, |held| held.min(floor)));
        Ok(previous)
    }

    pub(super) fn set_export_hold(&self, floor: Option<u64>) -> Result<(), StateHistoryError> {
        self.lock()?.export_hold = floor;
        Ok(())
    }

    pub(super) fn export_hold(&self) -> Result<Option<u64>, StateHistoryError> {
        Ok(self.lock()?.export_hold)
    }

    pub(super) fn export_hold_writes(&self) -> Result<MutexGuard<'_, ()>, StateHistoryError> {
        self.holding
            .lock()
            .map_err(|_| StateHistoryError::LockPoisoned)
    }

    #[cfg(test)]
    pub(super) fn holds_prechecked(&self) -> bool {
        self.prechecked
            .lock()
            .is_ok_and(|prechecks| prechecks.ready.is_some())
    }

    /// Start a precheck before the installer asks for it.
    pub(super) fn begin_precheck(
        &self,
        head: &[u8],
        after: &[u8],
        writes: Arc<[StateWrite]>,
    ) -> Option<RunningPrecheck<'_>> {
        let mut prechecks = self.prechecked.lock().ok()?;
        if prechecks.running.is_some()
            || prechecks
                .asked
                .as_ref()
                .is_some_and(|(asked_head, asked_after)| asked_head == head && asked_after == after)
        {
            return None;
        }
        prechecks.running = Some(PrecheckInput {
            head: head.to_vec(),
            after: after.to_vec(),
            writes,
        });
        Some(RunningPrecheck {
            history: self,
            result: None,
        })
    }

    /// Take the precheck for these exact writes, waiting up to `wait` if needed.
    pub(super) fn take_prechecked(
        &self,
        head: &[u8],
        after: &[u8],
        writes: &[StateWrite],
        wait: std::time::Duration,
    ) -> Option<PrecheckedState> {
        let deadline = std::time::Instant::now() + wait;
        let mut prechecks = self.prechecked.lock().ok()?;
        prechecks.asked = Some((head.to_vec(), after.to_vec()));
        loop {
            // A result for another state is of no use any more.
            if let Some((input, checked)) = prechecks.ready.take()
                && input.matches(head, after, writes)
            {
                return Some(checked);
            }
            let running = prechecks
                .running
                .as_ref()
                .is_some_and(|input| input.matches(head, after, writes));
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if !running || left.is_zero() {
                return None;
            }
            prechecks = self.prechecked_ready.wait_timeout(prechecks, left).ok()?.0;
        }
    }

    /// Whether installs release old state; an archive keeps every state and releases nothing.
    fn private_value_cuts(&self) -> Result<u64, StateHistoryError> {
        Ok(self.lock()?.private_value_cuts)
    }

    pub(super) fn keeps_recent(&self) -> bool {
        self.lock().is_ok_and(|bounds| bounds.recent)
    }
}

/// Keeps every finalized state from its height on complete while it lives.
#[must_use = "the states stay only while the pin lives"]
pub struct StateHistoryPin<'store> {
    history: &'store StateHistory,
    height: u64,
}

impl Drop for StateHistoryPin<'_> {
    fn drop(&mut self) {
        let Ok(mut bounds) = self.history.bounds.lock() else {
            return;
        };
        if let Some(count) = bounds.pins.get_mut(&self.height) {
            *count -= 1;
            if *count == 0 {
                bounds.pins.remove(&self.height);
            }
        }
    }
}

/// Where the take-back lookups of an expiry run.
#[derive(Clone, Copy, Debug)]
enum Lookups {
    /// On the install's own lookup threads.
    Install,
    /// On a few threads behind the node's own work, for the job between installs.
    Behind,
}

/// Threads the job between installs looks take-backs up on.
const LOOKUP_THREADS_BEHIND: usize = 4;

/// The releases at and below the floor that one install goes through.
#[derive(Debug, Default)]
struct Expiry {
    /// Nodes no state from the floor on holds.
    expired: Vec<Hash384>,
    /// Heights whose release and take-back lists are done with.
    finished: Vec<u64>,
    /// Take-back records no unfinished release needs.
    forgotten: Vec<Hash384>,
    /// Released nodes the predecessor holds again although no take-back says so.
    held: usize,
    next: u64,
}

/// The release bookkeeping of one install, planned on the head it extends.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct StateReleasePlan {
    height: u64,
    floor: Option<u64>,
    cursor: Option<u64>,
    /// Nodes of the predecessor that the new state no longer holds.
    released: Vec<Hash384>,
    /// Nodes this install writes that an unfinished release may name; that release no longer
    /// counts.
    taken_back: Vec<Hash384>,
    /// Nodes of finished releases that no state from the floor on holds; they are deleted.
    expired: Vec<Hash384>,
    finished: Vec<u64>,
    forgotten: Vec<Hash384>,
    /// Private values of cuts no statement can anchor to anymore; they are deleted.
    retired_values: Vec<Hash384>,
    /// Rows of such cuts that a snapshot brought.
    retired_rows: Vec<u64>,
    value_cursor: Option<u64>,
    /// What this cut changed of the anchor maps, as the key and record kept at the
    /// predecessor's height.
    anchor_changes: Option<(Vec<u8>, Vec<u8>)>,
    /// Heights whose anchor changes no kept state needs; they are deleted.
    expired_changes: Vec<u64>,
    change_cursor: Option<u64>,
}

impl StateReleasePlan {
    /// Whether this install deletes state nodes, as an expiry does.
    pub(super) fn deletes_state_nodes(&self) -> bool {
        !self.expired.is_empty()
    }

    pub(super) fn deletes_nodes(&self) -> bool {
        !self.expired.is_empty() || !self.retired_values.is_empty() || !self.retired_rows.is_empty()
    }

    pub(super) fn released(&self) -> usize {
        self.released.len()
    }

    pub(super) fn released_ids(&self) -> &[Hash384] {
        &self.released
    }

    pub(super) fn taken_back(&self) -> usize {
        self.taken_back.len()
    }

    pub(super) fn taken_back_ids(&self) -> &[Hash384] {
        &self.taken_back
    }

    pub(super) fn deleted(&self) -> usize {
        self.expired.len()
    }

    /// The released and the deleted nodes, which the node cache lets go.
    pub(super) fn into_cache_changes(self) -> (Vec<Hash384>, Vec<Hash384>) {
        (self.released, self.expired)
    }
}

impl TraiDagStore {
    /// Keeps only recent finalized states complete, as full and pruned nodes do; an archive never
    /// calls this and keeps every state.
    pub fn keep_recent_state_history(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), StateHistoryError> {
        self.refresh_retention_state_floor(genesis, rules)?;
        self.state_history.lock()?.recent = true;
        Ok(())
    }

    /// Records from now on which state last wrote each value, as a node that deletes old cuts
    /// must; a value with no such record never goes.
    pub fn retire_old_cuts(&self) -> Result<(), StateHistoryError> {
        self.state_history.lock()?.retires_cuts = true;
        Ok(())
    }

    /// Keeps the nodes of the genesis state for good.
    pub(super) fn keep_genesis_state(&self, ids: impl IntoIterator<Item = Hash384>) {
        if let Ok(mut bounds) = self.state_history.lock() {
            bounds.genesis.extend(ids);
        }
    }

    #[cfg(test)]
    pub(crate) fn keep_recent_state_history_for_test(&self) {
        self.state_history.lock().unwrap().recent = true;
    }

    /// Lets installs drop nodes that only finalized states below `height` hold. An address index
    /// below `holds_from` stops holding states. Neither moves back.
    pub fn retain_state_history_from(&self, height: u64, holds_from: u64) {
        if let Ok(mut bounds) = self.state_history.lock() {
            bounds.retain_from = bounds.retain_from.max(height);
            bounds.holds_from = bounds.holds_from.max(holds_from);
        }
    }

    /// Follows the address index, which reads the states above the cut it applied last.
    pub(super) fn hold_state_history_for_index(&self, height: Option<u64>) {
        if let Ok(mut bounds) = self.state_history.lock() {
            bounds.index = height;
        }
    }

    /// The oldest finalized height whose state is complete; below it nodes may be gone.
    pub fn state_history_floor(&self) -> u64 {
        self.state_history
            .lock()
            .map(|bounds| bounds.floor)
            .unwrap_or(u64::MAX)
    }

    pub(super) fn sample_state_release(&self) -> Result<StateReleaseMemory, StoreError> {
        let mut reads = ReadOptions::default();
        reads.set_read_tier(ReadTier::BlockCache);
        reads.fill_cache(false);
        let cursor = self
            .db
            .get_cf_opt(&self.cf(schema::CF_META)?, STATE_RELEASE_CURSOR_KEY, &reads)
            .ok()
            .and_then(|stored| match stored {
                Some(bytes) => decode_height(&bytes),
                None => Some(0),
            });
        let history = &self.state_history;
        Ok(StateReleaseMemory {
            history_floor: history.bounds.try_lock().ok().map(|bounds| bounds.floor),
            cursor,
            pending_heights: history
                .pending
                .try_lock()
                .ok()
                .and_then(|pending| pending.as_ref().map(PendingReleases::height_count)),
            deferred_writes: history.deferred.completed_writes(),
        })
    }

    /// Keeps every finalized state from `height` on complete until the pin is dropped.
    pub fn pin_state_history(&self, height: u64) -> Result<StateHistoryPin<'_>, StateHistoryError> {
        let mut bounds = self.state_history.lock()?;
        if height < bounds.floor {
            return Err(StateHistoryError::Released {
                height,
                floor: bounds.floor,
            });
        }
        *bounds.pins.entry(height).or_insert(0) += 1;
        Ok(StateHistoryPin {
            history: &self.state_history,
            height,
        })
    }

    /// The oldest state a snapshot at `locator` reads: its own and the anchors of its queued work.
    pub fn snapshot_state_floor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
    ) -> Result<u64, StateHistoryError> {
        let state = self.finalized_state_at(genesis, rules, locator)?;
        let registered = state
            .registration_queue()?
            .entries()
            .iter()
            .map(|entry| entry.registered().anchor_height())
            .min();
        let available = state
            .availability_queue()?
            .entries()
            .iter()
            .map(|entry| entry.descriptor().anchor_height())
            .min();
        let window = super::bootstrap_recovery::anchor_heights_below(rules, locator.height()).start;
        Ok(
            [Some(locator.height()), Some(window), registered, available]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(locator.height()),
        )
    }

    /// The release record of the nodes a recovery rebuilt for the state below `height` that no
    /// state above it holds, as the cut at `height` released them; the genesis nodes stay, as
    /// they always do. `None` when nothing is left to release.
    pub(in crate::rocks) fn rebuilt_release_record(
        &self,
        height: u64,
        ids: &[Hash384],
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let bounds = self.state_history.lock().ok()?;
        let ids: Vec<Hash384> = ids
            .iter()
            .filter(|id| !bounds.genesis.contains(id))
            .copied()
            .collect();
        (!ids.is_empty()).then(|| (height_key(RELEASED, height).to_vec(), encode_ids(&ids)))
    }

    /// The lowest height a package of the snapshot at `locator` rebuilds the anchor maps down to:
    /// its oldest anchor, but never the genesis state, which every store holds whole.
    pub fn anchor_change_floor_of(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        locator: FinalizedStateLocator,
    ) -> Result<u64, StateHistoryError> {
        let state = self.finalized_state_at(genesis, rules, locator)?;
        let registered = state.registration_queue()?;
        let available = state.availability_queue()?;
        Ok(super::bootstrap_recovery::anchor_change_floor(
            rules,
            locator.height(),
            registered
                .entries()
                .iter()
                .map(|entry| entry.registered().anchor_height())
                .chain(
                    available
                        .entries()
                        .iter()
                        .map(|entry| entry.descriptor().anchor_height()),
                ),
        ))
    }

    /// Recomputes what the local retention snapshot and unfinished exports keep. Call it without
    /// the install lock, after anything that changes them. A snapshot checked with its stored
    /// continuation keeps nothing.
    pub(crate) fn refresh_retention_state_floor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), StateHistoryError> {
        let mut locators = self.incomplete_pending_snapshot_locators(genesis)?;
        if let Some(metadata) = self.load_retention_metadata(genesis)?
            && metadata.manifest().is_some()
            && !self.keeps_retention_continuation(&metadata)?
        {
            let snapshot = metadata.checkpoint().snapshot();
            locators.push(FinalizedStateLocator::new(
                snapshot.height(),
                snapshot.cut_id(),
                snapshot.state_root(),
            ));
        }
        let mut retention: Option<u64> = None;
        for locator in locators {
            let floor = self.snapshot_state_floor(genesis, rules, locator)?;
            retention = Some(retention.map_or(floor, |current| current.min(floor)));
        }
        let mut bounds = self.state_history.lock()?;
        if let Some(height) = retention
            && height < bounds.floor
        {
            tracing::warn!(
                height,
                floor = bounds.floor,
                "the local snapshot reads a state that is no longer complete"
            );
        }
        bounds.retention = retention;
        Ok(())
    }
}
