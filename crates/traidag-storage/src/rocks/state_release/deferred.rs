//! Background expiry of retained state. Installs reserve the retention floor and
//! pass their release and take-back sets to the worker.
//! The worker plans each height off-lock and applies bounded batches after
//! checking intervening installs. The last batch advances the durable cursor.
//! A failed or stalled worker hands expiry back to cut installation.

use super::*;
use crate::rocks::archive_checkpoint::ARCHIVE_VERIFICATION_CHECKPOINT_KEY;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

mod pace;

/// Deletes one locked write takes at most, nodes and take-back records together: some 8,000
/// tombstones of under 50 bytes each, a few milliseconds.
const DELETES_PER_WRITE: usize = 8_192;
/// Contexts of installs that came during a plan, kept for it; a plan that more installs overtake
/// is made again. One holds what an install wrote and released, some 15 MB at the output limit.
const KEPT_CONTEXTS: usize = 8;
/// How long the job lets go of the lock when RocksDB would slow its write down, as it does while
/// compactions fall behind, before it tries again.
const BUSY_PAUSE: Duration = Duration::from_millis(50);
/// Installs in a row during which heights are due and the job writes nothing, after which it
/// counts as stuck: some three minutes at the target rate.
const STALL_INSTALLS: u64 = 64;
/// Due heights past which the job counts as too slow for this node: two epochs.
const MAX_DUE_HEIGHTS: u64 = 1_024;

/// Reasons for returning release expiry to cut installs.
const ENDED: u8 = 1;
const STALLED: u8 = 2;
const BEHIND: u8 = 3;

/// Deferred state-release worker status and control.
pub(super) struct Deferred {
    /// While the worker runs, installs leave release expiry to it.
    running: AtomicBool,
    /// Nonzero after the worker hands expiry back to cut installs.
    handed_back: AtomicU8,
    log: Mutex<Log>,
    changed: Condvar,
    deletes_per_write: AtomicUsize,
    /// Due heights past which the job counts as too slow: `MAX_DUE_HEIGHTS` unless a test sets
    /// fewer.
    max_due: AtomicU64,
    /// How fast the job deletes; no limit unless a measurement sets one.
    pace: pace::Pace,
    /// Parts the job has written, and what the installs saw of it: the count at their last look
    /// and how many installs in a row found it unchanged while heights were due.
    parts: AtomicU64,
    parts_seen: AtomicU64,
    idle_installs: AtomicU64,
}

#[derive(Default)]
struct Log {
    /// Installs that handed over their context since the store opened.
    installs: u64,
    /// The newest install's context, and those of installs a plan in progress has not taken
    /// into account yet, oldest first.
    recent: VecDeque<Arc<Context>>,
    /// The install whose context a plan in progress took into account last.
    planning: Option<u64>,
}

/// What one install handed over for the expiry of old releases.
struct Context {
    install: u64,
    /// The floor it reserved: every state from here on stays complete.
    floor: u64,
    /// The keys of the nodes it wrote, in order.
    written: Vec<Hash384>,
    /// The nodes its cut released, as its walk found them.
    released: Vec<Hash384>,
    /// The same, in order, made by the job when it first needs them.
    releasing: OnceLock<Vec<Hash384>>,
    /// The nodes it took back, in order.
    taken_back: Vec<Hash384>,
}

/// The contexts of some installs in order, and the newest install.
type InstallsAfter = (Vec<Arc<Context>>, u64);

/// What one step of the job did.
#[derive(Debug, Eq, PartialEq)]
enum Step {
    /// Nothing is due, no install has handed over its context yet, or the installs expire again.
    Idle,
    /// A height and the empty ones before it are expired.
    Expired,
    /// More installs came during the plan than their contexts are kept for, or the cursor moved
    /// meanwhile: plan again.
    Overtaken,
    /// The job was told to stop between two parts, or a test stood in for a crash there.
    Stopped,
}

/// One height as the job expires it.
struct HeightPlan {
    expiry: Expiry,
    /// Expired nodes and take-back records written so far.
    nodes_done: usize,
    records_done: usize,
    /// The newest install taken into account.
    seen: u64,
}

/// Expires old releases between installs on a thread of its own until it is dropped; then the
/// installs expire them again themselves.
pub struct DeferredExpiryJob {
    store: TraiDagStore,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Default for Deferred {
    fn default() -> Self {
        Self {
            running: AtomicBool::new(false),
            handed_back: AtomicU8::new(0),
            log: Mutex::new(Log::default()),
            changed: Condvar::new(),
            deletes_per_write: AtomicUsize::new(DELETES_PER_WRITE),
            max_due: AtomicU64::new(MAX_DUE_HEIGHTS),
            pace: pace::Pace::new(0),
            parts: AtomicU64::new(0),
            parts_seen: AtomicU64::new(0),
            idle_installs: AtomicU64::new(0),
        }
    }
}

impl Context {
    fn releasing(&self) -> &[Hash384] {
        self.releasing.get_or_init(|| {
            let mut ids = self.released.clone();
            ids.sort_unstable();
            ids
        })
    }
}

impl Log {
    /// Drops the contexts no plan needs any more: all but the newest while no plan runs, and the
    /// oldest beyond what is kept for one.
    fn prune(&mut self) {
        let needed_after = self.planning.unwrap_or(self.installs.saturating_sub(1));
        while self.recent.len() > 1
            && self.recent.front().is_some_and(|context| {
                context.install <= needed_after || self.recent.len() > KEPT_CONTEXTS
            })
        {
            self.recent.pop_front();
        }
    }
}

impl Deferred {
    /// Due heights past which the job counts as too slow for this node.
    pub(super) fn max_due(&self) -> u64 {
        self.max_due.load(Ordering::Relaxed)
    }

    pub(super) fn completed_writes(&self) -> u64 {
        self.parts.load(Ordering::Relaxed)
    }

    pub(super) fn running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Whether an install on `cursor` with `floor` leaves the expiry of old releases to the job.
    /// Called by installs under the install lock: a job that wrote nothing for `STALL_INSTALLS`
    /// installs while heights were due, or that has more than `MAX_DUE_HEIGHTS` due, hands expiry
    /// back here, and this install already expires again.
    pub(super) fn leaves_expiry(&self, cursor: u64, floor: u64) -> bool {
        if !self.running() {
            return false;
        }
        let due = (floor + 1).saturating_sub(cursor);
        let parts = self.parts.load(Ordering::Acquire);
        let idle = if due == 0 || self.parts_seen.swap(parts, Ordering::AcqRel) != parts {
            0
        } else {
            self.idle_installs.load(Ordering::Acquire) + 1
        };
        self.idle_installs.store(idle, Ordering::Release);
        if idle >= STALL_INSTALLS {
            self.hand_back(STALLED);
        } else if due > self.max_due() {
            self.hand_back(BEHIND);
        }
        self.running()
    }

    fn hand_back(&self, reason: u8) {
        if self.running.swap(false, Ordering::AcqRel) {
            self.handed_back.store(reason, Ordering::Release);
            tracing::error!(
                reason = handed_back_reason(reason),
                "the state expiry job handed old releases back to the installs"
            );
        }
    }

    fn log(&self) -> Result<MutexGuard<'_, Log>, StoreError> {
        self.log.lock().map_err(|_| StoreError::PendingReleases)
    }

    /// The newest install's context, for the plan of the next height.
    fn begin_plan(&self) -> Result<Option<Arc<Context>>, StoreError> {
        let mut log = self.log()?;
        let newest = log.recent.back().cloned();
        log.planning = newest.as_ref().map(|context| context.install);
        Ok(newest)
    }

    fn end_plan(&self) {
        if let Ok(mut log) = self.log() {
            log.planning = None;
            log.prune();
        }
    }

    /// The contexts of the installs after `install`, and the newest install; `None` when some of
    /// them are no longer kept.
    fn after(&self, install: u64) -> Result<Option<InstallsAfter>, StoreError> {
        let mut log = self.log()?;
        let after = log
            .recent
            .iter()
            .filter(|context| context.install > install)
            .cloned()
            .collect::<Vec<_>>();
        let whole = after.first().map_or(log.installs == install, |first| {
            first.install == install + 1
        });
        if whole {
            // Account for installs from this point when planning release.
            log.planning = Some(log.installs);
            log.prune();
        }
        let newest = log.installs;
        Ok(whole.then_some((after, newest)))
    }

    fn installs(&self) -> Result<u64, StoreError> {
        Ok(self.log()?.installs)
    }
}

/// A whole number a measurement sets in the environment.
fn measured_setting(name: &str) -> Option<u64> {
    crate::measurement_text(name)?.trim().parse().ok()
}

fn handed_back_reason(reason: u8) -> &'static str {
    match reason {
        ENDED => "the job ended",
        STALLED => "the job wrote nothing while heights were due",
        BEHIND => "the job fell more than two epochs behind",
        _ => "unknown",
    }
}

impl TraiDagStore {
    /// From now on a job between installs expires old releases instead of the installs, on a
    /// thread behind the node's own work. It runs only while the store keeps recent history.
    pub fn defer_state_expiry(&self) -> DeferredExpiryJob {
        let stop = Arc::new(AtomicBool::new(false));
        let deferred = &self.state_history.deferred;
        deferred.handed_back.store(0, Ordering::Release);
        deferred.idle_installs.store(0, Ordering::Release);
        // A measurement may hold the job to a rate of deletes a second.
        deferred
            .pace
            .set(measured_setting("TENRAI_STATE_EXPIRY_RATE").unwrap_or(0));
        deferred.running.store(true, Ordering::Release);
        let (store, stopping) = (self.clone(), Arc::clone(&stop));
        let thread = std::thread::Builder::new()
            .name("state expiry".to_owned())
            .spawn(move || store.run_deferred_expiry(&stopping))
            .inspect_err(|error| {
                tracing::warn!(%error, "no thread for the state expiry; installs expire it");
                deferred.running.store(false, Ordering::Release);
            })
            .ok();
        DeferredExpiryJob {
            store: self.clone(),
            stop,
            thread,
        }
    }

    /// Hands the job what this install wrote, released and took back, and the floor it reserved.
    /// Called under the install lock after the install's write, so no part of the job is written
    /// meanwhile and the job reads the install's take-backs from the store.
    pub(in crate::rocks) fn defer_expiry_with(
        &self,
        written: &[StateWrite],
        release: &StateReleasePlan,
    ) {
        let deferred = &self.state_history.deferred;
        if !deferred.running() {
            return;
        }
        let floor = self.state_history_floor();
        let Ok(mut log) = deferred.log() else {
            return;
        };
        log.installs += 1;
        let context = Context {
            install: log.installs,
            floor,
            written: written.iter().map(StateWrite::key).collect(),
            released: release.released_ids().to_vec(),
            releasing: OnceLock::new(),
            taken_back: release.taken_back_ids().to_vec(),
        };
        log.recent.push_back(Arc::new(context));
        log.prune();
        deferred.changed.notify_all();
    }

    /// How many ids the unexpired releases from `first` to `last` name, as far as the filter of
    /// pending releases is built.
    pub(super) fn due_release_ids(&self, first: u64, last: u64) -> Option<usize> {
        let pending = self.state_history.pending.lock().ok()?;
        Some(pending.as_ref()?.ids_between(first, last))
    }

    fn run_deferred_expiry(&self, stop: &AtomicBool) {
        /// Hands expiry back to the installs when the job ends without being told to.
        struct Exit<'a> {
            deferred: &'a Deferred,
            stop: &'a AtomicBool,
        }
        impl Drop for Exit<'_> {
            fn drop(&mut self) {
                if !self.stop.load(Ordering::Acquire) {
                    self.deferred.hand_back(ENDED);
                }
            }
        }
        tenrai_platform::step_back_this_thread();
        let deferred = &self.state_history.deferred;
        let _exit = Exit { deferred, stop };
        let mut seen = 0;
        loop {
            {
                let Ok(mut log) = deferred.log() else {
                    return;
                };
                while !stop.load(Ordering::Acquire) && log.installs == seen {
                    log = match deferred.changed.wait(log) {
                        Ok(log) => log,
                        Err(_) => return,
                    };
                }
                if stop.load(Ordering::Acquire) {
                    return;
                }
                seen = log.installs;
            }
            while !stop.load(Ordering::Acquire) {
                match self.expire_next_height(stop, &mut |_| true) {
                    Ok(Step::Idle | Step::Stopped) => break,
                    Ok(Step::Expired | Step::Overtaken) => {}
                    Err(error) => {
                        tracing::warn!(%error, "old state nodes stay on disk for now");
                        break;
                    }
                }
            }
        }
    }

    /// Plans the next release height that has nodes, and the empty ones before it, with the
    /// newest install's context, then writes it in parts. `after_part` hears how many parts are
    /// written and says whether to go on; only a test standing in for a crash says no.
    fn expire_next_height(
        &self,
        stop: &AtomicBool,
        after_part: &mut dyn FnMut(usize) -> bool,
    ) -> Result<Step, StoreError> {
        let deferred = &self.state_history.deferred;
        // An archive keeps every state.
        if !deferred.running() || !self.state_history.keeps_recent() {
            return Ok(Step::Idle);
        }
        let Some(context) = deferred.begin_plan()? else {
            return Ok(Step::Idle);
        };
        let step = self.expire_planned_height(&context, stop, after_part);
        deferred.end_plan();
        step
    }

    fn expire_planned_height(
        &self,
        context: &Context,
        stop: &AtomicBool,
        after_part: &mut dyn FnMut(usize) -> bool,
    ) -> Result<Step, StoreError> {
        let deferred = &self.state_history.deferred;
        let cursor = self.release_cursor()?;
        if cursor > context.floor {
            return Ok(Step::Idle);
        }
        let planning = Instant::now();
        let expiry = self.expired_releases(
            cursor,
            context.floor,
            &context.written,
            &context.released,
            1,
            Lookups::Behind,
        )?;
        let planned = planning.elapsed();
        let mut plan = HeightPlan {
            expiry,
            nodes_done: 0,
            records_done: 0,
            seen: context.install,
        };
        let size = deferred.deletes_per_write.load(Ordering::Relaxed).max(1);
        let (mut parts, mut kept, mut busy, mut retried, mut prepaid) = (0, 0, 0, 0, 0);
        let (mut longest, mut holding_all, mut waited, mut paced) = (
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        );
        let last_hold = loop {
            if stop.load(Ordering::Acquire) {
                return Ok(Step::Stopped);
            }
            // Fold writes, releases and take-backs since the plan into its context.
            let Some((after, newest)) = deferred.after(plan.seen)? else {
                return Ok(Step::Overtaken);
            };
            kept += plan.keep_for(&after);
            plan.seen = newest;
            let (nodes, records) = plan.next_part(size);
            let (node_count, record_count) = (nodes.len(), records.len());
            let last = plan.nodes_done + node_count == plan.expiry.expired.len()
                && plan.records_done + record_count == plan.expiry.forgotten.len();
            // Charge each release batch once even if an install makes it retry.
            if prepaid < node_count + record_count {
                paced += deferred
                    .pace
                    .take(node_count + record_count - prepaid, stop);
                prepaid = node_count + record_count;
            }
            let asked = Instant::now();
            let guard = self
                .acquire_install_lock()
                .map_err(|()| StoreError::PendingReleases)?;
            let held_from = Instant::now();
            let wait = held_from - asked;
            waited += wait;
            if !deferred.running() {
                return Ok(Step::Stopped);
            }
            if deferred.installs()? != plan.seen {
                // Refresh the context when an install overtakes the plan.
                drop(guard);
                retried += 1;
                continue;
            }
            if self.release_cursor()? != cursor {
                return Ok(Step::Overtaken);
            }
            let mut batch = WriteBatch::default();
            let finished: &[u64] = if last { &plan.expiry.finished } else { &[] };
            self.stage_expiry(&mut batch, nodes, finished, records)?;
            if last {
                batch.put_cf(
                    &self.cf(schema::CF_META)?,
                    STATE_RELEASE_CURSOR_KEY,
                    plan.expiry.next.to_be_bytes(),
                );
            }
            // An archive needs every state, so the first deleted node ends its claim, as it does
            // in an install.
            if !nodes.is_empty() {
                batch.delete_cf(
                    &self.cf(schema::CF_META)?,
                    ARCHIVE_VERIFICATION_CHECKPOINT_KEY,
                );
            }
            if !self.write_logged_unless_slowed(batch)? {
                drop(guard);
                busy += 1;
                std::thread::sleep(BUSY_PAUSE);
                continue;
            }
            if !nodes.is_empty() {
                // Still under the install lock, so no install writes between the delete and
                // the count that tells it its checked nodes may be gone.
                self.state_history.note_node_deletions();
            }
            self.nodes().forget(nodes);
            if last
                && let Ok(mut pending) = self.state_history.pending.lock()
                && let Some(filter) = pending.as_mut()
            {
                filter.forget_below(plan.expiry.next);
            }
            if last {
                self.forget_take_backs_below(plan.expiry.next);
            }
            let held = held_from.elapsed();
            drop(guard);
            deferred.parts.fetch_add(1, Ordering::AcqRel);
            prepaid = 0;
            tracing::debug!(
                height = cursor,
                part = parts + 1,
                nodes = node_count,
                records = record_count,
                last,
                hold_us = held.as_micros(),
                wait_us = wait.as_micros(),
                "state expiry wrote a part"
            );
            plan.nodes_done += node_count;
            plan.records_done += record_count;
            longest = longest.max(held);
            holding_all += held;
            parts += 1;
            if last {
                break held;
            }
            if !after_part(parts) {
                return Ok(Step::Stopped);
            }
        };
        if plan.expiry.held > 0 {
            tracing::warn!(
                height = cursor,
                kept = plan.expiry.held,
                "an old release names nodes the head still holds; they stay"
            );
        }
        let next = plan.expiry.next;
        tracing::debug!(
            height = cursor,
            next,
            floor = context.floor,
            due_heights = (context.floor + 1).saturating_sub(next),
            due_ids = self.due_release_ids(next, context.floor),
            heights = plan.expiry.finished.len(),
            deleted = plan.expiry.expired.len(),
            records = plan.expiry.forgotten.len(),
            kept,
            parts,
            planned_ms = planned.as_millis(),
            longest_hold_us = longest.as_micros(),
            last_hold_us = last_hold.as_micros(),
            hold_us = holding_all.as_micros(),
            waited_ms = waited.as_millis(),
            paced_ms = paced.as_millis(),
            busy,
            retried,
            "state releases expired between installs"
        );
        Ok(Step::Expired)
    }

    /// The deletes of an expiry: its nodes, the release and take-back lists of the heights it
    /// finished, and the take-back records no unfinished release needs. An install stages them
    /// before its own take-backs, which may name the same nodes again.
    pub(super) fn stage_expiry(
        &self,
        batch: &mut WriteBatch,
        expired: &[Hash384],
        finished: &[u64],
        forgotten: &[Hash384],
    ) -> Result<(), StoreError> {
        let releases = self.cf(schema::CF_STATE_RELEASE)?;
        let nodes = self.cf(schema::CF_STATE_NODE)?;
        for id in expired {
            batch.delete_cf(&nodes, id.as_bytes());
        }
        for height in finished {
            batch.delete_cf(&releases, height_key(RELEASED, *height));
            batch.delete_cf(&releases, height_key(TAKEN_BACK_AT, *height));
        }
        for id in forgotten {
            batch.delete_cf(&releases, node_key(TAKEN_BACK, *id));
        }
        Ok(())
    }
}

impl HeightPlan {
    /// Keeps what later installs wrote, released or took back, as each of them would have kept
    /// it had it expired this height; how many expired nodes stay for that. A take-back record
    /// written meanwhile stays as well.
    fn keep_for(&mut self, after: &[Arc<Context>]) -> usize {
        if after.is_empty() {
            return 0;
        }
        let mut held = 0;
        let kept = retain_unwritten(&mut self.expiry.expired, self.nodes_done, |id| {
            after.iter().all(|context| {
                if context.written.binary_search(id).is_ok() {
                    return false;
                }
                if context.releasing().binary_search(id).is_ok() {
                    held += 1;
                    return false;
                }
                true
            })
        });
        self.expiry.held += held;
        retain_unwritten(&mut self.expiry.forgotten, self.records_done, |id| {
            after
                .iter()
                .all(|context| context.taken_back.binary_search(id).is_err())
        });
        kept
    }

    /// The next part: expired nodes first, then take-back records, `size` together at most.
    fn next_part(&self, size: usize) -> (&[Hash384], &[Hash384]) {
        let nodes = &self.expiry.expired[self.nodes_done..];
        let nodes = &nodes[..nodes.len().min(size)];
        let records = &self.expiry.forgotten[self.records_done..];
        let records = &records[..records.len().min(size - nodes.len())];
        (nodes, records)
    }
}

/// Keeps of the `ids` not written yet, those past `done`, only the ones still due; how many no
/// longer are.
fn retain_unwritten(
    ids: &mut Vec<Hash384>,
    done: usize,
    mut still_due: impl FnMut(&Hash384) -> bool,
) -> usize {
    let before = ids.len();
    let mut position = 0;
    ids.retain(|id| {
        position += 1;
        position <= done || still_due(id)
    });
    before - ids.len()
}

impl TraiDagStore {
    /// Waits until a job between installs has expired every height the newest install made due,
    /// for a measurement or a test that checks what expiry left; whether it did within `limit`.
    /// Without a job nothing waits.
    pub fn settle_state_expiry_for_measurement(&self, limit: Duration) -> Result<bool, StoreError> {
        let deferred = &self.state_history.deferred;
        let until = Instant::now() + limit;
        loop {
            let (planning, floor) = {
                let log = deferred.log()?;
                (log.planning, log.recent.back().map(|context| context.floor))
            };
            let done = floor.is_none_or(|floor| {
                planning.is_none() && self.release_cursor().is_ok_and(|cursor| cursor > floor)
            });
            if !deferred.running() || done {
                return Ok(true);
            }
            if Instant::now() >= until {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl DeferredExpiryJob {
    /// Returns the reason for resuming release expiry during cut installs.
    pub fn handed_back(&self) -> Option<&'static str> {
        match self
            .store
            .state_history
            .deferred
            .handed_back
            .load(Ordering::Acquire)
        {
            0 => None,
            reason => Some(handed_back_reason(reason)),
        }
    }
}

impl Drop for DeferredExpiryJob {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let deferred = &self.store.state_history.deferred;
        // Under the lock, so the job cannot miss the stop between its check and its wait.
        if let Ok(_log) = deferred.log() {
            deferred.changed.notify_all();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        deferred.running.store(false, Ordering::Release);
        if let Ok(mut log) = deferred.log() {
            log.recent.clear();
        }
    }
}

#[cfg(test)]
impl TraiDagStore {
    /// Disables expiry during installs so tests can drive it in batches of up
    /// to `deletes` entries.
    pub(in crate::rocks) fn defer_state_expiry_for_test(&self, deletes: usize) {
        let deferred = &self.state_history.deferred;
        deferred.deletes_per_write.store(deletes, Ordering::Relaxed);
        deferred.pace.set(0);
        deferred.running.store(true, Ordering::Release);
    }

    /// Sets the due heights past which the job hands expiry back and installs look past empty
    /// heights.
    pub(in crate::rocks) fn limit_due_heights_for_test(&self, heights: u64) {
        let deferred = &self.state_history.deferred;
        deferred.max_due.store(heights, Ordering::Relaxed);
    }

    /// Expires all due heights and returns their count.
    pub(in crate::rocks) fn expire_deferred_for_test(&self) -> usize {
        let mut heights = 0;
        loop {
            match self
                .expire_next_height(&AtomicBool::new(false), &mut |_| true)
                .unwrap()
            {
                Step::Idle => return heights,
                Step::Expired => heights += 1,
                step => panic!("the job stepped {step:?}"),
            }
        }
    }

    /// Expires one height in batches. After each partial write, `after_part`
    /// receives the number of entries written and can install cuts or return
    /// `false` to simulate a crash. Returns whether the height was completed.
    pub(in crate::rocks) fn expire_height_for_test(
        &self,
        after_part: &mut dyn FnMut(usize) -> bool,
    ) -> bool {
        self.expire_next_height(&AtomicBool::new(false), after_part)
            .unwrap()
            == Step::Expired
    }

    /// Simulates worker failure by poisoning the log and waking the thread.
    pub(in crate::rocks) fn end_deferred_expiry_for_test(&self) {
        let deferred = &self.state_history.deferred;
        std::thread::scope(|scope| {
            let poisoner = scope.spawn(|| {
                let _log = deferred.log.lock();
                panic!("the test ends the state expiry job");
            });
            assert!(poisoner.join().is_err());
        });
        deferred.changed.notify_all();
    }

    /// Returns the reason for resuming release expiry during cut installs.
    pub(in crate::rocks) fn deferred_expiry_handed_back(&self) -> Option<&'static str> {
        match self
            .state_history
            .deferred
            .handed_back
            .load(Ordering::Acquire)
        {
            0 => None,
            reason => Some(handed_back_reason(reason)),
        }
    }
}
