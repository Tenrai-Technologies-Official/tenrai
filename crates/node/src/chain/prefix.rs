use super::super::bootstrap::ChainStore;
use super::super::follow::FollowError;
use super::super::work_pool::VerifiedRawWork;
use super::{CutEngine, CutEngineError};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;
use tenrai_primitives::params::node::{PREFIX_PREPARE_WORKERS, PREFIX_PREPARE_WORKERS_MAX};
use tenrai_traidag::ordered_index::{OrderedIndexError, OrderedIndexNodeReader};
use tenrai_traidag::patricia::{MapError, NodeReader};
use tenrai_traidag::state::WorkArtifacts;
use tenrai_traidag::state::{HistoricalAnchorState, HistoricalAnchorStates, TenQExecutionCaches};
use tenrai_traidag::{
    CutCandidate, EpochState, EvidenceCommitteeResolution, EvidenceCommitteeResolver,
    EvidenceCommitteeResolverError, EvidenceVerificationContext, ExecutedPrefix, ExecutionSet,
    FinalizedAnchorIndex, FinalizedHead, GenesisDescriptor, KeyRegistry, PosState, PrefixInputs,
    PrefixTimings, PrefixWork, QueueEntry, RegistrationQueue, ResolvedFinalizedState,
    ResolvedWorkAnchor, RuleSchedule, StateCommitment, TenQCache, UtxoMap, execute_prefix,
    select_execution_prefix,
};
use tenrai_traidag_storage::{
    FinalizedStateLocator, RocksEvidenceCommitteeResolver, StateNodeReader, StateWrite,
    TraiDagStore,
};

/// One prepare worker per core, within the configured bounds.
fn prepare_workers() -> usize {
    static WORKERS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *WORKERS.get_or_init(|| {
        workers_for(
            std::thread::available_parallelism()
                .map_or(PREFIX_PREPARE_WORKERS, |cores| cores.get()),
        )
    })
}

fn workers_for(cores: usize) -> usize {
    cores.clamp(PREFIX_PREPARE_WORKERS, PREFIX_PREPARE_WORKERS_MAX)
}

#[cfg(test)]
thread_local! {
    /// Prefixes this thread executed; tests check which builds needed none.
    pub(crate) static PREFIX_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How long a build or a check waits for another thread's run or load on the same head: twice
/// as long as the slowest of the recent runs took, within these bounds, and the longest before
/// any run ended. A run that takes longer is not waited out: the waiter runs the prefix itself,
/// and a load of paths, which only spares reads, counts as done.
const SHORTEST_SHARED_WAIT: Duration = Duration::from_secs(1);
#[cfg(not(test))]
const LONGEST_SHARED_WAIT: Duration = Duration::from_secs(15);
#[cfg(test)]
const LONGEST_SHARED_WAIT: Duration = Duration::from_secs(2);
/// The runs whose times set that wait.
const RECENT_RUNS: usize = 16;

/// The executed prefixes of the next cuts, each shared by the build and every check of a cut on
/// its head. It keeps two: the prefix on the finalized head, and the one on a cut still voted on,
/// run before that cut is installed. So a later view at the same height still finds the first.
#[derive(Default)]
pub(crate) struct PrefixCache {
    slots: Mutex<[Slot; 2]>,
    changed: Condvar,
    /// The head whose next cut's paths load or loaded last, and whether they are loaded.
    paths: Mutex<Option<(FinalizedHead, bool)>>,
    paths_loaded: Condvar,
    /// How long the last runs took.
    recent_runs: Mutex<VecDeque<Duration>>,
}

/// Where a build or a check got its prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PrefixSource {
    /// Run before, ahead of the cut or by an earlier build on the same head.
    Held,
    /// Another thread was running it; this one waited for the result.
    Awaited,
    /// Run by the caller itself.
    Ran,
}

impl PrefixSource {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Awaited => "awaited",
            Self::Ran => "ran",
        }
    }
}

#[derive(Default)]
enum Slot {
    #[default]
    Empty,
    Running(FinalizedHead),
    Ready(FinalizedHead, Arc<ExecutedPrefix>),
}

impl Slot {
    const fn head(&self) -> Option<FinalizedHead> {
        match self {
            Self::Empty => None,
            Self::Running(head) | Self::Ready(head, _) => Some(*head),
        }
    }
}

impl PrefixCache {
    /// The prefix executed on `head`. One caller runs it and the others wait for that run instead
    /// of repeating it. A head older than both held runs without the cache.
    pub(crate) fn get_or_run(
        &self,
        head: FinalizedHead,
        run: impl FnOnce() -> Result<ExecutedPrefix, CutEngineError>,
    ) -> Result<(Arc<ExecutedPrefix>, PrefixSource), CutEngineError> {
        let until = Instant::now() + self.shared_wait();
        let mut slots = self.lock();
        let mut waited = false;
        let free = loop {
            match slots.iter().find(|slot| slot.head() == Some(head)) {
                Some(Slot::Ready(_, prefix)) => {
                    let source = if waited {
                        PrefixSource::Awaited
                    } else {
                        PrefixSource::Held
                    };
                    return Ok((prefix.clone(), source));
                }
                Some(_) => {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        tracing::warn!(
                            height = head.height().saturating_add(1),
                            "a prefix run on this head takes too long; this thread runs it itself"
                        );
                        break None;
                    }
                    waited = true;
                    slots = self
                        .changed
                        .wait_timeout(slots, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                None => break slot_for(&slots, head),
            }
        };
        let Some(free) = free else {
            drop(slots);
            return Ok((Arc::new(run()?), PrefixSource::Ran));
        };
        slots[free] = Slot::Running(head);
        drop(slots);
        let running = Running {
            cache: self,
            head,
            started: Instant::now(),
            finished: false,
        };
        Ok((running.finish(run())?, PrefixSource::Ran))
    }

    /// Drops a held prefix for `head`, so the next build runs it again.
    pub(crate) fn discard(&self, head: FinalizedHead) {
        for slot in self.lock().iter_mut() {
            if matches!(slot, Slot::Ready(at, _) if *at == head) {
                *slot = Slot::Empty;
            }
        }
    }

    /// Whether a prefix for `head` is held or running.
    pub(crate) fn covers(&self, head: FinalizedHead) -> bool {
        self.lock().iter().any(|slot| slot.head() == Some(head))
    }

    /// Ends the run on `head` with `settled`, unless another run took its slot meanwhile.
    fn settle(&self, head: FinalizedHead, settled: Slot) {
        let mut slots = self.lock();
        if let Some(slot) = slots
            .iter_mut()
            .find(|slot| matches!(slot, Slot::Running(at) if *at == head))
        {
            *slot = settled;
        }
        self.changed.notify_all();
    }

    fn lock(&self) -> MutexGuard<'_, [Slot; 2]> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How long to wait for another thread's run or load before going on without it.
    fn shared_wait(&self) -> Duration {
        self.recent_runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .max()
            .map_or(LONGEST_SHARED_WAIT, |slowest| {
                slowest
                    .saturating_mul(2)
                    .clamp(SHORTEST_SHARED_WAIT, LONGEST_SHARED_WAIT)
            })
    }

    fn note_run(&self, took: Duration) {
        let mut recent = self
            .recent_runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if recent.len() == RECENT_RUNS {
            recent.pop_front();
        }
        recent.push_back(took);
    }

    /// Takes the loading of the paths the cut after `head` reads. None once they loaded, also
    /// after waiting for a load underway: the paths of one head load once, and a cut that needs
    /// them while they load waits for that load instead of reading the same nodes again.
    pub(crate) fn load_paths(&self, head: FinalizedHead) -> Option<PathsLoading<'_>> {
        let until = Instant::now() + self.shared_wait();
        let mut paths = self.paths_lock();
        let mut waited = false;
        loop {
            let state = *paths;
            match state {
                Some((at, true)) if at == head => return None,
                Some((at, false)) if at == head => {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    waited = true;
                    paths = self
                        .paths_loaded
                        .wait_timeout(paths, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                // A newer head took over while this one waited; its paths are not needed.
                _ if waited => return None,
                _ => break,
            }
        }
        *paths = Some((head, false));
        Some(PathsLoading { cache: self, head })
    }

    fn paths_lock(&self) -> MutexGuard<'_, Option<(FinalizedHead, bool)>> {
        self.paths.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The loading of one head's paths. They count as loaded once it is dropped, also when it
/// stopped early: loading them only spares the cut reads it would make anyway.
pub(crate) struct PathsLoading<'a> {
    cache: &'a PrefixCache,
    head: FinalizedHead,
}

impl Drop for PathsLoading<'_> {
    fn drop(&mut self) {
        let mut paths = self.cache.paths_lock();
        if *paths == Some((self.head, false)) {
            *paths = Some((self.head, true));
        }
        drop(paths);
        self.cache.paths_loaded.notify_all();
    }
}

/// Reuse completed slots only. A running job owns its slot until it wakes its waiters.
fn slot_for(slots: &[Slot; 2], head: FinalizedHead) -> Option<usize> {
    let height = |index: usize| match slots[index] {
        Slot::Ready(at, _) => Some(at.height()),
        _ => None,
    };
    (0..slots.len())
        .find(|&index| height(index) == Some(head.height()))
        .or_else(|| (0..slots.len()).find(|&index| matches!(slots[index], Slot::Empty)))
        .or_else(|| {
            (0..slots.len())
                .filter(|&index| height(index).is_some_and(|at| at < head.height()))
                .min_by_key(|&index| height(index))
        })
}

/// A run in progress. A run that ends without a result, a panic included, frees the slot so
/// that its waiters go on.
struct Running<'a> {
    cache: &'a PrefixCache,
    head: FinalizedHead,
    started: Instant,
    finished: bool,
}

impl Running<'_> {
    fn finish(
        mut self,
        result: Result<ExecutedPrefix, CutEngineError>,
    ) -> Result<Arc<ExecutedPrefix>, CutEngineError> {
        self.finished = true;
        let result = result.map(Arc::new);
        let settled = match &result {
            Ok(prefix) => {
                self.cache.note_run(self.started.elapsed());
                Slot::Ready(self.head, prefix.clone())
            }
            Err(_) => Slot::Empty,
        };
        self.cache.settle(self.head, settled);
        result
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.cache.settle(self.head, Slot::Empty);
        }
    }
}

/// What executing the next cut's prefix reads, copied from the engine at one head, so the run
/// needs no engine lock.
pub(crate) struct PrefixRun {
    chain: ChainStore,
    head: FinalizedHead,
    queue: RegistrationQueue,
    anchors: FinalizedAnchorIndex,
    artifacts: WorkArtifacts,
    caches: Vec<TenQCache>,
    anchor_states: Vec<(ResolvedWorkAnchor, FinalizedStateLocator)>,
    cache: Arc<PrefixCache>,
    /// Set while `head` is a cut still voted on.
    voted_on: Option<VotedCut>,
    ahead: super::warm_ahead::WarmRequests,
}

/// A cut still voted on, whose successor's prefix runs before it is installed: the head it
/// extends, its state, and the state nodes it writes.
struct VotedCut {
    predecessor: FinalizedHead,
    state: StateCommitment,
    nodes: Arc<[StateWrite]>,
}

impl PrefixRun {
    pub(crate) const fn head(&self) -> FinalizedHead {
        self.head
    }

    /// Whether this run starts before the cut at its head is installed.
    pub(crate) const fn before_install(&self) -> bool {
        self.voted_on.is_some()
    }

    /// Runs the prefix unless this head's run is held or going on; `true` if it ran here.
    pub(crate) fn precompute(&self) -> Result<bool, CutEngineError> {
        let reading = self.chain.store().reading_for_a_cut();
        let (_, source) = self.cache.get_or_run(self.head, || self.execute())?;
        let loaded = warm_cut(&self.chain, self.head, &self.queue, &self.cache);
        drop(reading);
        if loaded {
            request_later_rewards(&self.chain, self.head, &self.ahead);
        }
        Ok(source == PrefixSource::Ran)
    }

    /// Runs on the finalized head, or on a cut still voted on from the nodes it writes over the
    /// stored ones. Both read the same state and give the same prefix; the cache keeps a prefix
    /// only for the head it ran on, and a cut uses it only if it ran on that cut's own inputs.
    fn execute(&self) -> Result<ExecutedPrefix, CutEngineError> {
        let rules = self.chain.rules();
        let genesis = self.chain.genesis();
        let store = self.chain.store();
        let view = store.finalized_state(genesis, rules)?;
        let evaluation_height = self
            .head
            .height()
            .checked_add(1)
            .ok_or(FollowError::Height)?;
        if view.head() == self.head {
            let predecessor = view.resolved();
            let resolver = RocksEvidenceCommitteeResolver::new(
                store,
                rules,
                genesis,
                predecessor,
                evaluation_height,
            )?;
            return self.execute_on(
                predecessor,
                &PrefixReader::stored(view.state_nodes()),
                &resolver,
            );
        }
        let Some(voted_on) = self
            .voted_on
            .as_ref()
            .filter(|voted_on| voted_on.predecessor == view.head())
        else {
            return Err(CutEngineError::HeadMoved);
        };
        let predecessor = ResolvedFinalizedState::new(rules, self.head, voted_on.state)
            .map_err(|_| CutEngineError::PrefixBeforeInstall)?;
        let written = voted_on
            .nodes
            .iter()
            .map(|node| (node.key(), node.value()))
            .collect::<HashMap<_, _>>();
        let reader = PrefixReader {
            written: Some(&written),
            stored: view.state_nodes(),
        };
        let resolver = NoCommittees::default();
        let executed = self.execute_on(predecessor, &reader, &resolver)?;
        if resolver.asked.load(Ordering::Relaxed) {
            return Err(CutEngineError::PrefixBeforeInstall);
        }
        Ok(executed)
    }

    fn execute_on(
        &self,
        predecessor: ResolvedFinalizedState,
        reader: &PrefixReader<'_>,
        resolver: &(dyn EvidenceCommitteeResolver + Sync),
    ) -> Result<ExecutedPrefix, CutEngineError> {
        let rules = self.chain.rules();
        let genesis = self.chain.genesis();
        #[cfg(test)]
        PREFIX_RUNS.with(|runs| runs.set(runs.get() + 1));
        let state = predecessor.state();
        let epoch_state = EpochState::from_root(state.epoch_state_root());
        let stake = PosState::from_roots(
            state.validator_registry_root(),
            state.stake_state_root(),
            state.pending_exit_root(),
        )?;
        let evaluation_height = self
            .head
            .height()
            .checked_add(1)
            .ok_or(FollowError::Height)?;
        let anchor_views = anchor_views(self.chain.store(), genesis, rules, &self.anchor_states)?;
        let mut timings = PrefixTimings::default();
        let executed = std::thread::scope(|scope| -> Result<ExecutedPrefix, CutEngineError> {
            let warm = Mutex::new(Some(scope.spawn(|| {
                tenrai_traidag::read_purpose::set_thread_read_purpose(
                    tenrai_traidag::read_purpose::ReadPurpose::PrefixWarm,
                );
                super::warm_paths::warm_spent_outputs(reader, state, self.touched_outputs(rules))
            })));
            // The spends execute once their paths are loaded, so they read none from disk.
            let warmed = || {
                let handle = warm.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(Err(panic)) = handle.map(|handle| handle.join()) {
                    std::panic::resume_unwind(panic);
                }
            };
            Ok(execute_prefix(PrefixInputs {
                rules,
                predecessor,
                predecessor_epoch_state: &epoch_state,
                predecessor_stake: &stake,
                queue: &self.queue,
                anchors: &self.anchors,
                work: PrefixWork {
                    artifacts: &self.artifacts,
                    historical: historical_states(&anchor_views)?,
                    tenq_caches: TenQExecutionCaches::new(self.caches.clone())?,
                    evidence: Some(EvidenceVerificationContext {
                        rules,
                        genesis,
                        evaluation_height,
                        resolver,
                    }),
                },
                reader,
                timings: Some(&mut timings),
                workers: prepare_workers(),
                before_execute: Some(&warmed),
            })?)
        })?;
        tracing::debug!(
            height = evaluation_height,
            prepare = timings.prepare.as_millis(),
            wait = timings.wait.as_millis(),
            setup = timings.setup.as_millis(),
            execute = timings.execute.as_millis(),
            finish = timings.finish.as_millis(),
            hash = timings.hash.as_millis(),
            "cut prefix steps"
        );
        Ok(executed)
    }

    /// The outputs the transactions of this prefix spend, and where the ones they create go.
    fn touched_outputs(&self, rules: RuleSchedule) -> Vec<tenrai_traidag::OutPoint> {
        let profile = rules.at(self.head.height().saturating_add(1));
        let Ok(prefix) = select_execution_prefix(self.queue.entries(), profile.execution_limits())
        else {
            return Vec::new();
        };
        super::warm_paths::touched_by(
            prefix
                .entries
                .iter()
                .filter_map(|entry| self.artifacts.get(entry.registered().block_id()))
                .flat_map(|work| work.body().transactions()),
        )
    }
}

/// The paths the next cut reads, for a head whose prefix is held or still running.
pub(crate) struct CutPaths {
    chain: ChainStore,
    head: FinalizedHead,
    queue: RegistrationQueue,
    cache: Arc<PrefixCache>,
    ahead: super::warm_ahead::WarmRequests,
}

impl CutPaths {
    /// Loads them while the validator still waits for the cut.
    pub(crate) fn warm(&self) {
        let reading = self.chain.store().reading_for_a_cut();
        let loaded = warm_cut(&self.chain, self.head, &self.queue, &self.cache);
        drop(reading);
        if loaded {
            request_later_rewards(&self.chain, self.head, &self.ahead);
        }
    }
}

/// Loads the state the next cut settles, once `head` is the finalized head. They load once per
/// head: right after the install, and a cut that needs them meanwhile waits for that load.
fn warm_cut(
    chain: &ChainStore,
    head: FinalizedHead,
    queue: &RegistrationQueue,
    cache: &PrefixCache,
) -> bool {
    let rules = chain.rules();
    let Ok(view) = chain.store().finalized_state(chain.genesis(), rules) else {
        return false;
    };
    if view.head() != head {
        return false;
    }
    let Some(_loading) = cache.load_paths(head) else {
        return false;
    };
    super::warm_paths::warm_cut_paths(rules, &view, &view.state_nodes(), queue);
    true
}

/// Hands the rewards of the anchors after the next one to the speculative readers, which load
/// them beside the cuts before the cuts that pay them; no cut waits for this.
fn request_later_rewards(
    chain: &ChainStore,
    head: FinalizedHead,
    ahead: &super::warm_ahead::WarmRequests,
) {
    let rules = chain.rules();
    let Ok(view) = chain.store().finalized_state(chain.genesis(), rules) else {
        return;
    };
    if view.head() != head {
        return;
    }
    let later = super::warm_paths::later_rewards(
        rules,
        &view,
        &view.state_nodes(),
        super::warm_paths::LATER_ANCHORS,
    );
    ahead.request(chain, view.state(), later);
}

/// The state nodes a prefix reads: the stored ones and, for a cut still voted on, those it writes.
/// Both are found by the hash of their content, and every node read is checked against it, so a
/// node missing from both ends the run instead of changing what it computes.
pub(super) struct PrefixReader<'a> {
    written: Option<&'a HashMap<Hash384, &'a [u8]>>,
    stored: StateNodeReader<'a>,
}

impl<'a> PrefixReader<'a> {
    pub(super) const fn stored(stored: StateNodeReader<'a>) -> Self {
        Self {
            written: None,
            stored,
        }
    }

    fn written(&self, id: Hash384) -> Option<Vec<u8>> {
        self.written
            .and_then(|written| written.get(&id))
            .map(|bytes| bytes.to_vec())
    }
}

impl NodeReader for PrefixReader<'_> {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        match self.written(id) {
            Some(bytes) => Ok(Some(bytes)),
            None => NodeReader::read_node(&self.stored, id),
        }
    }

    fn read_nodes(&self, ids: &[Hash384]) -> Result<Vec<Option<Vec<u8>>>, MapError> {
        if self.written.is_none() {
            return self.stored.read_nodes(ids);
        }
        let mut missing = Vec::new();
        let mut nodes: Vec<_> = ids
            .iter()
            .copied()
            .map(|id| {
                let node = self.written(id);
                if node.is_none() {
                    missing.push(id);
                }
                node
            })
            .collect();
        let stored = self.stored.read_nodes(&missing)?;
        for (slot, node) in nodes.iter_mut().filter(|slot| slot.is_none()).zip(stored) {
            *slot = node;
        }
        Ok(nodes)
    }
}

impl OrderedIndexNodeReader for PrefixReader<'_> {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        match self.written(id) {
            Some(bytes) => Ok(Some(bytes)),
            None => self.stored.read_ordered_index_node(id),
        }
    }
}

/// Stands in for the committee history while the cut a prefix runs on is not installed: the
/// committees evidence is checked against are stored with it. A run that asked is not kept.
#[derive(Default)]
struct NoCommittees {
    asked: AtomicBool,
}

impl EvidenceCommitteeResolver for NoCommittees {
    fn resolve_evidence_committee(
        &self,
        _evidence_height: u64,
    ) -> Result<Option<EvidenceCommitteeResolution>, EvidenceCommitteeResolverError> {
        self.asked.store(true, Ordering::Relaxed);
        Err(EvidenceCommitteeResolverError::Unavailable)
    }
}

impl CutEngine {
    /// Finds outputs touched at `height` by the prefix of the proposed queue.
    /// The node can load their paths while it collects votes.
    pub(crate) fn prefix_outputs_after(
        &self,
        queue: &RegistrationQueue,
        height: u64,
    ) -> Vec<tenrai_traidag::OutPoint> {
        let profile = self.chain.rules().at(height);
        let Ok(prefix) = select_execution_prefix(queue.entries(), profile.execution_limits())
        else {
            return Vec::new();
        };
        self.pool.touched_outputs(
            prefix
                .entries
                .iter()
                .map(|entry| entry.registered().block_id()),
        )
    }

    /// Prepares prefix execution when this head has no cached or running job.
    pub(crate) fn next_prefix_run(&self) -> Result<Option<PrefixRun>, CutEngineError> {
        if self.prefixes.covers(self.chain.finalized_head()?) {
            return Ok(None);
        }
        self.prefix_run().map(Some)
    }

    /// The paths the next cut reads, for when its prefix is held or still running.
    pub(crate) fn next_cut_paths(&self) -> Result<CutPaths, CutEngineError> {
        Ok(CutPaths {
            chain: self.chain.clone(),
            head: self.chain.finalized_head()?,
            queue: self.queue.clone(),
            cache: self.prefixes.clone(),
            ahead: self.warm_ahead.requests(),
        })
    }

    /// Copies what the next cut's prefix reads.
    pub(crate) fn prefix_run(&self) -> Result<PrefixRun, CutEngineError> {
        let head = self.chain.finalized_head()?;
        self.prefix_run_on(head, &self.queue, None, &[])
    }

    /// Prepares the next prefix from the candidate's pending nodes and queue.
    /// Requires the current predecessor, an unused prefix slot and a next cut
    /// within the same epoch and rule set.
    pub(crate) fn prefix_run_after(
        &self,
        predecessor: FinalizedHead,
        candidate: CutCandidate,
        queue: &RegistrationQueue,
        nodes: Arc<[StateWrite]>,
    ) -> Result<Option<PrefixRun>, CutEngineError> {
        self.prefix_run_after_with(predecessor, candidate, queue, nodes, &[])
    }

    /// [`Self::prefix_run_after`], a block the pool does not hold yet taken from `staged`.
    fn prefix_run_after_with(
        &self,
        predecessor: FinalizedHead,
        candidate: CutCandidate,
        queue: &RegistrationQueue,
        nodes: Arc<[StateWrite]>,
        staged: &[VerifiedRawWork],
    ) -> Result<Option<PrefixRun>, CutEngineError> {
        let head = FinalizedHead::from_candidate(candidate);
        if self.chain.finalized_head()? != predecessor || self.prefixes.covers(head) {
            return Ok(None);
        }
        let rules = self.chain.rules();
        let height = head.height().saturating_add(1);
        let epochs = rules.at(height).epoch_rules();
        if rules.upgrade_at(height).is_some()
            || epochs.epoch_at_finalized_height(head.height())
                != epochs.epoch_at_finalized_height(height)
        {
            return Ok(None);
        }
        let voted_on = VotedCut {
            predecessor,
            state: candidate.state(),
            nodes,
        };
        self.prefix_run_on(head, queue, Some(voted_on), staged)
            .map(Some)
    }

    /// The prefix of the cut after `prepared`, to run on its new state while it is installed, as
    /// the one after a cut still voted on runs. The pool takes the cut's checked work only at
    /// the install, so the run reads the blocks the cut registered from that work. None where
    /// `prefix_run_after` has none.
    pub(crate) fn prefix_run_after_prepared(
        &self,
        prepared: &super::PreparedCut,
    ) -> Result<Option<PrefixRun>, CutEngineError> {
        self.prefix_run_after_with(
            prepared.predecessor,
            prepared.certified.candidate(),
            &prepared.queue,
            prepared.install.state_nodes().into(),
            &prepared.staged_work,
        )
    }

    fn prefix_run_on(
        &self,
        head: FinalizedHead,
        queue: &RegistrationQueue,
        voted_on: Option<VotedCut>,
        staged: &[VerifiedRawWork],
    ) -> Result<PrefixRun, CutEngineError> {
        let profile = self.chain.rules().at(head.height().saturating_add(1));
        let prefix = select_execution_prefix(queue.entries(), profile.execution_limits())?;
        let execution = ExecutionSet::from_entries(&prefix.entries)?;
        Ok(PrefixRun {
            chain: self.chain.clone(),
            head,
            queue: queue.clone(),
            anchors: self.pool.anchors().clone(),
            artifacts: self.pool.artifacts_for_with(&execution, staged)?,
            caches: self.pool.caches_for_with(&prefix.entries, staged)?,
            anchor_states: self.anchor_states_for(&prefix.entries, staged)?,
            cache: self.prefixes.clone(),
            voted_on,
            ahead: self.warm_ahead.requests(),
        })
    }

    /// The next cut's executed prefix: held, awaited from the run going on, or run here.
    pub(crate) fn executed_prefix(
        &self,
        predecessor: ResolvedFinalizedState,
        epoch_state: &EpochState,
        stake: &PosState,
    ) -> Result<Arc<ExecutedPrefix>, CutEngineError> {
        let _reading = self.chain.store().reading_for_a_cut();
        let head = predecessor.head();
        let height = head.height().saturating_add(1);
        let started = Instant::now();
        let run = || {
            let _purpose = tenrai_traidag::read_purpose::enter_read_purpose(
                tenrai_traidag::read_purpose::ReadPurpose::Prefix,
            );
            self.prefix_run()?.execute()
        };
        // Warm the execution and settlement paths while the prefix runs, unless they loaded
        // since the install.
        let purpose = tenrai_traidag::read_purpose::read_purpose();
        let prefix = std::thread::scope(|scope| {
            let warming = std::thread::Builder::new()
                .spawn_scoped(scope, || {
                    tenrai_traidag::read_purpose::set_thread_read_purpose(purpose);
                    warm_cut(&self.chain, head, &self.queue, &self.prefixes)
                })
                .ok();
            let prefix = (|| -> Result<_, CutEngineError> {
                let (mut executed, mut source) = self.prefixes.get_or_run(head, run)?;
                if !self.serves(&executed, predecessor, epoch_state, stake) {
                    if self.chain.finalized_head()? != head {
                        return Err(CutEngineError::HeadMoved);
                    }
                    tracing::warn!(
                        height,
                        "the executed prefix no longer matches its inputs; running it again"
                    );
                    self.prefixes.discard(head);
                    (executed, source) = self.prefixes.get_or_run(head, run)?;
                    if !self.serves(&executed, predecessor, epoch_state, stake) {
                        return Err(tenrai_traidag::ProducedCutError::ExecutedPrefixMismatch.into());
                    }
                }
                Ok((executed, source))
            })();
            if let Some(warming) = warming
                && warming.join().is_err()
            {
                tracing::warn!(height, "cut path preloading stopped unexpectedly");
            }
            prefix
        });
        let (executed, source) = prefix?;
        tracing::debug!(
            height,
            source = %source.name(),
            millis = started.elapsed().as_millis(),
            "cut prefix used"
        );
        Ok(executed)
    }

    fn serves(
        &self,
        executed: &ExecutedPrefix,
        predecessor: ResolvedFinalizedState,
        epoch_state: &EpochState,
        stake: &PosState,
    ) -> bool {
        executed.checked_evidence()
            && executed.executed_on(
                self.chain
                    .rules()
                    .at(predecessor.head().height().saturating_add(1)),
                predecessor,
                epoch_state,
                stake,
                &self.queue,
                self.pool.anchors(),
            )
    }

    /// The anchor and its finalized state for each work the prefix executes, once per anchor.
    fn anchor_states_for(
        &self,
        entries: &[QueueEntry],
        staged: &[VerifiedRawWork],
    ) -> Result<Vec<(ResolvedWorkAnchor, FinalizedStateLocator)>, CutEngineError> {
        let mut seen = BTreeSet::new();
        let mut states = Vec::new();
        for entry in entries {
            let block_id = entry.registered().block_id();
            let work_ref = match self.pool.get(block_id) {
                Some(work) => work.header.work_ref(),
                None => staged
                    .iter()
                    .find(|work| work.header.block_id() == block_id)
                    .ok_or(super::WorkPoolError::MissingArtifact)?
                    .header
                    .work_ref(),
            };
            let anchor = self
                .pool
                .anchors()
                .resolve(work_ref, entry.registration_height())?;
            if !seen.insert(anchor.work_ref()) {
                continue;
            }
            let locator = *self
                .anchor_states
                .get(&anchor.work_ref())
                .ok_or(CutEngineError::UnknownAnchorState)?;
            states.push((anchor, locator));
        }
        Ok(states)
    }
}

/// State needed to execute anchored work.
struct AnchorView<'a> {
    anchor: ResolvedWorkAnchor,
    resolved: ResolvedFinalizedState,
    reader: PrefixReader<'a>,
    utxos: UtxoMap,
    key_registry: KeyRegistry,
    stakes: PosState,
}

fn anchor_views<'a>(
    store: &'a TraiDagStore,
    genesis: GenesisDescriptor,
    rules: RuleSchedule,
    anchor_states: &[(ResolvedWorkAnchor, FinalizedStateLocator)],
) -> Result<Vec<AnchorView<'a>>, CutEngineError> {
    let mut views = Vec::with_capacity(anchor_states.len());
    for &(anchor, locator) in anchor_states {
        let view = store.finalized_work_state_at(genesis, rules, locator)?;
        let state = view.state();
        views.push(AnchorView {
            anchor,
            resolved: view.resolved(),
            reader: PrefixReader::stored(view.state_nodes()),
            utxos: UtxoMap::from_root(state.utxo().root()),
            key_registry: KeyRegistry::from_root(state.key_registry_root()),
            stakes: PosState::from_roots(
                state.validator_registry_root(),
                state.stake_state_root(),
                state.pending_exit_root(),
            )?,
        });
    }
    Ok(views)
}

fn historical_states<'a>(
    views: &'a [AnchorView<'a>],
) -> Result<
    HistoricalAnchorStates<
        'a,
        PrefixReader<'a>,
        PrefixReader<'a>,
        PrefixReader<'a>,
        PrefixReader<'a>,
    >,
    CutEngineError,
> {
    let mut states = Vec::with_capacity(views.len());
    for entry in views {
        states.push(HistoricalAnchorState::new(
            entry.anchor,
            entry.resolved,
            &entry.utxos,
            &entry.key_registry,
            &entry.stakes,
            &entry.reader,
            &entry.reader,
            &entry.reader,
            &entry.reader,
        )?);
    }
    Ok(HistoricalAnchorStates::new(states)?)
}

#[cfg(test)]
#[path = "tests/prefix.rs"]
mod tests;
