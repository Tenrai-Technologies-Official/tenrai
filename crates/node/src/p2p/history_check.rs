//! Replay from genesis into a separate store using normal sync validation.
//! Allow promotion after the replay matches the snapshot anchor's exact head.

mod source;

use super::host::{
    Acceptance, HostError, NodeHost, SyncCutPlan, SyncWorkTimes, is_peer_misconduct,
};
use super::swarm::SwarmPeer;
use crate::chain::bootstrap::{ChainStoreError, discard_history_store};
use crate::chain::engine::CutEngineError;
use crate::chain::engine::EngineLock;
use crate::chain::follow::{CutAnnouncement, FollowError, RawWorkPayload};
use crate::chain::history_journal::{self, HistoryCheckPhase, HistoryJournal, HistoryJournalError};
use crate::chain::private_stage::PrivateItemAdmission;
use crate::chain::snapshot_slot::SLOT_ID_BYTES;
use crate::chain::tenq_dataset::spawn_history_dataset_service;
use crate::{CutEngine, DiskPressureMonitor, StorageMode, TenQDatasetSettings, TraiDagChainStore};
use libp2p::PeerId;
use rand_core::{OsRng, RngCore};
use source::{Below, LiveSource, PeerSources, SourceError};
use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tenrai_primitives::{Hash384, params::node::HISTORY_CHECK_VALIDATIONS};
use tenrai_traidag::{FinalizedHead, GenesisState, tsp2::cut_items::Tsp2ItemId};
use thiserror::Error;
use tokio::{task::JoinSet, time};
use tracing::{debug, error, info, warn};

/// The history store has one sync stage at a time.
const OWNER: u64 = 1;
const PAUSE: Duration = Duration::from_secs(10);
const FOLLOW_POLL: Duration = Duration::from_secs(1);
const RETRY: Duration = Duration::from_secs(5);
const PROGRESS_LOG: Duration = Duration::from_secs(300);
/// How long cuts come from peers after the live store served one that failed the checks.
const LIVE_REFUSED_FOR: Duration = Duration::from_secs(600);

#[derive(Debug, Error)]
pub(crate) enum HistoryCheckError {
    #[error(transparent)]
    Host(#[from] HostError),
    #[error(transparent)]
    Chain(#[from] ChainStoreError),
    #[error(transparent)]
    Journal(#[from] HistoryJournalError),
    #[error("a history check worker stopped")]
    Worker,
}

/// Where the check stands, for the node's API.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HistoryCheckReport {
    pub(crate) phase: HistoryCheckPhase,
    pub(crate) snapshot_height: u64,
    /// The replayed head; none once the check failed.
    pub(crate) checked_height: Option<u64>,
}

/// What one step of the check did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Progress {
    Advanced,
    Wait(Duration),
    /// The check has its result; nothing is left to do.
    Finished,
}

/// Outcome of one history replay step.
enum Step {
    /// The source sent data that failed the checks, or none; another source is tried.
    Source(SourceError),
    /// The local store is full or not ready; the check waits.
    Pause,
    /// The replay cannot reproduce a certified cut; the check ends without a result.
    Diverged {
        height: u64,
    },
    Error(HistoryCheckError),
}

impl From<HostError> for Step {
    fn from(error: HostError) -> Self {
        Self::Error(error.into())
    }
}

/// Check missing history for a snapshot-restored node. Use the full TenQ
/// dataset where memory allows. Stop on completion or node shutdown.
pub async fn run_history_check(
    live: NodeHost,
    data_dir: PathBuf,
    genesis: GenesisState,
    peers: Vec<SwarmPeer>,
    disk_pressure: Option<DiskPressureMonitor>,
    tenq_dataset: Option<TenQDatasetSettings>,
) -> io::Result<()> {
    let chain = live.chain_store().map_err(io::Error::other)?;
    let below = PeerSources::new(chain.genesis(), chain.rules(), peers);
    let opened = tokio::task::spawn_blocking(move || {
        HistoryCheck::open(live, data_dir, &genesis, below, disk_pressure)
    })
    .await
    .map_err(io::Error::other)?;
    let Some(mut check) = opened.map_err(io::Error::other)? else {
        return Ok(());
    };
    let datasets = tenq_dataset
        .map(|settings| {
            spawn_history_dataset_service(
                check.history.shared_engine(),
                check.live.shared_engine(),
                settings,
            )
        })
        .transpose()
        .map_err(io::Error::other)?;
    let result = check.run().await.map_err(io::Error::other);
    if let Some(datasets) = datasets {
        datasets.abort();
    }
    result
}

struct HistoryCheck<B> {
    data_dir: PathBuf,
    live: NodeHost,
    history: NodeHost,
    journal: HistoryJournal,
    anchor: FinalizedHead,
    below: B,
    live_refused_at: Option<Instant>,
    last_progress: Instant,
}

impl<B: Below> HistoryCheck<B> {
    /// `None` for a node with nothing to check, or one whose check failed before.
    fn open(
        live: NodeHost,
        data_dir: PathBuf,
        genesis: &GenesisState,
        below: B,
        disk_pressure: Option<DiskPressureMonitor>,
    ) -> Result<Option<Self>, HistoryCheckError> {
        let chain = live.chain_store()?;
        let Some(anchor) = chain.recovery_snapshot_anchor() else {
            return Ok(None);
        };
        // Only an archive keeps what the check would bring; what an earlier setting began goes.
        if chain.storage_config().mode != StorageMode::Archive {
            if let Some(journal) =
                history_journal::validate(&data_dir, chain.genesis(), chain.rules())?
            {
                discard_history_store(&data_dir, journal)?;
            }
            return Ok(None);
        }
        let journal = match history_journal::validate(&data_dir, chain.genesis(), chain.rules())? {
            Some(journal) if journal.anchor_head_record() == anchor.encode() => journal,
            Some(journal) => {
                // Started for an earlier snapshot of this directory.
                discard_history_store(&data_dir, journal)?;
                new_journal(&data_dir, &chain, anchor)?
            }
            None => new_journal(&data_dir, &chain, anchor)?,
        };
        match journal.phase() {
            HistoryCheckPhase::Failed => {
                error!(
                    height = anchor.height(),
                    "the history check of this node failed before; it keeps running on its snapshot and never uses that history. Reset the database to check again"
                );
                live.report_history_check(HistoryCheckReport {
                    phase: HistoryCheckPhase::Failed,
                    snapshot_height: anchor.height(),
                    checked_height: None,
                });
                return Ok(None);
            }
            HistoryCheckPhase::Activating => return Ok(None),
            HistoryCheckPhase::Replaying | HistoryCheckPhase::Verified => {}
        }
        let opened = chain
            .open_history_store(&data_dir, genesis, journal.slot_id())
            .and_then(|store| {
                // A checked store has to hold the anchor exactly; one that does not starts over.
                let holds_anchor = journal.phase() == HistoryCheckPhase::Replaying
                    || store
                        .recorded_head_at(anchor.height())?
                        .is_some_and(|head| head == anchor);
                Ok((store, holds_anchor))
            });
        let (journal, store) = match opened {
            Ok((store, true)) => (journal, store),
            unusable => {
                match unusable {
                    Ok((store, _)) => {
                        drop(store);
                        warn!(
                            "the checked history store no longer holds the snapshot head; the check starts again from genesis"
                        );
                    }
                    Err(error) => {
                        warn!(%error, "the history check store cannot be opened; the check starts again from genesis");
                    }
                }
                discard_history_store(&data_dir, journal)?;
                let journal = new_journal(&data_dir, &chain, anchor)?;
                let store = chain.open_history_store(&data_dir, genesis, journal.slot_id())?;
                (journal, store)
            }
        };
        let engine = Arc::new(EngineLock::new(
            CutEngine::new(store, Vec::new()).map_err(HostError::from)?,
        ));
        let history = match disk_pressure {
            Some(monitor) => NodeHost::with_disk_pressure(engine, monitor),
            None => NodeHost::new(engine),
        };
        info!(
            height = anchor.height(),
            replayed = history.head()?.height(),
            "checking the history below the snapshot in the background, from genesis"
        );
        let check = Self {
            data_dir,
            live,
            history,
            journal,
            anchor,
            below,
            live_refused_at: None,
            last_progress: Instant::now(),
        };
        check.report();
        Ok(Some(check))
    }

    async fn run(&mut self) -> Result<(), HistoryCheckError> {
        loop {
            match self.step().await? {
                Progress::Advanced => {}
                Progress::Wait(pause) => time::sleep(pause).await,
                Progress::Finished => return Ok(()),
            }
        }
    }

    async fn step(&mut self) -> Result<Progress, HistoryCheckError> {
        let progress = self.advance().await;
        self.report();
        progress
    }

    fn report(&self) {
        let phase = self.journal.phase();
        let checked_height = match phase {
            HistoryCheckPhase::Failed => None,
            _ => self.history.head().ok().map(|head| head.height()),
        };
        self.live.report_history_check(HistoryCheckReport {
            phase,
            snapshot_height: self.anchor.height(),
            checked_height,
        });
    }

    async fn advance(&mut self) -> Result<Progress, HistoryCheckError> {
        if self.journal.phase() == HistoryCheckPhase::Failed {
            return Ok(Progress::Finished);
        }
        if !self.may_run() {
            return Ok(Progress::Wait(PAUSE));
        }
        let head = self.history.head()?;
        if self.journal.phase() == HistoryCheckPhase::Replaying
            && head.height() >= self.anchor.height()
        {
            self.compare_anchor()?;
            return Ok(match self.journal.phase() {
                HistoryCheckPhase::Failed => Progress::Finished,
                _ => Progress::Advanced,
            });
        }
        let live_refused = self
            .live_refused_at
            .is_some_and(|at| at.elapsed() < LIVE_REFUSED_FOR);
        let step = if head.height() < self.anchor.height() || live_refused {
            self.replay_below(head).await
        } else {
            self.follow_live(head).await
        };
        Ok(match step {
            Ok(()) => {
                self.log_progress();
                Progress::Advanced
            }
            Err(Step::Source(SourceError::Caught)) => Progress::Wait(FOLLOW_POLL),
            Err(Step::Source(error)) => {
                debug!(
                    ?error,
                    height = head.height(),
                    "history check source has no usable answer"
                );
                Progress::Wait(RETRY)
            }
            Err(Step::Pause) => Progress::Wait(PAUSE),
            Err(Step::Diverged { height }) => {
                self.fail(height)?;
                Progress::Finished
            }
            Err(Step::Error(error)) => {
                warn!(%error, height = head.height(), "history check step failed; retrying");
                Progress::Wait(PAUSE)
            }
        })
    }

    /// The live store goes first: the check waits while the node catches up or its disk runs low.
    fn may_run(&self) -> bool {
        let Ok(head) = self.live.head() else {
            return false;
        };
        let behind = self
            .live
            .verified_sync_height()
            .is_some_and(|height| height > head.height());
        !behind && self.history.require_optional_ingress().is_ok()
    }

    /// Settles the check once the replay holds the anchor height.
    fn compare_anchor(&mut self) -> Result<(), HistoryCheckError> {
        let recorded = self
            .history
            .chain_store()?
            .recorded_head_at(self.anchor.height())?;
        match recorded {
            Some(head) if head.encode() == self.anchor.encode() => {
                let verified = self.journal.verified()?;
                history_journal::write(&self.data_dir, verified)?;
                self.journal = verified;
                info!(
                    height = self.anchor.height(),
                    "the history check reached the snapshot with the same cut and state; the checked full history becomes active at the next start"
                );
                Ok(())
            }
            Some(head) => {
                error!(
                    height = self.anchor.height(),
                    replayed = %head.cut_id().to_hex(),
                    snapshot = %self.anchor.cut_id().to_hex(),
                    "the history replayed from genesis ends on another cut than the snapshot"
                );
                self.fail(self.anchor.height())
            }
            None => Err(HistoryJournalError::Malformed.into()),
        }
    }

    fn fail(&mut self, height: u64) -> Result<(), HistoryCheckError> {
        let failed = self.journal.failed()?;
        history_journal::write(&self.data_dir, failed)?;
        self.journal = failed;
        error!(
            height,
            "the history check failed; this node keeps running on its snapshot and never uses that history"
        );
        Ok(())
    }

    fn log_progress(&mut self) {
        if self.last_progress.elapsed() < PROGRESS_LOG {
            return;
        }
        self.last_progress = Instant::now();
        if let (Ok(head), Ok(live)) = (self.history.head(), self.live.head()) {
            info!(
                replayed = head.height(),
                snapshot = self.anchor.height(),
                live = live.height(),
                "history check progress"
            );
        }
    }

    async fn replay_below(&mut self, head: FinalizedHead) -> Result<(), Step> {
        // A batch ends at the anchor, so the comparison runs before any later cut.
        let maximum = match self.anchor.height().checked_sub(head.height()) {
            Some(remaining) if remaining > 0 => u16::try_from(remaining)
                .unwrap_or(source::MAX_CUTS)
                .min(source::MAX_CUTS),
            _ => source::MAX_CUTS,
        };
        let (from, cuts) = self
            .below
            .cuts(&self.history, head, maximum)
            .await
            .map_err(Step::Source)?;
        for cut in cuts {
            let height = cut.candidate.commitment().height();
            let result = self.replay_cut(&cut, Origin::Below(from)).await;
            if let Err(Step::Source(SourceError::Invalid)) = &result {
                self.below.refuse(from);
            }
            result?;
            if height == self.anchor.height() {
                break;
            }
        }
        Ok(())
    }

    async fn follow_live(&mut self, head: FinalizedHead) -> Result<(), Step> {
        let live = LiveSource::new(self.live.clone());
        let result = async {
            let cuts = live
                .cuts(head, source::MAX_CUTS)
                .await
                .map_err(Step::Source)?;
            for cut in cuts {
                self.replay_cut(&cut, Origin::Live).await?;
            }
            Ok(())
        }
        .await;
        if let Err(Step::Source(SourceError::Invalid)) = &result {
            warn!(
                height = head.height(),
                "a cut of the live store failed the history check; the next cuts come from peers"
            );
            self.live_refused_at = Some(Instant::now());
        }
        result
    }

    /// Plans, checks and installs one certified cut exactly as a sync does.
    async fn replay_cut(&mut self, cut: &CutAnnouncement, origin: Origin) -> Result<(), Step> {
        let history = self.history.clone();
        let planned = cut.clone();
        let missing = match blocking(move || history.plan_sync_cut(&planned, &[], OWNER)).await? {
            Ok(SyncCutPlan::Historical) => return Ok(()),
            Ok(SyncCutPlan::Missing(missing)) => missing,
            Err(error) => return Err(self.host_failure(cut, error)),
        };
        let bodies = match origin {
            Origin::Below(from) => self.below.work(from, &missing).await,
            Origin::Live => LiveSource::new(self.live.clone()).work(&missing).await,
        };
        let bodies = match bodies {
            Ok(bodies) => bodies,
            Err(error) => {
                self.discard_stage(cut);
                return Err(Step::Source(error));
            }
        };
        if let Err(step) = self.check_bodies(cut, bodies).await {
            self.discard_stage(cut);
            return Err(step);
        }
        if let Err(step) = self.admit_private_items(cut, origin).await {
            self.discard_stage(cut);
            return Err(step);
        }
        let history = self.history.clone();
        let installed = cut.clone();
        match blocking(move || history.submit_owned_sync_cut(installed, OWNER)).await? {
            Ok(_) => Ok(()),
            Err(error) => Err(self.host_failure(cut, error)),
        }
    }

    async fn check_bodies(
        &self,
        cut: &CutAnnouncement,
        bodies: BTreeMap<Hash384, RawWorkPayload>,
    ) -> Result<(), Step> {
        let cut_id = cut.candidate.id();
        let height = cut.candidate.commitment().height();
        let mut checks = JoinSet::new();
        let mut first_failure = None;
        for body in bodies.into_values() {
            while checks.len() >= HISTORY_CHECK_VALIDATIONS {
                if let Some(failure) = joined(checks.join_next().await) {
                    first_failure.get_or_insert(failure);
                }
            }
            let history = self.history.clone();
            checks.spawn_blocking(move || {
                let mut times = SyncWorkTimes::default();
                history.submit_owned_sync_work(
                    cut_id,
                    body.header,
                    body.body,
                    height,
                    OWNER,
                    &mut times,
                )
            });
        }
        while let Some(result) = checks.join_next().await {
            if let Some(failure) = joined(Some(result)) {
                first_failure.get_or_insert(failure);
            }
        }
        match first_failure {
            None => Ok(()),
            Some(Err(())) => Err(Step::Error(HistoryCheckError::Worker)),
            Some(Ok(error)) => Err(self.host_failure(cut, error)),
        }
    }

    /// The private items the cut runs, from where the cut came, each checked as a sync checks it.
    async fn admit_private_items(
        &mut self,
        cut: &CutAnnouncement,
        origin: Origin,
    ) -> Result<(), Step> {
        let ids: Vec<Tsp2ItemId> = cut.private.ids().collect();
        if ids.is_empty() {
            return Ok(());
        }
        let items = match origin {
            Origin::Below(from) => self.below.private_items(from, &ids).await,
            Origin::Live => LiveSource::new(self.live.clone()).private_items(&ids).await,
        }
        .map_err(Step::Source)?;
        for (id, bytes) in items {
            let history = self.history.clone();
            match blocking(move || history.admit_private_item(id, &bytes)).await? {
                Ok(PrivateItemAdmission::Invalid) => {
                    return Err(Step::Source(SourceError::Invalid));
                }
                Ok(_) => {}
                Err(error) => return Err(self.host_failure(cut, error)),
            }
        }
        Ok(())
    }

    fn host_failure(&self, cut: &CutAnnouncement, error: HostError) -> Step {
        let height = cut.candidate.commitment().height();
        match &error {
            HostError::StoragePressure => Step::Pause,
            HostError::Engine(CutEngineError::Follow(FollowError::CommitmentMismatch)) => {
                Step::Diverged { height }
            }
            error if is_peer_misconduct(error) => {
                debug!(height, %error, "history check source sent data that failed the checks");
                Step::Source(SourceError::Invalid)
            }
            _ => Step::Error(error.into()),
        }
    }

    fn discard_stage(&self, cut: &CutAnnouncement) {
        let _ = self
            .history
            .discard_owned_sync_stage(cut.candidate.id(), OWNER);
    }
}

/// Where the cut being replayed came from; its bodies come from the same place.
#[derive(Clone, Copy)]
enum Origin {
    Below(PeerId),
    Live,
}

fn new_journal(
    data_dir: &Path,
    chain: &TraiDagChainStore,
    anchor: FinalizedHead,
) -> Result<HistoryJournal, HistoryCheckError> {
    let mut id = [0_u8; SLOT_ID_BYTES];
    while id == [0; SLOT_ID_BYTES] {
        OsRng.try_fill_bytes(&mut id).map_err(|_| {
            HistoryJournalError::Io(io::Error::other(
                "operating system randomness is unavailable",
            ))
        })?;
    }
    let journal = HistoryJournal::replaying(id, chain.genesis(), chain.rules(), anchor.encode())?;
    history_journal::write(data_dir, journal)?;
    Ok(journal)
}

/// `None` for a body that passed, `Some(Ok(error))` for one that failed, `Some(Err(()))` for a
/// worker that stopped.
fn joined(
    result: Option<Result<Result<Acceptance, HostError>, tokio::task::JoinError>>,
) -> Option<Result<HostError, ()>> {
    match result? {
        Ok(Ok(_)) => None,
        Ok(Err(error)) => Some(Ok(error)),
        Err(_) => Some(Err(())),
    }
}

async fn blocking<T: Send + 'static>(run: impl FnOnce() -> T + Send + 'static) -> Result<T, Step> {
    tokio::task::spawn_blocking(run)
        .await
        .map_err(|_| Step::Error(HistoryCheckError::Worker))
}

#[cfg(test)]
#[path = "tests/sync/history_check.rs"]
mod tests;
