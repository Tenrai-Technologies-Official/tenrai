use super::FinalityError;
use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::{
    CutEngine, CutEngineError, PreparedProposalCandidate, SharedCutEngine, StepClock,
    note_engine_lock,
};
use crate::chain::follow::CutAnnouncement;
use std::panic::{AssertUnwindSafe, Location};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread::JoinHandle;
use std::time::Instant;
use tenrai_traidag::{Certificate, FinalizedHead, VoteBody};
use tenrai_traidag_storage::{
    InstalledNodes, PrecheckedAvailability, TraiDagStore, ValidatorOutboundMessage,
};

const INSTALL_THREAD_STACK_BYTES: usize = 16 * 1024 * 1024;

/// Run certified cut installs while finality continues receiving messages.
pub(crate) struct CutInstaller {
    jobs: Option<mpsc::Sender<InstallJob>>,
    thread: Option<JoinHandle<()>>,
}

pub(super) struct InstallJob {
    pub(super) prepared: PreparedProposalCandidate,
    pub(super) certificate: Certificate,
    pub(super) prechecked: Option<PrecheckedAvailability>,
    pub(super) journal: (VoteBody, ValidatorOutboundMessage),
    pub(super) cancelled: Arc<AtomicBool>,
    pub(super) steps: StepClock,
}

pub(super) struct InstallDone {
    pub(super) result: Result<Installed, InstallFailure>,
    pub(super) steps: StepClock,
}

pub(super) struct Installed {
    pub(super) head: FinalizedHead,
    pub(super) announcement: CutAnnouncement,
}

pub(super) enum InstallFailure {
    /// The certified proposal could not be prepared for the store.
    Prepare(FinalityError),
    /// The store or the engine refused the prepared cut.
    Write(FinalityError),
    Panicked(Box<dyn std::any::Any + Send>),
}

/// Maintenance to run after handing back the durable head.
#[derive(Default)]
pub(super) struct Leftovers {
    retire_through: Option<u64>,
    nodes: Option<InstalledNodes>,
}

impl Leftovers {
    pub(super) fn finish(self, store: &TraiDagStore) {
        let mut costs = super::store_costs::StoreCosts::default();
        if let Some(height) = self.retire_through {
            costs.measure("voted_work", || CutEngine::retire_voted_work(store, height));
        }
        if let Some(nodes) = self.nodes {
            costs.measure("cached_nodes", || nodes.apply());
        }
        costs.log(
            "install leftovers",
            self.retire_through.unwrap_or_default(),
            std::time::Duration::ZERO,
        );
    }
}

impl CutInstaller {
    /// Fall back to the service thread if spawning fails.
    pub(super) fn start(
        engine: SharedCutEngine,
        chain: ChainStore,
        done: tokio::sync::mpsc::UnboundedSender<InstallDone>,
    ) -> Option<Self> {
        let (jobs, queued) = mpsc::channel::<InstallJob>();
        let thread = std::thread::Builder::new()
            .name("cut-install".into())
            .stack_size(INSTALL_THREAD_STACK_BYTES)
            .spawn(move || {
                tenrai_platform::favor_this_thread();
                tenrai_traidag::read_purpose::set_thread_read_purpose(
                    tenrai_traidag::read_purpose::ReadPurpose::Install,
                );
                while let Ok(job) = queued.recv() {
                    let reading = chain.store().reading_for_a_cut();
                    let installed =
                        std::panic::catch_unwind(AssertUnwindSafe(|| install(&engine, job)));
                    drop(reading);
                    let (result, leftovers) = match installed {
                        Ok(installed) => installed,
                        Err(panic) => {
                            let steps = StepClock::new(Instant::now());
                            let failed = InstallDone {
                                result: Err(InstallFailure::Panicked(panic)),
                                steps,
                            };
                            let _ = done.send(failed);
                            return;
                        }
                    };
                    let delivered = done.send(result).is_ok();
                    leftovers.finish(chain.store());
                    if !delivered {
                        return;
                    }
                }
            });
        match thread {
            Ok(thread) => Some(Self {
                jobs: Some(jobs),
                thread: Some(thread),
            }),
            Err(error) => {
                tracing::warn!(%error, "no thread for cut installs; the finality service installs them itself");
                None
            }
        }
    }

    /// Return the job if the installer has stopped.
    pub(super) fn submit(&self, job: InstallJob) -> Option<InstallJob> {
        match &self.jobs {
            Some(jobs) => jobs.send(job).err().map(|returned| returned.0),
            None => Some(job),
        }
    }
}

impl Drop for CutInstaller {
    /// Wait for an in-flight install before releasing the store.
    fn drop(&mut self) {
        drop(self.jobs.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Prepare off-lock and serialize the canonical write with the engine.
pub(super) fn install(engine: &SharedCutEngine, job: InstallJob) -> (InstallDone, Leftovers) {
    let _purpose = tenrai_traidag::read_purpose::enter_read_purpose(
        tenrai_traidag::read_purpose::ReadPurpose::Install,
    );
    let InstallJob {
        prepared,
        certificate,
        prechecked,
        journal,
        cancelled,
        mut steps,
    } = job;
    let mut leftovers = Leftovers::default();
    let candidate = match on_engine_copy(engine, |engine| {
        engine.prepare_certified_proposal_candidate(prepared, certificate, prechecked)
    }) {
        Ok(candidate) => candidate,
        Err(error) => {
            let result = Err(InstallFailure::Prepare(error));
            return (InstallDone { result, steps }, leftovers);
        }
    };
    steps.done("prepare");
    let (at, asked) = (Location::caller(), Instant::now());
    let installed = match engine.write_first() {
        Ok(mut guard) => {
            let granted = Instant::now();
            let installed = if cancelled.load(Ordering::Acquire) {
                Err(FinalityError::ConflictingCertifiedCut)
            } else {
                // Retain the certificate for recovery before the canonical write.
                guard
                    .chain()
                    .store()
                    .record_certified_outbound(journal.0, journal.1)
                    .map_err(FinalityError::from)
                    .and_then(|_| {
                        steps.done("journal");
                        guard
                            .install_candidate_before_voted_work_retirement(
                                candidate,
                                &mut leftovers.retire_through,
                            )
                            .map_err(FinalityError::from)
                    })
            };
            drop(guard);
            note_engine_lock(at, asked, granted);
            installed
        }
        Err(_) => Err(FinalityError::LockPoisoned),
    };
    steps.done("install");
    let result = match installed {
        Ok(outcome) => {
            leftovers.nodes = Some(outcome.installed_nodes);
            Ok(Installed {
                head: outcome.head,
                announcement: outcome.payload.announcement(),
            })
        }
        Err(error) => Err(InstallFailure::Write(error)),
    };
    (InstallDone { result, steps }, leftovers)
}

#[track_caller]
fn on_engine_copy<T>(
    engine: &SharedCutEngine,
    operation: impl FnOnce(&CutEngine) -> Result<T, CutEngineError>,
) -> Result<T, FinalityError> {
    let (at, asked) = (Location::caller(), Instant::now());
    let guard = engine.read().map_err(|_| FinalityError::LockPoisoned)?;
    let granted = Instant::now();
    let builder = guard.builder();
    drop(guard);
    note_engine_lock(at, asked, granted);
    Ok(builder?.build(operation)?)
}
