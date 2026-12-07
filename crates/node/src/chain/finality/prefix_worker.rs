use crate::chain::engine::CutEngineError;
use crate::chain::engine::prefix::{CutPaths, PrefixRun};
use crate::chain::install_precheck::InstallPrecheck;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Instant;

/// Run prefix execution and install prechecks off the finality thread.
/// A newer head or proposal can replace a job that has not started.
pub(crate) struct PrefixWorker {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}

#[derive(Default)]
struct State {
    next: Option<PrefixRun>,
    paths: Option<CutPaths>,
    precheck: Option<(InstallPrecheck, Option<PrefixRun>)>,
    closed: bool,
}

/// The jobs taken at once: a prefix run, the next cut's paths, a proposal's check.
type Jobs = (
    Option<PrefixRun>,
    Option<CutPaths>,
    Option<(InstallPrecheck, Option<PrefixRun>)>,
);

impl PrefixWorker {
    pub(crate) fn start() -> Self {
        let shared = Arc::new(Shared::default());
        let serving = shared.clone();
        let thread = std::thread::Builder::new()
            .name("cut-prefix".into())
            .spawn(move || {
                tenrai_platform::favor_this_thread();
                serving.serve();
            });
        let thread = match thread {
            Ok(thread) => Some(thread),
            Err(error) => {
                tracing::warn!(%error, "no thread for running cut prefixes ahead; cuts run them in place");
                None
            }
        };
        Self { shared, thread }
    }

    pub(crate) fn request(&self, run: PrefixRun) {
        if self.thread.is_none() {
            return;
        }
        self.shared.lock().next = Some(run);
        self.shared.wake.notify_one();
    }

    /// Loads the next cut's paths once a prefix held or running for its head is done.
    pub(crate) fn request_paths(&self, paths: CutPaths) {
        if self.thread.is_none() {
            return;
        }
        self.shared.lock().paths = Some(paths);
        self.shared.wake.notify_one();
    }

    /// Checks a proposal's new state, then runs `next_prefix` on it.
    pub(crate) fn request_precheck(
        &self,
        precheck: InstallPrecheck,
        next_prefix: Option<PrefixRun>,
    ) {
        if self.thread.is_none() {
            return;
        }
        self.shared.lock().precheck = Some((precheck, next_prefix));
        self.shared.wake.notify_one();
    }
}

impl Drop for PrefixWorker {
    /// Waits for a run underway, so nothing holds the store once the service is gone.
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.wake.notify_one();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn serve(&self) {
        while let Some((run, paths, precheck)) = self.next_work() {
            if let Some(run) = run {
                Self::run_prefix(&run);
            }
            if let Some(paths) = paths {
                paths.warm();
            }
            if let Some((precheck, next_prefix)) = precheck {
                Self::run_precheck(precheck, next_prefix);
            }
        }
    }

    fn run_prefix(run: &PrefixRun) {
        let started = Instant::now();
        let cpu_started = tenrai_platform::thread_cpu_time();
        let height = run.head().height().saturating_add(1);
        match run.precompute() {
            Ok(true) => tracing::debug!(
                height,
                millis = started.elapsed().as_millis(),
                cpu = crate::chain::engine::cpu_millis_since(cpu_started),
                before_install = run.before_install(),
                "cut prefix executed ahead"
            ),
            Ok(false) | Err(CutEngineError::HeadMoved) => {}
            Err(error) => {
                tracing::debug!(height, %error, "cut prefix could not run ahead");
            }
        }
    }

    /// Check the install and compute its successor's speculative prefix concurrently.
    fn run_precheck(precheck: InstallPrecheck, next_prefix: Option<PrefixRun>) {
        std::thread::scope(|scope| {
            let alongside = next_prefix.as_ref().and_then(|run| {
                std::thread::Builder::new()
                    .name("cut-prefix-next".into())
                    .spawn_scoped(scope, || Self::run_prefix(run))
                    .inspect_err(|error| {
                        tracing::debug!(%error, "no thread for the next cut prefix; it runs after the check");
                    })
                    .ok()
            });
            let started = Instant::now();
            let height = precheck.height();
            let checked = match precheck.run() {
                Ok(checked) => checked,
                Err(error) => {
                    tracing::debug!(height, %error, "cut state could not be checked ahead");
                    false
                }
            };
            if checked {
                tracing::debug!(
                    height,
                    millis = started.elapsed().as_millis(),
                    "cut state checked ahead"
                );
            }
            if alongside.is_none()
                && checked
                && let Some(run) = &next_prefix
            {
                Self::run_prefix(run);
            }
        });
    }

    /// A waiting prefix run goes before the paths and a waiting check; all are taken at once.
    fn next_work(&self) -> Option<Jobs> {
        let mut state = self.lock();
        loop {
            if state.closed {
                return None;
            }
            if state.next.is_some() || state.paths.is_some() || state.precheck.is_some() {
                return Some((state.next.take(), state.paths.take(), state.precheck.take()));
            }
            state = self
                .wake
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

#[cfg(test)]
#[path = "prefix_worker_tests.rs"]
mod tests;
