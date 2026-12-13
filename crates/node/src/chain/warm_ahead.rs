use super::super::bootstrap::ChainStore;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use tenrai_primitives::Hash384;
use tenrai_traidag::read_purpose::{ReadPurpose, with_read_purpose};
use tenrai_traidag::{OutPoint, StateCommitment};

/// Outputs waiting at most; the cut prefix loads what does not fit.
const QUEUED: usize = 1 << 16;

/// Threads one load reads on, all of the speculative readers; the cut's own reads have more.
const READERS: usize = 8;

/// Outputs loaded between two looks at whether the engine stopped.
const CHUNK: usize = 1_024;

/// Loads, while transactions wait in the pool or in a block for their cut, the state paths their
/// execution changes: each output a transaction spends or creates, with the subtree a removal
/// pulls up and the node a new output splits. The cut prefix then finds them in the node cache
/// instead of reading them all at once from the disk. Reads only; execution reads and checks
/// every node again. It reads nodes by their hash under the state the request names and takes
/// no install lock, so a template built meanwhile does not find the store busy.
pub(crate) struct WarmAhead {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

/// Asks the thread of a [`WarmAhead`] to load outputs; nothing once it stopped.
#[derive(Clone)]
pub(crate) struct WarmRequests(Arc<Shared>);

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
}

#[derive(Default)]
struct Queue {
    outputs: Vec<OutPoint>,
    /// Blocks whose status records a later cut writes, by block ID.
    blocks: Vec<Hash384>,
    chain: Option<ChainStore>,
    /// The newest state asked for; all outputs waiting load under it.
    state: Option<StateCommitment>,
    /// The thread is loading outputs it took.
    loading: bool,
    closed: bool,
    /// Outputs asked for since the start, those past the queue included.
    #[cfg(test)]
    requested: usize,
    /// Blocks asked for since the start, those past the queue included.
    #[cfg(test)]
    requested_blocks: usize,
}

impl WarmAhead {
    pub(crate) fn start() -> Self {
        let shared = Arc::new(Shared::default());
        let serving = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("warm-ahead".into())
            .spawn(move || serving.serve());
        let thread = match thread {
            Ok(thread) => Some(thread),
            Err(error) => {
                tracing::warn!(%error, "no thread for loading paths ahead; cut prefixes load them");
                shared.lock().closed = true;
                None
            }
        };
        Self { shared, thread }
    }

    pub(crate) fn requests(&self) -> WarmRequests {
        WarmRequests(Arc::clone(&self.shared))
    }

    pub(crate) fn request(
        &self,
        chain: &ChainStore,
        state: StateCommitment,
        outputs: Vec<OutPoint>,
    ) {
        WarmRequests(Arc::clone(&self.shared)).request(chain, state, outputs);
    }
}

impl Drop for WarmAhead {
    /// Waits for a load underway, so nothing reads the store once the engine is gone.
    fn drop(&mut self) {
        let mut queue = self.shared.lock();
        queue.closed = true;
        queue.outputs = Vec::new();
        queue.blocks = Vec::new();
        queue.chain = None;
        queue.state = None;
        drop(queue);
        self.shared.wake.notify_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl WarmRequests {
    /// Queues the outputs for a load under `state` from the nodes `chain` stores.
    pub(crate) fn request(
        &self,
        chain: &ChainStore,
        state: StateCommitment,
        outputs: Vec<OutPoint>,
    ) {
        if outputs.is_empty() {
            return;
        }
        let mut queue = self.0.lock();
        #[cfg(test)]
        {
            queue.requested += outputs.len();
        }
        if queue.closed {
            return;
        }
        let room = QUEUED.saturating_sub(queue.outputs.len() + queue.blocks.len());
        queue.outputs.extend(outputs.into_iter().take(room));
        if queue.chain.is_none() {
            queue.chain = Some(chain.clone());
        }
        queue.state = Some(state);
        drop(queue);
        self.0.wake.notify_all();
    }

    /// Queues the status record paths of `blocks`, which a later cut inserts, for a load under
    /// `state`: a block is known well before the cut that registers it.
    pub(crate) fn request_blocks(
        &self,
        chain: &ChainStore,
        state: StateCommitment,
        blocks: Vec<Hash384>,
    ) {
        if blocks.is_empty() {
            return;
        }
        let mut queue = self.0.lock();
        #[cfg(test)]
        {
            queue.requested_blocks += blocks.len();
        }
        if queue.closed {
            return;
        }
        let room = QUEUED.saturating_sub(queue.outputs.len() + queue.blocks.len());
        queue.blocks.extend(blocks.into_iter().take(room));
        if queue.chain.is_none() {
            queue.chain = Some(chain.clone());
        }
        queue.state = Some(state);
        drop(queue);
        self.0.wake.notify_all();
    }
}

#[cfg(test)]
impl WarmRequests {
    fn detached() -> Self {
        Self(Arc::new(Shared::default()))
    }

    fn queued(&self) -> usize {
        self.0.lock().outputs.len()
    }

    fn requested(&self) -> usize {
        self.0.lock().requested
    }

    fn requested_blocks(&self) -> usize {
        self.0.lock().requested_blocks
    }

    /// Waits until the thread loaded everything asked for so far.
    fn wait_idle(&self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut queue = self.0.lock();
        while !queue.closed
            && (queue.loading || !queue.outputs.is_empty() || !queue.blocks.is_empty())
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the warm-ahead thread did not finish"
            );
            queue = self
                .0
                .wake
                .wait_timeout(queue, std::time::Duration::from_millis(20))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The outputs and blocks queued so far, the store to load them from and the state they load
    /// under; `None` once closed.
    fn next(&self) -> Option<Loads> {
        let mut queue = self.lock();
        queue.loading = false;
        self.wake.notify_all();
        loop {
            if queue.closed {
                return None;
            }
            if !(queue.outputs.is_empty() && queue.blocks.is_empty())
                && let Some(state) = queue.state
                && let Some(chain) = queue.chain.take()
            {
                queue.loading = true;
                return Some(Loads {
                    chain,
                    state,
                    outputs: std::mem::take(&mut queue.outputs),
                    blocks: std::mem::take(&mut queue.blocks),
                });
            }
            queue = self
                .wake
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn serve(&self) {
        while let Some(Loads {
            chain,
            state,
            outputs,
            blocks,
        }) = self.next()
        {
            let reader = chain.store().state_nodes();
            let outputs = super::warm_paths::unique_in_trie_order(outputs);
            for chunk in outputs.chunks(CHUNK) {
                if self.lock().closed {
                    break;
                }
                with_read_purpose(ReadPurpose::WarmAhead, || {
                    super::warm_paths::warm_ordered_outputs(&reader, state, chunk, READERS);
                });
            }
            let blocks = super::warm_paths::unique_blocks(blocks);
            for chunk in blocks.chunks(CHUNK) {
                if self.lock().closed {
                    break;
                }
                with_read_purpose(ReadPurpose::WarmAhead, || {
                    super::warm_paths::warm_ordered_blocks(&reader, state, chunk, READERS);
                });
            }
        }
    }
}

/// What the thread takes in one go: the outputs and blocks queued, the store to read them from
/// and the state they load under.
struct Loads {
    chain: ChainStore,
    state: StateCommitment,
    outputs: Vec<OutPoint>,
    blocks: Vec<Hash384>,
}

#[cfg(test)]
#[path = "warm_ahead_tests.rs"]
mod tests;
