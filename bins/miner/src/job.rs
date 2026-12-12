use std::{
    sync::{
        Arc, Condvar, Mutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tenrai_mining::{NONCE_OFFSET, POW_PREIMAGE_BYTES, TenQContext, TenQContextError, nonce};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{TENQ_POW_DOMAIN, WORK_HEADER_BYTES, WorkHeader};
use tokio::sync::mpsc;

const GPU_UNIT_BASE: u32 = 0x8000_0000;
const SOLUTION_QUEUE: usize = 256;
pub(crate) const BLOCK_TRACE_TARGET: &str = "tenrai_miner::block_candidate";

pub(crate) struct Job {
    pub id: String,
    pub serial: u64,
    pub preimage: [u8; POW_PREIMAGE_BYTES],
    pub target: [u8; 32],
    pub share_target: [u8; 32],
    pub block_target: [u8; 32],
    pub single_block: bool,
    pub prefix: Vec<u8>,
    pub tenq: TenQContext,
    consumed: AtomicBool,
    second_block_slot: AtomicBool,
}

pub(crate) struct Solution {
    pub device: usize,
    pub serial: u64,
    pub job_id: String,
    pub block: bool,
    pub nonce: [u8; 32],
}

#[derive(Clone)]
pub(crate) struct SolutionSender {
    blocks: mpsc::Sender<Solution>,
    shares: mpsc::Sender<Solution>,
}

pub(crate) struct SolutionReceiver {
    blocks: mpsc::Receiver<Solution>,
    shares: mpsc::Receiver<Solution>,
}

pub(crate) fn solution_queue() -> (SolutionSender, SolutionReceiver) {
    let (blocks, block_rx) = mpsc::channel(SOLUTION_QUEUE);
    let (shares, share_rx) = mpsc::channel(SOLUTION_QUEUE);
    (
        SolutionSender { blocks, shares },
        SolutionReceiver {
            blocks: block_rx,
            shares: share_rx,
        },
    )
}

impl SolutionSender {
    pub(crate) fn try_send(
        &self,
        solution: Solution,
    ) -> Result<(), mpsc::error::TrySendError<Solution>> {
        let queue = if solution.block {
            &self.blocks
        } else {
            &self.shares
        };
        queue.try_send(solution)
    }
}

impl SolutionReceiver {
    pub(crate) async fn recv(&mut self) -> Option<Solution> {
        tokio::select! {
            biased;
            Some(block) = self.blocks.recv() => Some(block),
            Some(share) = self.shares.recv() => Some(share),
            else => None,
        }
    }

    pub(crate) fn drain(&mut self) {
        while self.blocks.try_recv().is_ok() {}
        while self.shares.try_recv().is_ok() {}
    }
}

#[derive(Default)]
pub(crate) struct Work {
    current: RwLock<Option<Arc<Job>>>,
    serial: AtomicU64,
    stopped: AtomicBool,
    gate: Mutex<()>,
    published: Condvar,
}

#[derive(Default)]
pub(crate) struct Cursor {
    job: Option<Arc<Job>>,
    preimage: Option<[u8; POW_PREIMAGE_BYTES]>,
    counter: u64,
}

pub(crate) const fn gpu_unit(index: usize) -> u32 {
    GPU_UNIT_BASE | index as u32
}

pub(crate) fn candidate_block_id(
    mut header: [u8; WORK_HEADER_BYTES],
    nonce: [u8; 32],
) -> Option<Hash384> {
    let offset = NONCE_OFFSET - TENQ_POW_DOMAIN.len();
    header[offset..offset + nonce.len()].copy_from_slice(&nonce);
    Some(WorkHeader::from_bytes(&header).ok()?.block_id())
}

impl Job {
    pub(crate) fn new(
        id: String,
        preimage: [u8; POW_PREIMAGE_BYTES],
        share_target: Option<[u8; 32]>,
        block_target: [u8; 32],
        prefix: Vec<u8>,
        tenq: TenQContext,
    ) -> Self {
        let share_target = share_target.unwrap_or(block_target);
        Self {
            id,
            serial: 0,
            preimage,
            target: share_target.max(block_target),
            share_target,
            block_target,
            single_block: false,
            prefix,
            tenq,
            consumed: AtomicBool::new(false),
            second_block_slot: AtomicBool::new(false),
        }
    }

    pub(crate) fn nonce(&self, unit: u32, counter: u64) -> [u8; 32] {
        nonce::compose(&self.prefix, unit, counter)
    }

    pub(crate) fn preimage_for(&self, unit: u32, counter: u64) -> [u8; POW_PREIMAGE_BYTES] {
        let mut preimage = self.preimage;
        preimage[NONCE_OFFSET..NONCE_OFFSET + 32].copy_from_slice(&self.nonce(unit, counter));
        preimage
    }

    pub(crate) fn value(&self, unit: u32, counter: u64) -> Result<[u8; 32], TenQContextError> {
        self.tenq.evaluate(&self.preimage_for(unit, counter))
    }

    pub(crate) fn solution(
        &self,
        device: usize,
        unit: u32,
        counter: u64,
        value: [u8; 32],
    ) -> Solution {
        Solution {
            device,
            serial: self.serial,
            job_id: self.id.clone(),
            block: self.is_block(&value),
            nonce: self.nonce(unit, counter),
        }
    }

    pub(crate) fn is_block(&self, value: &[u8; 32]) -> bool {
        value <= &self.block_target
    }

    pub(crate) fn trace_block_find(&self, device: usize, unit: u32, counter: u64) {
        let header = self.preimage[TENQ_POW_DOMAIN.len()..]
            .try_into()
            .expect("fixed work header");
        if let Some(block_id) = candidate_block_id(header, self.nonce(unit, counter)) {
            let template_fingerprint = sha384_domain_hash(
                b"TRAI_MINER_TEMPLATE_TRACE_V1",
                &[&self.preimage[TENQ_POW_DOMAIN.len()..NONCE_OFFSET]],
            );
            tracing::debug!(
                target: BLOCK_TRACE_TARGET,
                %block_id,
                device,
                job_id = %self.id,
                job_serial = self.serial,
                single_block = self.single_block,
                %template_fingerprint,
                "Block candidate found"
            );
        }
    }

    pub(crate) fn set_empty_burst(&mut self, enabled: bool) {
        *self.second_block_slot.get_mut() = enabled;
    }

    pub(crate) fn block_search_quota(&self) -> Option<u8> {
        self.single_block
            .then(|| 1 + u8::from(self.second_block_slot.load(Ordering::Relaxed)))
    }

    pub(crate) fn consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }
}

impl Work {
    pub(crate) fn publish(&self, job: Option<Job>) -> u64 {
        self.replace(job).0
    }

    /// Removes the current job and returns a handle for waiting on device cursors.
    pub(crate) fn retire(&self) -> Option<Weak<Job>> {
        let (_, job) = self.replace(None);
        job.map(|job| Arc::downgrade(&job))
    }

    fn replace(&self, job: Option<Job>) -> (u64, Option<Arc<Job>>) {
        let serial = self.serial.fetch_add(1, Ordering::SeqCst) + 1;
        let job = job.map(|mut job| {
            job.serial = serial;
            Arc::new(job)
        });
        let previous = {
            let mut current = self
                .current
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::replace(&mut *current, job)
        };
        let _gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.published.notify_all();
        (serial, previous)
    }

    pub(crate) fn current(&self) -> Option<Arc<Job>> {
        self.current.read().ok().and_then(|current| current.clone())
    }

    /// Sleeps until a job is published or `limit` passes, so an idle device starts at once.
    pub(crate) fn wait_for_job(&self, limit: Duration) {
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.current().is_some() || self.stopped() {
            return;
        }
        let _ = self.published.wait_timeout(gate, limit);
    }

    pub(crate) fn is_current(&self, job: &Job) -> bool {
        self.is_current_serial(job.serial)
    }

    pub(crate) fn is_current_serial(&self, serial: u64) -> bool {
        self.serial.load(Ordering::Acquire) == serial
    }

    pub(crate) fn note_first_burst_submission(&self, serial: u64) {
        if let Some(job) = self.current().filter(|job| job.serial == serial) {
            job.second_block_slot.store(false, Ordering::Relaxed);
        }
    }

    pub(crate) fn consume_current(&self, serial: u64) {
        if let Some(job) = self.current().filter(|job| job.serial == serial) {
            job.consumed.store(true, Ordering::Release);
            self.publish(None);
        }
    }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
}

impl Cursor {
    /// Restarts the counter only when the work changes, so a new share target never repeats nonces.
    pub(crate) fn job(&mut self, work: &Work) -> Option<Arc<Job>> {
        if self.job.as_ref().is_some_and(|job| work.is_current(job)) {
            return self.job.clone();
        }
        self.job = None;
        let next = work.current()?;
        if !work.is_current(&next) {
            return None;
        }
        if self.preimage != Some(next.preimage) {
            self.counter = 0;
        }
        self.preimage = Some(next.preimage);
        self.job = Some(Arc::clone(&next));
        Some(next)
    }

    pub(crate) fn take(&mut self, count: u64) -> u64 {
        let start = self.counter;
        self.counter = self.counter.wrapping_add(count);
        start
    }
}

#[cfg(test)]
#[path = "tests/job.rs"]
pub(crate) mod tests;
