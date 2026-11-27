//! Store-owned, bounded head acknowledgments. Enqueueing never changes a retention lease.
use super::{MAX_TRANSFERS, StoreError, TransferPins, corrupt, unix_seconds};
use crate::rocks::TraiDagStore;
use std::{
    collections::VecDeque,
    sync::{
        Arc, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::GenesisDescriptor;

#[derive(Clone, Copy)]
struct Head {
    identity: [u8; 32],
    height: u64,
    cut: Hash384,
}

#[derive(Default)]
pub(in super::super) struct AckQueue {
    pending: VecDeque<Head>,
    /// Each physical drain has its own flag; a late Drop cannot clear its successor's flag.
    running: Option<Arc<AtomicBool>>,
}

impl TransferPins {
    fn accepts_ack(&self, head: Head, unix: u64, now: Instant) -> bool {
        let Some(policy) = self.policy else {
            return false;
        };
        self.entries.iter().any(|pin| {
            pin.identity == head.identity
                && head.height >= pin.height
                && (!pin.tail_started || head.height >= pin.tail_floor)
                // An incorrect acknowledgement affects only its sender's retention guarantee.
                // The worker still verifies the cut against local canonical history.
                && pin.live(policy, head.height, unix, now)
        })
    }
}

struct Worker {
    store: TraiDagStore,
    running: Arc<AtomicBool>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Allow retries after cancellation, errors or unwinding.
        // Keep FIFO order and resume the drain on the next authenticated Hello.
        self.running.store(false, Ordering::Release);
    }
}

impl Worker {
    fn run(self, genesis: GenesisDescriptor) -> Result<(), StoreError> {
        let mut first_error = None;
        loop {
            let next = {
                let mut gate = self
                    .store
                    .state_history
                    .provider
                    .lock()
                    .map_err(|_| corrupt())?;
                if !gate
                    .acknowledgments
                    .running
                    .as_ref()
                    .is_some_and(|running| Arc::ptr_eq(running, &self.running))
                {
                    return Err(corrupt());
                }
                let next = gate.acknowledgments.pending.pop_front();
                if next.is_none() {
                    // Release under the admission lock, so a newly queued head cannot strand.
                    self.running.store(false, Ordering::Release);
                }
                next
            };
            let Some(head) = next else {
                return first_error.map_or(Ok(()), Err);
            };
            if let Err(error) = self.store.acknowledge_retention_transfer(
                genesis,
                head.identity,
                head.height,
                head.cut,
            ) {
                // A bad or failed write for one peer must not starve other queued identities.
                first_error.get_or_insert(error);
            }
        }
    }
}

/// The write of a queued acknowledgment, run once on the caller's blocking lane.
type AcknowledgmentJob = Box<dyn FnOnce() -> Result<(), StoreError> + Send + 'static>;

impl TraiDagStore {
    /// The caller starts the returned owned job once, on its bounded physical blocking lane.
    /// No database reads, install-lock wait or unbounded allocation occur on admission.
    pub fn try_queue_retention_transfer_acknowledgment(
        &self,
        genesis: GenesisDescriptor,
        identity: [u8; 32],
        height: u64,
        cut: Hash384,
    ) -> Result<Option<AcknowledgmentJob>, StoreError> {
        let mut gate = match self.state_history.provider.try_lock() {
            Ok(gate) => gate,
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Poisoned(_)) => return Err(corrupt()),
        };
        let head = Head {
            identity,
            height,
            cut,
        };
        let (unix, now) = (unix_seconds()?, Instant::now());
        if !gate
            .transfers
            .policy
            .is_some_and(|policy| policy.genesis == genesis)
            || !gate.transfers.accepts_ack(head, unix, now)
        {
            return Ok(None);
        }
        let gate = &mut *gate;
        let transfers = &gate.transfers;
        gate.acknowledgments
            .pending
            .retain(|head| transfers.accepts_ack(*head, unix, now));
        if let Some(known) = gate
            .acknowledgments
            .pending
            .iter_mut()
            .find(|known| known.identity == identity)
        {
            if height >= known.height {
                *known = head;
            }
        } else {
            if gate.acknowledgments.pending.len() == MAX_TRANSFERS {
                return Ok(None);
            }
            gate.acknowledgments.pending.push_back(head);
        }
        if gate
            .acknowledgments
            .running
            .as_ref()
            .is_some_and(|running| running.load(Ordering::Acquire))
        {
            return Ok(None);
        }
        let running = Arc::new(AtomicBool::new(true));
        gate.acknowledgments.running = Some(Arc::clone(&running));
        let worker = Worker {
            store: self.clone(),
            running,
        };
        Ok(Some(Box::new(move || worker.run(genesis))))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn retention_transfer_acknowledgments_for_test(&self) -> Result<(usize, bool), StoreError> {
        let gate = self.state_history.provider.lock().map_err(|_| corrupt())?;
        Ok((
            gate.acknowledgments.pending.len(),
            gate.acknowledgments
                .running
                .as_ref()
                .is_some_and(|running| running.load(Ordering::Acquire)),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rocks::test_support::{remove_test_directory, test_directory};

    #[test]
    fn repeated_heads_update_only_their_own_fifo_slot() {
        let path = test_directory("ack-coalescing-fifo");
        let (store, genesis, cut) = super::super::store_tests::store_at(&path);
        let manifest = Hash384([83; 48]);
        store
            .record_retention_package_install(90, manifest)
            .unwrap();
        for id in 1..=3 {
            assert!(
                store
                    .begin_retention_transfer(genesis, [id; 32], 90, manifest, true)
                    .unwrap()
            );
        }
        let job = store
            .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut)
            .unwrap()
            .unwrap();
        for id in [2, 3, 2, 1, 2] {
            assert!(
                store
                    .try_queue_retention_transfer_acknowledgment(genesis, [id; 32], 100, cut)
                    .unwrap()
                    .is_none()
            );
        }
        {
            let gate = store.state_history.provider.lock().unwrap();
            assert_eq!(
                gate.acknowledgments
                    .pending
                    .iter()
                    .map(|head| head.identity)
                    .collect::<Vec<_>>(),
                vec![[1; 32], [2; 32], [3; 32]]
            );
        }
        job().unwrap();
        drop(store);
        remove_test_directory(path);
    }

    #[test]
    fn unwinding_an_owned_job_clears_only_its_own_worker_flag() {
        let path = test_directory("ack-worker-unwind");
        let (store, genesis, cut) = super::super::store_tests::store_at(&path);
        let manifest = Hash384([83; 48]);
        store
            .record_retention_package_install(90, manifest)
            .unwrap();
        assert!(
            store
                .begin_retention_transfer(genesis, [1; 32], 90, manifest, true)
                .unwrap()
        );
        let job = store
            .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut)
            .unwrap()
            .unwrap();
        let old_flag = store
            .state_history
            .provider
            .lock()
            .unwrap()
            .acknowledgments
            .running
            .as_ref()
            .unwrap()
            .clone();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let _owned_job = job;
                panic!("injected caller unwind");
            }))
            .is_err()
        );
        assert!(!old_flag.load(Ordering::Acquire));
        let successor = store
            .try_queue_retention_transfer_acknowledgment(genesis, [1; 32], 100, cut)
            .unwrap()
            .unwrap();
        old_flag.store(false, Ordering::Release);
        assert_eq!(
            store.retention_transfer_acknowledgments_for_test().unwrap(),
            (1, true)
        );
        successor().unwrap();
        assert_eq!(
            store.retention_transfer_acknowledgments_for_test().unwrap(),
            (0, false)
        );
        drop(store);
        remove_test_directory(path);
    }
}
