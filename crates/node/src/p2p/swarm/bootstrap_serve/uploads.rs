use crate::p2p::bootstrap_server::TransferProgress;
use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, OnceLock},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_PHYSICAL_BOOTSTRAP_REPLIES: usize = 8;

/// The transport owns physical credit; this set only tracks request fairness until delivery.
pub(super) struct PhysicalUploads<K> {
    slots: Arc<Semaphore>,
    sending: HashMap<K, Option<TransferProgress>>,
}

impl<K: Eq + Hash> PhysicalUploads<K> {
    pub(super) fn global() -> Self {
        static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
        Self {
            slots: Arc::clone(
                SLOTS.get_or_init(|| Arc::new(Semaphore::new(MAX_PHYSICAL_BOOTSTRAP_REPLIES))),
            ),
            sending: HashMap::new(),
        }
    }

    pub(super) fn reserve(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.slots).try_acquire_owned().ok()
    }

    pub(super) fn any_key(&self, test: impl Fn(&K) -> bool) -> bool {
        self.sending.keys().any(test)
    }

    pub(super) fn sending(&mut self, key: K, progress: Option<TransferProgress>) -> bool {
        if self.sending.contains_key(&key) {
            return false;
        }
        self.sending.insert(key, progress);
        true
    }

    pub(super) fn finished(&mut self, key: &K, delivered: bool) {
        if let Some(Some(progress)) = self.sending.remove(key)
            && delivered
        {
            progress.delivered();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uploads(count: usize) -> PhysicalUploads<u64> {
        PhysicalUploads {
            slots: Arc::new(Semaphore::new(count)),
            sending: HashMap::new(),
        }
    }

    #[test]
    fn terminal_events_cannot_free_credit_still_owned_by_a_physical_writer() {
        let mut uploads = uploads(1);
        let physical = uploads.reserve().unwrap();
        assert!(uploads.sending(7, None));
        assert!(!uploads.sending(7, None));
        uploads.finished(&7, false);
        assert!(uploads.reserve().is_none());
        drop(physical);
        assert!(uploads.reserve().is_some());
    }

    #[test]
    fn changed_keys_cannot_bypass_the_shared_physical_cap() {
        let mut uploads = uploads(2);
        let first = uploads.reserve().unwrap();
        let second = uploads.reserve().unwrap();
        assert!(uploads.sending(1, None));
        assert!(uploads.sending(2, None));
        uploads.finished(&1, false);
        assert!(uploads.sending(3, None));
        assert!(uploads.reserve().is_none());
        drop(first);
        assert!(uploads.reserve().is_some());
        drop(second);
    }

    #[test]
    fn state_teardown_cannot_free_credit_owned_by_a_worker_or_writer() {
        let uploads = uploads(1);
        let physical = uploads.reserve().unwrap();
        let slots = Arc::clone(&uploads.slots);
        drop(uploads);
        assert_eq!(slots.available_permits(), 0);
        drop(physical);
        assert_eq!(slots.available_permits(), 1);
    }
}
