//! The locks of the validator journals; measurement builds count how long a thread waits for one.

use std::sync::{LockResult, Mutex, MutexGuard};

#[derive(Default)]
pub(crate) struct JournalLock(Mutex<()>);

impl JournalLock {
    pub(crate) fn lock(&self) -> LockResult<MutexGuard<'_, ()>> {
        #[cfg(feature = "measurement")]
        let asked = std::time::Instant::now();
        let guard = self.0.lock();
        #[cfg(feature = "measurement")]
        super::step_probe::journal_lock_waited(asked.elapsed());
        guard
    }
}
