use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{
    Condvar, LockResult, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    TryLockError, TryLockResult,
};

pub struct EngineLock<T> {
    inner: RwLock<T>,
    install_turn: bool,
    /// Writers waiting with `write_first`; while there are any, other takers wait.
    first: AtomicUsize,
    /// Writers in `write_first`, waiting for the lock or holding it.
    installs: AtomicUsize,
    turn: Mutex<()>,
    taken: Condvar,
}

impl<T> EngineLock<T> {
    pub fn new(value: T) -> Self {
        Self::with_install_turn(value, installs_go_first())
    }

    fn with_install_turn(value: T, install_turn: bool) -> Self {
        Self {
            inner: RwLock::new(value),
            install_turn,
            first: AtomicUsize::new(0),
            installs: AtomicUsize::new(0),
            turn: Mutex::new(()),
            taken: Condvar::new(),
        }
    }

    pub fn read(&self) -> LockResult<RwLockReadGuard<'_, T>> {
        self.after_first();
        self.inner.read()
    }

    pub fn write(&self) -> LockResult<RwLockWriteGuard<'_, T>> {
        self.after_first();
        self.inner.write()
    }

    pub fn try_read(&self) -> TryLockResult<RwLockReadGuard<'_, T>> {
        if self.first.load(Ordering::Acquire) > 0 {
            return Err(TryLockError::WouldBlock);
        }
        self.inner.try_read()
    }

    pub fn try_write(&self) -> TryLockResult<RwLockWriteGuard<'_, T>> {
        if self.first.load(Ordering::Acquire) > 0 {
            return Err(TryLockError::WouldBlock);
        }
        self.inner.try_write()
    }

    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    /// Writes ahead of every other taker: for the install of a cut, which the chain waits on.
    pub fn write_first(&self) -> LockResult<InstallGuard<'_, T>> {
        self.installs.fetch_add(1, Ordering::AcqRel);
        let install = InstallEnds(&self.installs);
        let taken = if self.install_turn {
            self.first.fetch_add(1, Ordering::AcqRel);
            let _turn_ends = TurnEnds(self);
            self.inner.write()
        } else {
            self.inner.write()
        };
        match taken {
            Ok(guard) => Ok(InstallGuard {
                guard,
                _install: install,
            }),
            Err(poisoned) => Err(PoisonError::new(InstallGuard {
                guard: poisoned.into_inner(),
                _install: install,
            })),
        }
    }

    /// Whether a cut install waits for the lock or holds it, so that work which can wait does
    /// not stand in line behind it.
    pub fn installing(&self) -> bool {
        self.installs.load(Ordering::Acquire) > 0
    }

    fn after_first(&self) {
        if self.first.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        while self.first.load(Ordering::Acquire) > 0 {
            turn = self
                .taken
                .wait(turn)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// The lock as `write_first` took it; the install counts until it is let go.
pub struct InstallGuard<'a, T> {
    guard: RwLockWriteGuard<'a, T>,
    _install: InstallEnds<'a>,
}

impl<T> Deref for InstallGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for InstallGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

struct InstallEnds<'a>(&'a AtomicUsize);

impl Drop for InstallEnds<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TurnEnds<'a, T>(&'a EngineLock<T>);

impl<T> Drop for TurnEnds<'_, T> {
    fn drop(&mut self) {
        self.0.first.fetch_sub(1, Ordering::AcqRel);
        // Under the turn, so a taker cannot miss this between its check and its wait.
        drop(self.0.turn.lock().unwrap_or_else(PoisonError::into_inner));
        self.0.taken.notify_all();
    }
}

// Experimental and off: only a measurement turns it on.
fn installs_go_first() -> bool {
    static FIRST: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FIRST.get_or_init(|| {
        tenrai_traidag_storage::measurement("TENRAI_ENGINE_LOCK_INSTALL_FIRST").is_some()
    })
}

#[cfg(test)]
#[path = "../tests/engine_lock.rs"]
mod tests;
