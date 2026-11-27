//! Runtime signing availability. Polling and reads never renew an unlock lease.
use anyhow::{Result, anyhow, bail};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use tenrai_primitives::SpendLock;
use tenrai_wallet::Wallet;

#[derive(Debug)]
pub(crate) struct WalletLocked;
impl std::fmt::Display for WalletLocked {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "wallet is locked or its unlock lease expired; explicitly unlock it before signing",
        )
    }
}
impl std::error::Error for WalletLocked {}

#[derive(Debug)]
pub(crate) struct SigningGate {
    locked: AtomicBool,
    generation: AtomicU64,
    deadline: Mutex<Option<Instant>>,
}

impl SigningGate {
    fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            deadline: Mutex::new(None),
        }
    }

    pub(crate) fn lock(&self) {
        self.locked.store(true, Ordering::SeqCst);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    fn unlock(&self, lease: Option<Duration>) -> Result<()> {
        let new_deadline = match lease {
            None => None,
            Some(duration) if duration.is_zero() || duration > Duration::from_secs(86400) => {
                bail!("unlock lease must be positive and no longer than86400 seconds")
            }
            Some(duration) => Some(Instant::now().checked_add(duration).ok_or_else(|| {
                anyhow!("unlock lease cannot be represented by the monotonic clock")
            })?),
        };
        let mut deadline = self
            .deadline
            .lock()
            .map_err(|_| anyhow!("wallet signing state is poisoned"))?;
        *deadline = new_deadline;
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.locked.store(false, Ordering::SeqCst);
        Ok(())
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.locked.load(Ordering::SeqCst) {
            return Err(WalletLocked.into());
        }
        let expired = self
            .deadline
            .lock()
            .map_err(|_| anyhow!("wallet signing state is poisoned"))?
            .is_some_and(|deadline| Instant::now() >= deadline);
        if expired {
            self.lock();
            return Err(WalletLocked.into());
        }
        Ok(())
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.check().is_err()
    }

    pub(crate) fn remaining_seconds(&self) -> Option<u64> {
        if self.is_locked() {
            return Some(0);
        }
        self.deadline
            .lock()
            .ok()?
            .map(|deadline| deadline.saturating_duration_since(Instant::now()).as_secs())
    }
}

#[derive(Clone)]
pub(crate) struct SigningPermit {
    gate: Arc<SigningGate>,
    generation: u64,
}

impl SigningPermit {
    pub(crate) fn check(&self) -> Result<()> {
        self.gate.check()?;
        if self.generation != self.gate.generation.load(Ordering::SeqCst) {
            bail!("wallet signing state changed during the operation; start it again explicitly");
        }
        Ok(())
    }
}

pub(crate) struct SigningWallet {
    value: Option<Wallet>,
    owner: SpendLock,
    gate: Arc<SigningGate>,
}

impl SigningWallet {
    pub(crate) fn new(wallet: Wallet) -> Self {
        Self {
            owner: wallet.lock(),
            value: Some(wallet),
            gate: Arc::new(SigningGate::new()),
        }
    }

    pub(crate) fn gate(&self) -> Arc<SigningGate> {
        Arc::clone(&self.gate)
    }

    pub(crate) fn get(&self) -> Result<&Wallet> {
        self.gate.check()?;
        self.value.as_ref().ok_or_else(|| WalletLocked.into())
    }

    pub(crate) fn permit(&self) -> Result<SigningPermit> {
        self.get()?;
        let permit = SigningPermit {
            gate: Arc::clone(&self.gate),
            generation: self.gate.generation.load(Ordering::SeqCst),
        };
        permit.check()?;
        Ok(permit)
    }

    pub(crate) fn lock(&mut self) {
        self.gate.lock();
        self.value.take();
    }

    pub(crate) fn expire(&mut self) {
        if self.gate.is_locked() {
            self.value.take();
        }
    }

    pub(crate) fn set_lease(&self, lease: Option<Duration>) -> Result<()> {
        self.get()?;
        self.gate.unlock(lease)
    }

    pub(crate) fn restore(&mut self, wallet: Wallet, lease: Option<Duration>) -> Result<()> {
        if wallet.lock() != self.owner {
            bail!("the password/passphrase opens a different wallet");
        }
        self.value = Some(wallet);
        if let Err(error) = self.gate.unlock(lease) {
            self.gate.lock();
            self.value.take();
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
