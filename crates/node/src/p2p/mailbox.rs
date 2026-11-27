use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::mpsc;

/// Delivery errors shared by bounded local protocol lanes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MailboxError {
    Unavailable,
    Full,
}

/// A queue item that releases its byte reservation after consumption.
pub(crate) struct Queued<T> {
    value: T,
    _permit: BytePermit,
}

impl<T> Queued<T> {
    pub(crate) fn into_inner(self) -> T {
        self.value
    }
}

/// A single-consumer mailbox with item and byte limits.
#[derive(Clone)]
pub(crate) struct ByteMailbox<T> {
    sender: mpsc::Sender<Queued<T>>,
    receiver: Arc<Mutex<Option<mpsc::Receiver<Queued<T>>>>>,
    active: Arc<AtomicBool>,
    budget: Arc<ByteBudget>,
}

impl<T> ByteMailbox<T> {
    pub(crate) fn new(items: usize, bytes: usize, active: bool) -> Self {
        let (sender, receiver) = mpsc::channel(items);
        Self {
            sender,
            receiver: Arc::new(Mutex::new(Some(receiver))),
            active: Arc::new(AtomicBool::new(active)),
            budget: Arc::new(ByteBudget::new(bytes)),
        }
    }

    pub(crate) fn take_receiver(&self) -> Option<mpsc::Receiver<Queued<T>>> {
        let receiver = self.receiver.lock().ok()?.take()?;
        self.active.store(true, Ordering::Release);
        Some(receiver)
    }

    pub(crate) fn try_send(&self, value: T, bytes: usize) -> Result<(), MailboxError> {
        if !self.active.load(Ordering::Acquire) {
            return Err(MailboxError::Unavailable);
        }
        let permit = self.budget.try_reserve(bytes).ok_or(MailboxError::Full)?;
        match self.sender.try_send(Queued {
            value,
            _permit: permit,
        }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(MailboxError::Full),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(MailboxError::Unavailable),
        }
    }
}

struct ByteBudget {
    limit: usize,
    used: AtomicUsize,
}

impl ByteBudget {
    const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
        }
    }

    fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<BytePermit> {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            let next = used.checked_add(bytes)?;
            if next > self.limit {
                return None;
            }
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(BytePermit {
                        budget: self.clone(),
                        bytes,
                    });
                }
                Err(observed) => used = observed,
            }
        }
    }
}

struct BytePermit {
    budget: Arc<ByteBudget>,
    bytes: usize,
}

impl Drop for BytePermit {
    fn drop(&mut self) {
        let previous = self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
        debug_assert!(previous >= self.bytes, "mailbox queue budget underflowed");
    }
}

#[cfg(test)]
#[path = "tests/transport/mailbox.rs"]
mod tests;
