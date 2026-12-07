//! Opt-in block tracing for the local mining-control API.

use std::{
    fmt::{self, Write as _},
    sync::{
        PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tenrai_primitives::Hash384;
use tokio::sync::mpsc;

/// Lines waiting for the client; past this they are counted as lost so the node never waits.
const BACKLOG: usize = 200_000;
/// Hex digits of a block ID in a line, enough to tell the blocks of days apart.
const ID_DIGITS: usize = 24;

static ON: AtomicBool = AtomicBool::new(false);
static LOST: AtomicU64 = AtomicU64::new(0);
static SINK: RwLock<Option<mpsc::Sender<String>>> = RwLock::new(None);

/// Where a block is when an event is written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    /// A miner or pool handed it to the API; the answer follows.
    Submitted,
    /// A peer announced it.
    Announced,
    /// Queued for admission behind other relayed work.
    Queued,
    /// The queue had no room; it is asked for again later.
    Deferred,
    /// It left the admission queue for a check.
    Taken,
    /// The steps of one admission check and what each took, in microseconds.
    Checked,
    /// The admission check ended; accepted or the reason it was not.
    Admitted,
    /// Sent on to peers.
    Relayed,
    /// A committee member reported that it holds the block.
    HeldBy,
    /// A local availability proposal left it out, and why.
    Skipped,
    /// A local availability proposal named it.
    Named,
    /// A certified availability receipt names it.
    Certified,
    /// A finalized cut registered it.
    Registered,
    /// A finalized cut executed it.
    Executed,
    /// It left the pool without being registered, and why.
    Dropped,
}

impl Stage {
    const fn name(self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Announced => "announced",
            Self::Queued => "queued",
            Self::Deferred => "deferred",
            Self::Taken => "taken",
            Self::Checked => "checked",
            Self::Admitted => "admitted",
            Self::Relayed => "relayed",
            Self::HeldBy => "held_by",
            Self::Skipped => "skipped",
            Self::Named => "named",
            Self::Certified => "certified",
            Self::Registered => "registered",
            Self::Executed => "executed",
            Self::Dropped => "dropped",
        }
    }
}

/// Whether a client traces; call sites that need work to describe an event ask first.
#[inline]
pub(crate) fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Writes `<unix millis> <block> <stage> <detail>` for the tracing client, if there is one.
pub(crate) fn note(block: &Hash384, stage: Stage, detail: fmt::Arguments<'_>) {
    if !on() {
        return;
    }
    let mut line = String::with_capacity(96);
    let hex = block.to_hex();
    let _ = writeln!(
        line,
        "{} {} {} {detail}",
        unix_millis(),
        &hex[..ID_DIGITS.min(hex.len())],
        stage.name()
    );
    send(line);
}

fn send(line: String) {
    let sink = SINK.read().unwrap_or_else(PoisonError::into_inner);
    if let Some(sender) = sink.as_ref()
        && sender.try_send(line).is_err()
    {
        LOST.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis())
}

/// The events of one tracing client; tracing stops when it is dropped.
pub(crate) struct Subscription {
    receiver: mpsc::Receiver<String>,
}

/// Starts tracing for one client; `None` while another one traces.
pub(crate) fn subscribe() -> Option<Subscription> {
    subscribe_with(BACKLOG)
}

fn subscribe_with(backlog: usize) -> Option<Subscription> {
    let mut sink = SINK.write().unwrap_or_else(PoisonError::into_inner);
    if sink.is_some() {
        return None;
    }
    let (sender, receiver) = mpsc::channel(backlog);
    *sink = Some(sender);
    LOST.store(0, Ordering::Relaxed);
    ON.store(true, Ordering::Release);
    Some(Subscription { receiver })
}

impl Subscription {
    /// Up to `most` lines in one piece, waiting for the first.
    pub(crate) async fn next_batch(&mut self, most: usize) -> Option<String> {
        let mut batch = self.receiver.recv().await?;
        for _ in 1..most {
            match self.receiver.try_recv() {
                Ok(line) => batch.push_str(&line),
                Err(_) => break,
            }
        }
        Some(batch)
    }

    /// Lines that found the backlog full since tracing began.
    pub(crate) fn lost(&self) -> u64 {
        LOST.load(Ordering::Relaxed)
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        ON.store(false, Ordering::Release);
        *SINK.write().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// The last six characters of a peer or member, enough to tell the few apart in one trace.
pub(crate) fn short(text: &str) -> &str {
    text.char_indices()
        .rev()
        .nth(5)
        .map_or(text, |(start, _)| &text[start..])
}

#[path = "block_trace_steps.rs"]
mod steps;
pub(crate) use steps::{Steps, add, mark, note_lock};

#[cfg(test)]
#[path = "block_trace_tests.rs"]
mod tests;
