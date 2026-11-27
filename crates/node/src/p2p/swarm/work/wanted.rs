//! Tracks when finality requests a block, when it enters the admission queue
//! and when admission completes. The logs include retries.

use std::collections::HashMap;
use std::time::{Duration, Instant};
use tenrai_primitives::Hash384;

/// Bound tracking across proposals, each of which can name a few hundred blocks.
const MAX_TRACKED: usize = 1_024;
const FORGET_AFTER: Duration = Duration::from_secs(60);

/// Delay or fallback recorded while admitting a wanted block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Detour {
    /// Requested transactions missing from the compact block.
    Incomplete,
    /// The engine was busy.
    Busy,
    /// Waiting for the block's anchor cut.
    Early,
    /// Requested the full block as well as its missing transactions.
    Whole,
}

/// Counts of delays and fallbacks for a wanted block.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Detours {
    pub(super) incomplete: u32,
    pub(super) busy: u32,
    pub(super) early: u32,
    pub(super) whole: u32,
}

#[derive(Default)]
pub(super) struct WantedTimeline {
    wanted: HashMap<Hash384, Instant>,
    queued: HashMap<Hash384, Instant>,
    detours: HashMap<Hash384, Detours>,
}

/// How long one wanted block took: in all, since it was queued for admission, and its detours.
pub(super) struct WantedTimes {
    pub(super) total: Duration,
    pub(super) since_queued: Option<Duration>,
    pub(super) detours: Detours,
}

impl WantedTimeline {
    /// The first time the finality asked for `id` counts.
    pub(super) fn wanted(&mut self, id: Hash384, now: Instant) {
        if self.wanted.len() >= MAX_TRACKED {
            self.wanted
                .retain(|_, since| now.saturating_duration_since(*since) < FORGET_AFTER);
            let wanted = &self.wanted;
            self.queued.retain(|queued, _| wanted.contains_key(queued));
            self.detours
                .retain(|detoured, _| wanted.contains_key(detoured));
        }
        if self.wanted.len() < MAX_TRACKED {
            self.wanted.entry(id).or_insert(now);
        }
    }

    pub(super) fn queued(&mut self, id: Hash384, now: Instant) {
        if self.wanted.contains_key(&id) {
            self.queued.entry(id).or_insert(now);
        }
    }

    pub(super) fn detour(&mut self, id: Hash384, detour: Detour) {
        if !self.wanted.contains_key(&id) {
            return;
        }
        let detours = self.detours.entry(id).or_default();
        let count = match detour {
            Detour::Incomplete => &mut detours.incomplete,
            Detour::Busy => &mut detours.busy,
            Detour::Early => &mut detours.early,
            Detour::Whole => &mut detours.whole,
        };
        *count = count.saturating_add(1);
    }

    pub(super) fn admitted(&mut self, id: Hash384, now: Instant) -> Option<WantedTimes> {
        let since = self.wanted.remove(&id)?;
        let queued = self.queued.remove(&id);
        Some(WantedTimes {
            total: now.saturating_duration_since(since),
            since_queued: queued.map(|at| now.saturating_duration_since(at)),
            detours: self.detours.remove(&id).unwrap_or_default(),
        })
    }
}

#[cfg(test)]
#[path = "../tests/work/wanted_timeline.rs"]
mod tests;
