use super::{StoreError, corrupt};
use crate::{CertifiedCutInstallLimits, PruningPolicy};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tenrai_primitives::Hash384;
use tenrai_traidag::{GenesisDescriptor, RuleSchedule};

mod acknowledgments;
pub(super) use acknowledgments::AckQueue;
mod codec;
mod store;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod tests;

const MAX_TRANSFERS: usize = 8;
const MAX_PINNED_PACKAGES: usize = 2;
const IDLE_LIMIT: Duration = Duration::from_secs(5 * 60);
const HARD_LIMIT_SECONDS: u64 = 24 * 60 * 60;
const PROGRESS_WRITE_BYTES: u64 = 16 * 1024 * 1024;
/// Serialized batch bytes, conservatively including state/index writes that are not pinned.
/// Blob GC, compaction overlap and immutable package directories need their own disk reserves.
const MAX_EXTRA_HISTORY_BYTES: u64 = 128 * 1024 * 1024 * 1024;

#[derive(Clone, Copy)]
struct Policy {
    genesis: GenesisDescriptor,
    raw: PruningPolicy,
    compact: PruningPolicy,
    maximum_cut_bytes: u64,
    hard_height_span: u64,
}

impl Policy {
    fn new(
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        raw: PruningPolicy,
        compact: PruningPolicy,
    ) -> Result<Self, StoreError> {
        let maximum_cut_bytes = CertifiedCutInstallLimits::for_rules(rules)
            .map_err(|_| corrupt())?
            .commit_budget()
            .maximum()
            .bytes();
        let cadence = u64::from(
            rules
                .widest()
                .operating_work()
                .rate()
                .target_cut_interval_millis(),
        );
        if cadence == 0 || maximum_cut_bytes == 0 {
            return Err(corrupt());
        }
        Ok(Self {
            genesis,
            raw,
            compact,
            maximum_cut_bytes,
            hard_height_span: (HARD_LIMIT_SECONDS * 1_000).div_ceil(cadence),
        })
    }

    fn within_history_budget(self, head: u64, raw_floor: u64, compact_floor: u64) -> bool {
        self.raw
            .target_floor(head)
            .saturating_sub(raw_floor)
            .max(
                self.compact
                    .target_floor(head)
                    .saturating_sub(compact_floor),
            )
            .checked_mul(self.maximum_cut_bytes)
            .is_some_and(|bytes| bytes <= MAX_EXTRA_HISTORY_BYTES)
    }
}

#[derive(Clone)]
struct Pin {
    identity: [u8; 32],
    height: u64,
    manifest: Hash384,
    tail_floor: u64,
    tail_started: bool,
    issued: u64,
    expires: u64,
    height_deadline: u64,
    persisted_progress: u64,
    high_water: u64,
    uncommitted_bytes: u64,
    last_progress: Option<Instant>,
}

impl Pin {
    fn live(&self, policy: Policy, head: u64, unix: u64, now: Instant) -> bool {
        unix >= self.issued
            && unix < self.expires
            && head < self.height_deadline
            && self
                .last_progress
                .is_some_and(|last| now.saturating_duration_since(last) < IDLE_LIMIT)
            && policy.within_history_budget(head, self.tail_floor, self.compact_floor())
    }

    fn compact_floor(&self) -> u64 {
        if self.tail_started {
            self.tail_floor.saturating_sub(1)
        } else {
            self.height
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct TransferPins {
    policy: Option<Policy>,
    entries: Vec<Pin>,
}

impl TransferPins {
    pub(super) fn reject(&mut self, height: u64, manifest: Hash384) {
        for pin in &mut self.entries {
            if !pin.tail_started && pin.height == height && pin.manifest == manifest {
                pin.last_progress = None;
            }
        }
    }

    pub(super) fn caps(&self, head: u64, unix: u64, now: Instant) -> (Option<u64>, Option<u64>) {
        let Some(policy) = self.policy else {
            return (None, None);
        };
        self.entries
            .iter()
            .filter(|pin| pin.live(policy, head, unix, now))
            .fold((None, None), |(raw, compact), pin| {
                (
                    Some(raw.map_or(pin.tail_floor, |old: u64| old.min(pin.tail_floor))),
                    Some(
                        compact
                            .map_or(pin.compact_floor(), |old: u64| old.min(pin.compact_floor())),
                    ),
                )
            })
    }

    fn packages(&self, head: u64, unix: u64, now: Instant) -> Vec<u64> {
        let Some(policy) = self.policy else {
            return Vec::new();
        };
        let mut heights = self
            .entries
            .iter()
            .filter(|pin| !pin.tail_started && pin.live(policy, head, unix, now))
            .map(|pin| pin.height)
            .collect::<Vec<_>>();
        heights.sort_unstable();
        heights.dedup();
        heights
    }

    #[allow(clippy::too_many_arguments)]
    fn begin(
        &mut self,
        identity: [u8; 32],
        height: u64,
        manifest: Hash384,
        head: u64,
        unix: u64,
        now: Instant,
    ) -> Result<bool, StoreError> {
        let Some(policy) = self.policy else {
            return Ok(false);
        };
        let tail_floor = height.checked_add(1).ok_or_else(corrupt)?;
        if height > head || !policy.within_history_budget(head, tail_floor, height) {
            return Ok(false);
        }
        if let Some(existing) = self.entries.iter().find(|pin| pin.identity == identity)
            && existing.height == height
            && existing.manifest == manifest
        {
            // Replaying the same package never creates a new hard or idle deadline.
            return Ok(existing.live(policy, head, unix, now));
        }
        let packages = self.packages(head, unix, now);
        if !packages.contains(&height) && packages.len() == MAX_PINNED_PACKAGES {
            return Ok(false);
        }
        let existing = self.entries.iter().position(|pin| pin.identity == identity);
        let slot = existing.or_else(|| {
            (self.entries.len() == MAX_TRANSFERS)
                .then(|| {
                    self.entries
                        .iter()
                        .enumerate()
                        .filter(|(_, pin)| !pin.live(policy, head, unix, now))
                        .min_by_key(|(_, pin)| pin.issued)
                        .map(|(index, _)| index)
                })
                .flatten()
        });
        if self.entries.len() == MAX_TRANSFERS && slot.is_none() {
            return Ok(false);
        }
        let pin = Pin {
            identity,
            height,
            manifest,
            tail_floor,
            tail_started: false,
            issued: unix,
            expires: unix.checked_add(HARD_LIMIT_SECONDS).ok_or_else(corrupt)?,
            height_deadline: head
                .checked_add(policy.hard_height_span)
                .ok_or_else(corrupt)?,
            persisted_progress: unix,
            high_water: 0,
            uncommitted_bytes: 0,
            last_progress: Some(now),
        };
        if let Some(slot) = slot {
            self.entries[slot] = pin;
        } else {
            self.entries.push(pin);
        }
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn progress(
        &mut self,
        identity: [u8; 32],
        height: u64,
        manifest: Hash384,
        marker: u64,
        bytes: u64,
        head: u64,
        unix: u64,
        now: Instant,
    ) -> Result<bool, StoreError> {
        let Some(policy) = self.policy else {
            return Ok(false);
        };
        let Some(pin) = self.entries.iter_mut().find(|pin| {
            pin.identity == identity && pin.height == height && pin.manifest == manifest
        }) else {
            return Ok(false);
        };
        if !pin.live(policy, head, unix, now) || pin.tail_started || marker <= pin.high_water {
            return Ok(false);
        }
        pin.high_water = marker;
        // Skipping offsets earns only the actual successfully served bytes.
        pin.uncommitted_bytes = pin
            .uncommitted_bytes
            .checked_add(bytes)
            .ok_or_else(corrupt)?;
        if pin.uncommitted_bytes < PROGRESS_WRITE_BYTES {
            return Ok(false);
        }
        pin.uncommitted_bytes = 0;
        pin.persisted_progress = unix;
        pin.last_progress = Some(now);
        Ok(true)
    }

    fn acknowledge(
        &mut self,
        identity: [u8; 32],
        durable_height: u64,
        head: u64,
        unix: u64,
        now: Instant,
    ) -> bool {
        let Some(policy) = self.policy else {
            return false;
        };
        let Some(pin) = self.entries.iter_mut().find(|pin| pin.identity == identity) else {
            return false;
        };
        if !pin.live(policy, head, unix, now)
            || durable_height < pin.height
            || durable_height > head
            || (pin.tail_started && durable_height < pin.tail_floor)
        {
            return false;
        }
        pin.tail_started = true;
        pin.tail_floor = durable_height.saturating_add(1);
        pin.persisted_progress = unix;
        pin.last_progress = Some(now);
        true
    }
}

fn unix_seconds() -> Result<u64, StoreError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| corrupt())
}
