use super::serve_budget::ByteBudget;
use crate::p2p::node_auth::NodeIdentityId;
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

const MAX_TRACKED_IDENTITIES: usize = 4_096;
// Allow a syncing peer its body request window, one cut range
// and one request for work needed by local finality.
const MAX_IN_FLIGHT_PER_IDENTITY: usize = super::session::WORK_REQUEST_WINDOW + 2;
// A validator answers two syncing peers one request at a time, so serving never slows consensus.
const VALIDATOR_HISTORY_WORKERS: usize = 2;
const VALIDATOR_HISTORY_WORKERS_PER_IDENTITY: usize = 1;
// Seeds and full nodes are there to serve history: a whole request window per peer.
const HISTORY_WORKERS: usize = 8;
const HISTORY_WORKERS_PER_IDENTITY: usize = super::session::WORK_REQUEST_WINDOW;
// A response budget refills over one minute, so retaining it for two windows
// prevents reconnects from creating a new burst without retaining stale state.
const IDLE_RETENTION: Duration = Duration::from_secs(2 * 60);

struct Entry {
    response_bytes: ByteBudget,
    requests: ByteBudget,
    in_flight: usize,
    touched_at: Instant,
}

/// Keep each authenticated peer's serving budget across reconnects.
/// Global worker and byte limits bound aggregate use.
pub(super) struct SyncServeBudget {
    response_bytes: usize,
    response_refill_bytes: usize,
    requests: usize,
    entries: HashMap<NodeIdentityId, Entry>,
    max_entries: usize,
    max_in_flight: usize,
    idle_retention: Duration,
}

/// Bounded worker lane for authenticated history reads.
pub(super) struct HistoricalServeWorkers {
    active: HashMap<NodeIdentityId, usize>,
    active_total: usize,
    max_active: usize,
    max_per_identity: usize,
}

impl HistoricalServeWorkers {
    pub(super) fn for_role(validator: bool) -> Self {
        if validator {
            Self::with_limits(
                VALIDATOR_HISTORY_WORKERS,
                VALIDATOR_HISTORY_WORKERS_PER_IDENTITY,
            )
        } else {
            Self::with_limits(HISTORY_WORKERS, HISTORY_WORKERS_PER_IDENTITY)
        }
    }

    pub(super) const fn capacity(&self) -> usize {
        self.max_active
    }

    fn with_limits(max_active: usize, max_per_identity: usize) -> Self {
        Self {
            active: HashMap::new(),
            active_total: 0,
            max_active: max_active.max(1),
            max_per_identity: max_per_identity.max(1),
        }
    }

    pub(super) fn reserve(&mut self, identity: NodeIdentityId) -> bool {
        if self.active_total >= self.max_active {
            return false;
        }
        let active = self.active.entry(identity).or_default();
        if *active >= self.max_per_identity {
            return false;
        }
        *active += 1;
        self.active_total += 1;
        true
    }

    /// Whether `reserve` would give this identity a worker now.
    pub(super) fn is_free(&self, identity: NodeIdentityId) -> bool {
        self.active_total < self.max_active
            && self.active.get(&identity).copied().unwrap_or(0) < self.max_per_identity
    }

    pub(super) fn release(&mut self, identity: NodeIdentityId) -> bool {
        let remove = {
            let Some(active) = self.active.get_mut(&identity) else {
                return false;
            };
            if *active == 0 || self.active_total == 0 {
                return false;
            }
            *active -= 1;
            *active == 0
        };
        self.active_total -= 1;
        if remove {
            self.active.remove(&identity);
        }
        true
    }
}

/// History requests that came while their identity had no free serve worker, oldest first.
/// Each is answered once a worker is free for it, so a syncing peer keeps its requests in flight
/// across the round trip while the serving side still reads one request per identity at a time.
pub(super) struct WaitingHistory<T> {
    waiting: VecDeque<(NodeIdentityId, T)>,
    per_identity: usize,
    total: usize,
}

impl<T> WaitingHistory<T> {
    pub(super) fn new(per_identity: usize, total: usize) -> Self {
        Self {
            waiting: VecDeque::new(),
            per_identity,
            total,
        }
    }

    /// Holds `request` unless this identity or the whole queue is full; gives it back then.
    pub(super) fn hold(&mut self, identity: NodeIdentityId, request: T) -> Result<(), T> {
        let held = self
            .waiting
            .iter()
            .filter(|(waiting, _)| *waiting == identity)
            .count();
        if held >= self.per_identity || self.waiting.len() >= self.total {
            return Err(request);
        }
        self.waiting.push_back((identity, request));
        Ok(())
    }

    /// The oldest held request whose identity `free` accepts.
    pub(super) fn take_next(&mut self, free: impl Fn(NodeIdentityId) -> bool) -> Option<T> {
        let index = self
            .waiting
            .iter()
            .position(|(identity, _)| free(*identity))?;
        self.waiting.remove(index).map(|(_, request)| request)
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        self.waiting.retain(|(_, request)| keep(request));
    }
}

impl SyncServeBudget {
    pub(super) fn new(response_bytes: usize, requests: u32) -> Self {
        Self::with_response_refill(response_bytes, response_bytes, requests)
    }

    pub(super) fn with_response_refill(
        response_bytes: usize,
        response_refill_bytes: usize,
        requests: u32,
    ) -> Self {
        Self::with_limits(
            response_bytes,
            response_refill_bytes,
            usize::try_from(requests).unwrap_or(usize::MAX),
            MAX_TRACKED_IDENTITIES,
            MAX_IN_FLIGHT_PER_IDENTITY,
            IDLE_RETENTION,
        )
    }

    fn with_limits(
        response_bytes: usize,
        response_refill_bytes: usize,
        requests: usize,
        max_entries: usize,
        max_in_flight: usize,
        idle_retention: Duration,
    ) -> Self {
        Self {
            response_bytes,
            response_refill_bytes,
            requests,
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            max_in_flight: max_in_flight.max(1),
            idle_retention,
        }
    }

    /// Charges every authenticated historical request, including busy retries.
    pub(super) fn admit_at(&mut self, identity: NodeIdentityId, now: Instant) -> bool {
        self.expire_at(now);
        if !self.entries.contains_key(&identity) {
            if self.entries.len() >= self.max_entries {
                return false;
            }
            self.entries.insert(
                identity,
                Entry {
                    response_bytes: ByteBudget::with_refill_at(
                        self.response_bytes,
                        self.response_refill_bytes,
                        now,
                    ),
                    requests: ByteBudget::with_refill_at(self.requests, self.requests, now),
                    in_flight: 0,
                    touched_at: now,
                },
            );
        }

        let entry = self
            .entries
            .get_mut(&identity)
            .expect("sync serving entry was inserted");
        let admitted = entry.requests.take_at(now, 1);
        entry.touched_at = now;
        admitted
    }

    /// Reserves one maximum-size response after the request was admitted.
    pub(super) fn reserve_at(
        &mut self,
        identity: NodeIdentityId,
        now: Instant,
        bytes: usize,
    ) -> bool {
        self.expire_at(now);
        let Some(entry) = self.entries.get_mut(&identity) else {
            return false;
        };
        if entry.in_flight >= self.max_in_flight || !entry.response_bytes.reserve_at(now, bytes) {
            return false;
        }
        entry.in_flight = entry.in_flight.saturating_add(1);
        entry.touched_at = now;
        true
    }

    /// Releases a reservation whose worker did not produce a response.
    pub(super) fn release_at(
        &mut self,
        identity: NodeIdentityId,
        now: Instant,
        bytes: usize,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(&identity) else {
            return false;
        };
        if entry.in_flight == 0 || !entry.response_bytes.release_at(now, bytes) {
            return false;
        }
        entry.in_flight -= 1;
        entry.touched_at = now;
        true
    }

    /// Settles a reservation against the encoded response size.
    pub(super) fn settle_at(
        &mut self,
        identity: NodeIdentityId,
        now: Instant,
        reserved: usize,
        actual: usize,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(&identity) else {
            return false;
        };
        if entry.in_flight == 0 || !entry.response_bytes.release_at(now, reserved) {
            return false;
        }
        entry.in_flight -= 1;
        entry.touched_at = now;
        actual <= reserved && entry.response_bytes.take_at(now, actual)
    }

    fn expire_at(&mut self, now: Instant) {
        let idle_retention = self.idle_retention;
        self.entries.retain(|_, entry| {
            entry.in_flight > 0 || now.saturating_duration_since(entry.touched_at) < idle_retention
        });
    }
}

#[cfg(test)]
#[path = "../tests/sync/sync_serve.rs"]
mod tests;
