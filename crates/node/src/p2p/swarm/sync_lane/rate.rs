use super::session::{PeerSession, WORK_REQUEST_WINDOW};
use libp2p::PeerId;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tracing::debug;

/// A peer owes at most the bodies it delivers in this time, so that a request to it is answered
/// within a few seconds however slow its link is.
const OWED_DELIVERY: Duration = Duration::from_secs(2);
/// Bodies a peer may owe whatever its rate, so that a slow one still serves and is measured.
pub(super) const MIN_OWED_BODIES: usize = 4;
/// The most bodies a peer may owe: its whole request window.
const MAX_OWED_BODIES: usize = WORK_REQUEST_WINDOW * PeerSession::bodies_per_request();
/// A request is asked of another peer as well after twice the time its peer's rate lets expect,
/// within these bounds, and its bodies go back to the queue for any peer after four times that,
/// within the second pair. A peer that delivers slowly but steadily is never asked twice, and
/// one that stopped delivering is passed over after twenty seconds at most.
const HEDGE_AFTER: (Duration, Duration) = (Duration::from_secs(2), Duration::from_secs(8));
const STUCK_AFTER: (Duration, Duration) = (Duration::from_secs(6), Duration::from_secs(20));
/// Assumed of a peer that has not answered yet, and of a body before any arrived.
const ASSUMED_RATE: f64 = 256.0 * 1_024.0;
const ASSUMED_BODY_BYTES: f64 = 16.0 * 1_024.0;
/// The wait for an answer besides its transfer where the session measured no ping yet.
const ASSUMED_ROUND_TRIP: Duration = Duration::from_millis(500);
/// A header besides the payload length it names, about.
pub(super) const HEADER_BYTES: u64 = 512;
/// Exponential smoothing weight retained from the previous totals.
const KEEP: f64 = 0.75;

/// Per-peer delivery estimates for request windows and deadlines.
/// Sample only while requests are outstanding. Smooth bytes and elapsed time
/// separately so batched replies do not inflate the estimate.
#[derive(Default)]
pub(super) struct SyncRates {
    peers: HashMap<PeerId, Delivery>,
    body_bytes: f64,
    bodies: f64,
}

#[derive(Default)]
struct Delivery {
    bytes: f64,
    busy_seconds: f64,
    /// Since when the next answer counts: the request that found none open, or the last answer.
    since: Option<Instant>,
}

/// When an open body request is late: the time to ask another peer for its bodies as well,
/// and the time to take them back from it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SyncBodyDue {
    pub(super) hedge: Instant,
    pub(super) stuck: Instant,
}

impl SyncBodyDue {
    /// The shortest waits, for a request that went out at `sent` without a measure.
    pub(super) fn earliest(sent: Instant) -> Self {
        Self {
            hedge: sent + HEDGE_AFTER.0,
            stuck: sent + STUCK_AFTER.0,
        }
    }
}

impl SyncRates {
    /// A body request went out to `peer`.
    pub(super) fn sent(&mut self, peer: PeerId, now: Instant) {
        self.peers.entry(peer).or_default().since.get_or_insert(now);
    }

    /// Update the peer's rate estimate from a completed request, including empty
    /// replies. Bound the effect of a long stall by the expected service time.
    pub(super) fn ended(
        &mut self,
        peer: PeerId,
        bodies: usize,
        bytes: u64,
        still_open: bool,
        now: Instant,
    ) {
        let Some(delivery) = self.peers.get_mut(&peer) else {
            return;
        };
        if let Some(since) = delivery.since {
            let busy = now.saturating_duration_since(since).as_secs_f64();
            let weight = (OWED_DELIVERY.as_secs_f64() / busy).min(1.0);
            delivery.bytes = delivery.bytes * KEEP + bytes as f64 * weight;
            delivery.busy_seconds = delivery.busy_seconds * KEEP + busy * weight;
        }
        delivery.since = still_open.then_some(now);
        if bodies > 0 {
            self.body_bytes = self.body_bytes * KEEP + bytes as f64;
            self.bodies = self.bodies * KEEP + bodies as f64;
        }
    }

    pub(super) fn forget(&mut self, peer: &PeerId) {
        self.peers.remove(peer);
    }

    /// Bytes a second `peer` delivered while it owed bodies; none before its first request ended.
    pub(super) fn rate(&self, peer: &PeerId) -> Option<f64> {
        let delivery = self.peers.get(peer)?;
        (delivery.busy_seconds > 0.0).then(|| delivery.bytes / delivery.busy_seconds)
    }

    /// The size of a body, about.
    pub(super) fn body_bytes(&self) -> f64 {
        if self.bodies > 0.0 {
            (self.body_bytes / self.bodies).max(1.0)
        } else {
            ASSUMED_BODY_BYTES
        }
    }

    /// How many bodies `peer` may owe at once. One that has not answered yet gets one full
    /// request, so that its first answer measures it.
    pub(super) fn owed_limit(&self, peer: &PeerId) -> usize {
        let Some(rate) = self.rate(peer) else {
            return PeerSession::bodies_per_request();
        };
        let bodies = (rate * OWED_DELIVERY.as_secs_f64() / self.body_bytes()).round();
        // A float cast saturates, and a rate of no bytes gives the least.
        (bodies as usize).clamp(MIN_OWED_BODIES, MAX_OWED_BODIES)
    }

    /// Bodies `peer` may still be asked for while it owes `owed`; none once less than a small
    /// request is left, unless it owes nothing at all.
    pub(super) fn allowance(&self, peer: &PeerId, owed: usize) -> usize {
        let left = self.owed_limit(peer).saturating_sub(owed);
        if owed > 0 && left < MIN_OWED_BODIES {
            0
        } else {
            left
        }
    }

    /// When a request for `bodies` bodies that goes to `peer` at `sent`, behind `owed` bodies
    /// the peer still owes, is late.
    pub(super) fn due(
        &self,
        peer: &PeerId,
        owed: usize,
        bodies: usize,
        round_trip: Option<Duration>,
        sent: Instant,
    ) -> SyncBodyDue {
        let expected = self.expected_delivery(peer, owed.saturating_add(bodies), round_trip);
        let wait = |multiple, (least, most): (Duration, Duration)| {
            expected.saturating_mul(multiple).clamp(least, most)
        };
        SyncBodyDue {
            hedge: sent + wait(2, HEDGE_AFTER),
            stuck: sent + wait(4, STUCK_AFTER),
        }
    }

    fn expected_delivery(
        &self,
        peer: &PeerId,
        bodies: usize,
        round_trip: Option<Duration>,
    ) -> Duration {
        let rate = self.rate(peer).unwrap_or(ASSUMED_RATE);
        let transfer = Duration::try_from_secs_f64(self.body_bytes() * bodies as f64 / rate)
            .unwrap_or(Duration::MAX);
        round_trip
            .unwrap_or(ASSUMED_ROUND_TRIP)
            .saturating_add(transfer)
    }

    pub(super) fn report(&self) {
        let body_bytes = self.body_bytes() as u64;
        for peer in self.peers.keys() {
            debug!(
                peer = %peer,
                rate_kib_s = self.rate(peer).map(|rate| rate as u64 / 1_024),
                owed_limit = self.owed_limit(peer),
                body_bytes,
                "public swarm sync delivery by peer"
            );
        }
    }
}

/// The parts of `queued` bodies that peers allowed `allowances` take: each in proportion to its
/// allowance, so that all of them finish about together, never more than its allowance and,
/// where it allows that many, at least a small request.
pub(super) fn shares(queued: usize, allowances: &[usize]) -> Vec<usize> {
    let total = allowances.iter().sum::<usize>();
    allowances
        .iter()
        .map(|allowance| {
            if total == 0 {
                return 0;
            }
            let part = queued.saturating_mul(*allowance).div_ceil(total);
            part.max(MIN_OWED_BODIES).min(*allowance)
        })
        .collect()
}

#[cfg(test)]
#[path = "../tests/sync/sync_rate.rs"]
mod tests;
