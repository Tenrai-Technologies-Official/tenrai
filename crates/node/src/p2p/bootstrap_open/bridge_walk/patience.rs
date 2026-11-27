//! Back off unreachable peers and retry empty rounds before using the best verified head.

use crate::p2p::bootstrap_sync::BootstrapTransportError;
use crate::p2p::bootstrap_wire::BootstrapResponse;
use libp2p::PeerId;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The wait after a peer could not be reached; it doubles with each further failure in a row.
const FIRST_UNREACHABLE_WAIT: Duration = Duration::from_secs(1);
/// The longest wait after a peer could not be reached.
const LONGEST_UNREACHABLE_WAIT: Duration = Duration::from_secs(30);
/// The wait after a peer refused a request, which it would refuse again.
const REJECTED_WAIT: Duration = Duration::from_secs(5 * 60);
/// How long a walk keeps asking for its next bridge while no peer answers at all.
pub(super) const UNANSWERED_PATIENCE: Duration = Duration::from_secs(120);

/// The wait after the `failures`-th failure in a row.
fn backoff(failures: u32) -> Duration {
    FIRST_UNREACHABLE_WAIT
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(LONGEST_UNREACHABLE_WAIT)
}

struct Cooldown {
    until: Instant,
    failures: u32,
}

/// The peers left alone after a failed request, and until when.
#[derive(Default)]
pub(super) struct Cooldowns(BTreeMap<PeerId, Cooldown>);

impl Cooldowns {
    pub(super) fn waiting(&self, peer: &PeerId, now: Instant) -> bool {
        self.0
            .get(peer)
            .is_some_and(|cooldown| now < cooldown.until)
    }

    /// Notes how a request to `peer` ended. An answer, even "not held", ends its wait; a busy
    /// peer asked for patience and gets it from the caller.
    pub(super) fn note(
        &mut self,
        peer: PeerId,
        result: &Result<BootstrapResponse, BootstrapTransportError>,
        now: Instant,
    ) {
        let rejected = match result {
            Ok(_) | Err(BootstrapTransportError::NotHeld) => {
                self.0.remove(&peer);
                return;
            }
            Err(BootstrapTransportError::Busy) => return,
            Err(BootstrapTransportError::Unavailable) => false,
            Err(BootstrapTransportError::Rejected) => true,
        };
        let failures = self
            .0
            .get(&peer)
            .map_or(0, |cooldown| cooldown.failures)
            .saturating_add(1);
        let wait = if rejected {
            REJECTED_WAIT
        } else {
            backoff(failures)
        };
        self.0.insert(
            peer,
            Cooldown {
                until: now + wait,
                failures,
            },
        );
    }

    /// How long until the first of `peers` may be asked again.
    pub(super) fn ready_in(&self, peers: &[PeerId], now: Instant) -> Duration {
        peers
            .iter()
            .map(|peer| {
                self.0.get(peer).map_or(Duration::ZERO, |cooldown| {
                    cooldown.until.saturating_duration_since(now)
                })
            })
            .min()
            .unwrap_or(Duration::ZERO)
    }
}

/// How long a walk has asked for its next bridge without any peer answering.
#[derive(Default)]
pub(super) struct Unanswered {
    since: Option<Instant>,
    asked: u32,
}

impl Unanswered {
    /// A peer answered: the next silence starts over.
    pub(super) fn answered(&mut self) {
        *self = Self::default();
    }

    /// How long to wait before asking again, at least until a peer may be asked; `None` once
    /// the patience is spent.
    pub(super) fn wait(&mut self, ready_in: Duration, now: Instant) -> Option<Duration> {
        let since = *self.since.get_or_insert(now);
        self.asked = self.asked.saturating_add(1);
        let wait = backoff(self.asked).max(ready_in);
        (now + wait <= since + UNANSWERED_PATIENCE).then_some(wait)
    }
}

#[cfg(test)]
#[path = "patience_tests.rs"]
mod tests;
