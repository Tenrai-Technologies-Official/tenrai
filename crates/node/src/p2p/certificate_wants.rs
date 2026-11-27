//! A validator keeps its certificates to itself. One that is one height behind members that
//! already finalized that height asks one of them for the certificate, and the next one if the
//! height is still open after a while. Further behind, the sync brings it to the head.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound::{Excluded, Unbounded},
    time::{Duration, Instant},
};
use tenrai_traidag::Certificate;

/// Finalized heights whose certificate a lagging member may still ask for.
pub(crate) const KEPT_CERTIFICATES: usize = 4;

/// Let delayed precommits arrive before fetching a certificate from a peer.
/// Use the same wait before trying another peer.
const MIN_WAIT: Duration = Duration::from_millis(500);

/// The wait for a height whose rules set this cut interval.
pub(crate) fn wait_for(cut_interval_millis: u32) -> Duration {
    (Duration::from_millis(u64::from(cut_interval_millis)) / 2).max(MIN_WAIT)
}

/// When to ask whom for the certificate of the height this node has not finalized yet.
pub(crate) struct CertificateWants<K> {
    finalized: u64,
    wait: Duration,
    /// Members whose own messages show they finalized the next height.
    ahead: BTreeSet<K>,
    since: Option<Instant>,
    asked: Option<(K, Instant)>,
}

impl<K: Copy + Ord> CertificateWants<K> {
    pub(crate) fn new(finalized: u64, wait: Duration) -> Self {
        Self {
            finalized,
            wait,
            ahead: BTreeSet::new(),
            since: None,
            asked: None,
        }
    }

    /// `wait` belongs to the height opened next.
    pub(crate) fn finalized(&mut self, height: u64, wait: Duration) {
        if height <= self.finalized {
            return;
        }
        self.finalized = height;
        self.wait = wait;
        self.ahead.clear();
        self.since = None;
        self.asked = None;
    }

    /// `member` signed a message for `height`, so it finalized every height below.
    pub(crate) fn saw(&mut self, member: K, height: u64, now: Instant) {
        if height != self.finalized.saturating_add(2) {
            return;
        }
        self.ahead.insert(member);
        self.since.get_or_insert(now);
    }

    pub(crate) fn forget(&mut self, member: K) {
        self.ahead.remove(&member);
        if self.ahead.is_empty() {
            self.since = None;
            self.asked = None;
        }
    }

    /// The member to ask and the height to ask it for, once the height stayed open for the
    /// wait, and the next member after each further wait.
    pub(crate) fn due(&mut self, now: Instant) -> Option<(K, u64)> {
        let since = self.since?;
        if now.saturating_duration_since(since) < self.wait
            || self
                .asked
                .is_some_and(|(_, at)| now.saturating_duration_since(at) < self.wait)
        {
            return None;
        }
        let next = match self.asked {
            Some((last, _)) => self
                .ahead
                .range((Excluded(last), Unbounded))
                .next()
                .or_else(|| self.ahead.iter().next()),
            None => self.ahead.iter().next(),
        }
        .copied()?;
        self.asked = Some((next, now));
        Some((next, self.finalized.saturating_add(1)))
    }
}

/// The certificates of the last finalized heights, and whom each went to lately: a member that
/// asks again and again gets one certificate per wait, the pace at which an honest one asks.
pub(crate) struct KeptCertificates<K> {
    certificates: BTreeMap<u64, Certificate>,
    sent: BTreeMap<(u64, K), Instant>,
    wait: Duration,
}

impl<K: Copy + Ord> KeptCertificates<K> {
    pub(crate) fn new(wait: Duration) -> Self {
        Self {
            certificates: BTreeMap::new(),
            sent: BTreeMap::new(),
            wait,
        }
    }

    /// `wait` belongs to the height opened next.
    pub(crate) fn keep(&mut self, height: u64, certificate: Certificate, wait: Duration) {
        self.wait = wait;
        self.certificates.insert(height, certificate);
        while self.certificates.len() > KEPT_CERTIFICATES {
            self.certificates.pop_first();
        }
        let oldest = self.certificates.keys().next().copied().unwrap_or(height);
        self.sent
            .retain(|(sent_height, _), _| *sent_height >= oldest);
    }

    /// The certificate `member` asked for, unless this node holds none for that height or sent
    /// it to that member within the wait.
    pub(crate) fn answer(&mut self, member: K, height: u64, now: Instant) -> Option<Certificate> {
        let certificate = self.certificates.get(&height)?;
        if self
            .sent
            .get(&(height, member))
            .is_some_and(|at| now.saturating_duration_since(*at) < self.wait)
        {
            return None;
        }
        self.sent.insert((height, member), now);
        Some(certificate.clone())
    }
}

#[cfg(test)]
#[path = "tests/sync/certificate_wants.rs"]
mod tests;
