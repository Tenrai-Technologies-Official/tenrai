use super::*;
use crate::p2p::{
    codec::Download,
    swarm::{
        behaviour::RELAY_REQUEST_TIMEOUT,
        relay::{RelayFetch, RelayState},
    },
};
use std::time::{Duration, Instant};

// At most one extra batch per scan, even if several events wake the dispatcher.
const SCAN_INTERVAL: Duration = Duration::from_millis(100);
const MAX_RECENT_IDS: usize = 1_024;
const PROGRESS_BYTES: usize = 256;

#[derive(Default)]
pub(super) struct Downloads {
    active: HashMap<TrackedRequestId, Watch>,
    recent: HashMap<InventoryId, Reroute>,
    scanned: Option<Instant>,
}

struct Reroute {
    at: Instant,
    // After the second switch only the regular transport failure path may retry.
    first_source: Option<PeerId>,
}

struct Watch {
    stream: Arc<Download>,
    last_progress: Instant,
    bytes: usize,
    idle: Duration,
}

fn idle_limit(rtt: Option<Duration>) -> Duration {
    rtt.map_or(Duration::from_millis(1_500), |rtt| {
        rtt.saturating_mul(4)
            .saturating_add(Duration::from_millis(200))
            .max(Duration::from_millis(750))
    })
}

impl Watch {
    fn stalled(&mut self, now: Instant) -> Option<usize> {
        let bytes = self.stream.progress()?;
        // A trickle of individual bytes cannot keep resetting the observation window.
        if (self.bytes == 0 && bytes > 0) || bytes.saturating_sub(self.bytes) >= PROGRESS_BYTES {
            self.last_progress = now;
            self.bytes = bytes;
        }
        (now.saturating_duration_since(self.last_progress) >= self.idle).then_some(bytes)
    }
}

impl Downloads {
    pub(super) fn remove(&mut self, key: TrackedRequestId) {
        if let Some(watch) = self.active.remove(&key)
            && watch.stream.progress().is_some()
        {
            watch.stream.abort();
        }
    }

    pub(super) fn cancelled(&self, key: TrackedRequestId) -> bool {
        self.active
            .get(&key)
            .is_some_and(|watch| watch.stream.cancelled())
    }
}

impl PendingRequest {
    pub(in crate::p2p::swarm) fn download(&self) -> Option<Arc<Download>> {
        matches!(
            self.kind,
            PendingKind::LiveWorkFetch
                | PendingKind::TransactionFetch
                | PendingKind::WorkTransactionsFetch
        )
        .then(Arc::default)
    }

    fn objects(&self) -> Vec<InventoryId> {
        match &self.expected_relay_response {
            ExpectedRelayResponse::Work(ids) => {
                ids.iter().copied().map(InventoryId::Work).collect()
            }
            ExpectedRelayResponse::WorkTransactions(blocks) => blocks
                .iter()
                .map(|b| InventoryId::Work(b.block_id()))
                .collect(),
            ExpectedRelayResponse::Transactions(ids) => {
                ids.iter().copied().map(InventoryId::Transaction).collect()
            }
            _ => Vec::new(),
        }
    }
}

impl RequestTracker {
    pub(in crate::p2p::swarm) fn watch_download(
        &mut self,
        id: OutboundRequestId,
        stream: Arc<Download>,
        rtt: Option<Duration>,
    ) {
        let key = TrackedRequestId {
            lane: ProtocolLane::Relay,
            id,
        };
        self.downloads.active.insert(
            key,
            Watch {
                stream,
                idle: idle_limit(rtt),
                bytes: 0,
                last_progress: self.sent[&key],
            },
        );
    }

    /// The original stream retains its slot and byte reservation until libp2p closes it.
    pub(in crate::p2p::swarm) fn switch_stalled(
        &mut self,
        relay: &mut RelayState,
        now: Instant,
        mut ready: impl FnMut(&Self, PeerId, RelaySlot) -> bool,
    ) -> Option<RelayFetch> {
        let downloads = &mut self.downloads;
        if downloads.active.is_empty()
            || downloads
                .scanned
                .is_some_and(|t| now.saturating_duration_since(t) < SCAN_INTERVAL)
        {
            return None;
        }
        downloads.scanned = Some(now);
        let mut stalled = Vec::new();
        for (key, watch) in &mut downloads.active {
            if let Some(sample) = watch.stalled(now) {
                stalled.push((watch.last_progress, *key, sample));
            }
        }
        if stalled.is_empty() {
            return None;
        }
        downloads
            .recent
            .retain(|_, route| now.saturating_duration_since(route.at) < RELAY_REQUEST_TIMEOUT);
        stalled.sort_unstable_by_key(|(since, _, _)| *since);
        for (_, key, sample) in stalled {
            let pending = &self.pending[&key];
            let objects = pending.objects();
            let watch = &self.downloads.active[&key];
            let recent = &self.downloads.recent;
            let mut fresh = 0;
            let mut exhausted = false;
            for object in &objects {
                if let Some(route) = recent.get(object) {
                    if route.first_source.is_none()
                        || now.saturating_duration_since(watch.last_progress)
                            < watch.idle.saturating_mul(2)
                    {
                        exhausted = true;
                        break;
                    }
                } else {
                    fresh += 1;
                }
            }
            if exhausted || fresh + recent.len() > MAX_RECENT_IDS {
                continue;
            }
            let Some(replacement) = relay.alternate_batch(
                pending.peer,
                &objects,
                self.sent[&key],
                now,
                |peer, slot| {
                    !objects.iter().any(|id| {
                        recent
                            .get(id)
                            .is_some_and(|route| route.first_source == Some(peer))
                    }) && ready(self, peer, slot)
                },
            ) else {
                continue;
            };
            let next = match &replacement {
                RelayFetch::Work { peer, ids } => self.live_work_fetch(*peer, ids),
                RelayFetch::Transactions { peer, ids } => {
                    PendingRequest::transaction_fetch(*peer, ids)
                }
            };
            if !next.is_some_and(|request| self.can_insert_request(ProtocolLane::Relay, &request))
                || !self.downloads.active[&key].stream.cancel(sample)
            {
                continue;
            }
            for object in objects {
                self.downloads
                    .recent
                    .entry(object)
                    .and_modify(|route| {
                        route.at = now;
                        route.first_source = None;
                    })
                    .or_insert(Reroute {
                        at: now,
                        first_source: Some(pending.peer),
                    });
                relay.retry_from_another_peer(object, pending.peer, now);
            }
            return Some(replacement);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::futures::{AsyncReadExt, io::Cursor};

    impl RequestTracker {
        pub(in crate::p2p::swarm) fn set_download_time(
            &mut self,
            id: OutboundRequestId,
            now: Instant,
        ) {
            let key = TrackedRequestId {
                lane: ProtocolLane::Relay,
                id,
            };
            *self.sent.get_mut(&key).unwrap() = now;
            self.downloads.active.get_mut(&key).unwrap().last_progress = now;
        }
    }

    #[tokio::test]
    async fn progress_prevents_switching_and_a_stale_sample_cannot_cancel() {
        let start = Instant::now();
        let mut watch = Watch {
            stream: Arc::default(),
            bytes: 0,
            last_progress: start,
            idle: idle_limit(Some(Duration::from_millis(100))),
        };
        let mut data = Cursor::new([1u8; 1024]);
        let mut buf = [0; 256];
        let now = start + Duration::from_secs(1);
        let sample = watch.stalled(now).unwrap();
        watch
            .stream
            .reader(&mut data)
            .read_exact(&mut buf)
            .await
            .unwrap();
        assert!(!watch.stream.cancel(sample));
        assert_eq!(watch.stalled(now), None);
        let next = now + Duration::from_millis(700);
        watch
            .stream
            .reader(&mut data)
            .read_exact(&mut buf)
            .await
            .unwrap();
        assert_eq!(watch.stalled(next), None);
        assert_eq!(watch.stalled(next + Duration::from_millis(749)), None);
        watch
            .stream
            .reader(&mut data)
            .read_exact(&mut buf[..1])
            .await
            .unwrap();
        assert_eq!(watch.stalled(next + Duration::from_millis(750)), Some(513));
    }

    #[test]
    fn slow_links_get_more_time() {
        assert_eq!(
            idle_limit(Some(Duration::from_millis(50))),
            Duration::from_millis(750)
        );
        assert_eq!(idle_limit(None), Duration::from_millis(1500));
        assert_eq!(
            idle_limit(Some(Duration::from_millis(600))),
            Duration::from_millis(2600)
        );
    }
}
