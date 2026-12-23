use super::error::Failure;
use axum::{
    extract::{ConnectInfo, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const TOKEN_SCALE: u64 = 1_000;
const IDLE_ENTRY_TTL: Duration = Duration::from_secs(10 * 60);

/// Bounded direct-peer request budget for the public HTTP listener.
#[derive(Clone)]
pub(crate) struct RequestRateLimiter {
    state: Arc<Mutex<LimiterState>>,
    requests_per_second: u32,
    burst: u32,
    maximum_clients: usize,
}

struct LimiterState {
    clients: BTreeMap<ClientKey, ClientBucket>,
    oldest: BTreeSet<ClientAge>,
}

struct ClientBucket {
    tokens: u64,
    updated_at: Instant,
    last_accepted_at: Instant,
}

/// Admission key; IPv6 clients share a /64 budget.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum ClientKey {
    V4([u8; 4]),
    V6Prefix(u64),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ClientAge {
    last_accepted_at: Instant,
    key: ClientKey,
}

/// Per-address ownership of long-lived public streams.
#[derive(Clone)]
pub(crate) struct StreamLimiter {
    state: Arc<Mutex<StreamState>>,
    per_ip_slots: usize,
}

struct StreamState {
    active: BTreeMap<ClientKey, usize>,
}

pub(crate) struct StreamLease {
    limiter: StreamLimiter,
    key: ClientKey,
}

impl RequestRateLimiter {
    pub(crate) fn new(requests_per_second: u32, burst: u32, maximum_clients: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(LimiterState {
                clients: BTreeMap::new(),
                oldest: BTreeSet::new(),
            })),
            requests_per_second,
            burst,
            maximum_clients,
        }
    }

    pub(crate) fn private_submissions(&self, rate: u32) -> Self {
        Self::new(
            self.requests_per_second.min(rate),
            self.burst.min(rate.saturating_mul(2)),
            self.maximum_clients,
        )
    }

    fn allow(&self, address: IpAddr) -> bool {
        self.allow_at(address, Instant::now())
    }

    fn allow_at(&self, address: IpAddr, now: Instant) -> bool {
        if self.requests_per_second == 0 {
            return true;
        }
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let key = client_key(address);
        state.prune(now);
        if !state.clients.contains_key(&key) {
            if self.maximum_clients == 0 {
                return false;
            }
            if state.clients.len() >= self.maximum_clients && !state.evict_oldest() {
                return false;
            }
            state
                .clients
                .insert(key, ClientBucket::full(self.burst, now));
            state.oldest.insert(ClientAge {
                last_accepted_at: now,
                key,
            });
        }

        let accepted = state.clients.get_mut(&key).map(|bucket| {
            let previous = ClientAge {
                last_accepted_at: bucket.last_accepted_at,
                key,
            };
            let accepted = bucket.take(now, self.requests_per_second, self.burst);
            (previous, accepted, bucket.last_accepted_at)
        });
        let Some((previous, accepted, last_accepted_at)) = accepted else {
            return false;
        };
        state.oldest.remove(&previous);
        state.oldest.insert(ClientAge {
            last_accepted_at,
            key,
        });
        accepted
    }
}

impl StreamLimiter {
    pub(crate) fn new(per_ip_slots: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(StreamState {
                active: BTreeMap::new(),
            })),
            per_ip_slots,
        }
    }

    pub(crate) fn try_acquire(&self, address: IpAddr) -> Option<StreamLease> {
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        let key = client_key(address);
        let held = state.active.entry(key).or_insert(0);
        if self.per_ip_slots > 0 && *held >= self.per_ip_slots {
            return None;
        }
        *held = held.checked_add(1)?;
        Some(StreamLease {
            limiter: self.clone(),
            key,
        })
    }
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        let mut state = self
            .limiter
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(held) = state.active.get_mut(&self.key) else {
            return;
        };
        *held = held.saturating_sub(1);
        if *held == 0 {
            state.active.remove(&self.key);
        }
    }
}

impl LimiterState {
    fn prune(&mut self, now: Instant) {
        while self.oldest.first().is_some_and(|oldest| {
            now.checked_duration_since(oldest.last_accepted_at)
                .is_some_and(|idle| idle >= IDLE_ENTRY_TTL)
        }) {
            let oldest = self.oldest.pop_first().expect("the oldest entry exists");
            self.clients.remove(&oldest.key);
        }
    }

    fn evict_oldest(&mut self) -> bool {
        let Some(oldest) = self.oldest.pop_first() else {
            return false;
        };
        self.clients.remove(&oldest.key).is_some()
    }
}

impl ClientBucket {
    fn full(burst: u32, now: Instant) -> Self {
        Self {
            tokens: u64::from(burst) * TOKEN_SCALE,
            updated_at: now,
            last_accepted_at: now,
        }
    }

    fn take(&mut self, now: Instant, requests_per_second: u32, burst: u32) -> bool {
        let elapsed_millis = now
            .checked_duration_since(self.updated_at)
            .map_or(0, |elapsed| elapsed.as_millis());
        let refill = elapsed_millis.saturating_mul(u128::from(requests_per_second));
        let maximum = u128::from(burst) * u128::from(TOKEN_SCALE);
        self.tokens = u64::try_from((u128::from(self.tokens) + refill).min(maximum))
            .expect("the configured request budget fits u64");
        self.updated_at = now;
        if self.tokens < TOKEN_SCALE {
            return false;
        }
        self.tokens -= TOKEN_SCALE;
        self.last_accepted_at = now;
        true
    }
}

pub(super) fn client_key(address: IpAddr) -> ClientKey {
    match address {
        IpAddr::V4(address) => ClientKey::V4(address.octets()),
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return ClientKey::V4(mapped.octets());
            }
            let octets = address.octets();
            let prefix: [u8; 8] = octets[..8]
                .try_into()
                .expect("an IPv6 address has a 64-bit prefix");
            ClientKey::V6Prefix(u64::from_be_bytes(prefix))
        }
    }
}

pub(crate) async fn enforce(
    State(limiter): State<RequestRateLimiter>,
    request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|peer| peer.0.ip());
    if peer.is_some_and(|peer| !limiter.allow(peer)) {
        return Failure::rate_limited().into_response();
    }
    next.run(request).await
}

#[cfg(test)]
#[path = "tests/request_limit.rs"]
mod tests;
