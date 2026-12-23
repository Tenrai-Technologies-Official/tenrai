use crate::{cidr::client_key, rate_limit::TokenBucket};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tenrai_mining::stratum::ShareDifficulty;
use tenrai_primitives::params::mining::SESSION_SHARE_BURST;

const MAX_TRACKED_IPS: usize = 16_384;
const IP_IDLE: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClientLimits {
    pub(crate) total: u32,
    pub(crate) per_ip: u32,
}

// Leave room for several retarget windows while a new worker settles.
const CHECKS_PER_MINUTE: u64 = 240;
const CHECK_BURST: u32 = 48;

pub(crate) struct ClientAdmission {
    limits: ClientLimits,
    state: Mutex<ClientState>,
    verification_per_minute: ShareDifficulty,
    verification_burst: u32,
}

struct ClientState {
    per_ip: BTreeMap<IpAddr, u32>,
    free_prefixes: BTreeSet<u16>,
    connects: IpBuckets,
    verification: IpBuckets,
    checks: IpBuckets,
}

#[derive(Default)]
struct IpBuckets {
    entries: BTreeMap<IpAddr, (TokenBucket, Instant)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Full,
    PerIp,
    TooFast,
}

pub(crate) struct ClientLease {
    admission: Arc<ClientAdmission>,
    key: IpAddr,
    prefix: u16,
}

impl ClientAdmission {
    pub(crate) fn new(
        limits: ClientLimits,
        shares_per_minute: &ShareDifficulty,
    ) -> Option<Arc<Self>> {
        let verification_per_minute =
            shares_per_minute.checked_mul_u64(u64::from(limits.per_ip))?;
        let verification_burst = SESSION_SHARE_BURST.checked_mul(limits.per_ip)?;
        TokenBucket::per_minute(&verification_per_minute, verification_burst)?;
        TokenBucket::per_minute_count(u64::from(limits.per_ip), limits.per_ip)?;
        Self::check_bucket(limits.per_ip)?;
        let last_prefix = u16::try_from(limits.total.checked_sub(1)?).ok()?;
        Some(Arc::new(Self {
            limits,
            state: Mutex::new(ClientState {
                per_ip: BTreeMap::new(),
                free_prefixes: (0..=last_prefix).collect(),
                connects: IpBuckets::default(),
                verification: IpBuckets::default(),
                checks: IpBuckets::default(),
            }),
            verification_per_minute,
            verification_burst,
        }))
    }

    pub(crate) fn try_admit(self: &Arc<Self>, ip: IpAddr) -> Result<ClientLease, Refusal> {
        let key = client_key(ip);
        let mut state = self.state.lock().map_err(|_| Refusal::Full)?;
        if state.free_prefixes.is_empty() {
            return Err(Refusal::Full);
        }
        let count = state.per_ip.get(&key).copied().unwrap_or(0);
        if count >= self.limits.per_ip {
            return Err(Refusal::PerIp);
        }
        let per_ip = self.limits.per_ip;
        if !state.connects.allow(key, || {
            TokenBucket::per_minute_count(u64::from(per_ip), per_ip)
        }) {
            return Err(Refusal::TooFast);
        }
        let prefix = state.free_prefixes.pop_first().ok_or(Refusal::Full)?;
        state.per_ip.insert(key, count + 1);
        Ok(ClientLease {
            admission: Arc::clone(self),
            key,
            prefix,
        })
    }

    fn check_bucket(workers: u32) -> Option<TokenBucket> {
        TokenBucket::per_minute_count(
            CHECKS_PER_MINUTE * u64::from(workers),
            CHECK_BURST.checked_mul(workers)?,
        )
    }

    pub(crate) fn session_checks(&self) -> TokenBucket {
        Self::check_bucket(1).expect("validated check limit")
    }

    pub(crate) fn take_check(&self, ip: IpAddr, session: &mut TokenBucket) -> bool {
        if !session.allow() {
            return false;
        }
        if self.state.lock().is_ok_and(|mut state| {
            state
                .checks
                .allow(client_key(ip), || Self::check_bucket(self.limits.per_ip))
        }) {
            return true;
        }
        session.refund();
        false
    }

    pub(crate) fn take_verification(&self, ip: IpAddr) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let (rate, burst) = (&self.verification_per_minute, self.verification_burst);
        state
            .verification
            .allow(client_key(ip), || TokenBucket::per_minute(rate, burst))
    }

    pub(crate) fn refund_verification(&self, ip: IpAddr) {
        if let Ok(mut state) = self.state.lock() {
            state.verification.refund(client_key(ip));
        }
    }

    pub(crate) fn connections(&self) -> u64 {
        self.state.lock().map_or(0, |state| {
            state.per_ip.values().map(|count| u64::from(*count)).sum()
        })
    }
}

impl IpBuckets {
    fn allow(&mut self, key: IpAddr, create: impl FnOnce() -> Option<TokenBucket>) -> bool {
        let now = Instant::now();
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_TRACKED_IPS {
            self.entries
                .retain(|_, (_, touched)| now.duration_since(*touched) < IP_IDLE);
            if self.entries.len() >= MAX_TRACKED_IPS {
                let oldest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, touched))| *touched)
                    .map(|(ip, _)| *ip);
                if let Some(oldest) = oldest {
                    self.entries.remove(&oldest);
                }
            }
        }
        let entry = match self.entries.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => match create() {
                Some(bucket) => entry.insert((bucket, now)),
                None => return false,
            },
        };
        entry.1 = now;
        entry.0.allow_at(now)
    }

    fn refund(&mut self, key: IpAddr) {
        if let Some((bucket, _)) = self.entries.get_mut(&key) {
            bucket.refund();
        }
    }
}

impl ClientLease {
    pub(crate) const fn prefix(&self) -> [u8; 2] {
        self.prefix.to_be_bytes()
    }
}

impl Drop for ClientLease {
    fn drop(&mut self) {
        let Ok(mut state) = self.admission.state.lock() else {
            return;
        };
        if let Some(count) = state.per_ip.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_ip.remove(&self.key);
            }
        }
        state.free_prefixes.insert(self.prefix);
    }
}

#[cfg(test)]
#[path = "tests/clients.rs"]
mod tests;
