use crate::cidr::{canonical, client_key};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_TRACKED: usize = 65_536;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BanPolicy {
    pub duration: Duration,
    pub invalid_percent: u8,
    pub check_shares: u32,
    pub strikes: u32,
}

/// Per IPv4 address or IPv6 /64; loopback is never banned.
pub(crate) struct Bans {
    policy: Option<BanPolicy>,
    state: Mutex<BanState>,
}

#[derive(Default)]
struct BanState {
    until: BTreeMap<IpAddr, Instant>,
    strikes: BTreeMap<IpAddr, (u32, Instant)>,
}

/// Counts one session's checked shares in batches of `check_shares`.
#[derive(Default)]
pub(crate) struct ShareJudge {
    checked: u32,
    invalid: u32,
}

impl Bans {
    pub(crate) fn new(policy: Option<BanPolicy>) -> Self {
        Self {
            policy,
            state: Mutex::new(BanState::default()),
        }
    }

    pub(crate) fn policy(&self) -> Option<&BanPolicy> {
        self.policy.as_ref()
    }

    pub(crate) fn is_banned(&self, ip: IpAddr) -> bool {
        let key = client_key(ip);
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        match state.until.get(&key) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                state.until.remove(&key);
                false
            }
            None => false,
        }
    }

    /// Counts one bad request; returns true when it bans the address.
    pub(crate) fn strike(&self, ip: IpAddr, reason: &str) -> bool {
        let Some(policy) = &self.policy else {
            return false;
        };
        if canonical(ip).is_loopback() {
            return false;
        }
        let key = client_key(ip);
        let now = Instant::now();
        {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            if state.strikes.len() >= MAX_TRACKED && !state.strikes.contains_key(&key) {
                state
                    .strikes
                    .retain(|_, (_, first)| now.duration_since(*first) < policy.duration);
                if state.strikes.len() >= MAX_TRACKED {
                    return false;
                }
            }
            let entry = state.strikes.entry(key).or_insert((0, now));
            if now.duration_since(entry.1) >= policy.duration {
                *entry = (0, now);
            }
            entry.0 += 1;
            if entry.0 < policy.strikes {
                return false;
            }
            state.strikes.remove(&key);
        }
        self.ban(ip, &format!("{reason} ({} strikes)", policy.strikes))
    }

    pub(crate) fn ban(&self, ip: IpAddr, reason: &str) -> bool {
        let Some(policy) = &self.policy else {
            return false;
        };
        if canonical(ip).is_loopback() {
            return false;
        }
        let key = client_key(ip);
        let now = Instant::now();
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state.until.len() >= MAX_TRACKED {
            state.until.retain(|_, until| *until > now);
            if state.until.len() >= MAX_TRACKED {
                let first = state
                    .until
                    .iter()
                    .min_by_key(|(_, until)| **until)
                    .map(|(ip, _)| *ip);
                if let Some(first) = first {
                    state.until.remove(&first);
                }
            }
        }
        state.until.insert(key, now + policy.duration);
        let label = match key {
            IpAddr::V6(_) => format!("{key}/64"),
            IpAddr::V4(_) => key.to_string(),
        };
        tracing::warn!(
            "banned {label} for {}s: {reason}",
            policy.duration.as_secs()
        );
        true
    }

    pub(crate) fn active(&self) -> usize {
        let now = Instant::now();
        self.state.lock().map_or(0, |mut state| {
            state.until.retain(|_, until| *until > now);
            state.until.len()
        })
    }
}

impl ShareJudge {
    /// Returns a ban reason as soon as the batch can no longer pass.
    pub(crate) fn record(&mut self, valid: bool, policy: &BanPolicy) -> Option<String> {
        self.checked += 1;
        self.invalid += u32::from(!valid);
        let limit = (u64::from(policy.check_shares) * u64::from(policy.invalid_percent))
            .div_ceil(100)
            .max(1);
        if u64::from(self.invalid) >= limit {
            let reason = format!("{} of {} shares invalid", self.invalid, self.checked);
            *self = Self::default();
            return Some(reason);
        }
        if self.checked >= policy.check_shares {
            *self = Self::default();
        }
        None
    }
}

#[cfg(test)]
#[path = "tests/bans.rs"]
mod tests;
