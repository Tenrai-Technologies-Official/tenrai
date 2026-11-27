use std::time::Duration;

pub(super) const MAX_ROUTED_MEMBERS: usize = 64;
pub(super) const FORWARD_PATHS: usize = 2;
pub(super) const UNREACHABLE: u8 = u8::MAX;
const MAX_HOPS: u8 = 6;
const RTT_SLACK: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Members(u64);

impl Members {
    pub(super) const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    pub(super) const fn bits(self) -> u64 {
        self.0
    }

    pub(super) const fn contains(self, index: usize) -> bool {
        index < MAX_ROUTED_MEMBERS && self.0 & (1 << index) != 0
    }

    pub(super) fn insert(&mut self, index: usize) {
        if index < MAX_ROUTED_MEMBERS {
            self.0 |= 1 << index;
        }
    }

    pub(super) fn remove(&mut self, index: usize) {
        if index < MAX_ROUTED_MEMBERS {
            self.0 &= !(1 << index);
        }
    }

    pub(super) const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(super) const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    pub(super) const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub(super) fn iter(self) -> impl Iterator<Item = usize> {
        (0..MAX_ROUTED_MEMBERS).filter(move |index| self.contains(*index))
    }

    fn below(size: usize) -> Self {
        if size >= MAX_ROUTED_MEMBERS {
            Self(u64::MAX)
        } else {
            Self((1_u64 << size) - 1)
        }
    }
}

/// What one neighbour says about itself, or what we say to one neighbour.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RouteState {
    pub(super) reach: Vec<u8>,
    pub(super) wants: Members,
    pub(super) aggregates: bool,
}

pub(super) struct RouteTable {
    local: usize,
    size: usize,
    links: Members,
    reports: Vec<Option<RouteState>>,
    rtt: Vec<Option<Duration>>,
    reach: Vec<u8>,
    upstreams: Vec<Vec<usize>>,
    aggregate_upstreams: Vec<usize>,
}

impl RouteTable {
    pub(super) fn new(local: usize, size: usize) -> Option<Self> {
        if size > MAX_ROUTED_MEMBERS || local >= size {
            return None;
        }
        let mut table = Self {
            local,
            size,
            links: Members::default(),
            reports: vec![None; size],
            rtt: vec![None; size],
            reach: vec![UNREACHABLE; size],
            upstreams: vec![Vec::new(); size],
            aggregate_upstreams: Vec::new(),
        };
        table.recompute();
        Some(table)
    }

    pub(super) const fn size(&self) -> usize {
        self.size
    }

    #[cfg(test)]
    pub(super) const fn local(&self) -> usize {
        self.local
    }

    pub(super) const fn links(&self) -> Members {
        self.links
    }

    pub(super) fn link_up(&mut self, neighbour: usize) {
        if neighbour < self.size && neighbour != self.local {
            self.links.insert(neighbour);
            self.recompute();
        }
    }

    pub(super) fn link_down(&mut self, neighbour: usize) {
        if neighbour < self.size {
            self.links.remove(neighbour);
            self.reports[neighbour] = None;
            self.rtt[neighbour] = None;
            self.recompute();
        }
    }

    pub(super) fn report(&mut self, neighbour: usize, mut report: RouteState) {
        if neighbour >= self.size || !self.links.contains(neighbour) {
            return;
        }
        report.reach.resize(self.size, UNREACHABLE);
        report.wants = Members::from_bits(report.wants.bits() & Members::below(self.size).bits());
        self.reports[neighbour] = Some(report);
        self.recompute();
    }

    /// Smoothed like TCP's round trip, so one ping stuck behind a burst does not move the
    /// forwarding and make the new upstream replay what it holds.
    pub(super) fn observe_rtt(&mut self, neighbour: usize, rtt: Duration) {
        if neighbour < self.size && self.links.contains(neighbour) {
            let smoothed = self.rtt[neighbour].map_or(rtt, |previous| {
                previous.saturating_mul(7).saturating_add(rtt) / 8
            });
            self.rtt[neighbour] = Some(smoothed);
            self.recompute();
        }
    }

    pub(super) fn missing(&self) -> Members {
        let mut all = Members::below(self.size);
        all.remove(self.local);
        all.without(self.links)
    }

    #[cfg(test)]
    pub(super) fn reach(&self, member: usize) -> u8 {
        self.reach.get(member).copied().unwrap_or(UNREACHABLE)
    }

    pub(super) fn upstreams(&self, origin: usize) -> &[usize] {
        self.upstreams.get(origin).map_or(&[], Vec::as_slice)
    }

    /// Members `neighbour` forwards to us are reported unreachable to it.
    pub(super) fn state_for(&self, neighbour: usize) -> RouteState {
        let mut wants = Members::default();
        let reach = (0..self.size)
            .map(|origin| {
                if self.upstreams[origin].contains(&neighbour) {
                    wants.insert(origin);
                    UNREACHABLE
                } else {
                    self.reach[origin]
                }
            })
            .collect();
        RouteState {
            reach,
            wants,
            aggregates: self.aggregate_upstreams.contains(&neighbour),
        }
    }

    #[cfg(test)]
    pub(super) fn forward_to(&self, origin: Option<usize>, from: Option<usize>) -> Members {
        let mut targets = Members::default();
        for neighbour in self.links.iter() {
            if self.asks(neighbour, origin, from) {
                targets.insert(neighbour);
            }
        }
        targets
    }

    /// `None` stands for certificates and receipts, which have no single signer.
    pub(super) fn asks(
        &self,
        neighbour: usize,
        origin: Option<usize>,
        from: Option<usize>,
    ) -> bool {
        if Some(neighbour) == from || Some(neighbour) == origin || !self.links.contains(neighbour) {
            return false;
        }
        let Some(report) = self.reports.get(neighbour).and_then(Option::as_ref) else {
            return false;
        };
        match origin {
            Some(origin) => report.wants.contains(origin),
            None => report.aggregates,
        }
    }

    pub(super) fn requested_by(&self, neighbour: usize) -> (Members, bool) {
        self.reports
            .get(neighbour)
            .and_then(Option::as_ref)
            .map_or((Members::default(), false), |report| {
                (report.wants, report.aggregates)
            })
    }

    /// How many members `neighbour` forwards to us, counting itself and certificates.
    pub(super) fn sources_through(&self, neighbour: usize) -> usize {
        let forwarded = self
            .upstreams
            .iter()
            .filter(|upstreams| upstreams.contains(&neighbour))
            .count();
        1 + forwarded + usize::from(self.aggregate_upstreams.contains(&neighbour))
    }

    fn recompute(&mut self) {
        for origin in 0..self.size {
            let (reach, upstreams) = self.route_to(origin);
            self.reach[origin] = reach;
            self.upstreams[origin] = upstreams;
        }
        self.aggregate_upstreams = self.choose_aggregate_upstreams();
    }

    fn route_to(&self, origin: usize) -> (u8, Vec<usize>) {
        if origin == self.local {
            return (0, Vec::new());
        }
        if self.links.contains(origin) {
            return (1, Vec::new());
        }
        let mut candidates = self
            .links
            .iter()
            .filter_map(|neighbour| {
                let hops = self.reports[neighbour].as_ref()?.reach[origin];
                (hops < MAX_HOPS).then_some((hops, neighbour))
            })
            .collect::<Vec<_>>();
        let Some(nearest) = candidates.iter().map(|(hops, _)| *hops).min() else {
            return (UNREACHABLE, Vec::new());
        };
        let fast = self.fast_threshold(candidates.iter().map(|(_, neighbour)| *neighbour));
        candidates.sort_by_key(|(hops, neighbour)| {
            (
                *hops,
                self.is_slow(*neighbour, fast),
                spread(self.local, origin, *neighbour),
            )
        });
        let upstreams = candidates
            .into_iter()
            .take(FORWARD_PATHS)
            .map(|(_, neighbour)| neighbour)
            .collect();
        (nearest + 1, upstreams)
    }

    fn choose_aggregate_upstreams(&self) -> Vec<usize> {
        let missing = self.missing();
        if missing.is_empty() {
            return Vec::new();
        }
        let mut candidates = self
            .links
            .iter()
            .filter_map(|neighbour| {
                let report = self.reports[neighbour].as_ref()?;
                let covered = missing
                    .iter()
                    .filter(|origin| report.reach[*origin] < MAX_HOPS)
                    .count();
                (covered > 0).then_some((covered, neighbour))
            })
            .collect::<Vec<_>>();
        let fast = self.fast_threshold(candidates.iter().map(|(_, neighbour)| *neighbour));
        candidates.sort_by_key(|(covered, neighbour)| {
            (
                std::cmp::Reverse(*covered),
                self.is_slow(*neighbour, fast),
                spread(self.local, self.size, *neighbour),
            )
        });
        candidates
            .into_iter()
            .take(FORWARD_PATHS)
            .map(|(_, neighbour)| neighbour)
            .collect()
    }

    /// Neighbours within twice the best round trip, or 50 ms of it, count as equally fast.
    fn fast_threshold(&self, neighbours: impl Iterator<Item = usize>) -> Option<Duration> {
        let best = neighbours
            .filter_map(|neighbour| self.rtt[neighbour])
            .min()?;
        Some(best.saturating_mul(2).max(best.saturating_add(RTT_SLACK)))
    }

    fn is_slow(&self, neighbour: usize, fast: Option<Duration>) -> bool {
        match (self.rtt[neighbour], fast) {
            (Some(rtt), Some(fast)) => rtt > fast,
            _ => false,
        }
    }
}

/// Orders equal neighbours differently per validator and origin, which spreads the forwarding.
fn spread(local: usize, origin: usize, neighbour: usize) -> u64 {
    let mut value = ((local as u64) << 32) ^ ((origin as u64) << 16) ^ neighbour as u64;
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
#[path = "tests/routes.rs"]
mod tests;
