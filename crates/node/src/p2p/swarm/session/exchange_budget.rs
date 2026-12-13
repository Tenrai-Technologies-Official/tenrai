use super::*;

pub(super) struct PeerExchangeBudget {
    pub(super) last_request: Option<Instant>,
}

impl PeerExchangeBudget {
    pub(super) fn new() -> Self {
        Self { last_request: None }
    }

    pub(super) fn take(&mut self) -> io::Result<()> {
        let now = Instant::now();
        if self
            .last_request
            .is_some_and(|last| now.duration_since(last) < PEER_EXCHANGE_WINDOW)
        {
            return Err(invalid_data("peer exchange request is rate limited"));
        }
        self.last_request = Some(now);
        Ok(())
    }
}

pub(super) struct RequestBudget {
    pub(super) limit: u32,
    // One request costs a full window in nanoseconds.
    credit: u128,
    refilled_at: Instant,
}

impl RequestBudget {
    pub(super) fn with_limit(limit: u32) -> Self {
        Self {
            limit,
            credit: u128::from(limit) * REMOTE_REQUEST_WINDOW.as_nanos(),
            refilled_at: Instant::now(),
        }
    }

    pub(super) fn take(&mut self) -> io::Result<()> {
        self.take_at(Instant::now())
    }

    fn take_at(&mut self, now: Instant) -> io::Result<()> {
        let now = now.max(self.refilled_at);
        let credit = self.credit_at(now);
        self.credit = credit
            .checked_sub(REMOTE_REQUEST_WINDOW.as_nanos())
            .ok_or_else(|| invalid_data("peer exceeded request budget"))?;
        self.refilled_at = now;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn used(&self) -> u32 {
        self.limit - (self.credit_at(Instant::now()) / REMOTE_REQUEST_WINDOW.as_nanos()) as u32
    }

    fn credit_at(&self, now: Instant) -> u128 {
        let elapsed = now
            .saturating_duration_since(self.refilled_at)
            .min(REMOTE_REQUEST_WINDOW);
        let limit = u128::from(self.limit);
        (self.credit + limit * elapsed.as_nanos()).min(limit * REMOTE_REQUEST_WINDOW.as_nanos())
    }
}

pub(super) struct RelayBudget {
    pub(super) requests: RequestBudget,
    pub(super) inventory_window_started: Instant,
    pub(super) inventory_ids: u32,
    pub(super) limits: RelayLimits,
}

/// A node keeping to the profile's rate must not look abusive to its peers.
#[derive(Clone, Copy, Debug)]
pub(in crate::p2p::swarm) struct RelayLimits {
    pub(super) requests: u32,
    pub(super) inventory_ids: u32,
    pub(super) transaction_announcements: u32,
    pub(super) response_bytes: usize,
    pub(super) control_requests: u32,
    pub(super) sync_serve_requests: u32,
    pub(super) certified_work_limit: usize,
}

impl RelayLimits {
    /// Allowances that hold under every rule set of the chain.
    pub(in crate::p2p::swarm) fn for_rules(rules: tenrai_traidag::RuleSchedule) -> Self {
        rules
            .profiles()
            .map(Self::for_profile)
            .reduce(|first, second| Self {
                requests: first.requests.max(second.requests),
                inventory_ids: first.inventory_ids.max(second.inventory_ids),
                transaction_announcements: first
                    .transaction_announcements
                    .max(second.transaction_announcements),
                response_bytes: first.response_bytes.max(second.response_bytes),
                control_requests: first.control_requests.max(second.control_requests),
                sync_serve_requests: first.sync_serve_requests.max(second.sync_serve_requests),
                certified_work_limit: first.certified_work_limit.max(second.certified_work_limit),
            })
            .expect("a schedule has its genesis rules")
    }

    pub(super) fn for_profile(profile: tenrai_traidag::ConsensusProfile) -> Self {
        let work = profile.operating_work();
        let seconds = u32::try_from(REMOTE_REQUEST_WINDOW.as_secs()).unwrap_or(60);
        let blocks = work.rate().work_blocks_per_second().saturating_mul(seconds);
        let cuts = (seconds * 1_000) / work.rate().target_cut_interval_millis().max(1);
        let base = blocks
            .saturating_add(cuts)
            .saturating_add(RELAY_TRANSACTION_ALLOWANCE);
        let bodies = usize::try_from(blocks).unwrap_or(0);
        let body_bytes = profile.execution_rules().work_body().max_body_bytes;
        let cut_bytes = certified_cut_work_limit(profile)
            .unwrap_or(usize::MAX)
            .saturating_mul(body_bytes);
        let work_request_size = u32::try_from(MAX_WORK_IDS).unwrap_or(1).max(1);
        let cut_request_size = u32::from(MAX_CUTS).max(1);
        // A request never spans two cuts, so each cut may end with a partly filled one.
        let catch_up_work = request_batches(
            blocks.saturating_mul(CATCH_UP_MULTIPLE as u32),
            work_request_size,
        )
        .saturating_add(cuts.saturating_mul(CATCH_UP_MULTIPLE as u32));
        let catch_up_cuts = request_batches(
            cuts.saturating_mul(CATCH_UP_MULTIPLE as u32),
            cut_request_size,
        );
        let full_cut_work = certified_cut_work_limit(profile)
            .and_then(|items| u32::try_from(items).ok())
            .map(|items| request_batches(items, work_request_size))
            .unwrap_or(u32::MAX);
        // Every cut may register its cap, twice the target rate.
        let peak_blocks = profile
            .admission()
            .registration_limits()
            .blocks
            .saturating_mul(cuts);
        let transaction_announcements = peak_blocks
            .saturating_mul(profile.execution_rules().work_body().max_transactions)
            .saturating_add(RELAY_TRANSACTION_ALLOWANCE);
        Self {
            requests: base.saturating_mul(RELAY_HEADROOM),
            inventory_ids: peak_blocks
                .saturating_add(cuts)
                .saturating_add(transaction_announcements)
                .saturating_mul(RELAY_HEADROOM),
            transaction_announcements,
            response_bytes: bodies
                .saturating_mul(body_bytes)
                .saturating_mul(CATCH_UP_MULTIPLE)
                .max(cut_bytes.saturating_mul(RESPONSE_HEADROOM)),
            control_requests: cuts
                .saturating_add(SESSION_REQUEST_ALLOWANCE)
                .saturating_mul(RELAY_HEADROOM),
            sync_serve_requests: catch_up_work
                .saturating_add(catch_up_cuts)
                .saturating_add(SESSION_REQUEST_ALLOWANCE)
                .max(full_cut_work.saturating_add(RESPONSE_HEADROOM as u32)),
            certified_work_limit: certified_cut_work_limit(profile).unwrap_or(usize::MAX),
        }
    }

    pub(in crate::p2p::swarm) const fn inbound_control(self) -> u32 {
        self.control_requests
    }

    pub(in crate::p2p::swarm) const fn response_bytes(self) -> usize {
        self.response_bytes
    }

    pub(super) const fn transaction_announcements(self) -> usize {
        self.transaction_announcements as usize
    }

    pub(in crate::p2p::swarm) const fn sync_serve_requests(self) -> u32 {
        self.sync_serve_requests
    }

    pub(super) const fn certified_work_limit(self) -> usize {
        self.certified_work_limit
    }
}

fn request_batches(items: u32, per_request: u32) -> u32 {
    items.saturating_add(per_request.saturating_sub(1)) / per_request.max(1)
}

pub(super) fn certified_cut_work_limit(profile: tenrai_traidag::ConsensusProfile) -> Option<usize> {
    let registrations = usize::try_from(profile.admission().registration_limits().blocks).ok()?;
    let availability = usize::try_from(profile.availability_batch_limits().max_entries).ok()?;
    registrations.checked_add(availability)
}

impl RelayBudget {
    pub(super) fn new(limits: RelayLimits) -> Self {
        Self {
            requests: RequestBudget::with_limit(limits.requests),
            inventory_window_started: Instant::now(),
            inventory_ids: 0,
            limits,
        }
    }

    pub(super) fn take(&mut self, inventory_ids: usize) -> io::Result<()> {
        self.requests.take()?;
        if self.inventory_window_started.elapsed() >= REMOTE_REQUEST_WINDOW {
            self.inventory_window_started = Instant::now();
            self.inventory_ids = 0;
        }
        let inventory_ids = u32::try_from(inventory_ids)
            .map_err(|_| invalid_data("relay inventory exceeds budget"))?;
        let next = self
            .inventory_ids
            .checked_add(inventory_ids)
            .ok_or_else(|| invalid_data("peer exceeded relay inventory budget"))?;
        if next > self.limits.inventory_ids {
            return Err(invalid_data("peer exceeded relay inventory budget"));
        }
        self.inventory_ids = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_does_not_consume_extra_requests() {
        let mut budget = RequestBudget::with_limit(8_096);
        let mut now = budget.refilled_at;
        for i in 0..30_000 {
            now += Duration::from_millis(if i % 2 == 0 { 6 } else { 14 });
            budget.take_at(now).unwrap();
        }
    }

    #[test]
    fn an_idle_peer_cannot_save_more_than_one_burst() {
        let mut budget = RequestBudget::with_limit(3);
        let now = budget.refilled_at + REMOTE_REQUEST_WINDOW * 5;
        for _ in 0..3 {
            budget.take_at(now).unwrap();
        }
        let next = now + REMOTE_REQUEST_WINDOW / 3;
        assert!(budget.take_at(next - Duration::from_nanos(1)).is_err());
        budget.take_at(next).unwrap();
        assert!(budget.take_at(next).is_err());
    }
}
