use std::time::{Duration, Instant};

const REPORT_EVERY: Duration = Duration::from_secs(10);

/// Per-interval counts of selected and excluded template transactions.
#[derive(Debug, Default)]
pub(super) struct TemplateStats {
    since: Option<Instant>,
    pub(super) templates: u64,
    pub(super) filled: u64,
    /// Templates that reached the transaction count of a work body.
    pub(super) full: u64,
    pub(super) chosen: u64,
    /// Chosen from waited transactions of other committee seats, after this node's own.
    pub(super) chosen_other: u64,
    /// Chosen from relayed transactions still in their wait, after all others.
    pub(super) chosen_young: u64,
    pub(super) asked_empty: u64,
    pub(super) empty_pool: u64,
    pub(super) lease_cap: u64,
    pub(super) none_chosen: u64,
    /// Candidates another local template still holds.
    pub(super) skipped_leased: u64,
    /// Candidates a block in the pool already carries.
    pub(super) skipped_held: u64,
    /// Stateful candidates checked at another anchor.
    pub(super) skipped_anchor: u64,
    /// Candidates that would have broken a work body limit.
    pub(super) refused_limits: u64,
}

pub(super) struct TemplateSnapshot {
    pub(super) pooled: usize,
    pub(super) held: usize,
    pub(super) leases: usize,
    pub(super) parked: usize,
    pub(super) lease_cap: usize,
    pub(super) leased: usize,
}

impl TemplateStats {
    pub(super) fn report_due(&mut self, now: Instant, snapshot: TemplateSnapshot) {
        let since = *self.since.get_or_insert(now);
        let elapsed = now.saturating_duration_since(since);
        if elapsed < REPORT_EVERY {
            return;
        }
        tracing::debug!(
            seconds = elapsed.as_secs(),
            templates = self.templates,
            filled = self.filled,
            full = self.full,
            chosen = self.chosen,
            chosen_other = self.chosen_other,
            chosen_young = self.chosen_young,
            asked_empty = self.asked_empty,
            empty_pool = self.empty_pool,
            lease_cap = self.lease_cap,
            none_chosen = self.none_chosen,
            skipped_leased = self.skipped_leased,
            skipped_held = self.skipped_held,
            skipped_anchor = self.skipped_anchor,
            refused_limits = self.refused_limits,
            pooled = snapshot.pooled,
            held = snapshot.held,
            leases = snapshot.leases,
            parked = snapshot.parked,
            leases_allowed = snapshot.lease_cap,
            leased = snapshot.leased,
            "work templates filled"
        );
        *self = Self {
            since: Some(now),
            ..Self::default()
        };
    }
}
