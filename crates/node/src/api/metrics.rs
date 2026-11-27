use std::collections::VecDeque;
use tenrai_client_api::RateWindow;

pub(crate) const WINDOWS: [u32; 4] = [1, 10, 30, 60];
const SLOTS: usize = 64;
const CUT_TIMES: usize = 64;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Slot {
    second: u64,
    received: u64,
    registered: u64,
    executed: u64,
    transactions: u64,
    cuts: u64,
}

/// Per-second counters over the last minute, keyed by wall-clock second.
#[derive(Debug)]
pub(crate) struct RateMeter {
    slots: [Slot; SLOTS],
    cut_millis: VecDeque<u64>,
}

impl Default for RateMeter {
    fn default() -> Self {
        Self {
            slots: [Slot::default(); SLOTS],
            cut_millis: VecDeque::with_capacity(CUT_TIMES),
        }
    }
}

impl RateMeter {
    pub(crate) fn record_received(&mut self, now_millis: u64) {
        self.slot(now_millis).received += 1;
    }

    pub(crate) fn record_transaction(&mut self, now_millis: u64) {
        self.slot(now_millis).transactions += 1;
    }

    pub(crate) fn record_cut(&mut self, now_millis: u64, registered: u32, executed: u32) {
        let slot = self.slot(now_millis);
        slot.cuts += 1;
        slot.registered += u64::from(registered);
        slot.executed += u64::from(executed);
        if self.cut_millis.len() == CUT_TIMES {
            self.cut_millis.pop_front();
        }
        self.cut_millis.push_back(now_millis);
    }

    /// Windows end at the last complete second so a partial second never halves a rate.
    pub(crate) fn windows(&self, now_millis: u64) -> Vec<RateWindow> {
        let current = now_millis / 1_000;
        WINDOWS
            .iter()
            .map(|&seconds| {
                let first = current.saturating_sub(u64::from(seconds));
                let mut total = Slot::default();
                for slot in &self.slots {
                    if slot.second >= first && slot.second < current {
                        total.received += slot.received;
                        total.registered += slot.registered;
                        total.executed += slot.executed;
                        total.transactions += slot.transactions;
                        total.cuts += slot.cuts;
                    }
                }
                let span = f64::from(seconds);
                RateWindow {
                    seconds,
                    received_blocks_per_second: total.received as f64 / span,
                    registered_blocks_per_second: total.registered as f64 / span,
                    executed_blocks_per_second: total.executed as f64 / span,
                    transactions_per_second: total.transactions as f64 / span,
                    cuts_per_second: total.cuts as f64 / span,
                }
            })
            .collect()
    }

    pub(crate) fn average_cut_interval_millis(&self) -> Option<f64> {
        let first = self.cut_millis.front()?;
        let last = self.cut_millis.back()?;
        let intervals = self
            .cut_millis
            .len()
            .checked_sub(1)
            .filter(|count| *count > 0)?;
        Some(last.saturating_sub(*first) as f64 / intervals as f64)
    }

    fn slot(&mut self, now_millis: u64) -> &mut Slot {
        let second = now_millis / 1_000;
        let slot = &mut self.slots[(second % SLOTS as u64) as usize];
        if slot.second != second {
            *slot = Slot {
                second,
                ..Slot::default()
            };
        }
        slot
    }
}
