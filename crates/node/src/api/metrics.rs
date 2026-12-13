use std::collections::VecDeque;
use tenrai_client_api::RateWindow;

pub(crate) const WINDOWS: [u32; 4] = [1, 10, 30, 60];
const SLOTS: usize = 64;
const CUT_TIMES: usize = 64;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Slot {
    second: u64,
    received: u64,
    transactions: u64,
}

#[derive(Clone, Copy, Debug)]
struct CutRate {
    height: u64,
    finalized_at_millis: u64,
    registered: u32,
    executed: u32,
    hashes: Option<f64>,
}

/// Arrival counters use wall-clock seconds. Finalized work uses completed cut intervals.
#[derive(Debug)]
pub(crate) struct RateMeter {
    slots: [Slot; SLOTS],
    cuts: VecDeque<CutRate>,
}

impl Default for RateMeter {
    fn default() -> Self {
        Self {
            slots: [Slot::default(); SLOTS],
            cuts: VecDeque::with_capacity(CUT_TIMES),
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

    pub(crate) fn record_cut(
        &mut self,
        height: u64,
        finalized_at_millis: u64,
        registered: u32,
        executed: u32,
        hashes: Option<f64>,
    ) {
        if let Some(last) = self.cuts.back() {
            if height <= last.height {
                return;
            }
            if height - last.height != 1 || finalized_at_millis < last.finalized_at_millis {
                self.cuts.clear();
            }
        }
        if self.cuts.len() == CUT_TIMES {
            self.cuts.pop_front();
        }
        self.cuts.push_back(CutRate {
            height,
            finalized_at_millis,
            registered,
            executed,
            hashes,
        });
    }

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
                        total.transactions += slot.transactions;
                    }
                }
                let span = f64::from(seconds);
                let (registered, executed, cuts) = self
                    .cut_rates(now_millis, u64::from(seconds) * 1_000)
                    .unwrap_or_default();
                RateWindow {
                    seconds,
                    received_blocks_per_second: total.received as f64 / span,
                    registered_blocks_per_second: registered,
                    executed_blocks_per_second: executed,
                    transactions_per_second: total.transactions as f64 / span,
                    cuts_per_second: cuts,
                }
            })
            .collect()
    }

    pub(crate) fn average_cut_interval_millis(&self) -> Option<f64> {
        let first = self.cuts.front()?.finalized_at_millis;
        let last = self.cuts.back()?.finalized_at_millis;
        (last > first).then(|| (last - first) as f64 / (self.cuts.len() - 1) as f64)
    }

    pub(crate) fn network_hashrate(&self, now_millis: u64) -> f64 {
        let target = u64::from(WINDOWS[WINDOWS.len() - 1]) * 1_000;
        let Some((mut start, _)) = self.cut_window(now_millis, target) else {
            return 0.0;
        };
        // A missing anchor ends the usable history. Keep complete intervals after it.
        let mut hashes = 0.0;
        for i in (start + 1..self.cuts.len()).rev() {
            let Some(work) = self.cuts[i].hashes else {
                start = i;
                break;
            };
            hashes += work;
        }
        let elapsed =
            self.cuts.back().unwrap().finalized_at_millis - self.cuts[start].finalized_at_millis;
        if elapsed == 0 {
            0.0
        } else {
            hashes * 1_000.0 / elapsed as f64
        }
    }

    fn cut_window(&self, now_millis: u64, target: u64) -> Option<(usize, u64)> {
        let end = self.cuts.len().checked_sub(1)?;
        let newest = self.cuts[end].finalized_at_millis;
        let previous = self.cuts.get(end.checked_sub(1)?)?.finalized_at_millis;
        if now_millis.saturating_sub(newest) > target.max(newest - previous) {
            return None;
        }
        // Use the nearest whole cut interval, even if it ends up just shorter than the window.
        self.cuts
            .iter()
            .take(end)
            .enumerate()
            .map(|(index, cut)| (index, newest - cut.finalized_at_millis))
            .filter(|&(_, elapsed)| elapsed > 0)
            .min_by_key(|&(_, elapsed)| elapsed.abs_diff(target))
    }

    fn cut_rates(&self, now_millis: u64, target: u64) -> Option<(f64, f64, f64)> {
        let (start, elapsed) = self.cut_window(now_millis, target)?;
        let end = self.cuts.len() - 1;
        let (registered, executed) =
            self.cuts
                .iter()
                .skip(start + 1)
                .fold((0_u64, 0_u64), |(registered, executed), cut| {
                    (
                        registered + u64::from(cut.registered),
                        executed + u64::from(cut.executed),
                    )
                });
        let seconds = elapsed as f64 / 1_000.0;
        Some((
            registered as f64 / seconds,
            executed as f64 / seconds,
            (end - start) as f64 / seconds,
        ))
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
