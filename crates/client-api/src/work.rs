use std::collections::VecDeque;

/// Work confirmations are counted this far; deeper blocks report the cap.
pub const MAX_WORK_CONFIRMATIONS: u64 = 100_000;
const MAX_TALLIED_CUTS: usize = 10_000;

/// Work blocks the most recent finalized cuts registered, kept just deep enough to reach the cap.
#[derive(Clone, Debug, Default)]
pub struct WorkTally {
    cuts: VecDeque<(u64, u64)>,
    total: u64,
}

impl WorkTally {
    /// Takes `(height, registered blocks)` newest first and reads no further than the cap needs.
    pub fn from_newest(cuts: impl IntoIterator<Item = (u64, u32)>) -> Self {
        let mut read = Vec::new();
        let mut counted = 0_u64;
        for (height, registered) in cuts {
            read.push((height, registered));
            counted += u64::from(registered);
            if counted >= MAX_WORK_CONFIRMATIONS || read.len() >= MAX_TALLIED_CUTS {
                break;
            }
        }
        let mut tally = Self::default();
        for (height, registered) in read.into_iter().rev() {
            tally.note(height, registered);
        }
        tally
    }

    /// Cuts come in height order; a gap starts the count over.
    pub fn note(&mut self, height: u64, registered: u32) {
        match self.cuts.back() {
            Some(&(last, _)) if height <= last => return,
            Some(&(last, _)) if height != last + 1 => {
                self.cuts.clear();
                self.total = 0;
            }
            _ => {}
        }
        self.cuts.push_back((height, self.total));
        self.total += u64::from(registered);
        while self.cuts.len() > MAX_TALLIED_CUTS
            || self
                .cuts
                .get(1)
                .is_some_and(|&(_, before)| self.total - before >= MAX_WORK_CONFIRMATIONS)
        {
            self.cuts.pop_front();
        }
    }

    /// The newest cut counted.
    pub fn last(&self) -> Option<u64> {
        self.cuts.back().map(|&(height, _)| height)
    }

    /// Work blocks registered from the cut at `height` through the newest cut.
    pub fn confirmations(&self, height: u64) -> Option<u64> {
        let &(first, first_before) = self.cuts.front()?;
        let &(last, _) = self.cuts.back()?;
        if height > last {
            return None;
        }
        let before = if height < first {
            let counted = self.total - first_before;
            if counted < MAX_WORK_CONFIRMATIONS && first > 1 {
                return None;
            }
            first_before
        } else {
            self.cuts[usize::try_from(height - first).ok()?].1
        };
        Some((self.total - before).min(MAX_WORK_CONFIRMATIONS))
    }
}
