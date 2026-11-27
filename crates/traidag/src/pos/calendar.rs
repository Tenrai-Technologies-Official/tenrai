/// Cut height of `first_day` and the cut count of each day in this rule set.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DayAnchor {
    first_height: u64,
    first_day: u64,
    cuts_per_day: u64,
}

/// The day boundaries of a chain. An epoch begins on each; emission and accounting intervals end
/// on them. Rules that take over keep the day in progress and count their own from its end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DayCalendar {
    own: DayAnchor,
    all: &'static [DayAnchor],
}

impl DayAnchor {
    pub const fn new(first_height: u64, first_day: u64, cuts_per_day: u64) -> Self {
        Self {
            first_height,
            first_day,
            cuts_per_day,
        }
    }

    pub const fn first_height(self) -> u64 {
        self.first_height
    }

    pub const fn first_day(self) -> u64 {
        self.first_day
    }

    pub const fn cuts_per_day(self) -> u64 {
        self.cuts_per_day
    }

    /// The first day that begins at or after `height`, as its height and number.
    pub(crate) fn next_start(self, height: u64) -> Option<(u64, u64)> {
        if height <= self.first_height {
            return Some((self.first_height, self.first_day));
        }
        let days = (height - self.first_height).div_ceil(self.cuts_per_day);
        Some((
            days.checked_mul(self.cuts_per_day)?
                .checked_add(self.first_height)?,
            self.first_day.checked_add(days)?,
        ))
    }
}

impl DayCalendar {
    /// A chain whose genesis rules never change: day zero begins at height zero.
    pub const fn from_genesis(cuts_per_day: u64) -> Self {
        Self {
            own: DayAnchor::new(0, 0, cuts_per_day),
            all: &[],
        }
    }

    /// The calendar of a rule set in a schedule: its own anchor and every anchor of the chain,
    /// beginning with the one at genesis.
    pub(crate) const fn in_schedule(own: DayAnchor, all: &'static [DayAnchor]) -> Self {
        Self { own, all }
    }

    /// Where this rule set's own days begin. Heights before it follow the rules before.
    pub const fn own(self) -> DayAnchor {
        self.own
    }

    fn anchors(&self) -> &[DayAnchor] {
        if self.all.is_empty() {
            std::slice::from_ref(&self.own)
        } else {
            self.all
        }
    }

    fn anchor_at(&self, height: u64) -> DayAnchor {
        let anchors = self.anchors();
        anchors
            .iter()
            .rev()
            .find(|anchor| anchor.first_height <= height)
            .copied()
            .unwrap_or(anchors[0])
    }

    /// The day `height` lies in.
    pub fn day_at(&self, height: u64) -> u64 {
        let anchor = self.anchor_at(height);
        anchor.first_day + height.saturating_sub(anchor.first_height) / anchor.cuts_per_day
    }

    /// Cuts since the day of `height` began.
    pub fn offset_in_day(&self, height: u64) -> u64 {
        let anchor = self.anchor_at(height);
        height.saturating_sub(anchor.first_height) % anchor.cuts_per_day
    }

    /// Whether a day begins at `height`. Genesis begins none: it has no predecessor.
    pub fn starts_day(&self, height: u64) -> bool {
        height != 0 && self.offset_in_day(height) == 0
    }

    /// The first height of `day`.
    pub fn day_start(&self, day: u64) -> Option<u64> {
        let anchors = self.anchors();
        let anchor = anchors
            .iter()
            .rev()
            .find(|anchor| anchor.first_day <= day)
            .unwrap_or(&anchors[0]);
        day.checked_sub(anchor.first_day)?
            .checked_mul(anchor.cuts_per_day)?
            .checked_add(anchor.first_height)
    }

    /// How many cuts `day` has.
    pub fn day_length(&self, day: u64) -> Option<u64> {
        self.day_start(day.checked_add(1)?)?
            .checked_sub(self.day_start(day)?)
    }

    /// The emission and accounting interval a cut belongs to: the day that was running when the
    /// cut before it finished. Genesis belongs to none.
    pub fn interval_of_cut(&self, height: u64) -> Option<u64> {
        height.checked_sub(1).map(|previous| self.day_at(previous))
    }

    /// The finalized height the interval of this cut opened on.
    pub fn interval_source_height(&self, height: u64) -> Option<u64> {
        self.day_start(self.interval_of_cut(height)?)
    }

    /// The last cut of an interval is the one that begins the next day.
    pub fn closes_interval_at(&self, height: u64) -> bool {
        self.starts_day(height)
    }

    /// The height of the last cut of `interval`.
    pub fn interval_end(&self, interval: u64) -> Option<u64> {
        self.day_start(interval.checked_add(1)?)
    }
}

#[cfg(test)]
#[path = "calendar_tests.rs"]
mod tests;
