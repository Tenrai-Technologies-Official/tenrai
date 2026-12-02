use std::collections::{BTreeMap, VecDeque};
use tenrai_primitives::Hash384;

/// A filter covers this many release heights, so whole filters go as the floor passes them.
const HEIGHTS_PER_FILTER: u64 = 32;
/// Ten bits per id and six probes give about one wrong yes in a hundred.
const BITS_PER_ID: usize = 10;
const MIN_FILTER_IDS: usize = 4_096;

/// Which nodes an unexpired release may name: a "no" is always right, a wrong "yes" costs one
/// take-back record. Node ids are hashes, so their own words are the probes.
#[derive(Default)]
pub(super) struct PendingReleases {
    filters: VecDeque<Filter>,
    /// How many ids each unexpired release names, by height.
    counts: BTreeMap<u64, usize>,
}

struct Filter {
    first: u64,
    last: u64,
    ids: usize,
    capacity: usize,
    bits: Vec<u64>,
}

impl Filter {
    fn new(first: u64, capacity: usize) -> Self {
        let capacity = capacity.max(MIN_FILTER_IDS);
        Self {
            first,
            last: first,
            ids: 0,
            capacity,
            bits: vec![0; (capacity * BITS_PER_ID).div_ceil(64)],
        }
    }

    fn insert(&mut self, id: &Hash384) {
        for bit in probes(id, self.bits.len() * 64) {
            self.bits[bit / 64] |= 1 << (bit % 64);
        }
    }

    fn may_contain(&self, id: &Hash384) -> bool {
        probes(id, self.bits.len() * 64).all(|bit| self.bits[bit / 64] & (1 << (bit % 64)) != 0)
    }
}

fn probes(id: &Hash384, bits: usize) -> impl Iterator<Item = usize> + '_ {
    id.0.as_chunks::<8>()
        .0
        .iter()
        .map(move |word| (u64::from_le_bytes(*word) % bits as u64) as usize)
}

impl PendingReleases {
    pub(in crate::rocks) fn height_count(&self) -> usize {
        self.counts.len()
    }

    pub(super) fn insert(&mut self, height: u64, ids: &[Hash384]) {
        if ids.is_empty() {
            return;
        }
        self.counts.insert(height, ids.len());
        let fits = self.filters.back().is_some_and(|filter| {
            height < filter.first + HEIGHTS_PER_FILTER && filter.ids + ids.len() <= filter.capacity
        });
        if !fits {
            // Sized for a full filter at the rate of this height, with room to spare.
            let capacity = ids
                .len()
                .saturating_mul(HEIGHTS_PER_FILTER as usize * 5 / 4);
            self.filters.push_back(Filter::new(height, capacity));
        }
        let filter = self.filters.back_mut().expect("a filter was just made");
        for id in ids {
            filter.insert(id);
        }
        filter.ids += ids.len();
        filter.last = filter.last.max(height);
    }

    pub(super) fn may_contain(&self, id: &Hash384) -> bool {
        self.filters.iter().any(|filter| filter.may_contain(id))
    }

    /// Forgets the releases below `height`; they are done with.
    pub(super) fn forget_below(&mut self, height: u64) {
        while self
            .filters
            .front()
            .is_some_and(|filter| filter.last < height)
        {
            self.filters.pop_front();
        }
        self.counts = self.counts.split_off(&height);
    }

    /// How many ids the releases from `first` to `last` name.
    pub(super) fn ids_between(&self, first: u64, last: u64) -> usize {
        if first > last {
            return 0;
        }
        self.counts.range(first..=last).map(|(_, ids)| ids).sum()
    }
}

#[cfg(test)]
#[path = "../tests/retention/pending_releases.rs"]
mod tests;
