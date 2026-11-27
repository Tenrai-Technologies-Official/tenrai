use std::collections::VecDeque;
use tenrai_primitives::Hash384;
use tenrai_traidag::{ParentSet, work::MAX_PARENTS};

/// Newest childless blocks, used as template parents. Consensus never reads parents.
#[derive(Default)]
pub(crate) struct WorkTips(VecDeque<(Hash384, u64)>);

impl WorkTips {
    pub(crate) fn accept(&mut self, block: Hash384, registration_height: u64, parents: &[Hash384]) {
        self.0
            .retain(|(tip, _)| *tip != block && !parents.contains(tip));
        self.0.push_back((block, registration_height));
        while self.0.len() > MAX_PARENTS {
            self.0.pop_front();
        }
    }

    /// Tips still inside the registration window; an empty set is fine.
    pub(crate) fn parents(&self, registration_height: u64, window: u64) -> ParentSet {
        let mut ids: Vec<_> = self
            .0
            .iter()
            .filter(|(_, height)| height.saturating_add(window) >= registration_height)
            .map(|(tip, _)| *tip)
            .collect();
        ids.sort_unstable();
        ParentSet::new(ids).expect("at most MAX_PARENTS distinct tips")
    }
}

#[cfg(test)]
#[path = "tests/tips.rs"]
mod tests;
