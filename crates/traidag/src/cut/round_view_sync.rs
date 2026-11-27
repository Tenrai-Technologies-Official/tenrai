use super::{RoundError, RoundState};
use crate::{ProposerPriorityError, VotePhase, nil_value};
use std::collections::BTreeMap;

impl RoundState {
    /// Join the latest view with authenticated support above the faulty weight bound.
    /// Advance one view if the current view closed. `held` includes verified future votes.
    pub fn view_to_join(
        &self,
        held: impl IntoIterator<Item = (u32, u64)>,
    ) -> Result<Option<u64>, RoundError> {
        let mut latest = BTreeMap::new();
        let mut note = |signer: u32, view: u64| {
            if view > self.view && signer != self.local_signer_index {
                let seen = latest.entry(signer).or_insert(view);
                *seen = (*seen).max(view);
            }
        };
        let later = self.view.saturating_add(1)..;
        for (view, set) in self
            .prevotes
            .range(later.clone())
            .chain(self.precommits.range(later))
        {
            for signer in set.votes.keys() {
                note(*signer, *view);
            }
        }
        for (signer, view) in held {
            note(signer, view);
        }

        let faulty = self
            .committee
            .total_eligible_weight()
            .saturating_sub(self.committee.quorum_weight());
        let mut ahead = latest
            .into_iter()
            .filter_map(|(signer, view)| Some((view, self.committee.validator(signer)?.weight)))
            .collect::<Vec<_>>();
        ahead.sort_unstable_by_key(|&(view, _)| std::cmp::Reverse(view));
        let mut weight = 0_u128;
        for (view, validator_weight) in ahead {
            weight = weight
                .checked_add(validator_weight)
                .ok_or(RoundError::WeightArithmetic)?;
            if weight > faulty {
                return Ok(Some(view));
            }
        }
        if self.quorum_value_for_view(VotePhase::Precommit, self.view) == Some(nil_value()) {
            return Ok(Some(
                self.view.checked_add(1).ok_or(RoundError::ViewOverflow)?,
            ));
        }
        Ok(None)
    }

    /// Moves to `view` without voting in the views between.
    pub fn join_view(&mut self, view: u64) -> Result<(), RoundError> {
        self.ensure_open()?;
        while self.view < view {
            self.schedule
                .advance(&self.committee)
                .map_err(|error| match error {
                    ProposerPriorityError::ViewOverflow => RoundError::ViewOverflow,
                    error => RoundError::Priority(error),
                })?;
            self.view = self.view.checked_add(1).ok_or(RoundError::ViewOverflow)?;
        }
        self.refresh_valid_value(self.view);
        self.prune_retained_state();
        Ok(())
    }
}
