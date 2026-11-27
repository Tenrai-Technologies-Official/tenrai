//! Fund delegations from genesis first. One mined block claims the carried subsidy
//! to fund positions that exceed the genesis allocation budget.

use super::*;

pub(super) fn setting(name: &str, default: usize) -> usize {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Layout {
    pub(super) limit: usize,
    pub(super) full: usize,
    pub(super) others: usize,
    pub(super) minimum: u128,
    pub(super) bond: u128,
}

/// Fan-out plans for genesis allocations and any subsidy-funded outputs.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Funding {
    pub(super) genesis: Vec<usize>,
    pub(super) genesis_outputs: usize,
    pub(super) earned: Option<Vec<usize>>,
    pub(super) leaf: u128,
}

impl Funding {
    pub(super) fn per_spender(&self) -> u128 {
        funding(&self.genesis, self.leaf)
    }

    pub(super) fn earned_atoms(&self) -> Option<u128> {
        self.earned
            .as_ref()
            .map(|widths| funding(widths, self.leaf))
    }

    pub(super) fn earned_outputs(&self) -> usize {
        self.earned
            .as_ref()
            .map_or(0, |widths| widths.iter().product())
    }
}

impl Layout {
    pub(super) fn from_env() -> Self {
        let profile = profile_for(Network::Development);
        let parameters = profile.rule_set_parameters();
        Self {
            limit: profile
                .epoch_snapshot_limits()
                .max_positions_per_validator() as usize,
            full: setting("TENRAI_STAKERS_FULL", 16),
            others: setting("TENRAI_STAKERS_OTHERS", 154),
            minimum: parameters.minimum_delegation_atoms(),
            bond: parameters.minimum_self_bond_atoms(),
        }
    }

    /// Reserves self-bonds, then funds delegations and fees from genesis and any earned reward.
    pub(super) fn funded_by(self, outputs: usize, funds: u128) -> Funding {
        let leaf = self.minimum + MARGIN;
        let room = funds
            .checked_sub(SEATS as u128 * self.bond)
            .expect("the genesis holds the self-bonds");
        let mut each = outputs.div_ceil(SPENDERS);
        let mut genesis = widths(each);
        while funding(&genesis, leaf) * SPENDERS as u128 > room {
            each -= 1;
            assert!(
                each > 0,
                "the genesis pays no delegator beside the self-bonds"
            );
            genesis = widths(each);
        }
        let genesis_outputs = SPENDERS * genesis.iter().product::<usize>();
        let earned = (genesis_outputs < outputs).then(|| widths(outputs - genesis_outputs));
        Funding {
            genesis,
            genesis_outputs,
            earned,
            leaf,
        }
    }

    pub(super) fn delegators(self) -> usize {
        self.full * (self.limit - 1) + (SEATS - self.full) * self.others
    }

    pub(super) fn positions(self) -> usize {
        SEATS + self.delegators()
    }

    /// The validator the delegator at `index` bonds to.
    pub(super) fn validator_of(self, index: usize) -> usize {
        let at_limit = self.full * (self.limit - 1);
        if index < at_limit {
            index / (self.limit - 1)
        } else {
            self.full + (index - at_limit) / self.others
        }
    }

    pub(super) fn positions_of(self, validator: usize) -> usize {
        1 + if validator < self.full {
            self.limit - 1
        } else {
            self.others
        }
    }
}

/// Smallest fan-out that covers `outputs` with at most eight outputs per transaction.
pub(super) fn widths(outputs: usize) -> Vec<usize> {
    (outputs..)
        .find_map(|product| {
            let (mut left, mut widths) = (product, Vec::new());
            while left > 1 {
                let width = (2..=8).rev().find(|width| left % width == 0)?;
                widths.push(width);
                left /= width;
            }
            Some(widths)
        })
        .unwrap()
}

/// The genesis takes 1,024 allocations, so the delegators' outputs come from fan-outs: this much
/// funds a spender for the widths, with one output of `leaf` at the end of each branch.
pub(super) fn funding(widths: &[usize], leaf: u128) -> u128 {
    widths
        .iter()
        .rev()
        .fold(leaf, |each, width| each * *width as u128 + FAN_OUT_FEE)
}

#[cfg(test)]
#[path = "layout_tests.rs"]
mod tests;
