//! Which coins an ENTER spends and which notes a transfer spends: one rule for every wallet.

use super::Tsp2WalletNotes;
use crate::tsp2::profile::TSP2_MINIMUM_NOTE_VALUE_ATOMS;

/// A frame has room for about seven inputs with their keys inline beside the largest proof.
pub const TSP2_MAX_ENTER_INPUTS: usize = 7;
/// Cuts a statement stays valid for: proving takes seconds to minutes, the pool and the relay a few
/// cuts.
pub const TSP2_STATEMENT_VALIDITY_CUTS: u64 = 360;

/// Coin selection failures reported to the wallet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tsp2SelectionProblem {
    /// The coins or notes together hold less than is needed.
    NotEnough,
    /// The largest coins a frame has room for do not cover it with a valid note left over.
    TooManyCoins,
    /// A transfer spends two notes and fewer are free.
    TooFewNotes,
    /// No two notes cover it with a valid note left over.
    NoPair,
}

impl Tsp2SelectionProblem {
    /// The problem's name in the wallets' APIs.
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotEnough => "not_enough",
            Self::TooManyCoins => "too_many_coins",
            Self::TooFewNotes => "too_few_notes",
            Self::NoPair => "no_pair",
        }
    }
}

/// The largest coins until they cover `needed`, by their indices in `amounts`, and what they hold
/// beyond it. That rest must make a note of its own, because an ENTER has no transparent change.
pub fn tsp2_select_enter_coins(
    amounts: &[u128],
    needed: u128,
) -> Result<(Vec<usize>, u128), Tsp2SelectionProblem> {
    let mut order: Vec<usize> = (0..amounts.len()).collect();
    order.sort_by_key(|index| std::cmp::Reverse(amounts[*index]));
    let mut chosen = Vec::new();
    let mut total = 0_u128;
    for index in order.into_iter().take(TSP2_MAX_ENTER_INPUTS) {
        total = total.saturating_add(amounts[index]);
        chosen.push(index);
        if let Some(rest) = total.checked_sub(needed)
            && (rest == 0 || rest >= TSP2_MINIMUM_NOTE_VALUE_ATOMS)
        {
            return Ok((chosen, rest));
        }
    }
    let available = amounts
        .iter()
        .fold(0_u128, |sum, amount| sum.saturating_add(*amount));
    Err(if available < needed {
        Tsp2SelectionProblem::NotEnough
    } else {
        Tsp2SelectionProblem::TooManyCoins
    })
}

/// The values of the notes an ENTER creates, the first of them for its recipient and the others for
/// the wallet. What the coins hold beyond the amount is one note. An ENTER to the wallet itself with
/// nothing left over makes two notes where it can, because a transfer spends two.
pub fn tsp2_enter_note_values(amount: u128, rest: u128, to_itself: bool) -> Vec<u128> {
    if rest > 0 {
        vec![amount, rest]
    } else if to_itself && amount >= 2 * TSP2_MINIMUM_NOTE_VALUE_ATOMS {
        vec![amount - amount / 2, amount / 2]
    } else {
        vec![amount]
    }
}

/// Two free notes that cover `needed`, the amount and the fee, with a valid note left over: the
/// smallest such pair, so that large notes stay whole. `reserved` are notes statements on their way
/// spend.
pub fn tsp2_pick_transfer_notes(
    notes: &Tsp2WalletNotes,
    needed: u128,
    reserved: &[u64],
) -> Result<([u64; 2], u128), Tsp2SelectionProblem> {
    let mut free: Vec<(u128, u64)> = notes
        .notes()
        .filter(|note| !reserved.contains(&note.leaf_index()))
        .map(|note| (note.value_atoms(), note.leaf_index()))
        .collect();
    if free.len() < 2 {
        return Err(Tsp2SelectionProblem::TooFewNotes);
    }
    free.sort_unstable();
    let mut best: Option<(u128, [u64; 2])> = None;
    for (index, (first, first_leaf)) in free.iter().enumerate() {
        for (second, second_leaf) in &free[index + 1..] {
            let total = first.saturating_add(*second);
            let enough = total
                .checked_sub(needed)
                .is_some_and(|rest| rest >= TSP2_MINIMUM_NOTE_VALUE_ATOMS);
            if enough && best.is_none_or(|(smallest, _)| total < smallest) {
                best = Some((total, [*first_leaf, *second_leaf]));
            }
        }
    }
    match best {
        Some((total, sources)) => Ok((sources, total - needed)),
        None => {
            free.reverse();
            let largest = free[0].0.saturating_add(free[1].0);
            Err(if largest < needed {
                Tsp2SelectionProblem::NotEnough
            } else {
                Tsp2SelectionProblem::NoPair
            })
        }
    }
}

#[cfg(test)]
mod tests;
