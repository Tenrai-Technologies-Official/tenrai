//! The proof a client gets of the spends since it last looked. See
//! [`tenrai_traidag::tsp2::Tsp2NullifierUpdateProof`] for what it proves.

use super::bootstrap::ChainStore;
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::{TSP2_NULLIFIER_UPDATE_MAX_ROWS, Tsp2NullifierUpdateProof};
use thiserror::Error;

/// A cut publishes at most 2 x 4 nullifiers, and a page holds whole cuts.
const PAGE: usize = TSP2_NULLIFIER_UPDATE_MAX_ROWS - 8;

#[derive(Debug, Error)]
pub(crate) enum NullifierUpdateError {
    /// Rows or nodes this node does not hold. A client never misses a spend because of it: it
    /// asks another node or reads every row.
    #[error("this node cannot prove the spends from there")]
    Unavailable,
    #[error("the store failed: {0}")]
    Store(String),
}

/// The spends of the cuts from `from` up to `at` with the proof that they follow on `earlier`, and
/// where the next page starts, if any.
pub(crate) fn nullifier_update(
    chain: &ChainStore,
    from: u64,
    at: u64,
    earlier: Hash384,
) -> Result<(Tsp2NullifierUpdateProof, Option<u64>), NullifierUpdateError> {
    let (genesis, rules) = (chain.genesis(), chain.rules());
    if let (Some(snapshot), Some(start)) = (
        chain.recovery_snapshot_anchor(),
        rules.private_transfers_from(),
    ) && from <= snapshot.height()
        && start <= snapshot.height()
        && chain
            .store()
            .tsp2_rows_kept()
            .map_err(|error| NullifierUpdateError::Store(error.to_string()))?
            .first_spend_height
            != 0
    {
        return Err(NullifierUpdateError::Unavailable);
    }
    let failed = |error: &dyn std::fmt::Display| NullifierUpdateError::Store(error.to_string());
    let store = chain.store();
    if from
        < store
            .tsp2_rows_kept()
            .map_err(|error| failed(&error))?
            .first_spend_height
    {
        return Err(NullifierUpdateError::Unavailable);
    }
    let rows = store
        .tsp2_nullifiers_from(from, PAGE)
        .map_err(|error| failed(&error))?;
    let full_page = rows.len() >= PAGE;
    let reaches_past = rows.last().is_some_and(|last| last.height > at);
    let wanted: Vec<_> = rows.iter().take_while(|row| row.height <= at).collect();
    let next_height = wanted
        .last()
        .filter(|_| full_page && !reaches_past)
        .map(|last| last.height + 1)
        .filter(|next| *next <= at);
    let nullifiers: Vec<_> = wanted.iter().map(|row| row.nullifier).collect();
    let reader = store
        .finalized_state(genesis, rules)
        .map_err(|error| failed(&error))?
        .state_nodes();
    if let Ok((proof, _)) =
        Tsp2NullifierUpdateProof::build_forward(&reader, earlier, nullifiers.clone())
    {
        return Ok((proof, next_height));
    }
    // Reconstruct the released set from a later one if the gap fits in one response.
    if next_height.is_some() {
        return Err(NullifierUpdateError::Unavailable);
    }
    let locator = store
        .finalized_locator_at(genesis, rules, at)
        .map_err(|error| failed(&error))?
        .ok_or(NullifierUpdateError::Unavailable)?;
    let later = store
        .tsp2_anchor_state(genesis, rules, locator)
        .map_err(|_| NullifierUpdateError::Unavailable)?
        .ok_or(NullifierUpdateError::Unavailable)?
        .nullifier_root();
    let (proof, rebuilt) = Tsp2NullifierUpdateProof::build_back(&reader, later, nullifiers)
        .map_err(|_| NullifierUpdateError::Unavailable)?;
    if rebuilt != earlier {
        return Err(NullifierUpdateError::Unavailable);
    }
    Ok((proof, None))
}
