//! A genuinely certified private-item execution, shared by native and browser wallets.
use super::Tsp2WalletError;
use crate::tsp2::{
    chain::private_execution_id,
    cut_items::{Tsp2CutItems, Tsp2ItemId},
};
use crate::{ExecutionSet, FinalityTracker, FinalizedCutProof, FinalizedHead};
use std::collections::BTreeSet;
use tenrai_primitives::Hash384;

/// This capability is created only by quorum and execution-commitment verification. A node's
/// mutable status or a local compact display receipt cannot construct it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2VerifiedItemExecution {
    item: Tsp2ItemId,
    head: FinalizedHead,
}

impl Tsp2VerifiedItemExecution {
    pub const fn item(self) -> Tsp2ItemId {
        self.item
    }
    pub const fn head(self) -> FinalizedHead {
        self.head
    }
}

fn refused(error: impl ToString) -> Tsp2WalletError {
    Tsp2WalletError::Finality(error.to_string())
}

/// Authenticate one exact item in the ordered private batch committed by a genuine cut quorum.
/// `finality` must already have the epoch bridge the target needs, rooted in the wallet's trust
/// anchor. Neither signatures nor a private proof are inferred from a compact history record.
pub fn tsp2_verify_item_execution(
    finality: FinalityTracker,
    expected: Tsp2ItemId,
    height: u64,
    proof_bytes: &[u8],
    mut work_ids: Vec<Hash384>,
    items: &Tsp2CutItems,
) -> Result<Tsp2VerifiedItemExecution, Tsp2WalletError> {
    if height == 0 || finality.needs_bridge_for(height).map_err(refused)? {
        return Err(refused("the execution needs a certified epoch bridge"));
    }
    let rules = finality.rules();
    if rules
        .at(height)
        .tsp2_parameters()
        .private_profile()
        .is_none()
        || work_ids.len() > rules.at(height).execution_limits().max_blocks as usize
    {
        return Err(refused(
            "private execution is inactive or exceeds its work limit",
        ));
    }
    let verified = finality.verify_cut(proof_bytes).map_err(refused)?;
    let proof = FinalizedCutProof::decode(rules, proof_bytes).map_err(refused)?;
    if proof.encode().map_err(refused)? != proof_bytes || verified.head().height() != height {
        return Err(refused(
            "the execution proof is noncanonical or names another height",
        ));
    }
    let mut seen = BTreeSet::new();
    let digests: Vec<_> = items
        .registrations()
        .iter()
        .copied()
        .chain(items.statements().iter().map(|statement| statement.digest))
        .collect();
    if digests.iter().any(|digest| !seen.insert(*digest))
        || !items.ids().any(|item| item == expected)
    {
        return Err(refused(
            "the exact private item is absent or a digest is repeated",
        ));
    }
    work_ids.sort_unstable();
    let work = ExecutionSet::new(work_ids).map_err(refused)?;
    let commitment = proof.target().commitment();
    let work_id = work.execution_id(
        commitment.chain_id(),
        commitment.protocol_version(),
        height,
        commitment.previous_cut_id(),
    );
    if private_execution_id(work_id, &digests) != commitment.execution_id() {
        return Err(refused(
            "the private item list is not the certified execution",
        ));
    }
    Ok(Tsp2VerifiedItemExecution {
        item: expected,
        head: verified.head(),
    })
}
