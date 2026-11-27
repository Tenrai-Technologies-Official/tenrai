use super::outcome::ProducedCutError;
use crate::EmissionAccounting;
use crate::state::TransparentWorkReceipt;
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FeeSettlement {
    pub work_claims: BTreeMap<Hash384, u128>,
    pub stake_atoms: u128,
    pub total_atoms: u128,
}

impl FeeSettlement {
    pub fn work_claim(&self, block_id: Hash384) -> u128 {
        self.work_claims.get(&block_id).copied().unwrap_or_default()
    }
}

/// Splits every effective fee in this cut; rounding goes to the accounting fee carry.
pub fn settle_fees(
    accounting: &mut EmissionAccounting,
    receipts: &[TransparentWorkReceipt],
) -> Result<FeeSettlement, ProducedCutError> {
    let mut settlement = FeeSettlement::default();
    for work in receipts {
        for receipt in work.receipts() {
            let Some(fee) = receipt.effective_fee() else {
                continue;
            };
            let atoms = fee.total_atoms();
            if atoms == 0 {
                continue;
            }
            let credit = accounting.credit_transaction_fees(atoms)?;
            let claim = settlement.work_claims.entry(work.block_id()).or_default();
            *claim = claim
                .checked_add(credit.work_atoms())
                .ok_or(ProducedCutError::StakeArithmetic)?;
            settlement.stake_atoms = settlement
                .stake_atoms
                .checked_add(credit.stake_atoms())
                .ok_or(ProducedCutError::StakeArithmetic)?;
            settlement.total_atoms = settlement
                .total_atoms
                .checked_add(atoms)
                .ok_or(ProducedCutError::StakeArithmetic)?;
        }
    }
    Ok(settlement)
}

#[cfg(test)]
#[path = "tests/fees.rs"]
mod tests;
