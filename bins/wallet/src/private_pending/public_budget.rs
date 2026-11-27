//! A budget rejection is terminal only after the existing sealed fence and external ACK commit.
use super::model::BudgetRejection;
use super::*;
impl Journal<'_> {
    fn budget_receipt(&self, fence: &PublicRequestFence) -> Option<PublicBudgetRejection> {
        fence
            .budget_rejection
            .as_ref()
            .map(|budget| PublicBudgetRejection {
                request_id: fence.request_id.clone(),
                request_archive_id: fence.archive.clone(),
                account: fence.account,
                chain_id: tenrai_primitives::Hash384(*self.key.chain_id()).to_hex(),
                fingerprint: fence.fingerprint.clone(),
                maximum_fee_atoms: budget.maximum_fee_atoms,
                planned_fee_atoms: budget.planned_fee_atoms,
            })
    }
    pub(crate) fn public_budget_rejection(
        &self,
        id: &str,
        fp: &str,
    ) -> Result<Option<PublicBudgetRejection>> {
        Ok(self
            .public_request(id, fp)?
            .as_ref()
            .and_then(|fence| self.budget_receipt(fence)))
    }
    pub(crate) fn reject_public_budget(
        &self,
        id: &str,
        fp: &str,
        planned: u128,
        maximum: u128,
    ) -> Result<PublicBudgetRejection> {
        ensure!(
            planned > maximum,
            "only an over-budget unsigned plan can be rejected"
        );
        hash(fp)?;
        let key = request_key(self.account, id)?;
        self.aux(&key, &[], &[], |_, meta, old| {
            let mut fence: PublicRequestFence = self.unseal(
                &old.ok_or_else(|| anyhow!("a missing request fence cannot prove never-signed"))?,
                MAX_META,
            )?;
            self.validate_public_fence(&fence, meta, id, fp)?;
            ensure!(
                fence.transactions.is_empty() && fence.artifacts.is_empty(),
                "an existing signed prefix can never become never-signed"
            );
            if let Some(receipt) = self.budget_receipt(&fence) {
                ensure!(
                    receipt.maximum_fee_atoms == maximum,
                    "terminal fee cap changed"
                );
                return Ok((receipt, None));
            }
            fence.budget_rejection = Some(BudgetRejection {
                maximum_fee_atoms: maximum,
                planned_fee_atoms: planned,
            });
            let receipt = self
                .budget_receipt(&fence)
                .ok_or_else(|| anyhow!("terminal budget receipt was not constructed"))?;
            Ok((receipt, Some(self.seal(&fence, MAX_META)?)))
        })
    }
}
