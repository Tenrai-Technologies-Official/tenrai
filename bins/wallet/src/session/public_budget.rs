//! Only the owned sealed terminal row, never an RPC error, authorizes this negative acknowledgement.
use super::*;
impl Session {
    pub(crate) fn public_budget_outcome(
        &self,
        id: Option<&str>,
        maximum: Option<u128>,
    ) -> Result<Option<Doc>> {
        let Some(id) = id else { return Ok(None) };
        let intent = self
            .public_state
            .intent
            .as_ref()
            .ok_or_else(|| anyhow!("bind payment intent first"))?;
        anyhow::ensure!(intent.request == id, "budget receipt request changed");
        let receipt = self.with_public_journal(|journal| {
            journal.public_budget_rejection(id, &intent.fingerprint)
        })?;
        receipt
            .map(|receipt| self.budget_doc(receipt, maximum))
            .transpose()
    }
    pub(crate) fn reject_public_budget(
        &self,
        id: &str,
        planned: u128,
        maximum: u128,
    ) -> Result<Doc> {
        let intent = self
            .public_state
            .intent
            .as_ref()
            .ok_or_else(|| anyhow!("bind payment intent first"))?;
        anyhow::ensure!(intent.request == id, "budget rejection request changed");
        let receipt = self.with_public_journal(|journal| {
            journal.reject_public_budget(id, &intent.fingerprint, planned, maximum)
        })?;
        self.budget_doc(receipt, Some(maximum))
    }
    fn budget_doc(
        &self,
        receipt: crate::private_pending::PublicBudgetRejection,
        maximum: Option<u128>,
    ) -> Result<Doc> {
        anyhow::ensure!(
            maximum == Some(receipt.maximum_fee_atoms),
            "terminal fee cap changed"
        );
        Ok(Doc::new()
            .put("outcome", "never_signed")
            .put("reason", "fee_limit_exceeded")
            .put("request_id", receipt.request_id)
            .put("request_archive_id", receipt.request_archive_id)
            .put("account", receipt.account)
            .put("chain_id", receipt.chain_id)
            .put("fingerprint", receipt.fingerprint)
            .put("maximum_fee_atoms", receipt.maximum_fee_atoms.to_string())
            .put("planned_fee_atoms", receipt.planned_fee_atoms.to_string()))
    }
}
