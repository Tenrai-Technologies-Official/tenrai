//! Refunds use the same certified head and global original authority as every other public spend.
use super::*;
use crate::refund_watch;
use tenrai_client_api::OutPointDto;
use tenrai_wallet::SignedRefundWatchRecord;
use tenrai_wallet::{FinalityPollBudget, VerifiedPublicClosure, VerifiedPublicHead};
impl Session {
    pub(crate) fn reconcile_refund_checkpoints(&self) -> Result<()> {
        let trust = self.operations_trust()?;
        for job in refund_watch::Store::load(&self.vault_file)?.jobs {
            if job.intent().chain_id != self.chain_id() {
                continue;
            }
            self.with_public_account_journal(job.intent().path.account(), |journal| {
                refund_watch::authority::reconcile(journal, &job, trust, self.wallet.get()?)?;
                Ok(())
            })?;
        }
        Ok(())
    }
    pub(crate) fn refund_attempt(
        &self,
        job: &SignedRefundWatchRecord,
    ) -> Result<refund_watch::authority::Attempt> {
        let trust = self.operations_trust()?;
        self.with_public_account_journal(job.intent().path.account(), |journal| {
            refund_watch::authority::reconcile(journal, job, trust, self.wallet.get()?)
        })
    }
    pub(crate) async fn refund_head(
        &mut self,
        budget: &mut FinalityPollBudget,
    ) -> Result<Option<VerifiedPublicHead>> {
        self.ensure_private_journal_ready()?;
        let key = self.operations_key()?;
        if !self.public_verifier()? {
            return Ok(None);
        }
        let info = tokio::time::timeout(budget.remaining(), self.service.info()).await??;
        anyhow::ensure!(
            info.chain_id.hash() == self.chain_id() && info.network == self.info.network,
            "refund locator changed chain"
        );
        let known = self
            .public_state
            .verifier
            .as_ref()
            .and_then(|verifier| verifier.verified_height())
            .unwrap_or(0);
        let target = info
            .finalized
            .height
            .max(known)
            .max(self.account.indexed_height())
            .max(self.public_spend_floor);
        let result = self
            .public_state
            .verifier
            .as_mut()
            .expect("initialized")
            .head_with_budget(&self.service, target, budget)
            .await;
        if let Some(conflict) = self
            .public_state
            .verifier
            .as_ref()
            .and_then(|verifier| verifier.conflict())
        {
            crate::private_pending::Journal::new(
                &self.vault_file,
                self.account.account(),
                &key,
                self.private_journal_poison(),
            )?
            .record_public_conflict(conflict)?;
            self.poison_public();
        }
        // The bridges this poll verified stay, also when it ran out of time before the head.
        self.keep_public_finality(&key);
        Ok(result?)
    }
    pub(crate) async fn refund_presence(
        &self,
        head: VerifiedPublicHead,
        points: &[OutPointDto],
        budget: &mut FinalityPollBudget,
    ) -> Result<Vec<Option<tenrai_traidag::UtxoRecord>>> {
        Ok(self
            .public_state
            .verifier
            .as_ref()
            .ok_or_else(|| anyhow!("refund head is not initialized"))?
            .presence_at_with_budget(&self.service, head, points, budget)
            .await?)
    }
    pub(crate) async fn refund_closure(
        &mut self,
        sent: &Sent,
        head: VerifiedPublicHead,
        budget: &mut FinalityPollBudget,
    ) -> Result<Option<VerifiedPublicClosure>> {
        Ok(self
            .public_state
            .verifier
            .as_ref()
            .ok_or_else(|| anyhow!("refund head is not initialized"))?
            .closure_at_with_budget(&self.service, sent, head, budget)
            .await?)
    }
    pub(crate) fn close_refund(
        &mut self,
        sent: &Sent,
        proof: &VerifiedPublicClosure,
        _operation: &OperationLock,
    ) -> Result<()> {
        self.with_public_account_journal(sent.account, |journal| {
            journal.close_public(sent, proof)
        })?;
        // The authenticated floor is loaded before any new public/native planning may resume.
        self.reload_outbox()
    }
}
