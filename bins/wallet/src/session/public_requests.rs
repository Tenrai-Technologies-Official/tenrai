//! Authenticated request fences. Advisory status and the legacy receipt mirror grant no authority.
use super::*;
use crate::{
    private_pending::{Journal, PublicClosedReceipt, PublicDeferral, PublicRecovery},
    transfer::PublicIntent,
};
impl Session {
    pub(crate) fn public_primary_kind(&self) -> Result<&'static str> {
        self.public_state
            .intent
            .as_ref()
            .map(|intent| intent.primary_kind)
            .ok_or_else(|| anyhow!("payment recovery has no validated method"))
    }
    pub(crate) fn public_state_request(&self) -> Option<&str> {
        self.public_state
            .intent
            .as_ref()
            .map(|intent| intent.request.as_str())
    }

    pub(super) fn with_public_journal<T>(
        &self,
        action: impl FnOnce(&Journal<'_>) -> Result<T>,
    ) -> Result<T> {
        self.with_public_account_journal(self.account.account(), action)
    }
    pub(crate) fn with_public_account_journal<T>(
        &self,
        account: u32,
        action: impl FnOnce(&Journal<'_>) -> Result<T>,
    ) -> Result<T> {
        anyhow::ensure!(account < 1 << 31, "invalid public artifact account");
        self.ensure_private_journal_ready()?;
        let key = self.operations_key()?;
        let journal = Journal::new(
            &self.vault_file,
            account,
            &key,
            self.private_journal_poison(),
        )?;
        action(&journal)
    }
    pub(crate) fn public_archive_identity(&mut self) -> Result<String> {
        let key = (self.chain_id(), self.account.account());
        if let Some((chain, account, identity)) = &self.public_state.identity
            && (*chain, *account) == key
        {
            return Ok(identity.clone());
        }
        let identity = self.with_public_journal(|journal| journal.public_identity())?;
        self.public_state.identity = Some((key.0, key.1, identity.clone()));
        Ok(identity)
    }
    pub(crate) fn begin_public_request(
        &mut self,
        id: Option<&str>,
        intent: PublicIntent,
        scope: Option<&crate::journal::RequestScope>,
    ) -> Result<()> {
        self.public_state.intent = None;
        let Some(id) = id else {
            anyhow::ensure!(scope.is_none(), "a bound request requires a request ID");
            return Ok(());
        };
        crate::journal::check_request_id(id)?;
        let primary_kind = intent.primary_kind();
        let fingerprint = intent.fingerprint(self.chain_id(), self.account.account())?;
        self.with_public_journal(|journal| {
            let present = journal.public_request(id, &fingerprint)?.is_some();
            if let Some(scope) = scope {
                scope.check_sealed(
                    &journal.public_identity()?,
                    self.account.account(),
                    self.chain_id(),
                    present,
                )?;
            }
            if !present {
                journal.bind_public_request(id, &fingerprint, &[])?;
            }
            Ok(())
        })?;
        self.public_state.intent = Some(public_settlement::Intent {
            request: id.into(),
            fingerprint,
            primary_kind,
            recovery_only: scope.is_some_and(|scope| scope.recovery_only()),
        });
        Ok(())
    }
    pub(crate) fn public_request_recovery(&self, id: &str) -> Result<Option<Vec<PublicRecovery>>> {
        let intent = self.public_state.intent.as_ref().ok_or_else(|| {
            anyhow!("bind the validated payment fingerprint before request recovery")
        })?;
        anyhow::ensure!(
            intent.request == id,
            "the current operation names another request ID"
        );
        let sends = self.with_public_journal(|journal| {
            journal.public_request_recovery(id, &intent.fingerprint)
        })?;
        if intent.recovery_only && sends.as_ref().is_none_or(Vec::is_empty) {
            return Err(crate::journal::RequestNotArchived.into());
        }
        Ok(sends)
    }
    pub(crate) fn defer_public_request(&self, id: &str, reason: PublicDeferral) -> Result<()> {
        let intent = self
            .public_state
            .intent
            .as_ref()
            .ok_or_else(|| anyhow!("bind payment intent first"))?;
        anyhow::ensure!(
            intent.request == id && !intent.recovery_only,
            "only the original payment may record its deferral"
        );
        self.with_public_journal(|journal| {
            journal.defer_public_request(id, &intent.fingerprint, reason)
        })
    }
    pub(crate) fn recover_public_deferral(&self, id: &str) -> Result<Option<PublicDeferral>> {
        let intent = self
            .public_state
            .intent
            .as_ref()
            .ok_or_else(|| anyhow!("bind payment intent first"))?;
        anyhow::ensure!(
            intent.request == id && intent.recovery_only,
            "deferral recovery requires the original request in recovery mode"
        );
        self.with_public_journal(|journal| journal.public_deferral(id, &intent.fingerprint))
    }
    pub(crate) fn public_closed(&self, sent: &Sent) -> Result<Option<PublicClosedReceipt>> {
        self.with_public_account_journal(sent.account, |journal| journal.public_closed(sent))
    }
    pub(super) fn reload_public_pending(&mut self) -> Result<()> {
        self.reconcile_refund_checkpoints()?;
        let originals = self.with_public_journal(|journal| journal.public_pending())?;
        self.refund_ids = originals
            .iter()
            .filter(|sent| sent.kind == crate::refund_watch::KIND)
            .map(|sent| sent.transaction_id)
            .collect();
        self.refund_points = originals
            .iter()
            .filter(|sent| sent.kind == crate::refund_watch::KIND)
            .flat_map(|sent| sent.spends.iter().copied())
            .collect();
        let mut recovered = Outbox::default();
        // Every active original, including an automatic refund, comes from the same sealed authority.
        for original in originals {
            anyhow::ensure!(
                original.chain_id == self.chain_id(),
                "public active authority contains another chain"
            );
            original.request_artifact()?;
            recovered.add(original)?;
        }
        let ids = recovered.ids();
        self.resent.retain(|id, _| ids.contains(id));
        self.outbox = recovered;
        Ok(())
    }
    /// The original prefix cannot be replaced, even if a compound completed before the final send.
    pub(crate) fn seal_public_artifacts(&self, sent: &[Sent]) -> Result<()> {
        for item in sent {
            anyhow::ensure!(
                item.chain_id == self.chain_id() && item.account == self.account.account(),
                "public artifact belongs to another account/chain"
            );
            item.request_artifact()?;
        }
        self.with_public_journal(|journal| {
            if let Some(intent) = &self.public_state.intent {
                journal.append_public_request(&intent.request, &intent.fingerprint, sent)?;
                return Ok(());
            }
            // Every send, including one without a caller request ID, is recoverably reserved.
            journal.reserve_public(sent)
        })
    }
}
