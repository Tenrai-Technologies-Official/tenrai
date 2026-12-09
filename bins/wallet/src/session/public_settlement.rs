//! Only certified closure plus an acknowledged sealed receipt can release public reservations.
use super::*;
use crate::private_pending::{ClosedOutcome, PublicClosedReceipt, UnknownPublicArchiveFull};
use tenrai_wallet::{
    FinalityPollBudget, PRIVATE_REGISTRATION_KIND, PublicSendVerifier,
    RegistrationExecutionVerifier,
};
mod finality_store;
mod refunds;
mod selected_inputs;
mod work_rewards;
pub(crate) use work_rewards::RewardEvidencePending;
const PER_POLL: usize = 16;
#[derive(Clone)]
pub(super) struct Intent {
    pub request: String,
    pub fingerprint: String,
    pub recovery_only: bool,
    pub primary_kind: &'static str,
}
#[derive(Default)]
pub(super) struct PublicState {
    pub identity: Option<(Hash384, u32, String)>,
    pub intent: Option<Intent>,
    verifier: Option<PublicSendVerifier>,
    key: Option<(Hash384, u32)>,
    after: Option<Hash384>,
    registration: Option<(Hash384, RegistrationExecutionVerifier)>,
    /// The height of the anchor last kept beside the wallet file.
    kept_anchor: u64,
}
impl PublicState {
    pub(super) fn verified_height(&self) -> Option<u64> {
        self.verifier
            .as_ref()
            .and_then(PublicSendVerifier::verified_height)
    }
}

impl Session {
    pub(crate) fn pending_executable_compounds(&self) -> usize {
        let height = self
            .public_state
            .key
            .filter(|key| *key == (self.chain_id(), self.account.account()))
            .and_then(|_| self.public_state.verified_height());
        self.waiting()
            .filter(|sent| {
                sent.kind == "compound" && height.is_none_or(|height| sent.valid_until >= height)
            })
            .count()
    }

    pub(super) fn public_trust(&self) -> Option<tenrai_traidag::TrustedGenesisFinalityBundle> {
        self.operations_trust().ok()
    }
    fn public_verifier(&mut self) -> Result<bool> {
        let key = (self.chain_id(), self.account.account());
        if self.public_state.key != Some(key) {
            self.public_state.verifier = None;
            self.public_state.after = None;
            self.public_state.registration = None;
            self.public_state.key = Some(key);
        }
        if self.public_state.verifier.is_none() {
            let Some(trust) = self.public_trust() else {
                return Ok(false);
            };
            // Go on from the anchor an earlier session verified, when it is kept and opens.
            let kept = self.operations_key().ok().and_then(|key| {
                finality_store::load(
                    &finality_store::path(&self.vault_file, self.chain_id()),
                    &key,
                    trust,
                )
            });
            let verifier = match kept {
                Some(finality) => PublicSendVerifier::from_finality(trust, finality)?,
                None => PublicSendVerifier::new(trust)?,
            };
            self.public_state.kept_anchor = verifier.finality().anchor().head().height();
            self.public_state.verifier = Some(verifier);
        }
        Ok(true)
    }
    /// Keeps the anchor the verifier reached beside the wallet file, so the next session goes on
    /// from it; a verifier that met a conflict keeps nothing. A failed write only costs the next
    /// session the bridges again.
    fn keep_public_finality(&mut self, key: &tenrai_auth::WalletOperationsKey) {
        let Some(verifier) = self
            .public_state
            .verifier
            .as_ref()
            .filter(|verifier| verifier.conflict().is_none())
        else {
            return;
        };
        let finality = verifier.finality();
        let height = finality.anchor().head().height();
        if height <= self.public_state.kept_anchor {
            return;
        }
        let path = finality_store::path(&self.vault_file, self.chain_id());
        if finality_store::save(&path, key, &finality).is_ok() {
            self.public_state.kept_anchor = height;
        }
    }
    pub(super) fn poison_public(&self) {
        self.private_journal_poison
            .store(true, std::sync::atomic::Ordering::Release);
    }
    fn finish_public_receipt(
        &mut self,
        sent: &Sent,
        receipt: PublicClosedReceipt,
    ) -> Result<(Sent, Settlement)> {
        let head = tenrai_traidag::FinalizedHead::decode_record(&receipt.head)?;
        receipt.matches(sent)?;
        anyhow::ensure!(
            head.chain_id() == self.chain_id(),
            "closed receipt belongs to another chain"
        );
        let (outcome, floor) = match receipt.outcome {
            ClosedOutcome::Finalized { height } => (Settlement::Finalized, height),
            ClosedOutcome::ExpiredUnused => (Settlement::Expired, 0),
            ClosedOutcome::Unknown => (Settlement::Unknown, head.height()),
        };
        self.public_spend_floor = self.public_spend_floor.max(floor);
        self.outbox.forget(sent.transaction_id);
        self.resent.remove(&sent.transaction_id);
        if self
            .public_state
            .registration
            .as_ref()
            .is_some_and(|(id, _)| *id == sent.transaction_id)
        {
            self.public_state.registration = None;
        }
        Ok((sent.clone(), outcome))
    }
    pub(super) async fn settle_public(
        &mut self,
        operation: Option<&OperationLock>,
    ) -> Result<Vec<(Sent, Settlement)>> {
        if self.wallet.gate().is_locked() {
            return Ok(Vec::new());
        }
        self.ensure_private_journal_ready()?;
        let conflict_key = self.operations_key()?;
        let _held = match operation {
            Some(_) => None,
            None => match OperationLock::try_acquire(&self.vault_file)? {
                Some(lock) => Some(lock),
                None => return Ok(Vec::new()),
            },
        };
        self.reload_outbox()?;
        let mut ids = self
            .waiting()
            .map(|sent| sent.transaction_id)
            .collect::<Vec<_>>();
        ids.sort_unstable();
        let split = self
            .public_state
            .after
            .map_or(0, |after| ids.partition_point(|id| *id <= after));
        ids.rotate_left(split);
        ids.truncate(PER_POLL);
        let waiting = ids
            .into_iter()
            .filter_map(|id| {
                self.waiting()
                    .find(|sent| sent.transaction_id == id)
                    .cloned()
            })
            .collect::<Vec<_>>();
        if waiting.is_empty() {
            return Ok(Vec::new());
        }
        let mut done = Vec::new();
        let result = self
            .settle_public_batch(waiting, operation.is_none(), &conflict_key, &mut done)
            .await;
        if !done.is_empty()
            && let Err(error) = self.outbox.save(&self.outbox_path)
        {
            self.poison_public();
            result?;
            return Err(error.into());
        }
        result?;
        Ok(done)
    }

    async fn settle_public_batch(
        &mut self,
        waiting: Vec<Sent>,
        retry: bool,
        conflict_key: &tenrai_auth::WalletOperationsKey,
        done: &mut Vec<(Sent, Settlement)>,
    ) -> Result<()> {
        let mut budget = FinalityPollBudget::default();
        let mut head = None;
        // Coin enumeration can outlast point-proof retention.
        // Use the head as a locator and authenticate its quorum before settlement.
        let info = match tokio::time::timeout(budget.remaining(), self.service.info()).await {
            Ok(Ok(info)) => info,
            _ => return Ok(()),
        };
        anyhow::ensure!(
            info.chain_id.hash() == self.chain_id() && info.network == self.info.network,
            "public head locator changed chain"
        );
        let target = info.finalized.height.max(self.public_spend_floor).max(
            self.public_state
                .verifier
                .as_ref()
                .and_then(|verifier| verifier.verified_height())
                .unwrap_or(0),
        );
        for sent in waiting {
            if budget.expired() {
                break;
            }
            self.public_state.after = Some(sent.transaction_id);
            if let Some(receipt) = self.public_closed(&sent)? {
                done.push(self.finish_public_receipt(&sent, receipt)?);
                continue;
            }
            if !self.public_verifier()? {
                continue;
            }
            if head.is_none() {
                match self
                    .public_state
                    .verifier
                    .as_mut()
                    .expect("initialized verifier")
                    .head_with_budget(&self.service, target, &mut budget)
                    .await
                {
                    Ok(Some(verified)) => head = Some(verified),
                    Ok(None) => break,
                    Err(error) => {
                        if let Some(conflict) = self
                            .public_state
                            .verifier
                            .as_ref()
                            .and_then(|verifier| verifier.conflict())
                            .cloned()
                        {
                            crate::private_pending::Journal::new(
                                &self.vault_file,
                                self.account.account(),
                                conflict_key,
                                self.private_journal_poison(),
                            )?
                            .record_public_conflict(&conflict)?;
                            self.poison_public();
                            return Err(error.into());
                        }
                        tracing::debug!("current public head remains unverified: {error}");
                        break;
                    }
                }
            }
            // Funding change identifies a body, never the complete paid-registration frame.
            let mut closure = None;
            if sent.kind == PRIVATE_REGISTRATION_KIND {
                if self.public_state.registration.is_none() {
                    self.public_state.registration = Some((
                        sent.transaction_id,
                        RegistrationExecutionVerifier::from_public(
                            self.public_state
                                .verifier
                                .as_ref()
                                .expect("initialized verifier"),
                        ),
                    ));
                }
                if let Some((id, verifier)) = &mut self.public_state.registration
                    && *id == sent.transaction_id
                {
                    match verifier
                        .poll_public_with_budget(
                            self.public_state
                                .verifier
                                .as_mut()
                                .expect("initialized verifier"),
                            &self.service,
                            &sent,
                            &mut budget,
                        )
                        .await
                    {
                        Ok(Some(proof)) => closure = Some(proof),
                        Ok(None) => {}
                        Err(error) => {
                            if let Some(conflict) = self
                                .public_state
                                .verifier
                                .as_ref()
                                .and_then(|public| public.conflict())
                                .cloned()
                            {
                                crate::private_pending::Journal::new(
                                    &self.vault_file,
                                    self.account.account(),
                                    conflict_key,
                                    self.private_journal_poison(),
                                )?
                                .record_public_conflict(&conflict)?;
                                self.poison_public();
                                return Err(error.into());
                            }
                            tracing::debug!(
                                "paid execution context rotates after failed evidence: {error}"
                            );
                            self.public_state.registration = None;
                        }
                    }
                }
            }
            if closure.is_none() {
                match self
                    .public_state
                    .verifier
                    .as_ref()
                    .expect("verified initializer")
                    .closure_at_with_budget(
                        &self.service,
                        &sent,
                        head.expect("certified batch head"),
                        &mut budget,
                    )
                    .await
                {
                    Ok(proof) => closure = proof,
                    Err(error) => {
                        tracing::debug!(
                            "public send {} remains reserved: {error}",
                            sent.transaction_id.to_hex()
                        );
                        // One unreachable service cannot multiply its timeout by the pending count.
                        if error.is_transient() {
                            break;
                        }
                        continue;
                    }
                }
            }
            let Some(closure) = closure else {
                // Preparation may refresh a stale cache before checking the caller's fingerprint.
                // Background polls can retry here. Explicit recovery submits its own POST.
                if retry {
                    self.retry_public(&sent, target, &budget).await;
                }
                continue;
            };
            let receipt = match self.with_public_account_journal(sent.account, |journal| {
                journal.close_public(&sent, &closure)
            }) {
                Ok(receipt) => receipt,
                Err(error) if error.is::<UnknownPublicArchiveFull>() => {
                    tracing::debug!(
                        "public send {} stays reserved while the unknown archive is full",
                        sent.transaction_id.to_hex()
                    );
                    continue;
                }
                Err(error) => return Err(error),
            };
            done.push(self.finish_public_receipt(&sent, receipt)?);
        }
        Ok(())
    }
    async fn retry_public(&mut self, sent: &Sent, target: u64, budget: &FinalityPollBudget) {
        if sent.kind == crate::refund_watch::KIND
            || budget.expired()
            || self.wallet.gate().is_locked()
        {
            return;
        }
        let unknown = BTreeSet::from([sent.transaction_id]);
        let now = Instant::now();
        if due_resends(std::iter::once(sent), &unknown, target, &self.resent, now).is_empty() {
            return;
        }
        // The node's answer only spares a resend; it never releases a hold.
        if let Ok(Ok(batch)) = tokio::time::timeout(
            budget.remaining(),
            self.service.statuses(&[sent.transaction_id]),
        )
        .await
            && batch
                .statuses
                .iter()
                .any(|status| status.transaction_id.hash() == sent.transaction_id)
        {
            return;
        }
        // Original artifacts came from the authenticated active set. Retry never plans or signs.
        self.resent.insert(sent.transaction_id, now);
        match tokio::time::timeout(
            budget.remaining(),
            self.service.submit_signed_object_once(sent),
        )
        .await
        {
            Ok(Ok(id)) if id == sent.transaction_id => {}
            result => {
                tracing::debug!("original public retry remains uncertain and reserved: {result:?}")
            }
        }
    }
    pub(crate) async fn wait_public(
        &mut self,
        original: &Sent,
        format: crate::output::Format,
        operation: &OperationLock,
    ) -> Result<()> {
        let started = Instant::now();
        let id = original.transaction_id;
        loop {
            let settled = self.refresh_with(Some(operation)).await?;
            if let Some((_, outcome)) = settled
                .done
                .iter()
                .find(|(sent, _)| sent.transaction_id == id)
            {
                crate::output::print(
                    format,
                    &Doc::new()
                        .put("transaction", id.to_hex())
                        .put("verified", true)
                        .put("outcome", settlement_name(*outcome)),
                );
                return match outcome {
                    Settlement::Finalized => Ok(()),
                    Settlement::Expired => {
                        Err(crate::transfer::RequestExpiredUnused(id.to_hex()).into())
                    }
                    Settlement::Unknown => Err(anyhow!(
                        "the signed interval closed; historical payment outcome is unknown"
                    )
                    .context(crate::transfer::OutcomeUnknown)),
                };
            }
            // A prior poll may already have durably closed it before this wait entered.
            if let Some(receipt) = self.public_closed(original)? {
                match receipt.outcome {
                    ClosedOutcome::Finalized { .. } => return Ok(()),
                    ClosedOutcome::ExpiredUnused => {
                        return Err(crate::transfer::RequestExpiredUnused(id.to_hex()).into());
                    }
                    ClosedOutcome::Unknown => {
                        return Err(anyhow!("the original transaction has an unknown outcome")
                            .context(crate::transfer::OutcomeUnknown));
                    }
                }
            }
            anyhow::ensure!(
                started.elapsed() < Duration::from_secs(600),
                "transaction remains reserved; verified closure is not yet available"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
