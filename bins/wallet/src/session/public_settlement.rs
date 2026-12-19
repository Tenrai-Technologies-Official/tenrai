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
const PER_POLL: usize = 64;
/// Initial checks before an open send starts backing off.
const PROMPT_CHECKS: u32 = 8;
const FIRST_WAIT: Duration = Duration::from_secs(3);
const LONGEST_WAIT: Duration = Duration::from_secs(300);
/// When an open send is checked next.
#[derive(Clone, Copy)]
struct Check {
    open: u32,
    due: Instant,
}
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
    checks: BTreeMap<Hash384, Check>,
    /// Open sends whose reason to stay reserved was logged once.
    warned: BTreeSet<Hash384>,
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
            self.public_state.checks.clear();
            self.public_state.warned.clear();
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
        let now = Instant::now();
        let ids = self
            .waiting()
            .map(|sent| sent.transaction_id)
            .collect::<BTreeSet<_>>();
        self.public_state.checks.retain(|id, _| ids.contains(id));
        self.public_state.warned.retain(|id| ids.contains(id));
        // The longest overdue first; a send never checked is due now.
        let mut due = ids
            .iter()
            .map(|id| {
                let at = self
                    .public_state
                    .checks
                    .get(id)
                    .map_or(now, |check| check.due);
                (at, *id)
            })
            .filter(|(at, _)| *at <= now)
            .collect::<Vec<_>>();
        due.sort_unstable();
        due.truncate(PER_POLL);
        let waiting = due
            .into_iter()
            .filter_map(|(_, id)| {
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
        // A durably closed send needs no certified head.
        let mut open = Vec::with_capacity(waiting.len());
        for sent in waiting {
            match self.public_closed(&sent)? {
                Some(receipt) => done.push(self.finish_public_receipt(&sent, receipt)?),
                None => open.push(sent),
            }
        }
        if open.is_empty() || !self.public_verifier()? {
            return Ok(());
        }
        let head = match self
            .public_state
            .verifier
            .as_mut()
            .expect("initialized verifier")
            .head_with_budget(&self.service, target, &mut budget)
            .await
        {
            Ok(Some(verified)) => verified,
            Ok(None) => return Ok(()),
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
                return Ok(());
            }
        };
        let mut closures = vec![None; open.len()];
        // Funding change identifies a body, never the complete paid-registration frame.
        for (index, sent) in open.iter().enumerate() {
            if budget.expired() {
                break;
            }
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
                            sent,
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
            closures[index] = closure;
        }
        // Share presence pages at the same certified head.
        let pending = (0..open.len())
            .filter(|index| closures[*index].is_none())
            .collect::<Vec<_>>();
        let sends = pending
            .iter()
            .map(|index| open[*index].clone())
            .collect::<Vec<_>>();
        let verifier = self
            .public_state
            .verifier
            .as_ref()
            .expect("verified initializer");
        let judged = match verifier
            .closures_at_with_budget(&self.service, &sends, head, &mut budget)
            .await
        {
            Ok(judged) => judged,
            // Keep the timeout shared across pending sends.
            Err(error) if error.is_transient() => {
                tracing::debug!("public sends remain reserved: {error}");
                return Ok(());
            }
            // Check separately to isolate an unavailable send.
            Err(_) => {
                let mut judged = Vec::with_capacity(sends.len());
                for sent in &sends {
                    if budget.expired() {
                        break;
                    }
                    judged.push(
                        verifier
                            .closure_at_with_budget(&self.service, sent, head, &mut budget)
                            .await,
                    );
                }
                judged
            }
        };
        let mut reasons = Vec::new();
        for (index, result) in pending.iter().zip(judged) {
            match result {
                Ok(proof) => closures[*index] = proof,
                Err(error) => reasons.push((*index, error.to_string())),
            }
        }
        for (index, reason) in reasons {
            self.note_reserved(&open[index], &reason);
        }
        let mut unresolved = Vec::new();
        for (sent, closure) in open.iter().zip(closures) {
            let Some(closure) = closure else {
                unresolved.push(sent.clone());
                continue;
            };
            let receipt = match self.with_public_account_journal(sent.account, |journal| {
                journal.close_public(sent, &closure)
            }) {
                Ok(receipt) => receipt,
                Err(error) if error.is::<UnknownPublicArchiveFull>() => {
                    self.note_reserved(
                        sent,
                        "its unknown outcome cannot be archived while the archive is full",
                    );
                    unresolved.push(sent.clone());
                    continue;
                }
                Err(error) => return Err(error),
            };
            done.push(self.finish_public_receipt(sent, receipt)?);
        }
        self.checked(&unresolved);
        // Preparation may refresh a stale cache before checking the caller's fingerprint.
        // Background polls can retry here. Explicit recovery submits its own POST.
        if retry {
            self.retry_public(&unresolved, target, &budget).await;
        }
        Ok(())
    }
    /// Logs once per send why it stays reserved.
    fn note_reserved(&mut self, sent: &Sent, reason: &str) {
        if self.public_state.warned.insert(sent.transaction_id) {
            tracing::warn!(
                "public {} {} stays reserved: {reason}",
                sent.kind,
                sent.transaction_id.to_hex()
            );
        } else {
            tracing::debug!(
                "public send {} remains reserved: {reason}",
                sent.transaction_id.to_hex()
            );
        }
    }
    /// Schedules the next check of sends that stayed open.
    fn checked(&mut self, open: &[Sent]) {
        let now = Instant::now();
        for sent in open {
            let check = self
                .public_state
                .checks
                .entry(sent.transaction_id)
                .or_insert(Check { open: 0, due: now });
            check.open = check.open.saturating_add(1);
            check.due = now + wait_after(check.open);
        }
    }
    async fn retry_public(&mut self, open: &[Sent], target: u64, budget: &FinalityPollBudget) {
        if budget.expired() || self.wallet.gate().is_locked() {
            return;
        }
        let now = Instant::now();
        let candidates = open
            .iter()
            .filter(|sent| sent.kind != crate::refund_watch::KIND)
            .filter(|sent| {
                let unknown = BTreeSet::from([sent.transaction_id]);
                !due_resends(std::iter::once(*sent), &unknown, target, &self.resent, now).is_empty()
            })
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return;
        }
        let ids = candidates
            .iter()
            .map(|sent| sent.transaction_id)
            .collect::<Vec<_>>();
        // Advisory status can defer a resend. Releasing inputs requires certified closure.
        let known =
            match tokio::time::timeout(budget.remaining(), self.service.statuses(&ids)).await {
                Ok(Ok(batch)) => batch
                    .statuses
                    .iter()
                    .map(|status| status.transaction_id.hash())
                    .collect::<BTreeSet<_>>(),
                _ => BTreeSet::new(),
            };
        // Original artifacts came from the authenticated active set. Retry never plans or signs.
        for sent in candidates {
            if known.contains(&sent.transaction_id) || budget.expired() {
                continue;
            }
            self.resent.insert(sent.transaction_id, now);
            match tokio::time::timeout(
                budget.remaining(),
                self.service.submit_signed_object_once(sent),
            )
            .await
            {
                Ok(Ok(id)) if id == sent.transaction_id => {}
                result => {
                    tracing::debug!(
                        "original public retry remains uncertain and reserved: {result:?}"
                    )
                }
            }
        }
    }
    /// Settles and resends for a caller that holds the operation lock while it waits.
    pub(crate) async fn settle_awaited(&mut self, operation: &OperationLock) -> Result<Settled> {
        let settled = self.settle_with(Some(operation)).await?;
        let open = self.waiting().cloned().collect::<Vec<_>>();
        let height = self.public_state.verified_height().unwrap_or(self.tip);
        self.retry_public(&open, height, &FinalityPollBudget::default())
            .await;
        Ok(settled)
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
            if let Some(receipt) = self.public_closed(original)? {
                let (outcome, result) = match receipt.outcome {
                    ClosedOutcome::Finalized { .. } => (Settlement::Finalized, Ok(())),
                    ClosedOutcome::ExpiredUnused => (
                        Settlement::Expired,
                        Err(crate::transfer::RequestExpiredUnused(id.to_hex()).into()),
                    ),
                    ClosedOutcome::Unknown => (
                        Settlement::Unknown,
                        Err(anyhow!(
                            "the signed interval closed; historical payment outcome is unknown"
                        )
                        .context(crate::transfer::OutcomeUnknown)),
                    ),
                };
                crate::output::print(
                    format,
                    &Doc::new()
                        .put("transaction", id.to_hex())
                        .put("verified", true)
                        .put("outcome", settlement_name(outcome)),
                );
                return result;
            }
            let settled = self.refresh_with(Some(operation)).await?;
            if settled
                .done
                .iter()
                .any(|(sent, _)| sent.transaction_id == id)
            {
                continue;
            }
            anyhow::ensure!(
                started.elapsed() < Duration::from_secs(600),
                "transaction remains reserved; verified closure is not yet available"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

/// How long a send waits for its next check after it stayed open `open` times.
fn wait_after(open: u32) -> Duration {
    match open.checked_sub(PROMPT_CHECKS) {
        None => Duration::ZERO,
        Some(doublings) => FIRST_WAIT
            .saturating_mul(1_u32.checked_shl(doublings.min(16)).unwrap_or(u32::MAX))
            .min(LONGEST_WAIT),
    }
}
#[cfg(test)]
pub(crate) mod tests;
