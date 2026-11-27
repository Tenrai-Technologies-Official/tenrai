use super::*;

impl ValidatorHeartbeatService {
    pub(super) fn reconcile_pending(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        intent: &ReserveIntent,
    ) -> Result<bool> {
        match intent.operation() {
            IntentOperation::Heartbeat {
                expected_consensus_key_version,
                expected_heartbeat_epoch,
            } => self.reconcile_heartbeat(
                snapshot,
                intent,
                expected_consensus_key_version,
                expected_heartbeat_epoch,
            ),
            IntentOperation::Evidence => self.reconcile_evidence(snapshot, intent),
        }
    }

    fn reconcile_heartbeat(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        intent: &ReserveIntent,
        expected_consensus_key_version: u64,
        expected_heartbeat_epoch: u64,
    ) -> Result<bool> {
        if snapshot.validator().last_heartbeat_epoch() > expected_heartbeat_epoch {
            let input = snapshot.fee_reserve(intent.input());
            let successor = snapshot.fee_reserve(intent.successor());
            match (input, successor) {
                (None, Some(record))
                    if record.lock() == self.fee_lock
                        && record.amount() == intent.successor_amount() =>
                {
                    self.make_reserve_available(snapshot, intent.successor())?;
                    return Ok(false);
                }
                (Some(record), None) if record.lock() == self.fee_lock => {
                    self.make_reserve_available(snapshot, intent.input())?;
                    return Ok(false);
                }
                _ => {
                    self.suspend_reserve(
                        snapshot,
                        intent.input(),
                        "heartbeat reserve changed without its expected successor",
                    )?;
                    return Ok(true);
                }
            }
        }
        if intent.valid_until_height() < snapshot.execution_height() {
            if self.reserve_unspent(snapshot, intent.input()) {
                self.make_reserve_available(snapshot, intent.input())?;
                return Ok(false);
            }
            self.suspend_reserve(
                snapshot,
                intent.input(),
                "expired heartbeat spent its fee reserve without a successor",
            )?;
            return Ok(true);
        }
        if !snapshot.validator().is_eligible()
            || snapshot.validator().consensus_key_version() != expected_consensus_key_version
        {
            if self.reserve_unspent(snapshot, intent.input()) {
                self.make_reserve_available(snapshot, intent.input())?;
                return Ok(false);
            }
            self.suspend_reserve(
                snapshot,
                intent.input(),
                "obsolete heartbeat no longer has its fee reserve",
            )?;
            return Ok(true);
        }
        if snapshot.validator().last_heartbeat_epoch() < expected_heartbeat_epoch {
            debug!("waiting for finalized validator state to catch up with heartbeat intent");
            return Ok(true);
        }
        self.resubmit_pending(snapshot, intent)
    }

    /// A report that took effect spends its input into the successor. One that is still
    /// waiting, expired or had no effect leaves the input unspent.
    fn reconcile_evidence(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        intent: &ReserveIntent,
    ) -> Result<bool> {
        let evidence = intent
            .evidence(snapshot)
            .context("equivocation report intent is malformed")?
            .ok_or_else(|| anyhow!("equivocation report intent carries no evidence"))?;
        let input = snapshot.fee_reserve(intent.input());
        let successor = snapshot.fee_reserve(intent.successor());
        match (input, successor) {
            (None, Some(record))
                if record.lock() == self.fee_lock
                    && record.amount() == intent.successor_amount() =>
            {
                info!(transaction = %intent.transaction_id().to_hex(), "equivocation report is final");
                self.node.settle_equivocation(&evidence);
                self.make_reserve_available(snapshot, intent.successor())?;
                return Ok(false);
            }
            (Some(record), None) if record.lock() == self.fee_lock => {}
            _ => {
                self.suspend_reserve(
                    snapshot,
                    intent.input(),
                    "equivocation report reserve changed without its expected successor",
                )?;
                return Ok(true);
            }
        }
        if matches!(
            self.node.equivocation_status(&evidence),
            Ok(EquivocationStatus::Settled)
        ) {
            self.node.settle_equivocation(&evidence);
            self.make_reserve_available(snapshot, intent.input())?;
            return Ok(false);
        }
        if intent.valid_until_height() < snapshot.execution_height() {
            self.node.report_equivocation(evidence);
            self.make_reserve_available(snapshot, intent.input())?;
            return Ok(false);
        }
        self.resubmit_pending(snapshot, intent)
    }

    fn resubmit_pending(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        intent: &ReserveIntent,
    ) -> Result<bool> {
        match self.verify_pending_intent(intent, snapshot)? {
            PendingIntentVerification::Valid => self.submit_pending()?,
            PendingIntentVerification::InputUnavailable => {
                self.suspend_reserve(
                    snapshot,
                    intent.input(),
                    "heartbeat fee reserve is no longer available",
                )?;
            }
            PendingIntentVerification::FeeCapExceeded => {
                warn!(
                    validator = %self.settings.validator_id.to_hex(),
                    "discarding {} above the current fee cap",
                    intent.label()
                );
                self.make_reserve_available(snapshot, intent.input())?;
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn reserve_unspent(&self, snapshot: &ValidatorHeartbeatSnapshot, reserve: OutPoint) -> bool {
        snapshot
            .fee_reserve(reserve)
            .is_some_and(|record| record.lock() == self.fee_lock)
    }

    pub(super) fn make_reserve_available(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        reserve: OutPoint,
    ) -> Result<()> {
        self.journal_mut()?.set_available(snapshot, reserve);
        self.save_journal("cannot persist validator heartbeat reserve")?;
        self.last_submit_at = None;
        self.last_plan_height = None;
        Ok(())
    }

    pub(super) fn suspend_reserve(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        reserve: OutPoint,
        reason: &'static str,
    ) -> Result<()> {
        self.journal_mut()?.suspend(snapshot, reserve);
        self.save_journal("cannot persist suspended validator heartbeat reserve")?;
        warn!(
            validator = %self.settings.validator_id.to_hex(),
            transaction = %reserve.transaction_id.to_hex(),
            output = reserve.output_index,
            "{reason}"
        );
        Ok(())
    }

    pub(super) fn submit_pending(&mut self) -> Result<()> {
        if self
            .last_submit_at
            .is_some_and(|last| last.elapsed() < SUBMIT_RETRY_INTERVAL)
        {
            return Ok(());
        }
        let Some((expected, wire, label)) = self.journal()?.pending().map(|intent| {
            (
                intent.transaction_id(),
                intent.wire().to_vec(),
                intent.label(),
            )
        }) else {
            return Ok(());
        };
        self.last_submit_at = Some(Instant::now());
        match self.node.submit_transaction_bytes(&wire) {
            Ok(transaction_id) if transaction_id == expected => {
                info!(transaction = %transaction_id.to_hex(), "{label} submitted");
                Ok(())
            }
            Ok(transaction_id) => bail!(
                "node returned {label} transaction {} for expected {}",
                transaction_id.to_hex(),
                expected.to_hex()
            ),
            Err(HostError::Mempool(MempoolError::Duplicate | MempoolError::InputConflict)) => {
                if self
                    .node
                    .reannounce_transaction(expected)
                    .with_context(|| format!("cannot reannounce pending {label}"))?
                {
                    debug!(transaction = %expected.to_hex(), "{label} reannounced");
                } else {
                    debug!(transaction = %expected.to_hex(), "{label} left the local mempool before relay");
                }
                Ok(())
            }
            Err(error) => {
                debug!(
                    transaction = %expected.to_hex(),
                    %error,
                    "{label} remains pending"
                );
                Ok(())
            }
        }
    }

    fn verify_pending_intent(
        &self,
        intent: &ReserveIntent,
        snapshot: &ValidatorHeartbeatSnapshot,
    ) -> Result<PendingIntentVerification> {
        let label = intent.label();
        intent
            .validate(snapshot, &self.consensus_public_key, &self.fee_public_key)
            .with_context(|| format!("{label} intent changed or is malformed"))?;
        let Some(record) = snapshot.fee_reserve(intent.input()) else {
            return Ok(PendingIntentVerification::InputUnavailable);
        };
        if record.lock() != self.fee_lock {
            return Ok(PendingIntentVerification::InputUnavailable);
        }
        let rules = snapshot.profile().execution_rules().ledger();
        let transaction = WireTransaction::from_bytes(intent.wire(), rules.transaction_limits())
            .with_context(|| format!("{label} intent cannot be decoded"))?;
        let input_total = record.amount();
        let output_total =
            transaction
                .body()
                .outputs()
                .iter()
                .try_fold(0_u128, |total, output| {
                    total
                        .checked_add(output.amount)
                        .ok_or_else(|| anyhow!("{label} intent output total overflowed"))
                })?;
        let fee = input_total
            .checked_sub(output_total)
            .ok_or_else(|| anyhow!("{label} intent outputs exceed its inputs"))?;
        let mass = rules
            .mass_rules()
            .mass(&transaction)
            .with_context(|| format!("cannot calculate {label} intent mass"))?;
        let minimum_fee = u128::from(mass)
            .checked_mul(rules.fee_rules().minimum_fee_per_mass)
            .ok_or_else(|| anyhow!("{label} intent minimum fee overflowed"))?;
        if fee < minimum_fee {
            bail!("{label} intent fee is below the consensus minimum");
        }
        if fee > self.settings.max_fee_atoms {
            return Ok(PendingIntentVerification::FeeCapExceeded);
        }
        verify_input_authorizations(
            &transaction,
            &[AnchorInput {
                amount: input_total,
                lock: self.fee_lock,
            }],
        )
        .with_context(|| format!("{label} fee authorization is invalid"))?;
        let target = match intent.operation() {
            IntentOperation::Heartbeat { .. } => Some(
                OperationAuthorityTarget::ValidatorConsensus(self.consensus_public_key),
            ),
            IntentOperation::Evidence => None,
        };
        verify_operation_authorizations(&transaction, target)
            .with_context(|| format!("{label} operation authorization is invalid"))?;
        Ok(PendingIntentVerification::Valid)
    }

    pub(super) fn journal(&self) -> Result<&HeartbeatJournal> {
        self.journal
            .as_ref()
            .ok_or_else(|| anyhow!("validator heartbeat journal is not initialized"))
    }

    pub(super) fn journal_mut(&mut self) -> Result<&mut HeartbeatJournal> {
        self.journal
            .as_mut()
            .ok_or_else(|| anyhow!("validator heartbeat journal is not initialized"))
    }

    pub(super) fn save_journal(&self, context: &'static str) -> Result<()> {
        self.journal_store.save(self.journal()?).context(context)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingIntentVerification {
    Valid,
    InputUnavailable,
    FeeCapExceeded,
}
