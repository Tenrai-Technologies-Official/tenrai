//! A shared genuine QC governs refund height, original closure and any bounded replacement.
use super::*;
pub(crate) async fn process(
    state: &State,
    session: &mut Session,
    operation: &OperationLock,
    registry: &mut Store,
    job: &SignedRefundWatchRecord,
    budget: &mut FinalityPollBudget,
) -> Result<()> {
    job.verify()?;
    if job.intent().chain_id != session.chain_id()
        || job.intent().path.account() != session.account.account()
    {
        state.refunds.set(
            state,
            job,
            "paused",
            Some("select the authorized account and chain".into()),
            None,
        );
        return Ok(());
    }
    let Some(permit) = session.wallet.permit().ok() else {
        state.refunds.set(state, job, "waiting_unlock", None, None);
        return Ok(());
    };
    let attempt = session.refund_attempt(job)?;
    if let Some(PublicRecovery::Closed(receipt)) = &attempt.latest {
        match receipt.outcome {
            ClosedOutcome::Finalized { .. } => {
                state.refunds.set(
                    state,
                    job,
                    "done",
                    None,
                    Some(Hash384::from_hex(&receipt.transaction_id)?),
                );
                return Ok(());
            }
            ClosedOutcome::Unknown => {
                state.refunds.set(
                    state,
                    job,
                    "outcome_unknown",
                    Some("signed interval is closed; historical spender is unknown".into()),
                    Some(Hash384::from_hex(&receipt.transaction_id)?),
                );
                return Ok(());
            }
            ClosedOutcome::ExpiredUnused => {}
        }
    }
    if attempt.stop.is_some() && !matches!(&attempt.latest, Some(PublicRecovery::Active(_))) {
        state.refunds.set(state, job, "cancelled", None, None);
        return Ok(());
    }
    let Some(head) = session.refund_head(budget).await? else {
        return Ok(());
    };
    let mut latest = attempt.latest;
    if let Some(PublicRecovery::Active(original)) = latest.clone() {
        let closure = session.refund_closure(&original, head, budget).await?;
        if let Some(closure) = closure {
            session.close_refund(&original, &closure, operation)?;
            let receipt = session
                .public_closed(&original)?
                .ok_or_else(|| anyhow!("refund closure ACK is absent"))?;
            let outcome = receipt.outcome.clone();
            latest = Some(PublicRecovery::Closed(receipt));
            match outcome {
                ClosedOutcome::Finalized { .. } => {
                    state
                        .refunds
                        .set(state, job, "done", None, Some(original.transaction_id));
                    return Ok(());
                }
                ClosedOutcome::Unknown => {
                    state.refunds.set(
                        state,
                        job,
                        "outcome_unknown",
                        Some("certified expiry cannot identify the historical spender".into()),
                        Some(original.transaction_id),
                    );
                    return Ok(());
                }
                ClosedOutcome::ExpiredUnused => {}
            }
        } else {
            if attempt.stop.is_some() {
                state.refunds.set(
                    state,
                    job,
                    "cancelling_pending",
                    None,
                    Some(original.transaction_id),
                );
                return Ok(());
            }
            checked_coin(session, job, head, budget).await?;
            let height = head.head().height();
            if original.valid_until > height && state.refunds.due(original.transaction_id) {
                tokio::time::timeout(
                    budget.remaining(),
                    post_exact(state, session, job, &original, &permit),
                )
                .await??;
            }
            state
                .refunds
                .set(state, job, "pending", None, Some(original.transaction_id));
            return Ok(());
        }
    }
    if attempt.stop.is_some() {
        state.refunds.set(state, job, "cancelled", None, None);
        return Ok(());
    }
    checked_coin(session, job, head, budget).await?;
    let NativeLock::Htlc { refund_height, .. } = job.intent().descriptor else {
        bail!("not an HTLC")
    };
    if head.head().height() < refund_height {
        state.refunds.set(state, job, "waiting_height", None, None);
        return Ok(());
    }
    if attempt.number >= MAX_REFUND_WATCH_ATTEMPTS {
        state.refunds.set(
            state,
            job,
            "needs_review",
            Some("maximum immutable refund originals reached".into()),
            None,
        );
        return Ok(());
    }
    if latest.is_some()
        && !matches!(latest,Some(PublicRecovery::Closed(ref receipt))if receipt.outcome==ClosedOutcome::ExpiredUnused)
    {
        bail!("a refund replacement needs certified original nonexecution")
    }
    prepare_and_post(
        state,
        session,
        operation,
        registry,
        job,
        attempt.number + 1,
        head,
        budget,
        &permit,
    )
    .await
}
async fn checked_coin(
    session: &Session,
    job: &SignedRefundWatchRecord,
    head: VerifiedPublicHead,
    budget: &mut FinalityPollBudget,
) -> Result<()> {
    let rows = session
        .refund_presence(head, &[refund_watch::point(job.intent())], budget)
        .await?;
    anyhow::ensure!(rows.len() == 1, "refund funding proof coverage changed");
    let record = rows[0]
        .ok_or_else(|| anyhow!("certified funding input is absent; no new refund is authorized"))?;
    let intent = job.intent();
    anyhow::ensure!(
        record.outpoint() == intent.outpoint
            && record.amount() == intent.amount
            && record.lock() == intent.descriptor.lock()
            && record.created_finalized_height() == intent.created_height
            && record.created_finalized_height() <= head.head().height()
            && record.source() == tenrai_traidag::UtxoSource::Regular,
        "certified funding record differs from owner authorization"
    );
    Ok(())
}
#[allow(clippy::too_many_arguments)]
async fn prepare_and_post(
    state: &State,
    session: &mut Session,
    operation: &OperationLock,
    registry: &mut Store,
    job: &SignedRefundWatchRecord,
    attempt: u8,
    head: VerifiedPublicHead,
    budget: &mut FinalityPollBudget,
    permit: &SigningPermit,
) -> Result<()> {
    permit.check()?;
    anyhow::ensure!(
        !session.pending_conflicts(job.intent().outpoint, None)?,
        "another original reserves the refund input"
    );
    let intent = job.intent();
    anyhow::ensure!(
        session.wallet.get()?.lock_at(intent.path)? == intent.destination()?,
        "refund owner path changed"
    );
    let from = head
        .head()
        .height()
        .checked_add(1)
        .ok_or_else(|| anyhow!("height overflow"))?;
    let profile = session.operations_trust()?.rules().at(from);
    anyhow::ensure!(
        profile.params_hash() == intent.params_hash
            && profile.execution_rules().protocol_version() == intent.protocol_version,
        "refund authorization uses another trusted parameter profile"
    );
    let rules = tenrai_wallet::Rules::from_profile(profile, head.head().height())?;
    let until = from
        .checked_add(MAX_TRANSACTION_VALIDITY_CUTS.min(REFUND_VALIDITY_CUTS) - 1)
        .ok_or_else(|| anyhow!("height overflow"))?;
    let coin = NativeCoin {
        outpoint: intent.outpoint,
        amount: intent.amount,
        lock: intent.descriptor.lock(),
        created_height: intent.created_height,
        descriptor: intent.descriptor,
        branch: NativeBranch::Refund,
        preimage: vec![],
        path: intent.path,
    };
    let plan = build_native_sweep(
        &rules,
        &NativeSweepRequest {
            coins: &[coin],
            destination: intent.destination()?,
            policy: FeePolicy::PerMass(rules.minimum_fee_per_mass()),
            valid_from: from,
            valid_until: until,
            payload: vec![],
        },
    )?;
    if plan.fee() > intent.max_fee {
        state
            .refunds
            .set(state, job, "fee_cap_exceeded", None, None);
        return Ok(());
    }
    permit.check()?;
    let signed = sign_native_sweep(&rules, &plan, session.wallet.get()?)?;
    permit.check()?;
    let checkpoint =
        session
            .wallet
            .get()?
            .authorize_refund_watch(&RefundWatchRecord::Prepared {
                intent: intent.clone(),
                attempt,
                wire: signed.bytes,
            })?;
    checkpoint.verify_prepared(&rules)?;
    // Recover the journal from this checkpoint before selecting another refund.
    registry.replace(checkpoint.clone())?;
    registry.save(operation)?;
    let original = refund_watch::authority::prepared(&checkpoint)?;
    session.remember(vec![original.clone()], operation)?;
    tokio::time::timeout(
        budget.remaining(),
        post_exact(state, session, &checkpoint, &original, permit),
    )
    .await??;
    state.refunds.set(
        state,
        &checkpoint,
        "pending",
        None,
        Some(original.transaction_id),
    );
    Ok(())
}
async fn post_exact(
    state: &State,
    session: &Session,
    job: &SignedRefundWatchRecord,
    original: &Sent,
    permit: &SigningPermit,
) -> Result<()> {
    crate::ready::before_sending(&session.service, session.sync_wait).await?;
    permit.check()?;
    if session.pending_conflicts(job.intent().outpoint, Some(original.transaction_id))? {
        bail!("another original reserves the refund input")
    }
    state.refunds.posted(original.transaction_id);
    permit.check()?;
    match session.service.submit_signed_object_once(original).await {
        Ok(id) if id == original.transaction_id => {}
        Err(error) if error.is_already_pooled() => {}
        Ok(_) => {
            return Err(anyhow!("refund peer acknowledged another original")
                .context(transfer::OutcomeUnknown));
        }
        Err(error) => return Err(anyhow::Error::from(error).context(transfer::OutcomeUnknown)),
    }
    state.emit(
        "sent",
        Doc::new()
            .put("kind", refund_watch::KIND)
            .put("job_id", job.intent_id().to_hex())
            .put("transaction", original.transaction_id.to_hex())
            .put(
                "to",
                Address::new(job.intent().destination()?).to_text(job.intent().network),
            )
            .put("amount", crate::output::trai(original.sent))
            .put("fee", crate::output::trai(original.fee))
            .put("submitted", true),
    );
    Ok(())
}
pub(crate) async fn forget(
    session: &mut Session,
    operation: &OperationLock,
    id: Hash384,
) -> Result<Doc> {
    let permit = session.wallet.permit()?;
    let mut registry = Store::load(session.vault_file())?;
    let job = registry.find(id)?.clone();
    anyhow::ensure!(
        session.wallet.get()?.lock_at(job.intent().path)? == job.intent().destination()?,
        "wallet does not own refund key"
    );
    let attempt = session.refund_attempt(&job)?;
    if let Some(PublicRecovery::Active(original)) = &attempt.latest {
        let mut budget = FinalityPollBudget::default();
        let head = session
            .refund_head(&mut budget)
            .await?
            .ok_or_else(|| anyhow!("refund closure needs more bridge progress"))?;
        let proof = session
            .refund_closure(original, head, &mut budget)
            .await?
            .ok_or_else(|| {
                anyhow!("refund original remains unresolved; its global reservation is retained")
            })?;
        session.close_refund(original, &proof, operation)?;
    } else if attempt.latest.is_none() && attempt.stop.is_none() {
        bail!("cancel an unprepared refund before forgetting")
    }
    permit.check()?;
    let cancelled = session
        .wallet
        .get()?
        .authorize_refund_watch(&RefundWatchRecord::Cancel {
            intent: job.intent().clone(),
            attempt: job.record().attempt(),
            wire: job.wire().map(<[u8]>::to_vec),
        })?;
    session.with_public_account_journal(job.intent().path.account(), |journal| {
        journal.stop_refund_watch(&cancelled)
    })?;
    registry.jobs.retain(|row| row.intent_id() != id);
    registry.save(operation)?;
    Ok(Doc::new().put("forgotten", true).put("job_id", id.to_hex()))
}
