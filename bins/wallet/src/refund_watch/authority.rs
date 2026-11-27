//! The operational journal is the global authority for all original refund attempts and stops.
use super::*;
use crate::private_pending::{ClosedOutcome, Journal, PublicRecovery, RefundStop};
use tenrai_wallet::{Rules, Sent};
pub(crate) struct Attempt {
    pub(crate) number: u8,
    pub(crate) latest: Option<PublicRecovery>,
    pub(crate) stop: Option<RefundStop>,
}
pub(crate) fn request(intent: &RefundWatchIntent) -> String {
    const BASE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let id = intent.intent_id();
    let mut out = String::with_capacity(64);
    for triple in id.as_bytes().as_chunks::<3>().0 {
        let value =
            (u32::from(triple[0]) << 16) | (u32::from(triple[1]) << 8) | u32::from(triple[2]);
        for shift in [18, 12, 6, 0] {
            out.push(char::from(BASE[((value >> shift) & 63) as usize]));
        }
    }
    out
}
pub(crate) fn prepared(job: &SignedRefundWatchRecord) -> Result<Sent> {
    let tx = job
        .pending_transaction()?
        .ok_or_else(|| anyhow!("refund checkpoint has no original frame"))?;
    let amount = tx.body().outputs()[0].amount;
    Ok(Sent {
        transaction_id: tx.transaction_id(),
        chain_id: job.intent().chain_id,
        account: job.intent().path.account(),
        kind: KIND.into(),
        spends: vec![job.intent().outpoint],
        sent: amount,
        fee: job.intent().amount - amount,
        change: vec![],
        valid_until: tx.body().valid_until_height(),
        created_at_millis: 0,
        wire: job.wire().expect("decoded checkpoint").to_vec(),
    })
}
pub(crate) fn check_trust(
    intent: &RefundWatchIntent,
    trust: tenrai_traidag::TrustedGenesisFinalityBundle,
) -> Result<()> {
    let profile = trust.rules().genesis();
    let genesis = trust.verified_anchor()?;
    anyhow::ensure!(
        intent.chain_id == trust.rules().chain_id()
            && intent.genesis_id == genesis.head().cut_id()
            && intent.network == profile.execution_rules().network().address_network(),
        "refund owner authorization belongs to another trusted Genesis/chain/network"
    );
    Ok(())
}
pub(crate) fn rules(
    job: &SignedRefundWatchRecord,
    trust: tenrai_traidag::TrustedGenesisFinalityBundle,
) -> Result<Rules> {
    check_trust(job.intent(), trust)?;
    let from = job
        .pending_transaction()?
        .map_or(1, |tx| tx.body().valid_from_height());
    let profile = trust.rules().at(from);
    anyhow::ensure!(
        job.intent().params_hash == profile.params_hash()
            && job.intent().protocol_version == profile.execution_rules().protocol_version(),
        "refund owner authorization uses another trusted parameter profile"
    );
    let rules = Rules::from_profile(profile, from.saturating_sub(1))?;
    job.verify_prepared(&rules)?;
    Ok(rules)
}
pub(crate) fn reconcile(
    journal: &Journal<'_>,
    job: &SignedRefundWatchRecord,
    trust: tenrai_traidag::TrustedGenesisFinalityBundle,
    wallet: &tenrai_wallet::Wallet,
) -> Result<Attempt> {
    journal.check_refund_owner(job, trust, wallet)?;
    let id = request(job.intent());
    let fingerprint = job.intent_id().to_hex();
    if journal.public_request(&id, &fingerprint)?.is_none() {
        journal.bind_public_request(&id, &fingerprint, &[])?;
    }
    let history = journal
        .public_request_recovery(&id, &fingerprint)?
        .expect("bound refund intent");
    anyhow::ensure!(
        history.len() <= usize::from(tenrai_wallet::MAX_REFUND_WATCH_ATTEMPTS),
        "refund original sequence exceeds its owner budget"
    );
    if matches!(job.record(), RefundWatchRecord::Cancel { .. }) {
        journal.stop_refund_watch(job)?;
    }
    let stop = journal.refund_stop(job.intent_id())?;
    let number = u8::try_from(history.len())?;
    let actual = job.record().attempt();
    if job.wire().is_none() {
        anyhow::ensure!(
            actual == 0,
            "an unsigned refund control claims a prepared attempt"
        );
        return Ok(Attempt {
            number,
            latest: history.last().cloned(),
            stop,
        });
    }
    let sent = prepared(job)?;
    if actual <= number {
        if actual == number {
            match history.last().expect("positive attempt") {
                PublicRecovery::Active(original) => anyhow::ensure!(
                    *original == sent,
                    "refund checkpoint aliases its sealed original"
                ),
                PublicRecovery::Closed(closed) => closed.matches(&sent)?,
            }
        }
        return Ok(Attempt {
            number,
            latest: history.last().cloned(),
            stop,
        });
    }
    anyhow::ensure!(
        actual
            == number
                .checked_add(1)
                .ok_or_else(|| anyhow!("refund attempt overflow"))?,
        "refund checkpoint skips its immutable original sequence"
    );
    if let Some(stop) = &stop {
        anyhow::ensure!(
            stop.attempt == actual
                && stop.transaction.as_deref() == Some(sent.transaction_id.to_hex().as_str()),
            "owner cancellation forbids a new automatic refund original"
        );
    }
    if let Some(previous) = history.last() {
        let PublicRecovery::Closed(previous) = previous else {
            bail!("previous refund original remains active")
        };
        anyhow::ensure!(
            previous.outcome == ClosedOutcome::ExpiredUnused,
            "a finalized or UNKNOWN refund cannot be replaced"
        );
        anyhow::ensure!(
            job.pending_transaction()?
                .expect("prepared")
                .body()
                .valid_from_height()
                > previous.valid_until,
            "replacement overlaps the original signed validity"
        );
    }
    journal.append_refund_original(job, trust, wallet)?;
    Ok(Attempt {
        number: actual,
        latest: Some(PublicRecovery::Active(sent)),
        stop,
    })
}
