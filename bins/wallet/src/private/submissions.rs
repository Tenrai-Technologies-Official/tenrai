//! Original-frame retries and durable private request receipts.
use super::*;
use crate::private_pending::{Entry, Journal, Phase};

pub(super) fn document(entry: &Entry) -> Doc {
    let state = match entry.phase {
        Phase::Preparing => "preparing",
        Phase::Prepared { .. } => "prepared",
        Phase::Executed { .. } => "finalized",
        Phase::Aborted => "aborted",
        Phase::ExpiredUnused { .. } => "expired_unused",
        Phase::Unknown { .. } => "unknown",
    };
    let mut doc = Doc::new()
        .put("request_id", entry.request_id.clone())
        .put("statement", entry.digest.clone())
        .put("state", state)
        .put("amount", trai(entry.amount))
        .put("fee", trai(entry.fee))
        .put("valid_until", entry.valid_until);
    if let Phase::Executed {
        height, ref cut_id, ..
    } = entry.phase
    {
        doc = doc.put("cut", height).put("cut_id", cut_id.clone());
    }
    if entry.kind == crate::private_pending::Kind::Exit {
        doc = doc.put("paid", trai(entry.amount));
    }
    doc
}
fn monetary_receipt(entry: &Entry) -> Result<Doc> {
    match entry.phase {
        Phase::Executed{..}=>Ok(document(entry)),
        Phase::Aborted=>Err(anyhow!("private request {} aborted before any frame publication; its ID remains permanently closed",entry.request_id)),
        Phase::ExpiredUnused{..}=>Err(anyhow::Error::new(crate::private_pending::PrivateExpiredUnused).context(format!("private request {} is cryptographically expired unused; no payment receipt exists and this ID cannot prepare another payment",entry.request_id))),
        _=>Err(anyhow::Error::new(crate::transfer::OutcomeUnknown).context(format!("private request {} outcome remains UNKNOWN; retain its original ID and inspect private receipts",entry.request_id))),
    }
}
pub(super) fn journal<'a>(wallet: &'a PrivateWallet) -> Result<Journal<'a>> {
    Journal::new(
        &wallet.vault_file,
        wallet.account.account(),
        &wallet.operations_key,
        wallet.journal_poison.clone(),
    )
}
/// The frame was durably committed before entering this method. Cancellation or an uncertain
/// response never removes it. Every retry uses those same canonical bytes and source owners.
pub(super) async fn submit_entry(
    wallet: &PrivateWallet,
    making: &Making<'_>,
    scan: &mut Scan,
    journal: &Journal<'_>,
    entry: Entry,
) -> Result<Doc> {
    if matches!(entry.phase, Phase::Unknown { .. }) {
        let frame = journal.frame(&entry, wallet.trust)?;
        let mut verifier = tenrai_wallet::StatementExecutionVerifier::new(wallet.trust)?;
        if let Ok(Some(proof)) = verifier.poll(&wallet.service, &frame).await {
            return Ok(document(&journal.executed(&entry.request_id, proof)?));
        }
        return monetary_receipt(&entry);
    }
    if !entry.active() {
        return monetary_receipt(&entry);
    }
    ensure!(
        !matches!(entry.phase, Phase::Preparing),
        "request {} has a durable source intent but no complete frame; use private abort for this ID before preparing another payment",
        entry.request_id
    );
    let trust = wallet.trust;
    let frame = journal.frame(&entry, trust)?;
    let mut verifier = tenrai_wallet::StatementExecutionVerifier::new(trust)?;
    if let Ok(Some(proof)) = verifier.poll(&wallet.service, &frame).await {
        return monetary_receipt(&journal.executed(&entry.request_id, proof)?);
    }
    if let Some(closed) = journal
        .expire(&entry, scan, &wallet.service, &wallet.account)
        .await?
    {
        return monetary_receipt(&closed);
    }
    wallet.signing_permit.check()?;
    let receipt=wallet.service.submit_private(entry.kind.route(),&frame).await.with_context(||format!("private request {} outcome is uncertain; retain this ID and retry the original frame",entry.request_id))?;
    ensure!(
        receipt.id == entry.digest,
        "private request {} received an acknowledgement for another statement; its original frame stays reserved",
        entry.request_id
    );
    if !making.wait {
        return Ok(document(&entry).put("pooled", true));
    }
    let deadline = Instant::now() + WAIT;
    loop {
        if let Ok(Some(proof)) = verifier.poll(&wallet.service, &frame).await {
            return monetary_receipt(&journal.executed(&entry.request_id, proof)?);
        }
        if let Some(closed) = journal
            .expire(&entry, scan, &wallet.service, &wallet.account)
            .await?
        {
            return monetary_receipt(&closed);
        }
        ensure!(
            Instant::now() < deadline,
            "private request {} has no authenticated terminal receipt yet; its complete original frame and source reservations are retained",
            entry.request_id
        );
        tokio::time::sleep(POLL).await;
    }
}
pub(super) fn proved(path: &Path, input: &str, journal: &Journal<'_>, id: &str) -> Result<Vec<u8>> {
    match notes::prove(path, input) {
        Ok(proof) => Ok(proof),
        Err(error) => {
            // No frame/POST can exist on this branch. Abort only this exact pre-frame intent.
            journal.abort_preparing(id).with_context(||format!("request {id} failed before proving and its conservative intent could not be released"))?;
            Err(error.context(format!(
                "private request {id} aborted before any frame was published"
            )))
        }
    }
}
pub(crate) fn pending(wallet: &PrivateWallet) -> Result<Doc> {
    let entries = journal(wallet)?.active()?;
    Ok(Doc::new()
        .put("active", entries.len())
        .list("requests", entries.iter().map(document).collect()))
}
pub(crate) fn receipts(wallet: &PrivateWallet, after: Option<&str>, limit: u16) -> Result<Doc> {
    let page = journal(wallet)?.receipts(after, limit)?;
    Ok(Doc::new()
        .put("next_after", page.next_after)
        .list("receipts", page.entries.iter().map(document).collect()))
}
pub(super) async fn receipt_page(
    online: &Online,
    after: Option<&str>,
    limit: u16,
    format: Format,
) -> Result<()> {
    let session = Session::open(online).await?;
    let wallet = PrivateWallet::of(&session)?;
    output::print(format, &receipts(&wallet, after, limit)?);
    Ok(())
}
pub(crate) async fn retry(wallet: &PrivateWallet, making: &Making<'_>, id: &str) -> Result<Doc> {
    let mut scan = wallet.scan(making.trust)?;
    let journal = journal(wallet)?;
    let entry = journal.lookup(id)?.ok_or_else(|| {
        anyhow!(
            "the original private request is absent; do not prepare another payment with this ID"
        )
    })?;
    submit_entry(wallet, making, &mut scan, &journal, entry).await
}
pub(crate) fn abort(wallet: &PrivateWallet, trust: &Trust, id: &str) -> Result<Doc> {
    // Taking the account scan lease excludes an original prover still running in another process.
    let _scan = wallet.scan(trust)?;
    let journal = journal(wallet)?;
    journal.abort_preparing(id)?;
    let entry = journal
        .lookup(id)?
        .ok_or_else(|| anyhow!("the closed private receipt is absent"))?;
    Ok(document(&entry))
}
pub(super) async fn manage(
    online: &Online,
    trust: &Trust,
    id: Option<&str>,
    scope: Option<&super::request_scope::ScopeArgs>,
    abort_only: bool,
    wait: bool,
    format: Format,
) -> Result<()> {
    let session = Session::open(online).await?;
    let wallet = PrivateWallet::of(&session)?;
    if let Some(scope) = scope {
        scope.check(&wallet, id)?;
    }
    let doc = match id {
        None => pending(&wallet)?,
        Some(id) if abort_only => abort(&wallet, trust, id)?,
        Some(id) => {
            retry(
                &wallet,
                &Making {
                    trust,
                    accept_unreviewed: false,
                    prover: None,
                    wait,
                    request_id: Some(id),
                },
                id,
            )
            .await?
        }
    };
    output::print(format, &doc);
    Ok(())
}
