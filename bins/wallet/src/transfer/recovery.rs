//! Retry only sealed original objects. Missing/advisory remote history never authorizes replanning.
use super::OutcomeUnknown;
use crate::{
    output::{Doc, trai},
    private_pending::{ClosedOutcome, PublicRecovery},
    session::{OperationLock, Session},
};
use anyhow::{Result, anyhow};
#[derive(Debug)]
pub(crate) struct RequestExpiredUnused(pub String);
impl std::fmt::Display for RequestExpiredUnused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "original transaction {} expired provably unused; this request will not plan another payment",
            self.0
        )
    }
}
impl std::error::Error for RequestExpiredUnused {}
pub(crate) async fn earlier(
    session: &mut Session,
    request: Option<&str>,
    operation: &OperationLock,
) -> Result<Option<Vec<Doc>>> {
    recover(session, request, operation, true).await
}
pub(crate) async fn earlier_export(
    session: &mut Session,
    request: Option<&str>,
    operation: &OperationLock,
) -> Result<Option<Vec<Doc>>> {
    recover(session, request, operation, false).await
}
async fn recover(
    session: &mut Session,
    request: Option<&str>,
    operation: &OperationLock,
    broadcast: bool,
) -> Result<Option<Vec<Doc>>> {
    let Some(request) = request else {
        return Ok(None);
    };
    crate::journal::check_request_id(request)?;
    let originals = session
        .public_request_recovery(request)?
        .ok_or_else(|| anyhow!("the authenticated payment request fence is unavailable"))?;
    if originals.is_empty() {
        return Ok(None);
    }
    let primary_kind = session.public_primary_kind()?;
    let mut active = Vec::new();
    let mut receipts = Vec::new();
    let mut primary = false;
    let mut active_primary = false;
    for original in originals {
        match original {
            PublicRecovery::Closed(receipt) => {
                if receipt.kind != primary_kind {
                    continue;
                }
                primary = true;
                match receipt.outcome{
                    ClosedOutcome::Unknown=>return Err(anyhow!("original transaction {} has an unknown historical outcome; no new payment is authorized",receipt.transaction_id).context(OutcomeUnknown)),
                    ClosedOutcome::ExpiredUnused=>return Err(RequestExpiredUnused(receipt.transaction_id).into()),
                    ClosedOutcome::Finalized{..}=>{},
                }
                receipts.push(
                    Doc::new()
                        .put("kind", receipt.kind)
                        .put("amount", trai(receipt.sent))
                        .put("fee", trai(receipt.fee))
                        .put("valid_until", receipt.valid_until)
                        .put("request_id", request)
                        .put("transaction", receipt.transaction_id)
                        .put("submitted", true)
                        .put("duplicate", true)
                        .put("closed", true)
                        .put("outcome", "finalized")
                        .put("outcome_known", true),
                );
            }
            PublicRecovery::Active(original) => {
                original.request_artifact()?;
                if original.kind == primary_kind {
                    primary = true;
                    active_primary = true;
                    let mut doc = Doc::new()
                        .put("kind", original.kind.clone())
                        .put("amount", trai(original.sent))
                        .put("fee", trai(original.fee))
                        .put("valid_until", original.valid_until)
                        .put("request_id", request)
                        .put("transaction", original.transaction_id.to_hex())
                        .put("submitted", broadcast)
                        .put("duplicate", true)
                        .put("closed", false)
                        .put("outcome", "pending")
                        .put("outcome_known", false);
                    if !broadcast {
                        doc = doc.put("wire_hex", hex::encode(&original.wire));
                    }
                    receipts.push(doc);
                }
                active.push(original);
            }
        }
    }
    session.recover_prepared(active.clone(), operation)?;
    if !primary {
        return Err(anyhow!("this request contains only preparatory originals; no primary payment was committed and no new payment is authorized").context(OutcomeUnknown));
    }
    // The primary receipt remains final while the preparatory self-transfer is cleaned up.
    if !active_primary || !broadcast {
        return Ok(Some(receipts));
    }
    if let Some(original) = active.iter().find(|sent| session.tip() >= sent.valid_until) {
        return Err(anyhow!("original transaction {} remains without certified closure; an expiry locator cannot certify its outcome",original.transaction_id.to_hex()).context(OutcomeUnknown));
    }
    if active.iter().any(|sent| session.tip() < sent.valid_until) {
        crate::ready::before_sending(&session.service, session.sync_wait).await?;
    }
    for original in active {
        // A locator can suppress a retry; it cannot clear its reservation or certify its result.
        if session.tip() >= original.valid_until {
            continue;
        }
        session.wallet.permit()?.check()?;
        match session.service.submit_signed_object_once(&original).await {
            Ok(id) if id == original.transaction_id => {}
            Err(error) if error.is_already_pooled() => {}
            Ok(_) => {
                return Err(anyhow!("the service acknowledged another original object")
                    .context(OutcomeUnknown));
            }
            Err(error) => return Err(anyhow::Error::from(error).context(OutcomeUnknown)),
        }
    }
    Ok(Some(receipts))
}
