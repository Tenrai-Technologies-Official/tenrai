//! Unsigned payout planning never creates an executable artifact or a monetary reservation.
use super::queries::{check_amount, check_fee};
use super::{Doc, Fault, Recipient, Rules, Session, State, default_fee, trai, transfer};
use serde::Deserialize;
use tenrai_primitives::AddressNetwork;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QuoteManyParams {
    recipients: Vec<Recipient>,
    #[serde(default = "default_fee")]
    fee: String,
    #[serde(default)]
    payload_hex: Option<String>,
    #[serde(default)]
    payload_text: Option<String>,
    #[serde(default)]
    subtract_fee: bool,
}

pub(super) fn recipient_specs(
    network: AddressNetwork,
    items: &[Recipient],
    payload: &[u8],
) -> Result<Vec<String>, Fault> {
    let mut recipients = Vec::with_capacity(items.len());
    for recipient in items {
        transfer::recipient(&recipient.address, network).map_err(Fault::invalid)?;
        check_amount(&recipient.amount)?;
        let mut spec = format!("{}={}", recipient.address.trim(), recipient.amount.trim());
        if let Some(text) = &recipient.payload_text {
            if !payload.is_empty() {
                return Err(Fault::invalid(
                    "give either payload_text or payload_hex for all recipients or payload_text per recipient, not both",
                ));
            }
            spec = format!("{spec}={text}");
        }
        recipients.push(spec);
    }
    Ok(recipients)
}

pub(super) async fn quote_send_many(state: &State, params: QuoteManyParams) -> Result<Doc, Fault> {
    let mut session = state.session.lock().await;
    // Refresh authoritative holds under the same vault lease used by managed payments.
    let _operation = session.begin(false).await?;
    let rules = transfer::rules(&session).await?;
    quote_for_session(&mut session, &rules, params).await
}

pub(crate) async fn quote_for_session(
    session: &mut Session,
    rules: &Rules,
    params: QuoteManyParams,
) -> Result<Doc, Fault> {
    check_fee(&params.fee)?;
    let payload = transfer::payload(
        params.payload_hex.as_deref(),
        params.payload_text.as_deref(),
    )
    .map_err(Fault::invalid)?;
    let recipients = recipient_specs(session.network(), &params.recipients, &payload)?;
    let (payments, recipient_payloads, outgoing) =
        transfer::many_payments(session, rules, &recipients, None)?;
    let payload = transfer::batch_payload(payload, &recipient_payloads)?;
    let (plan, outgoing) = transfer::pay(
        session,
        rules,
        payments,
        payload,
        &params.fee,
        outgoing,
        params.subtract_fee,
    )
    .await?;
    // Cache facts cannot inflate the quoted fee or authorize an already spent input.
    session.verify_public_coins(&plan.inputs).await?;
    Ok(Doc::new()
        .put("unsigned", true)
        .put("submitted", false)
        .put("amount", trai(outgoing.sent))
        .put("fee", trai(plan.fee))
        .put("mass", plan.mass)
        .put("inputs", plan.inputs.len())
        .put("valid_until", plan.body.valid_until_height()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quotes_reject_export_submission_and_request_identity_fields() {
        let base = serde_json::json!({"recipients":[],"fee":"minimum"});
        for field in [
            "dry_run",
            "request_id",
            "compound_first",
            "recovery_only",
            "expected_request_archive_id",
            "expected_account",
            "expected_chain_id",
        ] {
            let mut value = base.clone();
            value[field] = serde_json::json!(true);
            assert!(
                serde_json::from_value::<QuoteManyParams>(value).is_err(),
                "{field}"
            );
        }
        assert!(serde_json::from_value::<QuoteManyParams>(base).is_ok());
    }
}
