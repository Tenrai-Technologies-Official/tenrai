use super::{
    Gather, Outgoing, Step, batch_payload, burn_payment, earlier, many_payments,
    merge::{compound_first, compound_needed},
    pay, payment_total,
    prepare::Prepared,
    prepare_verified, prepare_verified_steps, rules, single_payment, sweep_steps,
};
use crate::{
    Submit,
    output::{self, Doc, Format, trai},
    ready,
    session::{OperationLock, Session},
};
use anyhow::{Result, anyhow};
use std::{fmt, io::IsTerminal};
use tenrai_wallet::{Plan, Rules};

#[derive(Debug)]
pub(crate) struct OutcomeUnknown;

impl std::error::Error for OutcomeUnknown {}

pub(crate) struct PaymentOptions {
    pub(crate) payload: Vec<u8>,
    pub(crate) request: Option<String>,
    pub(crate) subtract_fee: bool,
}

impl fmt::Display for OutcomeUnknown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "the payment outcome is unknown; recover this original request before planning another payment",
        )
    }
}

/// Inputs are reserved before sending, so a crash cannot spend them twice.
pub(crate) async fn submit(
    session: &mut Session,
    prepared: &Prepared,
    operation: &OperationLock,
) -> Result<()> {
    reserve(session, std::slice::from_ref(prepared), operation).await?;
    send_reserved(session, prepared, operation).await
}

pub(crate) async fn reserve(
    session: &mut Session,
    prepared: &[Prepared],
    operation: &OperationLock,
) -> Result<()> {
    let started = std::time::Instant::now();
    let ready = check_reservable(session, prepared).await?;
    let checked = started.elapsed();
    session.remember(
        prepared.iter().map(|step| step.sent.clone()).collect(),
        operation,
    )?;
    if prepared.len() >= super::TIMED_STEPS {
        tracing::info!(
            "found the node ready in {} ms, proved {} transactions again in {} ms and recorded them in {} ms",
            ready.as_millis(),
            prepared.len(),
            checked.saturating_sub(ready).as_millis(),
            started.elapsed().saturating_sub(checked).as_millis()
        );
    }
    Ok(())
}

/// Confirms node readiness and verifies the prepared requests and selected inputs.
async fn check_reservable(
    session: &mut Session,
    prepared: &[Prepared],
) -> Result<std::time::Duration> {
    let started = std::time::Instant::now();
    ready::before_sending(&session.service, session.sync_wait).await?;
    let ready = started.elapsed();
    for step in prepared {
        step.signing.check()?;
        if let Some(request) = &step.request {
            anyhow::ensure!(
                session.public_state_request() == Some(request.as_str()),
                "bind the validated payment fingerprint before preparing its originals"
            );
        }
    }
    let selected = prepared
        .iter()
        .flat_map(|step| step.selected.iter().copied())
        .collect::<Vec<_>>();
    session.verify_public_coins(&selected).await?;
    Ok(ready)
}

/// Publish no executable bytes until all originals and claims are durably acknowledged.
pub(crate) async fn export_signed(
    session: &mut Session,
    prepared: &[Prepared],
    operation: &OperationLock,
) -> Result<Vec<Doc>> {
    reserve(session, prepared, operation).await?;
    Ok(prepared
        .iter()
        .map(|step| {
            step.review
                .clone()
                .put("submitted", false)
                .put("wire_hex", hex::encode(&step.bytes))
        })
        .collect())
}

/// Keep signed originals reserved through uncertain process or transport boundaries.
pub(crate) fn release(
    _session: &mut Session,
    unsent: &[Prepared],
    _operation: &OperationLock,
) -> Result<()> {
    // Keep the durable claims for every signed original until certified expiry.
    // A crash can leave an earlier submission unrecorded.
    if !unsent.is_empty() {
        tracing::debug!(
            "{} signed unsent originals retain authenticated reservations",
            unsent.len()
        );
    }
    Ok(())
}

pub(crate) async fn send_reserved(
    session: &mut Session,
    prepared: &Prepared,
    _operation: &OperationLock,
) -> Result<()> {
    let id = prepared.id.to_hex();
    prepared.signing.check()?;
    match session.service.submit(&prepared.bytes).await {
        Ok(receipt) if receipt.transaction_id.hash() == prepared.id => {
            tracing::info!(
                "submitted {} {id}: {} TRAI, fee {} TRAI",
                prepared.receipt.kind,
                prepared.receipt.amount,
                prepared.receipt.fee
            );
            Ok(())
        }
        Ok(receipt) => {
            tracing::warn!(
                "the service acknowledged {} instead of {} {id}; it stays reserved",
                receipt.transaction_id.to_hex(),
                prepared.receipt.kind
            );
            Err(
                anyhow!("the service acknowledged a different transaction than the one signed")
                    .context(OutcomeUnknown),
            )
        }
        Err(error) if error.is_already_pooled() => {
            tracing::info!(
                "submitted {} {id}: the node already held it",
                prepared.receipt.kind
            );
            Ok(())
        }
        Err(error) => {
            tracing::warn!(
                "the outcome of {} {id} is unknown; it stays reserved: {error}",
                prepared.receipt.kind
            );
            Err(anyhow::Error::from(error).context(OutcomeUnknown))
        }
    }
}

async fn repeated(
    session: &mut Session,
    request: Option<&str>,
    operation: &OperationLock,
    format: Format,
    export_only: bool,
) -> Result<bool> {
    let recovery = if export_only {
        super::earlier_export(session, request, operation).await?
    } else {
        earlier(session, request, operation).await?
    };
    let Some(receipts) = recovery else {
        return Ok(false);
    };
    for receipt in &receipts {
        output::print(format, receipt);
    }
    output::note(
        "NOTE: this request id keeps its original transactions; no new payment was planned.",
    );
    Ok(true)
}

pub(crate) async fn send(
    session: &mut Session,
    operation: &OperationLock,
    to: &str,
    amount: &str,
    options: PaymentOptions,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let PaymentOptions {
        payload,
        request,
        subtract_fee,
    } = options;
    let intent = super::PublicIntent::send(
        session.network(),
        to,
        amount,
        &submit.fee,
        &payload,
        subtract_fee,
        submit.compound_first,
    )?;
    session.begin_public_request(request.as_deref(), intent, None)?;
    if repeated(
        session,
        request.as_deref(),
        operation,
        format,
        submit.dry_run,
    )
    .await?
    {
        return Ok(());
    }
    let mut rules = rules(session).await?;
    let (payments, outgoing) = single_payment(session, to, amount, request)?;
    let step = pay(
        session,
        &rules,
        payments.clone(),
        payload.clone(),
        &submit.fee,
        outgoing.clone(),
        subtract_fee,
    )
    .await;
    let step = match step {
        Err(error) if submit.compound_first && compound_needed(&error) => {
            let sending = payment_total(&payments)?;
            if !compound_first(session, operation, sending, submit, format).await? {
                return Ok(());
            }
            rules = super::rules(session).await?;
            pay(
                session,
                &rules,
                payments,
                payload,
                &submit.fee,
                outgoing,
                subtract_fee,
            )
            .await?
        }
        Err(error) if compound_needed(&error) => {
            output::note("NOTE: --compound-first compounds them first and then sends the payment.");
            return Err(error);
        }
        other => other?,
    };
    run(session, &rules, vec![step], submit, format, operation).await
}

pub(crate) async fn burn(
    session: &mut Session,
    operation: &OperationLock,
    amount: &str,
    request: Option<String>,
    yes: bool,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let intent = super::PublicIntent::burn(amount, &submit.fee)?;
    session.begin_public_request(request.as_deref(), intent, None)?;
    if repeated(
        session,
        request.as_deref(),
        operation,
        format,
        submit.dry_run,
    )
    .await?
    {
        return Ok(());
    }
    let (payments, outgoing) = burn_payment(amount, request)?;
    if !yes && !submit.dry_run && !approve_burn(outgoing.sent)? {
        output::note("Nothing was burned.");
        return Ok(());
    }
    let rules = rules(session).await?;
    let step = pay(
        session,
        &rules,
        payments,
        Vec::new(),
        &submit.fee,
        outgoing,
        false,
    )
    .await?;
    run(session, &rules, vec![step], submit, format, operation).await
}

fn approve_burn(amount: u128) -> Result<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(anyhow!(
            "burning needs --yes without an interactive terminal"
        ));
    }
    crate::interactive::confirm(&format!(
        "Burn {} TRAI? Burned coins cannot be recovered.",
        trai(amount)
    ))
}

pub(crate) async fn send_many(
    session: &mut Session,
    operation: &OperationLock,
    recipients: &[String],
    options: PaymentOptions,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let PaymentOptions {
        payload,
        request,
        subtract_fee,
    } = options;
    let intent = super::PublicIntent::many(
        session.network(),
        recipients,
        &submit.fee,
        &payload,
        subtract_fee,
        submit.compound_first,
    )?;
    session.begin_public_request(request.as_deref(), intent, None)?;
    if repeated(
        session,
        request.as_deref(),
        operation,
        format,
        submit.dry_run,
    )
    .await?
    {
        return Ok(());
    }
    let mut rules = rules(session).await?;
    let (payments, recipient_payloads, outgoing) =
        many_payments(session, &rules, recipients, request)?;
    let payload = batch_payload(payload, &recipient_payloads)?;
    let step = pay(
        session,
        &rules,
        payments.clone(),
        payload.clone(),
        &submit.fee,
        outgoing.clone(),
        subtract_fee,
    )
    .await;
    let step = match step {
        Err(error) if submit.compound_first && compound_needed(&error) => {
            let sending = payment_total(&payments)?;
            if !compound_first(session, operation, sending, submit, format).await? {
                return Ok(());
            }
            rules = super::rules(session).await?;
            pay(
                session,
                &rules,
                payments,
                payload,
                &submit.fee,
                outgoing,
                subtract_fee,
            )
            .await?
        }
        Err(error) if compound_needed(&error) => {
            output::note("NOTE: --compound-first compounds them first and then sends the payment.");
            return Err(error);
        }
        other => other?,
    };
    run(session, &rules, vec![step], submit, format, operation).await
}

pub(crate) async fn sweep(
    session: &mut Session,
    operation: &OperationLock,
    to: Option<&str>,
    request: Option<String>,
    submit: &Submit,
    format: Format,
) -> Result<()> {
    let intent = super::PublicIntent::sweep(session.network(), to, &submit.fee)?;
    session.begin_public_request(request.as_deref(), intent, None)?;
    if repeated(
        session,
        request.as_deref(),
        operation,
        format,
        submit.dry_run,
    )
    .await?
    {
        return Ok(());
    }
    let rules = rules(session).await?;
    let gather = to.map_or(
        Gather::Compound {
            above: 1,
            max_open_transactions: None,
            smallest_first: false,
        },
        Gather::To,
    );
    let steps = sweep_steps(session, &rules, gather, &submit.fee, request).await?;
    run(session, &rules, steps, submit, format, operation).await
}

async fn run(
    session: &mut Session,
    rules: &Rules,
    steps: Vec<Step>,
    submit: &Submit,
    format: Format,
    operation: &OperationLock,
) -> Result<()> {
    // Archive all signed steps for the request ID before the first broadcast.
    // This includes every payment in a sweep.
    let prepared = prepare_verified_steps(session, rules, steps).await?;
    // A dry run checks what a reservation checks, reserves nothing and shows no signed bytes.
    if submit.dry_run {
        check_reservable(session, &prepared).await?;
    }
    for step in &prepared {
        if submit.dry_run {
            show_dry_run(step, format);
        } else if !approve(step, submit, format)? {
            return Ok(());
        }
    }
    if submit.dry_run {
        return Ok(());
    }
    reserve(session, &prepared, operation).await?;
    let mut submitted = Vec::new();
    for (index, step) in prepared.iter().enumerate() {
        if let Err(error) = send_reserved(session, step, operation).await {
            if let Err(release) = release(session, &prepared[index + 1..], operation) {
                tracing::warn!("unsent transactions stay reserved until they expire: {release:#}");
            }
            return Err(if submitted.is_empty() {
                error
            } else {
                error.context(format!(
                    "{} earlier transactions of this request were submitted: {}",
                    submitted.len(),
                    submitted.join(", ")
                ))
            });
        }
        submitted.push(step.id.to_hex());
        show_submission(step, submit, format);
    }
    if submit.wait {
        for step in &prepared {
            session.wait_public(&step.sent, format, operation).await?;
        }
    }
    Ok(())
}

pub(crate) async fn complete(
    session: &mut Session,
    rules: &Rules,
    planned: &Plan,
    outgoing: Outgoing,
    submit: &Submit,
    format: Format,
    operation: &OperationLock,
) -> Result<()> {
    let prepared = prepare_verified(session, rules, planned, outgoing).await?;
    if submit.dry_run {
        check_reservable(session, std::slice::from_ref(&prepared)).await?;
        show_dry_run(&prepared, format);
        return Ok(());
    }
    if !approve(&prepared, submit, format)? {
        return Ok(());
    }
    self::submit(session, &prepared, operation).await?;
    show_submission(&prepared, submit, format);
    if submit.wait {
        session
            .wait_public(&prepared.sent, format, operation)
            .await?;
    }
    Ok(())
}

/// A preview without the signed bytes; it reserves nothing.
fn show_dry_run(prepared: &Prepared, format: Format) {
    if format == Format::Human {
        output::print(format, &prepared.summary);
        output::note("Nothing was submitted; the inputs stay free.");
    } else {
        output::print(format, &prepared.review.clone().put("submitted", false));
    }
}

fn approve(prepared: &Prepared, submit: &Submit, format: Format) -> Result<bool> {
    if submit.confirm {
        output::print(format, prepared.shown(format));
        if prepared.pays_others {
            output::note(
                "Compare each recipient's verification words with the words the recipient's wallet shows.",
            );
        }
        if !crate::interactive::confirm("Submit this transaction?")? {
            output::note("Nothing was submitted.");
            return Ok(false);
        }
    }
    Ok(true)
}

fn show_submission(prepared: &Prepared, submit: &Submit, format: Format) {
    match (format == Format::Human, submit.confirm) {
        (true, true) => println!("Submitted. Transaction ID: {}", prepared.id.to_hex()),
        (true, false) => {
            output::print(format, &prepared.summary);
            println!("Submitted.");
        }
        (false, true) => output::print(
            format,
            &Doc::new()
                .put("transaction", prepared.id.to_hex())
                .put("submitted", true),
        ),
        (false, false) => output::print(format, &prepared.review.clone().put("submitted", true)),
    }
}
