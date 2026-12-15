use super::*;
use crate::private_pending::PublicDeferral;

pub(super) async fn balance(state: &State, params: BalanceParams) -> Result<Doc, Fault> {
    let session = state.session.lock().await;
    if params.addresses.len() > MAX_QUERIED {
        return Err(Fault::invalid(format!(
            "ask for at most {MAX_QUERIED} addresses"
        )));
    }
    for address in &params.addresses {
        transfer::recipient(address, session.network()).map_err(Fault::invalid)?;
    }
    let document = session.balance_doc(params.funded)?;
    if params.addresses.is_empty() {
        return Ok(document);
    }
    Ok(document.list(
        "queried",
        session.queried_balances(&params.addresses).await?,
    ))
}

pub(super) async fn addresses(state: &State, params: AddressesParams) -> Result<Doc, Fault> {
    let branch = params
        .branch
        .as_deref()
        .map(parse_branch)
        .transpose()
        .map_err(Fault::invalid)?;
    let session = state.session.lock().await;
    Ok(Doc::new().list("addresses", session.address_rows(branch, params.funded)))
}

pub(super) async fn new_address(state: &State, params: LabelParams) -> Result<Doc, Fault> {
    if let Some(label) = &params.label {
        check_label(label).map_err(Fault::invalid)?;
    }
    let mut session = state.session.lock().await;
    let operation = session.begin(false).await?;
    let owned = session.issue_address(params.label, &operation)?;
    drop(operation);
    let document = session.owned_address(&owned);
    let _ = state.watch.send(vec![owned.address]);
    state.emit("address", document.clone());
    Ok(document)
}

pub(super) async fn receive(state: &State, _: Nothing) -> Result<Doc, Fault> {
    let mut session = state.session.lock().await;
    let owned = session.receive_address()?;
    let _ = state.watch.send(vec![owned.address.clone()]);
    Ok(session.owned_address(&owned))
}

pub(super) async fn set_label(state: &State, params: SetLabelParams) -> Result<Doc, Fault> {
    if let Some(label) = &params.label {
        check_label(label).map_err(Fault::invalid)?;
    }
    let mut session = state.session.lock().await;
    let address = transfer::recipient(&params.address, session.network())
        .map_err(Fault::invalid)?
        .to_text(session.network());
    let operation = session.begin(false).await?;
    session
        .set_label(&address, params.label.clone(), &operation)
        .map_err(Fault::invalid)?;
    Ok(Doc::new()
        .put("address", address)
        .put("label", params.label))
}

pub(super) async fn validate_address(state: &State, params: AddressParams) -> Doc {
    let session = state.session.lock().await;
    let network = session.network();
    match transfer::recipient(&params.address, network) {
        Ok(address) => {
            let text = address.to_text(network);
            let owned = session.account.owned(&text);
            Doc::new()
                .put("valid", true)
                .put("address", text.clone())
                .put("verification_words", proof::words(&address, network))
                .put("mine", owned.is_some())
                .put(
                    "branch",
                    owned.map(|owned| branch_name(owned.path.branch())),
                )
                .put("index", owned.map(|owned| owned.path.index()))
                .put("label", session.address_label(&text).map(str::to_owned))
        }
        Err(error) => Doc::new()
            .put("valid", false)
            .put("reason", format!("{error:#}")),
    }
}

pub(super) async fn outputs(state: &State, params: OutputsParams) -> Result<Doc, Fault> {
    let session = state.session.lock().await;
    session
        .outputs_page_doc(
            params.address.as_deref(),
            params.largest,
            params.after.as_deref(),
            params.limit,
        )
        .map_err(Fault::invalid)
}

pub(super) async fn history(state: &State, params: HistoryParams) -> Result<Doc, Fault> {
    if params.limit == 0 || params.limit > MAX_HISTORY {
        return Err(Fault::invalid(format!(
            "limit must be between 1 and {MAX_HISTORY}"
        )));
    }
    let session = state.session.lock().await;
    Ok(session.history_doc(params.limit).await?)
}

pub(super) async fn received(state: &State, params: ReceivedParams) -> Result<Doc, Fault> {
    let session = state.session.lock().await;
    Ok(session
        .received_doc(params.since_height, params.change)
        .await?)
}

pub(super) async fn incoming(state: &State, _: Nothing) -> Doc {
    let session = state.session.lock().await;
    Doc::new()
        .put("unconfirmed_incoming", trai(session.incoming.total()))
        .list("payments", session.incoming_rows())
}

pub(super) async fn pending(state: &State, _: Nothing) -> Doc {
    let session = state.session.lock().await;
    Doc::new().list("pending", session.pending_rows())
}

pub(super) async fn transaction(state: &State, params: TransactionParams) -> Result<Doc, Fault> {
    let id = parse_id(&params.transaction, "transaction").map_err(Fault::invalid)?;
    let session = state.session.lock().await;
    let document = lookup(&session.service, id, session.ignore_payloads).await?;
    Ok(
        match session.waiting().find(|sent| sent.transaction_id == id) {
            Some(sent) => document
                .put("pending_send", true)
                .put("kind", sent.kind.clone())
                .put("amount", trai(sent.sent))
                .put("fee", trai(sent.fee))
                .put("valid_until", sent.valid_until),
            None => document.put("pending_send", false),
        },
    )
}

pub(super) fn check_fee(fee: &str) -> Result<(), Fault> {
    match fee.trim() {
        "minimum" | "normal" | "priority" => Ok(()),
        total => parse_trai_amount(total).map(|_| ()).map_err(|_| {
            Fault::invalid("fee must be minimum, normal, priority or a total in TRAI")
        }),
    }
}

pub(super) fn check_amount(amount: &str) -> Result<(), Fault> {
    match parse_trai_amount(amount.trim()) {
        Ok(atoms) if atoms > 0 => Ok(()),
        _ => Err(Fault::invalid(
            "amounts are TRAI strings above zero with at most 8 decimals",
        )),
    }
}

/// Plans the payment before `compound_first` changes any wallet outputs.
#[allow(clippy::too_many_arguments)]
async fn spend_payment(
    state: &State,
    request: Option<&str>,
    dry_run: bool,
    request_scope: Option<&RequestScope>,
    intent: transfer::PublicIntent,
    fee: &str,
    maximum_fee: Option<u128>,
    subtract_fee: bool,
    compound_first: bool,
    allow_preflight_deferral: bool,
    build: impl FnOnce(&Session, &Rules) -> anyhow::Result<(Vec<TxOutput>, Vec<u8>, transfer::Outgoing)>,
) -> Result<Doc, Fault> {
    if let Some(request) = request {
        check_request_id(request).map_err(Fault::invalid)?;
    }
    let mut session = state.session.lock().await;
    let deferral_request = request.filter(|_| {
        allow_preflight_deferral
            && !dry_run
            && !compound_first
            && request_scope.is_some_and(|scope| !scope.recovery_only())
    });
    let operation = if deferral_request.is_some() {
        session.begin_local().await?
    } else {
        session.begin(false).await?
    };
    session.begin_public_request(request, intent, request_scope)?;
    if let Some(receipt) = session.public_budget_outcome(request, maximum_fee)? {
        return Ok(receipt);
    }
    if let Some(id) = deferral_request {
        // A restart can interrupt the first node read before it returns an error.
        let unsigned = session
            .public_request_recovery(id)?
            .is_some_and(|sends| sends.is_empty());
        if unsigned {
            session.defer_public_request(id, PublicDeferral::NodeSync)?;
        }
        if let Err(error) = session.refresh_for_operation(&operation, false).await {
            if unsigned && let Some(cause) = sync_deferral(&error) {
                return defer_payment(&mut session, id, cause);
            }
            return Err(error.into());
        }
    }
    let prior = if dry_run {
        transfer::earlier_export(&mut session, request, &operation).await
    } else {
        transfer::earlier(&mut session, request, &operation).await
    };
    match prior {
        Ok(Some(done)) => return first(done),
        Ok(None) => {}
        Err(error) => {
            if allow_preflight_deferral
                && !dry_run
                && !compound_first
                && request_scope.is_some_and(RequestScope::recovery_only)
                && error.is::<crate::journal::RequestNotArchived>()
                && let Some(id) = request
                && let Some(cause) = session.recover_public_deferral(id)?
            {
                return public_deferral_doc(&mut session, id, cause);
            }
            return Err(error.into());
        }
    }
    let rules = match transfer::rules(&session).await {
        Ok(rules) => rules,
        Err(error) => {
            if let Some(id) = deferral_request
                && let Some(cause) = sync_deferral(&error)
            {
                return defer_payment(&mut session, id, cause);
            }
            return Err(error.into());
        }
    };
    let (payments, payload, outgoing) = build(&session, &rules)?;
    let step = transfer::pay(
        &session,
        &rules,
        payments.clone(),
        payload.clone(),
        fee,
        outgoing.clone(),
        subtract_fee,
    )
    .await;
    let step = match step {
        Ok(step) => step,
        Err(error) if compound_first && !dry_run && transfer::compound_needed(&error) => {
            let submit = Submit {
                fee: fee.to_owned(),
                dry_run: false,
                wait: false,
                confirm: false,
                compound_first: true,
            };
            if !transfer::compound_first(
                &mut session,
                &operation,
                outgoing.sent,
                &submit,
                Format::Json,
            )
            .await?
            {
                return Err(Fault::new(
                    -32000,
                    "the compound limit was reached; retry the payment after those transfers are final",
                ));
            }
            let rules = transfer::rules(&session).await?;
            let step = transfer::pay(
                &session,
                &rules,
                payments,
                payload,
                fee,
                outgoing,
                subtract_fee,
            )
            .await?;
            if let Some(receipt) =
                super::fee_cap::finish_budget(&session, request, &step.0, maximum_fee)?
            {
                return Ok(receipt);
            }
            return first(
                execute(state, &mut session, &operation, &rules, vec![step], false).await?,
            );
        }
        Err(error) => {
            let cause = if transfer::compound_needed(&error) {
                Some(PublicDeferral::CompoundNeeded)
            } else {
                sync_deferral(&error)
            };
            if let Some(id) = deferral_request
                && let Some(cause) = cause
            {
                return defer_payment(&mut session, id, cause);
            }
            return Err(error.into());
        }
    };
    if let Some(receipt) = super::fee_cap::finish_budget(&session, request, &step.0, maximum_fee)? {
        return Ok(receipt);
    }
    let result = execute(state, &mut session, &operation, &rules, vec![step], dry_run).await;
    // A lost submission reply must recover the archived transaction.
    if let Some(id) = deferral_request
        && let Err(error) = &result
        && let Some(cause) = sync_deferral(error)
    {
        return defer_payment(&mut session, id, cause);
    }
    first(result?)
}

pub(super) fn sync_deferral(error: &anyhow::Error) -> Option<PublicDeferral> {
    if error.is::<OutcomeUnknown>() {
        return None;
    }
    if error.is::<PublicCoinIndexBehind>() {
        Some(PublicDeferral::CoinIndexBehind)
    } else if error.is::<NotSynced>() || transient(error) {
        Some(PublicDeferral::NodeSync)
    } else {
        None
    }
}

pub(super) fn defer_payment(
    session: &mut Session,
    id: &str,
    cause: PublicDeferral,
) -> Result<Doc, Fault> {
    session.defer_public_request(id, cause)?;
    tracing::info!(
        request_id = id,
        ?cause,
        "payment deferred before submission"
    );
    public_deferral_doc(session, id, cause)
}

fn public_deferral_doc(
    session: &mut Session,
    id: &str,
    cause: PublicDeferral,
) -> Result<Doc, Fault> {
    let reason = match cause {
        PublicDeferral::CompoundNeeded => "compound_needed",
        PublicDeferral::NodeSync | PublicDeferral::CoinIndexBehind => "node_sync",
    };
    let archive_id = session.public_archive_identity()?;
    Ok(Doc::new()
        .put("outcome", "deferred")
        .put("reason", reason)
        .put("request_id", id)
        .put("request_archive_id", archive_id)
        .put("account", session.account.account())
        .put("chain_id", session.chain_id().to_hex()))
}

pub(super) async fn spend(
    state: &State,
    request: Option<&str>,
    intent: Option<transfer::PublicIntent>,
    request_scope: Option<&RequestScope>,
    dry_run: bool,
    build: impl AsyncFnOnce(&Session, &Rules) -> anyhow::Result<Vec<Step>>,
) -> Result<Vec<Doc>, Fault> {
    if let Some(request) = request {
        check_request_id(request).map_err(Fault::invalid)?;
    }
    let mut session = state.session.lock().await;
    let operation = session.begin(false).await?;
    if let Some(intent) = intent {
        session.begin_public_request(request, intent, request_scope)?;
    }
    if request.is_some() && session.public_state_request() != request {
        return Err(Fault::invalid("public request has no validated intent"));
    }
    let prior = if dry_run {
        transfer::earlier_export(&mut session, request, &operation).await?
    } else {
        transfer::earlier(&mut session, request, &operation).await?
    };
    if let Some(done) = prior {
        return Ok(done);
    }
    let planning = std::time::Instant::now();
    let rules = transfer::rules(&session).await?;
    let steps = build(&session, &rules).await?;
    if steps.len() >= transfer::TIMED_STEPS {
        tracing::info!(
            "planned {} transactions in {} ms",
            steps.len(),
            planning.elapsed().as_millis()
        );
    }
    Ok(execute(state, &mut session, &operation, &rules, steps, dry_run).await?)
}

pub(super) fn first(documents: Vec<Doc>) -> Result<Doc, Fault> {
    documents
        .into_iter()
        .next()
        .ok_or_else(|| Fault::new(-32000, "nothing was sent"))
}

pub(super) async fn send(state: &State, params: SendParams) -> Result<Doc, Fault> {
    let payload = transfer::payload(
        params.payload_hex.as_deref(),
        params.payload_text.as_deref(),
    )
    .map_err(Fault::invalid)?;
    check_fee(&params.fee)?;
    let scope = RequestScope::from_fields(
        params.request_id.as_deref(),
        params.expected_request_archive_id.clone(),
        params.expected_account,
        params.expected_chain_id.clone(),
        params.recovery_only,
    )
    .map_err(Fault::invalid)?;

    check_amount(&params.amount)?;
    let network = state.session.lock().await.network();
    transfer::recipient(&params.to, network).map_err(Fault::invalid)?;
    let SendParams {
        to,
        amount,
        fee,
        dry_run,
        request_id,
        subtract_fee,
        compound_first,
        ..
    } = params;
    let intent = transfer::PublicIntent::send(
        network,
        &to,
        &amount,
        &fee,
        &payload,
        subtract_fee,
        compound_first,
    )?;
    let journal_request = request_id.clone();
    spend_payment(
        state,
        journal_request.as_deref(),
        dry_run,
        scope.as_ref(),
        intent,
        &fee,
        None,
        subtract_fee,
        compound_first,
        false,
        move |session, _| {
            let (payments, outgoing) = transfer::single_payment(session, &to, &amount, request_id)?;
            Ok((payments, payload, outgoing))
        },
    )
    .await
}

pub(super) async fn burn(state: &State, params: BurnParams) -> Result<Doc, Fault> {
    check_fee(&params.fee)?;
    let scope = RequestScope::from_fields(
        params.request_id.as_deref(),
        params.expected_request_archive_id.clone(),
        params.expected_account,
        params.expected_chain_id.clone(),
        params.recovery_only,
    )
    .map_err(Fault::invalid)?;

    check_amount(&params.amount)?;
    let request = params.request_id.clone();
    let intent = transfer::PublicIntent::burn(&params.amount, &params.fee)?;
    let documents = spend(
        state,
        request.as_deref(),
        Some(intent),
        scope.as_ref(),
        params.dry_run,
        async move |session, rules| {
            let (payments, outgoing) = transfer::burn_payment(&params.amount, params.request_id)?;
            let fee = &params.fee;
            Ok(vec![
                transfer::pay(session, rules, payments, Vec::new(), fee, outgoing, false).await?,
            ])
        },
    )
    .await?;
    first(documents)
}

struct ManyPayment {
    recipients: Vec<String>,
    payload: Vec<u8>,
    maximum_fee: Option<u128>,
    intent: transfer::PublicIntent,
    scope: Option<RequestScope>,
}

fn many_payment(
    network: tenrai_primitives::AddressNetwork,
    params: &SendManyParams,
) -> Result<ManyPayment, Fault> {
    let payload = transfer::payload(
        params.payload_hex.as_deref(),
        params.payload_text.as_deref(),
    )
    .map_err(Fault::invalid)?;
    check_fee(&params.fee)?;
    let maximum_fee = super::fee_cap::parse_maximum(params.max_fee.as_deref())?;
    if maximum_fee.is_some() && params.compound_first {
        return Err(Fault::invalid(
            "max_fee cannot be combined with compound_first",
        ));
    }
    let recipients = super::quote::recipient_specs(network, &params.recipients, &payload)?;
    let scope = RequestScope::from_fields(
        params.request_id.as_deref(),
        params.expected_request_archive_id.clone(),
        params.expected_account,
        params.expected_chain_id.clone(),
        params.recovery_only,
    )
    .map_err(Fault::invalid)?;
    let intent = transfer::PublicIntent::many(
        network,
        &recipients,
        &params.fee,
        &payload,
        params.subtract_fee,
        params.compound_first,
    )?
    .with_fee_cap(maximum_fee);
    Ok(ManyPayment {
        recipients,
        payload,
        maximum_fee,
        intent,
        scope,
    })
}

pub(super) async fn send_many(state: &State, params: SendManyParams) -> Result<Doc, Fault> {
    let network = state.session.lock().await.network();
    let ManyPayment {
        recipients,
        payload,
        maximum_fee,
        intent,
        scope,
    } = many_payment(network, &params)?;
    let journal_request = params.request_id.clone();
    spend_payment(
        state,
        journal_request.as_deref(),
        params.dry_run,
        scope.as_ref(),
        intent,
        &params.fee,
        maximum_fee,
        params.subtract_fee,
        params.compound_first,
        params.allow_preflight_deferral,
        move |session, rules| {
            let (payments, recipient_payloads, outgoing) =
                transfer::many_payments(session, rules, &recipients, params.request_id)?;
            let payload = transfer::batch_payload(payload, &recipient_payloads)?;
            Ok((payments, payload, outgoing))
        },
    )
    .await
}

pub(super) async fn inspect_send_many(state: &State, params: SendManyParams) -> Result<Doc, Fault> {
    if params.dry_run {
        return Err(Fault::invalid("inspection cannot export a signed payment"));
    }
    let id = params
        .request_id
        .as_deref()
        .ok_or_else(|| Fault::invalid("inspection requires a request ID"))?;
    let session = state.session.lock().await;
    let payment = many_payment(session.network(), &params)?;
    let scope = payment.scope.ok_or_else(|| {
        Fault::invalid("inspection requires an archive, account and chain binding")
    })?;
    let account = session.account.account();
    let fingerprint = payment.intent.fingerprint(session.chain_id(), account)?;
    let (status, count) = session.with_public_account_journal(account, |journal| {
        journal.inspect_public_request(id, &fingerprint, &scope)
    })?;
    Ok(Doc::new()
        .put("request_id", id)
        .put("state", status)
        .put("signed_artifacts", count))
}

pub(super) async fn sweep(state: &State, params: SweepParams) -> Result<Doc, Fault> {
    check_fee(&params.fee)?;
    let scope = RequestScope::from_fields(
        params.request_id.as_deref(),
        params.expected_request_archive_id.clone(),
        params.expected_account,
        params.expected_chain_id.clone(),
        params.recovery_only,
    )
    .map_err(Fault::invalid)?;

    let network = state.session.lock().await.network();
    transfer::recipient(&params.to, network).map_err(Fault::invalid)?;
    let request = params.request_id.clone();
    let intent = transfer::PublicIntent::sweep(network, Some(&params.to), &params.fee)?;
    let documents = spend(
        state,
        request.as_deref(),
        Some(intent),
        scope.as_ref(),
        params.dry_run,
        async move |session, rules| {
            transfer::sweep_steps(
                session,
                rules,
                transfer::Gather::To(&params.to),
                &params.fee,
                params.request_id,
            )
            .await
        },
    )
    .await?;
    Ok(Doc::new().list("transactions", documents))
}

pub(super) async fn compound(state: &State, params: CompoundParams) -> Result<Doc, Fault> {
    check_fee(&params.fee)?;
    if params.max_open_transactions == Some(0) {
        return Err(Fault::invalid(
            "max_open_transactions must be greater than zero",
        ));
    }
    let payout_amount = params
        .payout_amount
        .as_deref()
        .map(|amount| {
            parse_trai_amount(amount.trim())
                .ok()
                .filter(|atoms| *atoms > 0)
                .ok_or_else(|| Fault::invalid("payout_amount must be a positive TRAI amount"))
        })
        .transpose()?;
    if payout_amount.is_some() && params.max_open_transactions.is_none() {
        return Err(Fault::invalid(
            "payout_amount requires max_open_transactions",
        ));
    }
    if payout_amount.is_some() && params.smallest_first {
        return Err(Fault::invalid(
            "payout_amount builds large outputs and cannot take smallest_first",
        ));
    }
    let documents = spend(
        state,
        None,
        None,
        None,
        params.dry_run,
        async move |session, rules| {
            if let (Some(amount), Some(limit)) = (payout_amount, params.max_open_transactions) {
                return transfer::payout_compound_steps(session, rules, amount, &params.fee, limit)
                    .await;
            }
            transfer::sweep_steps(
                session,
                rules,
                transfer::Gather::Compound {
                    above: 1,
                    max_open_transactions: params.max_open_transactions,
                    smallest_first: params.smallest_first,
                },
                &params.fee,
                None,
            )
            .await
        },
    )
    .await?;
    Ok(Doc::new().list("transactions", documents))
}

pub(super) async fn positions(state: &State, _: Nothing) -> Result<Doc, Fault> {
    let session = state.session.lock().await;
    Ok(staking::positions_doc(&session).await?)
}

pub(super) async fn validators(state: &State, _: Nothing) -> Result<Doc, Fault> {
    let session = state.session.lock().await;
    Ok(staking::validators_doc(&session.service).await?)
}

pub(super) async fn stake(state: &State, params: StakeParams) -> Result<Doc, Fault> {
    check_fee(&params.fee)?;
    check_amount(&params.amount)?;
    parse_id(&params.validator, "validator").map_err(Fault::invalid)?;
    let documents = spend(
        state,
        None,
        None,
        None,
        params.dry_run,
        async move |session, rules| {
            Ok(vec![
                staking::stake_step(
                    session,
                    rules,
                    &params.validator,
                    &params.amount,
                    &params.fee,
                )
                .await?,
            ])
        },
    )
    .await?;
    first(documents)
}

pub(super) async fn leave(
    state: &State,
    params: PositionParams,
    leave: Leave,
) -> Result<Doc, Fault> {
    check_fee(&params.fee)?;
    parse_id(&params.position, "position").map_err(Fault::invalid)?;
    let documents = spend(
        state,
        None,
        None,
        None,
        params.dry_run,
        async move |session, rules| {
            Ok(vec![
                staking::leave_step(session, rules, &params.position, leave, &params.fee).await?,
            ])
        },
    )
    .await?;
    first(documents)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RescanParams {
    #[serde(default)]
    pub(super) depth: Option<u32>,
}

pub(super) async fn rescan(state: &State, params: RescanParams) -> Result<Doc, Fault> {
    let depth = params.depth.unwrap_or(RESCAN_DEPTH);
    if depth == 0 || depth as usize > MAX_TRACKED_ADDRESSES {
        return Err(Fault::invalid(format!(
            "depth must be from 1 to {MAX_TRACKED_ADDRESSES}"
        )));
    }
    let mut session = state.session.lock().await;
    let added = session.rescan(depth).await?;
    let document = Doc::new()
        .put("depth", depth)
        .put("added", added.len())
        .put("addresses", session.account.addresses().len());
    if !added.is_empty() {
        let _ = state.watch.send(added);
    }
    Ok(document)
}
