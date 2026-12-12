mod complete;
mod merge;
mod prepare;
mod public_intent;
mod recovery;
mod verified_prepare;
pub(crate) use public_intent::PublicIntent;
pub(crate) use recovery::{RequestExpiredUnused, earlier, earlier_export};
pub(crate) use verified_prepare::{prepare_verified, prepare_verified_steps};

pub(crate) use merge::{compound_first, compound_needed, payout_compound_steps};

pub(crate) use complete::{
    OutcomeUnknown, PaymentOptions, burn, complete, export_signed, release, reserve, send,
    send_many, send_reserved, sweep,
};
#[cfg(test)]
pub(crate) use prepare::{Prepared, prepare};

use crate::{
    output::{self, trai},
    session::Session,
};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_client_api::{FeeEstimate, FeePriority, NodeInfo, TransactionManifest};
use tenrai_primitives::{
    Address, AddressNetwork, AddressParseError, RecipientPayload, SpendLock,
    encode_recipient_payloads,
    params::consensus::MAX_TRANSPARENT_PAYLOAD_BYTES,
    params::wallet::{MAX_COMPOUND_TRANSFERS_PER_RUN, NORMAL_FEE_RATE_CAP, PRIORITY_FEE_RATE_CAP},
    parse_trai_amount,
};
use tenrai_wallet::{
    Coin, FeePolicy, OperationSigners, Plan, Request, Rules, Sent, Service, SpendError,
    compound_with_registered_locks_limited, is_safe_text, plan_with_coin_source,
};
use tenrai_wire::TxOutput;

const MAX_RECIPIENT_CHARS: usize = 320;
/// Runs of at least this many transactions log how long planning, proving, signing and sending took.
pub(crate) const TIMED_STEPS: usize = 8;
const MAX_RECIPIENT_SPEC_CHARS: usize = MAX_RECIPIENT_CHARS + 50 + MAX_TRANSPARENT_PAYLOAD_BYTES;

#[derive(Clone)]
pub(crate) struct Outgoing {
    pub(crate) kind: &'static str,
    pub(crate) sent: u128,
    pub(crate) signers: OperationSigners,
    pub(crate) details: Vec<(&'static str, String)>,
    pub(crate) request: Option<String>,
}

pub(crate) async fn rules(session: &Session) -> Result<Rules> {
    let manifest = session.service.manifest().await?;
    rules_from_manifest(&manifest, &session.info)
}

pub(crate) fn rules_from_manifest(
    manifest: &TransactionManifest,
    info: &NodeInfo,
) -> Result<Rules> {
    if manifest.network != info.network
        || manifest.chain_id != info.chain_id
        || manifest.protocol_version != info.protocol_version
        || manifest.params_hash != info.params_hash
    {
        bail!("the node information and transaction manifest describe different chain profiles");
    }
    Ok(Rules::from_manifest(manifest)?)
}

pub(crate) async fn fee_policy(session: &Session, rules: &Rules, fee: &str) -> Result<FeePolicy> {
    fee_policy_for_service(&session.service, rules, fee).await
}

pub(crate) async fn fee_policy_for_service(
    service: &Service,
    rules: &Rules,
    fee: &str,
) -> Result<FeePolicy> {
    let priority = match fee.trim() {
        "minimum" => FeePriority::Minimum,
        "normal" => FeePriority::Normal,
        "priority" => FeePriority::Priority,
        total => {
            let atoms = parse_trai_amount(total).map_err(|_| {
                anyhow!("--fee must be minimum, normal, priority or a total fee in TRAI")
            })?;
            return Ok(FeePolicy::Total(atoms));
        }
    };
    if priority == FeePriority::Minimum {
        return Ok(FeePolicy::PerMass(rules.minimum_fee_per_mass()));
    }
    let estimate = service.fee_estimate().await?;
    fee_policy_from_estimate(rules, priority, &estimate)
}

fn fee_policy_from_estimate(
    rules: &Rules,
    priority: FeePriority,
    estimate: &FeeEstimate,
) -> Result<FeePolicy> {
    let rates = fee_rates(rules, estimate)?;
    let suggested = rates.for_priority(priority);
    let cap = automatic_fee_rate_cap(rules, priority)?;
    if suggested > cap {
        let maximum = cap
            .checked_mul(u128::from(rules.max_transaction_mass()))
            .ok_or_else(|| anyhow!("the transaction fee ceiling cannot be represented"))?;
        bail!(
            "the service fee quote exceeds the automatic fee ceiling of {} TRAI; pass an explicit --fee",
            trai(maximum)
        );
    }
    Ok(FeePolicy::PerMass(suggested))
}

#[derive(Clone, Copy)]
struct FeeRates {
    minimum: u128,
    normal: u128,
    priority: u128,
}

impl FeeRates {
    const fn for_priority(self, priority: FeePriority) -> u128 {
        match priority {
            FeePriority::Minimum => self.minimum,
            FeePriority::Normal => self.normal,
            FeePriority::Priority => self.priority,
        }
    }
}

fn fee_rates(rules: &Rules, estimate: &FeeEstimate) -> Result<FeeRates> {
    if estimate.minimum_fee_per_mass.atoms() != rules.minimum_fee_per_mass()
        || estimate.max_transaction_mass != rules.max_transaction_mass()
    {
        bail!("the service fee quote does not match the wallet's transaction rules");
    }
    if estimate.finalized_height < rules.finalized_height {
        bail!("the service fee quote predates the transaction manifest");
    }

    let mut minimum = None;
    let mut normal = None;
    let mut priority = None;
    for suggestion in &estimate.suggestions {
        let slot = match suggestion.priority {
            FeePriority::Minimum => &mut minimum,
            FeePriority::Normal => &mut normal,
            FeePriority::Priority => &mut priority,
        };
        if slot.replace(suggestion.fee_per_mass.atoms()).is_some() {
            bail!("the service fee quote repeats a priority");
        }
    }
    let minimum = minimum.ok_or_else(|| anyhow!("the service fee quote is incomplete"))?;
    let normal = normal.ok_or_else(|| anyhow!("the service fee quote is incomplete"))?;
    let priority = priority.ok_or_else(|| anyhow!("the service fee quote is incomplete"))?;
    if minimum != rules.minimum_fee_per_mass() || normal < minimum || priority < normal {
        bail!("the service fee quote has inconsistent priority rates");
    }
    Ok(FeeRates {
        minimum,
        normal,
        priority,
    })
}

fn automatic_fee_rate_cap(rules: &Rules, priority: FeePriority) -> Result<u128> {
    rules
        .minimum_fee_per_mass()
        .checked_mul(match priority {
            FeePriority::Minimum => 1,
            FeePriority::Normal => NORMAL_FEE_RATE_CAP,
            FeePriority::Priority => PRIORITY_FEE_RATE_CAP,
        })
        .ok_or_else(|| anyhow!("the transaction fee ceiling cannot be represented"))
}

pub(crate) async fn plan_spend(
    session: &Session,
    rules: &Rules,
    request: &Request<'_>,
) -> Result<Plan> {
    let registered = session.registered_account_locks().await;
    let source = session.coin_source()?;
    plan_with_coin_source(rules, request, &registered, &source)
        .map_err(|error| explain(error, session))
}

pub(crate) fn recipient(text: &str, network: AddressNetwork) -> Result<Address> {
    let text = text.trim();
    if text.is_empty() || text.len() > MAX_RECIPIENT_CHARS {
        bail!("the recipient is not an address or payment URI");
    }
    let parsed = if text.contains(':') {
        Address::parse_payment_uri_for_network(text, network)
    } else {
        Address::parse_for_network(text, network)
    };
    parsed.map_err(|error| anyhow!(recipient_problem(text, network, error)))
}

fn recipient_problem(text: &str, network: AddressNetwork, error: AddressParseError) -> String {
    let bare = text.rsplit(':').next().unwrap_or(text);
    match (error, Address::parse(bare)) {
        (_, Ok(found)) if found.network != network => format!(
            "the recipient is a {} address; this wallet is on {}",
            family(found.network),
            family(network)
        ),
        (AddressParseError::Uppercase, _) => "the recipient must be written in lower case".to_owned(),
        (AddressParseError::InvalidEncoding, _) => {
            "the recipient is mistyped: a character is wrong or missing, so its checksum does not match"
                .to_owned()
        }
        (error, _) => format!("the recipient is not a valid address for this network: {error}"),
    }
}

pub(crate) fn family(network: AddressNetwork) -> &'static str {
    match network {
        AddressNetwork::Mainnet => "mainnet",
        AddressNetwork::Testnet => "testnet",
        AddressNetwork::Development => "development",
    }
}

/// `ADDRESS=AMOUNT` or `ADDRESS=AMOUNT=PAYLOAD`; recipient `i` becomes output `i`, so its payload is for that output.
pub(crate) fn batch_recipients(
    values: &[String],
    network: AddressNetwork,
    max_outputs: u32,
) -> Result<(Vec<TxOutput>, Vec<RecipientPayload>)> {
    let max_outputs = usize::try_from(max_outputs)
        .map_err(|_| anyhow!("the service advertised an unsupported output limit"))?;
    let max_recipients = max_outputs
        .checked_sub(1)
        .ok_or_else(|| anyhow!("the service does not leave room for payment change"))?;
    if values.is_empty() {
        bail!("a batch payment needs at least one recipient");
    }
    if values.len() > max_recipients {
        bail!(
            "a batch payment may have at most {max_recipients} recipients; one output is reserved for change"
        );
    }

    let mut payments = Vec::with_capacity(values.len());
    let mut payloads = Vec::new();
    let mut destinations = BTreeSet::new();
    for (index, value) in values.iter().enumerate() {
        if value.len() > MAX_RECIPIENT_SPEC_CHARS {
            bail!("--recipient is too long");
        }
        let mut parts = value.splitn(3, '=');
        let (Some(address), Some(amount)) = (parts.next(), parts.next()) else {
            bail!("--recipient must be ADDRESS=AMOUNT or ADDRESS=AMOUNT=PAYLOAD");
        };
        if let Some(text) = parts.next() {
            let number = index + 1;
            if text.is_empty() {
                bail!(
                    "the payload of recipient {number} is empty; leave out the second = for none"
                );
            }
            if !is_safe_text(text) {
                bail!(
                    "the payload of recipient {number} holds control, invisible or piled-up characters"
                );
            }
            payloads.push(RecipientPayload {
                output: u8::try_from(index)?,
                payload: text.as_bytes().to_vec(),
            });
        }
        let address = recipient(address.trim(), network)?;
        if !destinations.insert(address.lock()) {
            bail!("a batch payment cannot list the same recipient twice");
        }
        let amount = parse_trai_amount(amount.trim()).map_err(|_| {
            anyhow!("--recipient amount must be a TRAI amount with at most 8 decimals")
        })?;
        if amount == 0 {
            bail!("--recipient amount must be larger than zero");
        }
        payments.push(TxOutput {
            amount,
            lock: address.lock(),
        });
    }
    Ok((payments, payloads))
}

/// One payload for all recipients or one per recipient, never both.
pub(crate) fn batch_payload(general: Vec<u8>, recipients: &[RecipientPayload]) -> Result<Vec<u8>> {
    if recipients.is_empty() {
        return Ok(general);
    }
    if !general.is_empty() {
        bail!(
            "give either one payload for all recipients (--payload-text or --payload-hex) or one per recipient (ADDRESS=AMOUNT=PAYLOAD), not both"
        );
    }
    Ok(encode_recipient_payloads(recipients)?)
}

pub(crate) fn payment_total(payments: &[TxOutput]) -> Result<u128> {
    payments.iter().try_fold(0_u128, |total, output| {
        total
            .checked_add(output.amount)
            .ok_or_else(|| anyhow!("batch payment amounts exceed the supported range"))
    })
}

pub(crate) fn payload(hex_text: Option<&str>, text: Option<&str>) -> Result<Vec<u8>> {
    match (hex_text, text) {
        (Some(value), None) => {
            let value = value.trim();
            if !value.len().is_multiple_of(2) {
                bail!("--payload-hex needs an even number of hexadecimal characters");
            }
            hex::decode(value).context("--payload-hex must be hexadecimal")
        }
        (None, Some(value)) => {
            if !is_safe_text(value) {
                bail!(
                    "the payload text holds control, invisible or piled-up characters; send such bytes as hexadecimal"
                );
            }
            Ok(value.as_bytes().to_vec())
        }
        (None, None) => Ok(Vec::new()),
        (Some(_), Some(_)) => bail!("use either --payload-hex or --payload-text"),
    }
}

pub(crate) fn explain(error: SpendError, session: &Session) -> anyhow::Error {
    match error {
        SpendError::Insufficient {
            available,
            required,
        } => {
            let waiting: Vec<&Sent> = session.waiting().collect();
            let held_back = session
                .account
                .total()
                .ok()
                .zip(session.available().ok())
                .map_or(0, |(total, available)| total.saturating_sub(available));
            let hint = if !waiting.is_empty() && held_back > 0 {
                format!("; {} TRAI {}", trai(held_back), held_by(&waiting))
            } else if !session.account.crowded().is_empty() {
                "; the wallet spends from the outputs one scan reads, so run compound to merge small ones"
                    .to_owned()
            } else {
                String::new()
            };
            anyhow!(
                "not enough spendable funds: {} TRAI available, {} TRAI needed{hint}",
                trai(available),
                trai(required)
            )
        }
        SpendError::FeeTooLow { minimum } => {
            anyhow!(
                "the fee is below the node minimum of {} TRAI for this transaction",
                trai(minimum)
            )
        }
        other => other.into(),
    }
}

/// Names the wallet's own sends that hold outputs until a cut finalizes them.
fn held_by(waiting: &[&Sent]) -> String {
    if let [one] = waiting {
        return format!(
            "wait in your {} {}, which is not final yet; they are free again once a cut finalizes it",
            kind_word(&one.kind),
            one.transaction_id.to_hex()
        );
    }
    let mut kinds: Vec<&str> = Vec::new();
    for entry in waiting {
        let word = kind_word(&entry.kind);
        if !kinds.contains(&word) {
            kinds.push(word);
        }
    }
    format!(
        "wait in {} of your transactions that are not final yet ({}); they are free again once cuts finalize them",
        waiting.len(),
        kinds.join(", ")
    )
}

fn kind_word(kind: &str) -> &'static str {
    match kind {
        "payment" | "batch_payment" => "payment",
        "sweep" => "sweep",
        "burn" => "burn",
        "compound" => "compound",
        "stake" => "stake",
        "unstake" => "unstake",
        "withdraw" => "withdrawal",
        _ => "transaction",
    }
}

pub(crate) type Step = (Plan, Outgoing);

pub(crate) fn single_payment(
    session: &Session,
    to: &str,
    amount: &str,
    request: Option<String>,
) -> Result<(Vec<TxOutput>, Outgoing)> {
    let recipient = recipient(to, session.network())?;
    let amount = parse_trai_amount(amount.trim())
        .map_err(|_| anyhow!("--amount must be a TRAI amount with at most 8 decimals"))?;
    if amount == 0 {
        bail!("--amount must be larger than zero");
    }
    let outgoing = Outgoing {
        kind: "payment",
        sent: amount,
        signers: OperationSigners::none(),
        details: vec![
            ("to", recipient.to_text(session.network())),
            ("amount", trai(amount)),
        ],
        request,
    };
    Ok((
        vec![TxOutput {
            amount,
            lock: recipient.lock(),
        }],
        outgoing,
    ))
}

pub(crate) fn burn_payment(
    amount: &str,
    request: Option<String>,
) -> Result<(Vec<TxOutput>, Outgoing)> {
    let amount = parse_trai_amount(amount.trim())
        .map_err(|_| anyhow!("--amount must be a TRAI amount with at most 8 decimals"))?;
    if amount == 0 {
        bail!("--amount must be larger than zero");
    }
    let outgoing = Outgoing {
        kind: "burn",
        sent: amount,
        signers: OperationSigners::none(),
        details: vec![("amount", trai(amount))],
        request,
    };
    Ok((
        vec![TxOutput {
            amount,
            lock: SpendLock::BURN,
        }],
        outgoing,
    ))
}

pub(crate) fn many_payments(
    session: &Session,
    rules: &Rules,
    recipients: &[String],
    request: Option<String>,
) -> Result<(Vec<TxOutput>, Vec<RecipientPayload>, Outgoing)> {
    let (payments, payloads) =
        batch_recipients(recipients, session.network(), rules.max_outputs())?;
    let sent = payment_total(&payments)?;
    let mut details = vec![
        ("recipients", payments.len().to_string()),
        ("amount", trai(sent)),
    ];
    if !payloads.is_empty() {
        details.push(("recipient_payloads", payloads.len().to_string()));
    }
    let outgoing = Outgoing {
        kind: "batch_payment",
        sent,
        signers: OperationSigners::none(),
        details,
        request,
    };
    Ok((payments, payloads, outgoing))
}

/// With `subtract_fee` the recipients get the amounts less the fee, and `amount` shows what arrives.
pub(crate) async fn pay(
    session: &Session,
    rules: &Rules,
    payments: Vec<TxOutput>,
    payload: Vec<u8>,
    fee: &str,
    mut outgoing: Outgoing,
    subtract_fee: bool,
) -> Result<Step> {
    let policy = fee_policy(session, rules, fee).await?;
    let change = session.change_target()?;
    let request = Request {
        coins: &[],
        payments,
        reserved: 0,
        released: 0,
        change: change.lock,
        policy,
        payload,
        operation: None,
        valid_from: rules.finalized_height,
        sweep: None,
        subtract_fee,
    };
    let planned = plan_spend(session, rules, &request).await?;
    if subtract_fee {
        outgoing.sent = outgoing
            .sent
            .checked_sub(planned.fee)
            .ok_or_else(|| anyhow!("the payment fee exceeds its output total"))?;
        for (key, value) in &mut outgoing.details {
            if *key == "amount" {
                *value = trai(outgoing.sent);
            }
        }
    }
    Ok((planned, outgoing))
}

fn nothing_to_compound(above: usize) -> anyhow::Error {
    let above = above.max(1);
    let noun = if above == 1 { "output" } else { "outputs" };
    anyhow!("no address holds more than {above} spendable {noun}")
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Gather<'a> {
    /// Everything spendable, from every address, to one address.
    To(&'a str),
    /// Each address holding more than this many outputs merges them into one of its own, the
    /// largest first unless `smallest_first`.
    Compound {
        above: usize,
        max_open_transactions: Option<usize>,
        smallest_first: bool,
    },
}

fn compound_capacity(limit: usize, open: usize) -> usize {
    limit
        .saturating_sub(open)
        .min(MAX_COMPOUND_TRANSFERS_PER_RUN)
}

pub(crate) async fn sweep_steps(
    session: &Session,
    rules: &Rules,
    gather: Gather<'_>,
    fee: &str,
    request: Option<String>,
) -> Result<Vec<Step>> {
    let capacity = match gather {
        Gather::Compound {
            max_open_transactions: Some(limit),
            ..
        } => compound_capacity(limit, session.pending_executable_compounds()),
        _ => MAX_COMPOUND_TRANSFERS_PER_RUN,
    };
    if capacity == 0 {
        return Ok(Vec::new());
    }
    let policy = fee_policy(session, rules, fee).await?;
    let coins = match gather {
        Gather::Compound {
            above,
            smallest_first,
            ..
        } => session.consolidation_coins(above, smallest_first)?,
        Gather::To(_) => session.spendable()?,
    };
    // Consolidate only addresses above the configured output count.
    if coins.is_empty() {
        return Err(match gather {
            Gather::Compound { above, .. } => nothing_to_compound(above),
            Gather::To(_) => anyhow!("there are no spendable outputs"),
        });
    }
    let coins_window_count =
        u64::try_from(coins.len()).map_err(|_| anyhow!("output count overflow"))?;
    let (kind, groups, own) = match gather {
        Gather::To(text) => {
            let destination = recipient(text, session.network())?;
            let own = session
                .account
                .owned(&destination.to_text(session.network()))
                .is_some();
            ("sweep", vec![(destination.lock(), coins)], own)
        }
        Gather::Compound { above, .. } => {
            let mut by_address = BTreeMap::<SpendLock, Vec<Coin>>::new();
            for coin in coins {
                by_address.entry(coin.lock).or_default().push(coin);
            }
            let full = by_address
                .into_iter()
                .filter(|(lock, _)| {
                    session
                        .account
                        .address_total(&Address::new(*lock).to_text(session.network()))
                        .1
                        > above.max(1) as u64
                })
                .collect::<Vec<_>>();
            if full.is_empty() {
                return Err(nothing_to_compound(above));
            }
            let read_in_part = session.account.crowded();
            let readable = session.change_target()?.lock;
            let network = session.network();
            let groups = full
                .into_iter()
                .map(|(lock, coins)| {
                    let partial = read_in_part.contains(&Address::new(lock).to_text(network));
                    (if partial { readable } else { lock }, coins)
                })
                .collect();
            ("compound", groups, true)
        }
    };
    let every = groups
        .iter()
        .flat_map(|(_, coins)| coins.iter().copied())
        .collect::<Vec<_>>();
    let registered = session.registered_spend_locks(&every).await;
    let mut plans = Vec::new();
    let mut skipped = 0_usize;
    let mut deferred = session.account.outputs()? > coins_window_count;
    'groups: for (destination, coins) in groups {
        if plans.len() == capacity {
            deferred = true;
            break;
        }
        let remaining = capacity - plans.len();
        let minimum_inputs = if kind == "compound" { 2 } else { 1 };
        let planned = compound_with_registered_locks_limited(
            rules,
            &coins,
            destination,
            policy,
            rules.finalized_height,
            &registered,
            remaining,
            minimum_inputs,
        )
        .map_err(|error| explain(error, session))?;
        skipped = skipped
            .checked_add(planned.skipped)
            .ok_or_else(|| anyhow!("the compound output count cannot be represented"))?;
        plans.extend(planned.plans.into_iter().map(|plan| (destination, plan)));
        if planned.deferred {
            deferred = true;
            break 'groups;
        }
    }
    if plans.is_empty() {
        bail!("none of the spendable outputs is large enough to pay its own fee");
    }
    if skipped > 0 {
        output::note(&format!(
            "NOTE: {skipped} outputs are too small to pay their own fee or have nothing to merge with, and stay where they are."
        ));
    }
    if deferred {
        output::note(&format!(
            "NOTE: one run sends at most {capacity} {kind} transactions; run it again after these are final."
        ));
    }
    if !session.account.crowded().is_empty() {
        output::note(&format!(
            "NOTE: more outputs remain than one run reads; run {kind} again once these are final."
        ));
    }
    sweep_outgoing(plans, session.network(), kind, own, request)
}

fn sweep_outgoing(
    plans: Vec<(SpendLock, Plan)>,
    network: AddressNetwork,
    kind: &'static str,
    own: bool,
    request: Option<String>,
) -> Result<Vec<Step>> {
    let steps = plans.len();
    plans
        .into_iter()
        .enumerate()
        .map(|(step, (destination, planned))| {
            let moved = planned
                .body
                .outputs()
                .iter()
                .map(|output| output.amount)
                .try_fold(0_u128, |total, amount| {
                    total
                        .checked_add(amount)
                        .ok_or_else(|| anyhow!("the compound amount cannot be represented"))
                })?;
            let outgoing = Outgoing {
                kind,
                sent: if own { 0 } else { moved },
                signers: OperationSigners::none(),
                details: vec![
                    ("step", format!("{} of {steps}", step + 1)),
                    ("to", Address::new(destination).to_text(network)),
                    ("amount", trai(moved)),
                ],
                request: request.clone(),
            };
            Ok((planned, outgoing))
        })
        .collect()
}

#[cfg(test)]
mod tests;
