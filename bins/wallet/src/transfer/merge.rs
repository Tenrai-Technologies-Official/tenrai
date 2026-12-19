use super::{Outgoing, Step, complete, explain, fee_policy, sweep_outgoing};
use crate::{
    Submit,
    output::{self, Doc, Format, trai},
    session::{OperationLock, PublicCoinIndexBehind, Session},
};
use anyhow::{Result, bail};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
use tenrai_primitives::{Address, Hash384, params::wallet::MAX_COMPOUND_TRANSFERS_PER_RUN};
use tenrai_wallet::{OperationSigners, ServiceError, Settlement, SpendError, plan_merge_limited};

const MERGE_ROUNDS: usize = 4;
const FINAL_WAIT: Duration = Duration::from_secs(600);
const CHECK: Duration = Duration::from_secs(2);

/// Whether a payment failed only for lack of inputs, which compounding first solves.
pub(crate) fn compound_needed(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<SpendError>(),
        Some(SpendError::CompoundNeeded)
    )
}

pub(crate) async fn payout_compound_steps(
    session: &Session,
    rules: &tenrai_wallet::Rules,
    sending: u128,
    fee: &str,
    max_open: usize,
) -> Result<Vec<Step>> {
    if session.pending_executable_compounds() > 0 {
        return Ok(Vec::new());
    }
    let remaining = max_open.min(MAX_COMPOUND_TRANSFERS_PER_RUN);
    if session.available()? < sending {
        return Ok(Vec::new());
    }
    let reservations = session.spending_reservations();
    let mut coins = session
        .account
        .largest_holdings(512, None, &reservations)?
        .into_iter()
        .map(|holding| holding.coin)
        .collect::<Vec<_>>();
    if coins.len() < 2 {
        return Ok(Vec::new());
    }
    let policy = fee_policy(session, rules, fee).await?;
    let registered = session.registered_spend_locks(&coins).await;
    let network = session.network();
    let crowded = session.account.crowded();
    let change = session.change_target()?.lock;
    let readable = !crowded.contains(&Address::new(change).to_text(network));
    let destination = |lock| {
        if readable && crowded.contains(&Address::new(lock).to_text(network)) {
            change
        } else {
            lock
        }
    };
    let steps = match plan_merge_limited(
        rules,
        &coins,
        sending,
        policy,
        rules.finalized_height,
        &registered,
        remaining,
        destination,
    ) {
        Err(SpendError::Insufficient { .. }) => {
            keep_largest_for_wave(&mut coins, rules.input_limit(0), remaining);
            tenrai_wallet::compound_with_registered_locks_limited(
                rules,
                &coins,
                change,
                policy,
                rules.finalized_height,
                &registered,
                remaining,
                2,
            )
            .map_err(|error| explain(error, session))?
            .plans
            .into_iter()
            .map(|plan| (change, plan))
            .collect()
        }
        result => result.map_err(|error| explain(error, session))?.steps,
    };
    sweep_outgoing(steps, network, "compound", true, None)
}

fn keep_largest_for_wave(
    coins: &mut Vec<tenrai_wallet::Coin>,
    input_limit: usize,
    capacity: usize,
) {
    coins.sort_unstable_by(|left, right| {
        right
            .amount
            .cmp(&left.amount)
            .then(left.outpoint.cmp(&right.outpoint))
    });
    coins.truncate(input_limit.saturating_mul(capacity));
}

/// Compounds what `sending` needs merged, each address into outputs of its own, and waits until cuts
/// finalized each round; false when nothing should be sent after all.
pub(crate) async fn compound_first(
    session: &mut Session,
    operation: &OperationLock,
    sending: u128,
    submit: &Submit,
    format: Format,
) -> Result<bool> {
    if !submit.dry_run {
        let earlier = session
            .waiting()
            .filter(|sent| sent.kind == "compound")
            .map(|sent| sent.transaction_id)
            .collect::<Vec<_>>();
        if !earlier.is_empty() {
            output::note(&format!(
                "NOTE: {} earlier compounds are not final yet; waiting for them first.",
                earlier.len()
            ));
            wait_final(session, operation, &earlier).await?;
        }
    }
    let mut sent_steps = 0_usize;
    // The final pass only checks whether the completed rounds made the payment fit.
    for round in 0..=MERGE_ROUNDS {
        let remaining = compound_capacity(sent_steps)?;
        if remaining == 0 {
            output::note(&format!(
                "NOTE: one run sends at most {MAX_COMPOUND_TRANSFERS_PER_RUN} compound transactions; run it again after these are final."
            ));
            return Ok(false);
        }
        let rules = super::rules(session).await?;
        let policy = fee_policy(session, &rules, &submit.fee).await?;
        let coins = session.consolidation_coins(1, false)?;
        let registered = session.registered_spend_locks(&coins).await;
        let network = session.network();
        let crowded = session.account.crowded().to_vec();
        let change = session.change_target()?.lock;
        // Outputs merged on an address read in part could land beyond what the wallet reads.
        let readable = !crowded.contains(&Address::new(change).to_text(network));
        let merge = plan_merge_limited(
            &rules,
            &coins,
            sending,
            policy,
            rules.finalized_height,
            &registered,
            remaining,
            |lock| {
                if readable && crowded.contains(&Address::new(lock).to_text(network)) {
                    change
                } else {
                    lock
                }
            },
        );
        let merge = match merge {
            Err(SpendError::Insufficient { .. })
                if session.available()? >= sending && !coins.is_empty() =>
            {
                bounded_merge(session, &rules, &coins, policy, &registered, remaining)?
            }
            result => result.map_err(|error| explain(error, session))?,
        };
        let planned_steps = merge.steps;
        let deferred = merge.deferred;
        if planned_steps.is_empty() {
            if deferred {
                output::note(&format!(
                    "NOTE: one run sends at most {MAX_COMPOUND_TRANSFERS_PER_RUN} compound transactions; run it again after these are final."
                ));
                return Ok(false);
            }
            return Ok(true);
        }
        if round == MERGE_ROUNDS {
            let reason = if deferred {
                "the remaining inputs need more compound rounds"
            } else {
                "the payment still needs more compound rounds"
            };
            output::note(&format!(
                "NOTE: {reason}; repeat the payment after these transfers are final."
            ));
            return Ok(false);
        }
        let outputs = planned_steps.iter().try_fold(0_usize, |total, (_, plan)| {
            total
                .checked_add(plan.inputs.len())
                .ok_or_else(|| anyhow::anyhow!("the compound output count cannot be represented"))
        })?;
        let fee = planned_steps.iter().try_fold(0_u128, |total, (_, plan)| {
            total
                .checked_add(plan.fee)
                .ok_or_else(|| anyhow::anyhow!("the compound fee cannot be represented"))
        })?;
        if round == 0 && (submit.confirm || submit.dry_run) {
            output::print(
                format,
                &Doc::new()
                    .put("kind", "compound")
                    .put("outputs", outputs)
                    .put("transactions", planned_steps.len())
                    .put("fee", trai(fee))
                    .put("submitted", false),
            );
            if submit.dry_run {
                let scope = if deferred {
                    "in the first compound round"
                } else {
                    "before the payment"
                };
                output::note(&format!("These outputs would be compounded {scope}."));
                return Ok(false);
            }
            if !crate::interactive::confirm(
                "The amount needs more outputs than one transaction spends. Compound these first, then send?",
            )? {
                output::note("Nothing was submitted.");
                return Ok(false);
            }
        }
        let steps = planned_steps.len();
        let mut sent = Vec::with_capacity(steps);
        for (index, (destination, planned)) in planned_steps.into_iter().enumerate() {
            let moved = planned
                .body
                .outputs()
                .iter()
                .map(|output| output.amount)
                .try_fold(0_u128, |total, amount| {
                    total
                        .checked_add(amount)
                        .ok_or_else(|| anyhow::anyhow!("the compound amount cannot be represented"))
                })?;
            let outgoing = Outgoing {
                kind: "compound",
                sent: 0,
                signers: OperationSigners::none(),
                details: vec![
                    ("step", format!("{} of {steps}", index + 1)),
                    ("to", Address::new(destination).to_text(network)),
                    ("amount", trai(moved)),
                ],
                request: None,
            };
            let prepared = super::prepare_verified(session, &rules, &planned, outgoing).await?;
            match complete::submit(session, &prepared, operation).await {
                Ok(()) => sent.push(prepared.id),
                // The send stays reserved and goes out again while the others are awaited.
                Err(error) if error.downcast_ref::<complete::OutcomeUnknown>().is_some() => {
                    sent.push(prepared.id);
                    output::note("NOTE: the node is busy; the rest follows once these are final.");
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        sent_steps = sent_steps.checked_add(sent.len()).ok_or_else(|| {
            anyhow::anyhow!("the compound transaction count cannot be represented")
        })?;
        let scope = if deferred {
            "this compound round"
        } else {
            "the payment"
        };
        output::note(&format!(
            "NOTE: {outputs} outputs are compounded in {steps} transactions before {scope}; waiting until cuts finalize them."
        ));
        wait_final(session, operation, &sent).await?;
        if sent_steps == MAX_COMPOUND_TRANSFERS_PER_RUN {
            output::note(&format!(
                "NOTE: one run sends at most {MAX_COMPOUND_TRANSFERS_PER_RUN} compound transactions; repeat it if the payment still needs more inputs."
            ));
            return Ok(false);
        }
    }
    Ok(false)
}

fn compound_capacity(sent_steps: usize) -> Result<usize> {
    MAX_COMPOUND_TRANSFERS_PER_RUN
        .checked_sub(sent_steps)
        .ok_or_else(|| anyhow::anyhow!("the compound transaction count cannot be represented"))
}

/// Waits until cuts finalized `sent` and the account's coins include them. Settling also sends
/// again what the node does not know, such as a send it answered busy.
async fn wait_final(
    session: &mut Session,
    operation: &OperationLock,
    sent: &[Hash384],
) -> Result<()> {
    let until = Instant::now() + FINAL_WAIT;
    let mut open = sent.iter().copied().collect::<BTreeSet<_>>();
    while !open.is_empty() {
        match session.settle_awaited(operation).await {
            Ok(settled) => {
                for (gone, outcome) in &settled.done {
                    if !open.remove(&gone.transaction_id) {
                        continue;
                    }
                    match outcome {
                        Settlement::Expired => bail!(
                            "the compound {} expired; nothing else was sent",
                            gone.transaction_id.to_hex()
                        ),
                        Settlement::Unknown => bail!(
                            "the compound {} has an unknown historical outcome; nothing else was sent",
                            gone.transaction_id.to_hex()
                        ),
                        Settlement::Finalized => {}
                    }
                }
            }
            Err(error)
                if error
                    .downcast_ref::<ServiceError>()
                    .is_some_and(ServiceError::is_transient) => {}
            Err(error) => return Err(error),
        }
        if open.is_empty() {
            break;
        }
        if Instant::now() > until {
            bail!("the compounds are not final yet; send again once they are");
        }
        tokio::time::sleep(CHECK).await;
    }
    loop {
        session.refresh().await?;
        match session.ensure_public_coins_current() {
            Err(error) if error.is::<PublicCoinIndexBehind>() && Instant::now() <= until => {
                tokio::time::sleep(CHECK).await;
            }
            current => return current,
        }
    }
}

#[cfg(test)]
mod tests;

fn bounded_merge(
    session: &Session,
    rules: &tenrai_wallet::Rules,
    coins: &[tenrai_wallet::Coin],
    policy: tenrai_wallet::FeePolicy,
    registered: &BTreeSet<tenrai_primitives::SpendLock>,
    remaining: usize,
) -> Result<tenrai_wallet::Merge> {
    let mut groups =
        std::collections::BTreeMap::<tenrai_primitives::SpendLock, Vec<tenrai_wallet::Coin>>::new();
    for coin in coins {
        groups.entry(coin.lock).or_default().push(*coin);
    }
    let mut steps = Vec::new();
    for (lock, coins) in groups {
        let capacity = remaining
            .checked_sub(steps.len())
            .ok_or_else(|| anyhow::anyhow!("compound capacity overflow"))?;
        if capacity == 0 {
            break;
        }
        let batch = tenrai_wallet::compound_with_registered_locks_limited(
            rules,
            &coins,
            lock,
            policy,
            rules.finalized_height,
            registered,
            capacity,
            2,
        )
        .map_err(|error| explain(error, session))?;
        steps.extend(batch.plans.into_iter().map(|plan| (lock, plan)));
    }
    let outputs = steps
        .iter()
        .try_fold(0usize, |count, (_, plan)| {
            count.checked_add(plan.inputs.len())
        })
        .ok_or_else(|| anyhow::anyhow!("compound count overflow"))?;
    let fee = steps
        .iter()
        .try_fold(0u128, |fee, (_, plan)| fee.checked_add(plan.fee))
        .ok_or_else(|| anyhow::anyhow!("compound fee overflow"))?;
    Ok(tenrai_wallet::Merge {
        transactions: steps.len(),
        steps,
        outputs,
        fee,
        deferred: true,
    })
}
