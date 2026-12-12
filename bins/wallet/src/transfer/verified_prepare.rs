//! Managed online signing proves every selected cached input before the first signature.
use super::{
    Outgoing, Step,
    prepare::{Prepared, prepare},
};
use crate::session::Session;
use anyhow::{Result, ensure};
use tenrai_wallet::{Plan, Rules};

pub(crate) async fn prepare_verified(
    session: &mut Session,
    rules: &Rules,
    planned: &Plan,
    outgoing: Outgoing,
) -> Result<Prepared> {
    session.verify_public_coins(&planned.inputs).await?;
    prepare(session, rules, planned, outgoing)
}

pub(crate) async fn prepare_verified_steps(
    session: &mut Session,
    rules: &Rules,
    steps: Vec<Step>,
) -> Result<Vec<Prepared>> {
    let count = steps
        .iter()
        .try_fold(0_usize, |total, (plan, _)| {
            total
                .checked_add(plan.inputs.len())
                .filter(|count| *count <= 512)
        })
        .ok_or_else(|| {
            anyhow::anyhow!("selected input batch exceeds the bounded public work limit")
        })?;
    ensure!(steps.len() <= 64, "too many managed signing steps");
    let mut selected = Vec::with_capacity(count);
    for (plan, _) in &steps {
        selected.extend_from_slice(&plan.inputs);
    }
    let started = std::time::Instant::now();
    session.verify_public_coins(&selected).await?;
    let verified = started.elapsed();
    let prepared = steps
        .into_iter()
        .map(|(plan, outgoing)| prepare(session, rules, &plan, outgoing))
        .collect::<Result<Vec<_>>>()?;
    if prepared.len() >= super::TIMED_STEPS {
        tracing::info!(
            "proved {count} inputs in {} ms and signed {} transactions in {} ms",
            verified.as_millis(),
            prepared.len(),
            started.elapsed().saturating_sub(verified).as_millis()
        );
    }
    Ok(prepared)
}
