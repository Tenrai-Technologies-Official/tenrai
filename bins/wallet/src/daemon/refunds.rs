use super::State;
use crate::private_pending::{ClosedOutcome, PublicRecovery};
use crate::{
    output::Doc,
    refund_watch::{self, Store},
    session::{OperationLock, Session},
    signing::SigningPermit,
    transfer,
};
use anyhow::{Result, anyhow, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tenrai_primitives::{
    Address, Hash384, NativeBranch, NativeLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS,
};
use tenrai_wallet::{
    FeePolicy, FinalityPollBudget, MAX_REFUND_WATCH_ATTEMPTS, NativeCoin, NativeSweepRequest,
    RefundWatchRecord, Sent, SignedRefundWatchRecord, VerifiedPublicHead, build_native_sweep,
    sign_native_sweep,
};

mod processing;
pub(crate) use processing::*;

const CADENCE: Duration = Duration::from_secs(15);
const RETRY_DELAY: Duration = Duration::from_secs(15);
const PER_PASS: usize = 4;
// Limit how long an unresolved automatic refund can reserve its input.
// Require a newer authenticated unspent proof before replacing it.
const REFUND_VALIDITY_CUTS: u64 = 200;

#[derive(Clone)]
struct View {
    state: &'static str,
    reason: Option<String>,
    transaction: Option<Hash384>,
}
pub(crate) struct Runtime {
    pub(crate) enabled: bool,
    states: Mutex<BTreeMap<Hash384, View>>,
    last_post: Mutex<BTreeMap<Hash384, std::time::Instant>>,
    cursor: AtomicUsize,
}
impl Runtime {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            states: Mutex::new(BTreeMap::new()),
            last_post: Mutex::new(BTreeMap::new()),
            cursor: AtomicUsize::new(0),
        }
    }
    pub(crate) fn view(&self, job: &SignedRefundWatchRecord) -> Doc {
        let mut state = self
            .states
            .lock()
            .ok()
            .and_then(|states| states.get(&job.intent_id()).cloned());
        if matches!(job.record(), RefundWatchRecord::Cancel { .. })
            && state.as_ref().is_some_and(|value| {
                !matches!(
                    value.state,
                    "done"
                        | "spent_externally"
                        | "outcome_unknown"
                        | "cancelled"
                        | "cancelling_pending"
                        | "needs_review"
                        | "paused"
                )
            })
        {
            state = None;
        }
        let doc = refund_watch::view(
            job,
            state
                .as_ref()
                .map(|state| (state.state, state.reason.as_deref())),
        );
        let transaction = state.and_then(|state| state.transaction).or_else(|| {
            job.pending_transaction()
                .ok()
                .flatten()
                .map(|tx| tx.transaction_id())
        });
        doc.put("transaction", transaction.map(Hash384::to_hex))
    }
    fn set(
        &self,
        state: &State,
        job: &SignedRefundWatchRecord,
        name: &'static str,
        reason: Option<String>,
        transaction: Option<Hash384>,
    ) {
        let value = View {
            state: name,
            reason,
            transaction,
        };
        if let Ok(mut states) = self.states.lock() {
            let changed = states.get(&job.intent_id()).is_none_or(|old| {
                old.state != value.state
                    || old.reason != value.reason
                    || old.transaction != value.transaction
            });
            states.insert(job.intent_id(), value.clone());
            if changed {
                state.emit(
                    "refund_watch",
                    Doc::new()
                        .put("job_id", job.intent_id().to_hex())
                        .put("state", name)
                        .put("reason", value.reason)
                        .put("transaction", transaction.map(Hash384::to_hex)),
                );
            }
        }
    }
    fn due(&self, id: Hash384) -> bool {
        self.last_post
            .lock()
            .ok()
            .is_some_and(|posts| posts.get(&id).is_none_or(|at| at.elapsed() >= RETRY_DELAY))
    }
    fn posted(&self, id: Hash384) {
        if let Ok(mut posts) = self.last_post.lock() {
            posts.insert(id, std::time::Instant::now());
        }
    }
    fn prune(&self, registry: &Store) {
        let jobs = registry
            .jobs
            .iter()
            .map(SignedRefundWatchRecord::intent_id)
            .collect::<BTreeSet<_>>();
        let pending = registry
            .jobs
            .iter()
            .filter_map(|job| {
                job.pending_transaction()
                    .ok()
                    .flatten()
                    .map(|tx| tx.transaction_id())
            })
            .collect::<BTreeSet<_>>();
        if let Ok(mut states) = self.states.lock() {
            states.retain(|id, _| jobs.contains(id));
        }
        if let Ok(mut posts) = self.last_post.lock() {
            posts.retain(|id, _| pending.contains(id));
        }
    }
}

pub(crate) async fn run(state: Arc<State>, stop: impl Future<Output = ()>) {
    tokio::pin!(stop);
    let mut last_pass = None;
    loop {
        tokio::select! {()=&mut stop=>return,()=tokio::time::sleep(Duration::from_millis(250))=>{}}
        // An atomic lock RPC revokes the permit before waiting for the session mutex.
        // Dropping the session wallet releases the signing keys.
        if state.signing.is_locked() {
            state.session.lock().await.wallet.expire();
        }
        if !state.refunds.enabled
            || last_pass.is_some_and(|at: std::time::Instant| at.elapsed() < CADENCE)
        {
            continue;
        }
        last_pass = Some(std::time::Instant::now());
        if let Err(error) = pass(&state).await {
            tracing::warn!(
                "refund watcher waits: {}",
                crate::output::error_text(&error)
            );
        }
    }
}

async fn pass(state: &State) -> Result<()> {
    let mut session = state.session.lock().await;
    let operation = session.begin(false).await?;
    let mut registry = Store::load(session.vault_file())?;
    state.refunds.prune(&registry);
    if registry.jobs.is_empty() {
        return Ok(());
    }
    let start = state.refunds.cursor.fetch_add(PER_PASS, Ordering::Relaxed) % registry.jobs.len();
    let mut budget = tenrai_wallet::FinalityPollBudget::default();
    let jobs = (0..PER_PASS.min(registry.jobs.len()))
        .map(|offset| registry.jobs[(start + offset) % registry.jobs.len()].clone())
        .collect::<Vec<_>>();
    for job in jobs {
        if budget.expired() {
            break;
        }
        if let Err(error) = process(
            state,
            &mut session,
            &operation,
            &mut registry,
            &job,
            &mut budget,
        )
        .await
        {
            state.refunds.set(
                state,
                &job,
                "paused",
                Some(
                    crate::output::error_text(&error)
                        .chars()
                        .take(160)
                        .collect(),
                ),
                job.pending_transaction()
                    .ok()
                    .flatten()
                    .map(|tx| tx.transaction_id()),
            );
        }
        if registry.find(job.intent_id())?.record().attempt() > job.record().attempt() {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
