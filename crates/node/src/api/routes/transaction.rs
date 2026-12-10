use super::{
    error::Failure,
    ledger_view::{Depth, Settlement, transaction_view},
    spends,
    state::ApiState,
    submissions::Outcome,
};
use crate::chain::{
    api_limits::RpcLane, bootstrap::ChainStore, transaction_admission::TransactionCandidate,
};
use axum::{
    Json,
    extract::{ConnectInfo, Path, Query, State, ws::WebSocketUpgrade},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tenrai_client_api::{
    ApiVersion, Hash384Hex, MAX_STATUS_BATCH, TransactionLifecycle, TransactionList,
    TransactionManifest, TransactionStatus, TransactionStatusBatch, TransactionStatusBatchRequest,
    TransactionSubmissionReceipt, TransactionSubmissionRequest, TransactionView,
};
use tenrai_primitives::Hash384;
use tenrai_traidag::WireTransaction;

const DEFAULT_RECENT: usize = 50;
/// A cut install holds the engine for a few hundred milliseconds; submissions wait it out.
const SUBMIT_ENGINE_WAIT: Duration = Duration::from_secs(2);
const CATCHING_UP: &str = "the node is catching up with the network; send the transaction to another node or retry shortly";
const MAX_RECENT: usize = 500;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecentQuery {
    pub(crate) limit: Option<usize>,
}

pub(crate) fn parse_id(value: &str) -> Result<Hash384Hex, Failure> {
    Hash384Hex::parse(value)
        .map_err(|_| Failure::invalid("identifiers are 96 lowercase hexadecimal characters"))
}

pub(crate) fn recent_limit(limit: Option<usize>) -> usize {
    limit.unwrap_or(DEFAULT_RECENT).clamp(1, MAX_RECENT)
}

pub(crate) async fn manifest(
    State(state): State<ApiState>,
) -> Result<Json<TransactionManifest>, Failure> {
    Ok(Json(state.snapshot()?.manifest.clone()))
}

pub(crate) async fn submit(
    State(state): State<ApiState>,
    Json(request): Json<TransactionSubmissionRequest>,
) -> Result<Json<TransactionSubmissionReceipt>, Failure> {
    let result = admit_transaction(&state, request).await;
    state.node.submissions().transaction(match &result {
        Ok(_) => Outcome::Accepted,
        Err(failure) => Outcome::Rejected(failure.message()),
    });
    result
}

async fn admit_transaction(
    state: &ApiState,
    request: TransactionSubmissionRequest,
) -> Result<Json<TransactionSubmissionReceipt>, Failure> {
    state
        .node
        .require_optional_ingress()
        .map_err(Failure::from)?;
    // One cut install and engine acquisition share the same submission deadline.
    let mut install_wait = Duration::ZERO;
    if super::live::catching_up_by(&state.node).is_some() {
        let waiting = Instant::now();
        let mut installed = state.node.subscribe_cuts();
        let backlog = super::live::backlog_after_install(
            || super::live::catching_up_by(&state.node),
            &mut installed,
            SUBMIT_ENGINE_WAIT,
        )
        .await;
        if backlog.is_some() {
            return Err(Failure::unavailable(CATCHING_UP));
        }
        install_wait = waiting.elapsed();
    }
    let queued = Instant::now();
    let permit = state.admit(RpcLane::Submit).await?;
    let dispatched = Instant::now();
    let node = state.node.clone();
    let body_lease = super::signing::request_work_lease();
    let id = tokio::task::spawn_blocking(move || {
        let _body_lease = body_lease;
        let _permit = permit;
        let started = Instant::now();
        let deadline = started + SUBMIT_ENGINE_WAIT.saturating_sub(install_wait);
        let widest = node.rules()?.widest();
        let transaction = request
            .decode_wire(widest.execution_rules().ledger().transaction_limits())
            .map_err(|_| {
                Failure::invalid("the transaction wire is not canonical for this chain")
            })?;
        let candidate = TransactionCandidate::from_wire(transaction);
        let decoded = Instant::now();
        let result = node
            .submit_public_transaction(candidate.submitted_here(), deadline)
            .map_err(Failure::from);
        if started - queued >= Duration::from_millis(10)
            || started.elapsed() >= Duration::from_millis(10)
        {
            tracing::debug!(
                target: "tenrai_node::mining_timing",
                lane_us = (dispatched - queued).as_micros(),
                worker_wait_us = (started - dispatched).as_micros(),
                decode_us = (decoded - started).as_micros(),
                admission_us = decoded.elapsed().as_micros(),
                accepted = result.is_ok(),
                "transaction admission timing"
            );
        }
        result
    })
    .await
    .map_err(|_| Failure::internal())??;
    Ok(Json(TransactionSubmissionReceipt {
        api_version: ApiVersion::V1,
        transaction_id: Hash384Hex::new(id),
        lifecycle: TransactionLifecycle::Processing,
    }))
}

pub(crate) async fn status(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<TransactionStatus>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    let id = parse_id(&id)?;
    let status = state.transaction_status(id.hash()).await?;
    status.map(Json).ok_or_else(|| state.unknown_transaction())
}

pub(crate) async fn status_batch(
    State(state): State<ApiState>,
    Json(request): Json<TransactionStatusBatchRequest>,
) -> Result<Json<TransactionStatusBatch>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    if request.transaction_ids.is_empty() || request.transaction_ids.len() > MAX_STATUS_BATCH {
        return Err(Failure::invalid(
            "a batch names between 1 and 1024 transactions",
        ));
    }
    let ids = request.transaction_ids.into_iter().collect::<BTreeSet<_>>();
    let statuses = state
        .transaction_statuses(ids.iter().map(|id| id.hash()).collect())
        .await?;
    let mut batch = TransactionStatusBatch {
        api_version: ApiVersion::V1,
        statuses: Vec::with_capacity(ids.len()),
        unknown: Vec::new(),
    };
    for id in ids {
        match statuses.get(&id.hash()) {
            Some(status) => batch.statuses.push(status.clone()),
            None => batch.unknown.push(id),
        }
    }
    Ok(Json(batch))
}

pub(crate) async fn status_stream(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let id = match parse_id(&id) {
        Ok(id) => id,
        Err(failure) => return failure.into_response(),
    };
    let lease = match state.admit_stream(peer.ip()) {
        Ok(lease) => lease,
        Err(failure) => return failure.into_response(),
    };
    crate::chain::transaction_status_ws::handler(state, id.hash(), lease, upgrade).await
}

pub(crate) async fn recent(
    State(state): State<ApiState>,
    Query(query): Query<RecentQuery>,
) -> Json<TransactionList> {
    Json(TransactionList {
        api_version: ApiVersion::V1,
        transactions: state.feed.recent_transactions(recent_limit(query.limit)),
    })
}

pub(crate) async fn transaction(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<TransactionView>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    let id = parse_id(&id)?;
    let snapshot = state.snapshot()?;
    let network = state.feed.address_network();
    let pending = state
        .with_engine(|engine| {
            let status = engine.local_transaction_status(id.hash());
            let observed = status.as_ref().and_then(|status| status.observed_work);
            let local = engine.mempool().get(id.hash()).cloned().or_else(|| {
                let block_id = observed?.block_id;
                engine
                    .pool()
                    .get(block_id.hash())?
                    .body
                    .transactions()
                    .iter()
                    .find(|transaction| transaction.transaction_id() == id.hash())
                    .cloned()
            });
            Ok((status, local, engine.mempool().fee(id.hash())))
        })
        .await;
    let durable_status = state.finalized_transaction_status(id.hash()).await?;
    let (status, local, pooled_fee) = match (durable_status, pending) {
        (_, Err(failure)) if failure != Failure::busy() => return Err(failure),
        (Some(status), _) => (status, None, None),
        (None, Ok((local_status, local, pooled_fee))) => (
            local_status.ok_or_else(|| state.unknown_transaction())?,
            local,
            pooled_fee,
        ),
        (None, Err(failure)) => return Err(failure),
    };
    let observed = status.observed_work.map(|work| work.block_id);
    let finalized = status.finalized_cut.map(|cut| cut.height);
    let (transaction, block_id, fee) = match local {
        Some(transaction) => (transaction, observed, pooled_fee),
        None => {
            let Some(_) = finalized else {
                return Err(Failure::not_held(
                    "the transaction body is no longer available",
                ));
            };
            state
                .query(move |chain| finalized_transaction(&chain, id.hash()))
                .await?
        }
    };
    let spent_in_cut = match finalized {
        Some(height) => Some(
            spends::spent_in(&state, height)
                .await?
                .remove(&id.hash())
                .unwrap_or_default(),
        ),
        None => None,
    };
    let executed_under = match finalized {
        Some(height) => state.chain.rules().at(height),
        None => snapshot.profile,
    };
    let mass = executed_under
        .execution_rules()
        .ledger()
        .mass_rules()
        .mass(&transaction)
        .map_err(|_| Failure::internal())?;
    let depth = Depth::of(&state, snapshot.head.height());
    let view = state
        .query(move |chain| {
            let records = match spent_in_cut {
                Some(records) => records,
                None => spends::unspent(&chain, transaction.body().inputs())?,
            };
            let spent = spends::attribute(&chain, records);
            Ok(transaction_view(
                &transaction,
                network,
                mass,
                status,
                block_id,
                &depth,
                Settlement {
                    spends: &spent,
                    fee,
                },
            ))
        })
        .await?;
    Ok(Json(view))
}

/// A finalized transaction with its block and fee. An ENTER's is in its frame: no block holds it.
fn finalized_transaction(
    chain: &ChainStore,
    id: Hash384,
) -> Result<(WireTransaction, Option<Hash384Hex>, Option<u128>), Failure> {
    if let Some((_, facts)) = chain
        .store()
        .private_funding_facts(id, chain.rules())
        .map_err(|_| Failure::internal())?
    {
        let bytes = chain
            .store()
            .tsp2_item(facts.source().item())
            .map_err(|_| Failure::internal())?
            .ok_or(Failure::not_held(
                "the canonical private funding frame is outside retained history",
            ))?;
        let transaction = facts
            .canonical_transaction(&bytes, chain.rules())
            .map_err(|_| Failure::internal())?;
        return Ok((transaction, None, Some(facts.fee_atoms())));
    }
    let not_retained = || Failure::not_held("the transaction body is not retained");
    let Some(record) = chain
        .store()
        .finalized_transaction_location(id)
        .map_err(|_| Failure::internal())?
    else {
        return Err(not_retained());
    };
    let work_id = record.location().work_id();
    let (_, body, _) = chain
        .store()
        .retained_work(chain.rules(), work_id)
        .map_err(|_| Failure::internal())?
        .ok_or(Failure::not_held(
            "the block holding this transaction is outside the retained history",
        ))?;
    let transaction = body
        .transactions()
        .iter()
        .find(|transaction| transaction.transaction_id() == id)
        .cloned()
        .ok_or(Failure::internal())?;
    let fee = spends::executed_fee(chain, id)?;
    Ok((transaction, Some(Hash384Hex::new(work_id)), fee))
}
