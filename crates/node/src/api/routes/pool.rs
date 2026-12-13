use super::{
    address_routes::parse_batch,
    error::Failure,
    live::{self, fee_per_mass},
    state::ApiState,
    submissions::{CandidateProgress, MiningBusyReason, Outcome},
};
use crate::block_trace::{self, Stage};
use crate::chain::api_limits::RpcLane;
use crate::p2p::host::Acceptance;
use axum::{
    Json,
    extract::{Query, State},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

/// Block submissions wait for the engine. Templates wait only for the in-memory cut update.
const MINING_ENGINE_WAIT: Duration = Duration::from_secs(1);
const TEMPLATE_RETRY: Duration = Duration::from_millis(1);
use tenrai_client_api::{
    AddressBatchRequest, ApiVersion, AtomAmount, Hash384Hex, MAX_MEMPOOL_PAGE_LIMIT,
    MempoolEntries, MempoolEntry, MempoolInfo, NetworkMiningInfo, PendingOutput, PendingPayment,
    PendingPayments, WorkPoolInfo,
};
use tenrai_primitives::{Address, Hash384, SpendLock, params::consensus::WORK_TRANSACTIONS};
use tenrai_traidag::{WORK_HEADER_BYTES, WorkBody, WorkHeader};

const MAX_PENDING_ENTRIES: usize = 1_024;
const MAX_PENDING_OUTPUTS: usize = 4_096;

struct PendingMatch {
    transaction_id: Hash384,
    outputs: Vec<(u32, SpendLock, u128)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntriesQuery {
    limit: Option<u16>,
}

#[derive(Deserialize)]
pub(crate) struct TemplateRequest {
    payout: String,
    #[serde(default = "default_template_transactions")]
    max_transactions: usize,
    #[serde(default)]
    report_mempool_empty: bool,
}

#[derive(Serialize)]
pub(crate) struct TemplateResponse {
    #[serde(flatten)]
    template: crate::chain::mining::WorkTemplate,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    mempool_empty: bool,
}

#[derive(Deserialize)]
pub(crate) struct CandidateRequest {
    header_hex: String,
    body_hex: String,
}

#[derive(Serialize)]
pub(crate) struct CandidateResponse {
    block_id: String,
    status: &'static str,
}

const fn default_template_transactions() -> usize {
    WORK_TRANSACTIONS as usize
}

pub(crate) async fn mempool(State(state): State<ApiState>) -> Result<Json<MempoolInfo>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    state
        .with_engine(|engine| Ok(Json(live::mempool_info(engine))))
        .await
}

pub(crate) async fn mempool_entries(
    State(state): State<ApiState>,
    Query(query): Query<EntriesQuery>,
) -> Result<Json<MempoolEntries>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    let limit = usize::from(query.limit.unwrap_or(100).clamp(1, MAX_MEMPOOL_PAGE_LIMIT));
    state
        .with_engine(|engine| {
            let mempool = engine.mempool();
            Ok(Json(MempoolEntries {
                api_version: ApiVersion::V1,
                total: live::saturating_u32(mempool.len()),
                entries: mempool
                    .by_priority()
                    .take(limit)
                    .map(|entry| MempoolEntry {
                        transaction_id: Hash384Hex::new(entry.transaction_id),
                        mass: entry.mass,
                        wire_bytes: live::saturating_u32(entry.wire_bytes),
                        fee: AtomAmount::new(entry.fee_atoms),
                        fee_per_mass: AtomAmount::new(fee_per_mass(entry.fee_atoms, entry.mass)),
                    })
                    .collect(),
            }))
        })
        .await
}

pub(crate) async fn work_pool(
    State(state): State<ApiState>,
) -> Result<Json<WorkPoolInfo>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    state
        .with_engine(|engine| {
            Ok(Json(WorkPoolInfo {
                api_version: ApiVersion::V1,
                held_work: live::saturating_u32(engine.pool().len()),
                queued_work: live::saturating_u32(engine.queue().entries().len()),
                open_anchors: live::saturating_u32(engine.pool().anchors().len()),
            }))
        })
        .await
}

pub(crate) async fn network_mining(
    State(state): State<ApiState>,
) -> Result<Json<NetworkMiningInfo>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    state
        .with_engine(|engine| {
            let anchor = engine.work_anchor();
            let next = match anchor {
                Some(anchor) => anchor.finalized_height().saturating_add(1),
                None => engine
                    .chain()
                    .finalized_head()
                    .map_err(|_| Failure::internal())?
                    .height()
                    .saturating_add(1),
            };
            let work = engine.chain().rules().at(next).operating_work().rate();
            Ok(Json(NetworkMiningInfo {
                api_version: ApiVersion::V1,
                work_ref: anchor.map(|anchor| Hash384Hex::new(anchor.work_ref())),
                target: anchor.map(|anchor| hex::encode(anchor.daa_target().to_be_bytes())),
                registration_height: anchor
                    .map(|anchor| anchor.finalized_height().saturating_add(1)),
                registration_window_end: anchor.map(|anchor| {
                    anchor
                        .finalized_height()
                        .saturating_add(anchor.registration_window_heights())
                }),
                work_blocks_per_second: work.work_blocks_per_second(),
                target_cut_interval_millis: work.target_cut_interval_millis(),
            }))
        })
        .await
}

pub(crate) async fn mining_template(
    State(state): State<ApiState>,
    Json(request): Json<TemplateRequest>,
) -> Result<Json<TemplateResponse>, Failure> {
    let started = Instant::now();
    state
        .node
        .require_optional_ingress()
        .map_err(Failure::from)?;
    // A cached head is enough for the sync check during a concurrent install.
    let height = state.node.try_head().map_err(Failure::from)?.height();
    let sync = live::verified_sync_status(&state.node, height);
    let synced_ago = state.node.synced_ago(sync.synced);
    if let Some(refusal) =
        live::mining_refusal(&sync, state.node.mines_when_not_synced(), synced_ago)
    {
        return Err(Failure::unavailable(refusal));
    }
    let lane_started = Instant::now();
    let _permit = state
        .admit(RpcLane::MiningTemplate)
        .await
        .inspect_err(|error| {
            tracing::debug!(
                target: "tenrai_node::mining_timing",
                lane_us = lane_started.elapsed().as_micros(),
                reason = error.message(),
                "mining template admission failed"
            );
        })?;
    let book_started = Instant::now();
    let report_empty = request.report_mempool_empty && request.max_transactions > 0;
    let network = state
        .node
        .rules()
        .map_err(|_| Failure::internal())?
        .network();
    let payout = Address::parse_for_network(&request.payout, network.address_network())
        .map_err(|_| Failure::invalid("the payout address is not valid on this network"))?;
    let deadline = book_started + MINING_ENGINE_WAIT;
    let prepared = loop {
        match crate::chain::mining::prepare_template(
            &state.templates,
            payout.lock(),
            request.max_transactions,
        ) {
            Err(crate::chain::mining::MiningError::Mempool(
                crate::chain::mempool::MempoolError::TemplateMoving,
            )) if Instant::now() < deadline => tokio::time::sleep(TEMPLATE_RETRY).await,
            outcome => break outcome,
        }
    };
    let prepared_at = Instant::now();
    let (prepared, pool_empty) = prepared
        .map_err(|error| match error {
            crate::chain::mining::MiningError::PayoutLock => {
                Failure::invalid("mining payouts require a direct or threshold ML-DSA-65 address")
            }
            crate::chain::mining::MiningError::Busy
            | crate::chain::mining::MiningError::Mempool(
                crate::chain::mempool::MempoolError::TemplateMoving,
            ) => Failure::busy(),
            _ => Failure::unavailable("no work template is available yet"),
        })
        .inspect_err(|error| {
            tracing::debug!(
                target: "tenrai_node::mining_timing",
                book_us = book_started.elapsed().as_micros(),
                reason = error.message(),
                "mining template preparation failed"
            );
        })?;
    let mempool_empty = report_empty && pool_empty;
    let template = prepared.encode();
    tracing::debug!(
        target: "tenrai_node::mining_timing",
        job = %template.job_id,
        height = template.registration_height,
        requested = request.max_transactions,
        payload_bytes = template.payload_length,
        preflight_us = (lane_started - started).as_micros(),
        lane_us = (book_started - lane_started).as_micros(),
        prepare_us = (prepared_at - book_started).as_micros(),
        encode_us = prepared_at.elapsed().as_micros(),
        "node mining template timing"
    );
    Ok(Json(TemplateResponse {
        template,
        mempool_empty,
    }))
}

pub(crate) async fn mining_candidate(
    State(state): State<ApiState>,
    Json(request): Json<CandidateRequest>,
) -> Result<Json<CandidateResponse>, Failure> {
    let traced = block_trace::on()
        .then(|| candidate_block_id(&request.header_hex))
        .flatten();
    let started = Instant::now();
    let result = admit_candidate(&state, request).await;
    if let Some(block_id) = traced {
        let answer = match &result {
            Ok(response) => response.status.to_owned(),
            Err(failure) => format!("rejected:{}", failure.message().replace(' ', "_")),
        };
        block_trace::note(
            &block_id,
            Stage::Submitted,
            format_args!("{answer} ms={}", started.elapsed().as_millis()),
        );
    }
    state.node.submissions().block(match &result {
        Ok(response) if response.status == "known" => Outcome::Known,
        Ok(_) => Outcome::Accepted,
        Err(failure) => Outcome::Rejected(failure.message()),
    });
    result
}

fn candidate_block_id(header_hex: &str) -> Option<Hash384> {
    let mut bytes = [0; WORK_HEADER_BYTES];
    hex::decode_to_slice(header_hex, &mut bytes)
        .ok()
        .and_then(|()| WorkHeader::from_bytes(&bytes).ok())
        .map(|header| header.block_id())
}

async fn admit_candidate(
    state: &ApiState,
    request: CandidateRequest,
) -> Result<Json<CandidateResponse>, Failure> {
    state
        .node
        .require_optional_ingress()
        .map_err(Failure::from)?;
    let started = Instant::now();
    let permit = match state.admit(RpcLane::Mining).await {
        Ok(permit) => permit,
        Err(failure) => {
            state.node.submissions().mining.busy(
                MiningBusyReason::LaneTimeout,
                candidate_block_id(&request.header_hex),
                CandidateProgress::default(),
                started.elapsed(),
            );
            return Err(failure);
        }
    };
    let node = state.node.clone();
    let body_lease = super::signing::request_work_lease();
    let (block_id, acceptance) = tokio::task::spawn_blocking(move || {
        let _body_lease = body_lease;
        let _permit = permit;
        let deadline = Instant::now() + MINING_ENGINE_WAIT;
        let header_bytes = hex::decode(&request.header_hex)
            .map_err(|_| Failure::invalid("header_hex is not hexadecimal"))?;
        let body_bytes = hex::decode(&request.body_hex)
            .map_err(|_| Failure::invalid("body_hex is not hexadecimal"))?;
        let rules = node.rules()?.widest().execution_rules().work_body();
        let header = WorkHeader::from_bytes(&header_bytes)
            .map_err(|_| Failure::invalid("the work header is malformed"))?;
        let body = WorkBody::from_bytes(&body_bytes, rules)
            .map_err(|_| Failure::invalid("the work body is malformed"))?;
        let block_id = header.block_id();
        node.submit_mined_work(header, body, deadline)
            .map(|acceptance| (block_id, acceptance))
            .map_err(|error| {
                tracing::debug!("mined work {} not taken: {error}", block_id.to_hex());
                super::error::work_failure(error)
            })
    })
    .await
    .map_err(|_| Failure::internal())??;
    let status = match acceptance {
        Acceptance::Accepted => "accepted",
        Acceptance::Known => "known",
    };
    Ok(Json(CandidateResponse {
        block_id: hex::encode(block_id.as_bytes()),
        status,
    }))
}

/// Looks the addresses up in the pool's index; response formatting happens after releasing the engine.
pub(crate) async fn pending_payments(
    State(state): State<ApiState>,
    Json(request): Json<AddressBatchRequest>,
) -> Result<Json<PendingPayments>, Failure> {
    let wanted = parse_batch(&state, &request.addresses)?
        .into_iter()
        .map(|(address, lock)| (lock, address))
        .collect::<BTreeMap<_, _>>();
    let _permit = state.admit(RpcLane::StateQuery).await?;
    let finalized_height = state.snapshot()?.head.height();
    let matches = state
        .with_engine(|engine| {
            let mempool = engine.mempool();
            let mut matches = Vec::new();
            let mut outputs = 0_usize;
            for transaction in mempool
                .paying(wanted.keys())
                .into_iter()
                .filter_map(|transaction_id| mempool.get(transaction_id))
            {
                let paid = transaction
                    .body()
                    .outputs()
                    .iter()
                    .enumerate()
                    .filter_map(|(index, output)| {
                        wanted.contains_key(&output.lock).then_some((
                            u32::try_from(index).unwrap_or(u32::MAX),
                            output.lock,
                            output.amount,
                        ))
                    })
                    .collect::<Vec<_>>();
                if paid.is_empty() {
                    continue;
                }
                outputs = outputs.saturating_add(paid.len());
                if matches.len() == MAX_PENDING_ENTRIES || outputs > MAX_PENDING_OUTPUTS {
                    return Err(Failure::busy());
                }
                matches.push(PendingMatch {
                    transaction_id: transaction.transaction_id(),
                    outputs: paid,
                });
            }
            Ok(matches)
        })
        .await?;
    let mut entries = Vec::with_capacity(matches.len());
    for matched in matches {
        let mut paid = BTreeMap::<_, Vec<PendingOutput>>::new();
        for (index, lock, amount) in matched.outputs {
            paid.entry(lock).or_default().push(PendingOutput {
                output_index: index,
                amount: AtomAmount::new(amount),
            });
        }
        for (lock, outputs) in paid {
            entries.push(PendingPayment {
                address: wanted[&lock].clone(),
                transaction_id: Hash384Hex::new(matched.transaction_id),
                outputs,
            });
        }
    }
    Ok(Json(PendingPayments {
        api_version: ApiVersion::V1,
        finalized_height,
        entries,
    }))
}
