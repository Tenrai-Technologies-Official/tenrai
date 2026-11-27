//! Wallet routes for private submissions and finalized recovery state.
//! Verify proofs before returning a receipt. ENTER also checks its transparent funding.
//! Proof verification uses one gate per node outside the engine and reservation locks.

use axum::{
    Json,
    extract::{Query, State},
};
use serde::Deserialize;
use tenrai_client_api::{
    ApiErrorReason, ApiVersion, AtomAmount, PrivateAnchor, PrivateNote, PrivateNotePage,
    PrivateNullifier, PrivateNullifierPage, PrivateRecord, PrivateRecordPage, PrivateSubmission,
    PrivateSubmissionReceipt,
};
use tenrai_traidag::tsp2::chain::Tsp2ArtifactError;
use tenrai_traidag::tsp2::private_pool::Tsp2PoolError;

use super::{error::Failure, state::ApiState};
use crate::chain::api_limits::RpcLane;
use crate::chain::engine::CutEngineError;
use crate::chain::private_stage::PrivateAdmissionClass;

const DEFAULT_PAGE: usize = 128;
const MAX_PAGE: usize = 512;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PageQuery {
    pub(crate) from: Option<u64>,
    pub(crate) limit: Option<usize>,
}

impl PageQuery {
    fn bounds(&self) -> (u64, usize) {
        (
            self.from.unwrap_or(0),
            self.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE),
        )
    }
}

/// Returns the next cursor. Require the first row to match `from` so a wallet
/// cannot skip missing recovery data.
fn next_page(from: u64, limit: usize, indexes: &[u64]) -> Result<Option<u64>, Failure> {
    if indexes.first().is_some_and(|first| *first != from) {
        return Err(Failure::not_held(
            "this node does not hold the private rows from there",
        ));
    }
    Ok(indexes
        .last()
        .filter(|_| indexes.len() == limit)
        .map(|last| last + 1))
}

pub(crate) fn refused(error: CutEngineError) -> Failure {
    match error {
        CutEngineError::PrivateAdmissionBusy => {
            Failure::unavailable("private verification is busy; retry later")
        }
        CutEngineError::PrivateInactive => {
            Failure::unavailable("private transfers are not active on this chain")
        }
        CutEngineError::PrivatePool(Tsp2PoolError::Known) => Failure::refused(
            "the node already holds this private statement",
            ApiErrorReason::AlreadyPooled,
        ),
        CutEngineError::PrivatePool(Tsp2PoolError::SpentInPool) => Failure::refused(
            "another statement the node holds spends a note of this one",
            ApiErrorReason::NotePooled,
        ),
        CutEngineError::PrivatePool(Tsp2PoolError::SpentFinal) => Failure::refused(
            "a note of this statement is already spent",
            ApiErrorReason::NoteSpent,
        ),
        CutEngineError::PrivatePool(Tsp2PoolError::InputInPool) => Failure::refused(
            "another statement the node holds spends an output of this one",
            ApiErrorReason::InputPooled,
        ),
        CutEngineError::PrivatePool(Tsp2PoolError::Artifact(Tsp2ArtifactError::InputSpent)) => {
            Failure::refused(
                "an output of this statement is not an unspent output",
                ApiErrorReason::InputMissing,
            )
        }
        CutEngineError::PrivatePool(Tsp2PoolError::Registered) => Failure::refused(
            "the owner of this registration has a record already",
            ApiErrorReason::AlreadyRegistered,
        ),
        CutEngineError::PrivatePool(Tsp2PoolError::Full) => {
            Failure::unavailable("the private pool of this node is full; retry later")
        }
        CutEngineError::PrivatePool(Tsp2PoolError::Expired) => {
            Failure::invalid("the validity of this private statement has ended")
        }
        CutEngineError::PrivateHistoryUnavailable => {
            Failure::not_held("this node does not hold the private rows from there")
        }
        CutEngineError::PrivatePool(_) | CutEngineError::PrivateStatement(_) => {
            Failure::invalid("the private statement was refused")
        }
        _ => Failure::internal(),
    }
}

async fn submit(
    state: ApiState,
    request: PrivateSubmission,
    class: PrivateAdmissionClass,
) -> Result<Json<PrivateSubmissionReceipt>, Failure> {
    state
        .node
        .require_optional_ingress()
        .map_err(Failure::from)?;
    let permit = state.admit(RpcLane::Submit).await?;
    let bytes = hex::decode(&request.bytes)
        .map_err(|_| Failure::invalid("the bytes are not hexadecimal"))?;
    let node = state.node.clone();
    let body_lease = super::signing::request_work_lease();
    let id = tokio::task::spawn_blocking(move || {
        let _body_lease = body_lease;
        let _permit = permit;
        node.submit_private_class(class, &bytes)
            .map(|id| id.to_hex())
            .map_err(|error| match error {
                crate::p2p::host::HostError::Engine(error) => refused(error),
                error => Failure::from(error),
            })
    })
    .await
    .map_err(|_| Failure::internal())??;
    Ok(Json(PrivateSubmissionReceipt {
        api_version: ApiVersion::V1,
        id,
    }))
}

pub(crate) async fn registration(
    State(state): State<ApiState>,
    Json(request): Json<PrivateSubmission>,
) -> Result<Json<PrivateSubmissionReceipt>, Failure> {
    submit(state, request, PrivateAdmissionClass::Registration).await
}

pub(crate) async fn transfer(
    State(state): State<ApiState>,
    Json(request): Json<PrivateSubmission>,
) -> Result<Json<PrivateSubmissionReceipt>, Failure> {
    submit(state, request, PrivateAdmissionClass::Transfer).await
}

pub(crate) async fn enter(
    State(state): State<ApiState>,
    Json(request): Json<PrivateSubmission>,
) -> Result<Json<PrivateSubmissionReceipt>, Failure> {
    submit(state, request, PrivateAdmissionClass::Enter).await
}

pub(crate) async fn exit(
    State(state): State<ApiState>,
    Json(request): Json<PrivateSubmission>,
) -> Result<Json<PrivateSubmissionReceipt>, Failure> {
    submit(state, request, PrivateAdmissionClass::Exit).await
}

/// The finalized head as the anchor of the next private statements.
pub(crate) async fn anchor(State(state): State<ApiState>) -> Result<Json<PrivateAnchor>, Failure> {
    let _permit = state.admit(RpcLane::StateQuery).await?;
    state
        .with_engine(|engine| {
            let private = engine
                .private_state()
                .map_err(refused)?
                .ok_or(Failure::unavailable("private transfers have not started"))?;
            Ok(PrivateAnchor {
                api_version: ApiVersion::V1,
                height: private.head().height(),
                head: hex::encode(private.head().encode()),
                state: hex::encode(private.state().encode()),
                record: hex::encode(private.record_bytes()),
                registry: hex::encode(private.registry_bytes()),
                notes: u64::try_from(private.note_count()).unwrap_or(u64::MAX),
                records: u64::try_from(private.record_count()).unwrap_or(u64::MAX),
                confidential_atoms: AtomAmount::new(private.confidential_atoms()),
            })
        })
        .await
        .map(Json)
}

/// The finalized note log from `from` on, in leaf order.
pub(crate) async fn notes(
    State(state): State<ApiState>,
    Query(query): Query<PageQuery>,
) -> Result<Json<PrivateNotePage>, Failure> {
    let _permit = state.admit(RpcLane::StateQuery).await?;
    let (from, limit) = query.bounds();
    state
        .with_engine(|engine| {
            let notes: Vec<PrivateNote> = engine
                .private_notes_from(from, limit)
                .map_err(refused)?
                .into_iter()
                .map(|row| PrivateNote {
                    leaf_index: row.leaf_index,
                    entry: hex::encode(row.entry.canonical_bytes()),
                    capsule: hex::encode(&row.capsule),
                })
                .collect();
            let indexes: Vec<u64> = notes.iter().map(|note| note.leaf_index).collect();
            let next = next_page(from, limit, &indexes)?;
            Ok(PrivateNotePage {
                api_version: ApiVersion::V1,
                notes,
                next,
            })
        })
        .await
        .map(Json)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NullifierQuery {
    pub(crate) from_height: Option<u64>,
    pub(crate) limit: Option<usize>,
}

/// The nullifiers of finalized cuts from `from_height` on, whole cuts only.
pub(crate) async fn nullifiers(
    State(state): State<ApiState>,
    Query(query): Query<NullifierQuery>,
) -> Result<Json<PrivateNullifierPage>, Failure> {
    let _permit = state.admit(RpcLane::StateQuery).await?;
    let from = query.from_height.unwrap_or(0);
    let limit = query.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    state
        .with_engine(|engine| {
            let rows = engine
                .private_nullifiers_from(from, limit)
                .map_err(refused)?;
            let next_height = rows
                .last()
                .filter(|_| rows.len() >= limit)
                .and_then(|last| last.height.checked_add(1));
            let nullifiers = rows
                .into_iter()
                .map(|row| PrivateNullifier {
                    height: row.height,
                    nullifier: hex::encode(row.nullifier.as_hash384().as_bytes()),
                })
                .collect();
            Ok(PrivateNullifierPage {
                api_version: ApiVersion::V1,
                nullifiers,
                next_height,
            })
        })
        .await
        .map(Json)
}

/// The finalized record log from `from` on, in index order.
pub(crate) async fn records(
    State(state): State<ApiState>,
    Query(query): Query<PageQuery>,
) -> Result<Json<PrivateRecordPage>, Failure> {
    let _permit = state.admit(RpcLane::StateQuery).await?;
    let (from, limit) = query.bounds();
    state
        .with_engine(|engine| {
            let records: Vec<PrivateRecord> = engine
                .private_records_from(from, limit)
                .map_err(refused)?
                .into_iter()
                .map(|row| PrivateRecord {
                    record_index: row.record_index,
                    owner: hex::encode(row.owner.as_bytes()),
                    record: hex::encode(row.record.encode()),
                })
                .collect();
            let indexes: Vec<u64> = records.iter().map(|record| record.record_index).collect();
            let next = next_page(from, limit, &indexes)?;
            Ok(PrivateRecordPage {
                api_version: ApiVersion::V1,
                records,
                next,
            })
        })
        .await
        .map(Json)
}
