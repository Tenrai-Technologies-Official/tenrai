use super::{error::Failure, live, state::ApiState};
use crate::chain::{
    api_limits::RpcLane,
    history_journal::HistoryCheckPhase as JournalPhase,
    view::{ChainHead, ChainIssuance},
};
use crate::storage_mode::StorageMode;
use axum::{Json, extract::State, http::header, response::IntoResponse};
use tenrai_client_api::{
    ApiVersion, ChainRates, DaaInfo, EpochInfo, HistoryCheck, HistoryCheckPhase, HistorySyncStatus,
    NodeIdentity, NodeInfo, NodeStatus, PeerList, StorageInfo, StorageModeName, SyncStatus,
};

pub(crate) async fn health() -> impl IntoResponse {
    "ok"
}

pub(crate) async fn head(State(state): State<ApiState>) -> Result<Json<ChainHead>, Failure> {
    Ok(Json(ChainHead::from_head(state.snapshot()?.head)))
}

pub(crate) async fn genesis(State(state): State<ApiState>) -> Result<Json<ChainHead>, Failure> {
    Ok(Json(ChainHead::from_head(
        state.chain.genesis().finalized_head(),
    )))
}

pub(crate) async fn issuance(
    State(state): State<ApiState>,
) -> Result<Json<ChainIssuance>, Failure> {
    let issuance = state
        .query(|chain| chain.issuance().map_err(|_| Failure::internal()))
        .await?;
    Ok(Json(issuance))
}

pub(crate) async fn epoch(State(state): State<ApiState>) -> Result<Json<EpochInfo>, Failure> {
    Ok(Json(state.snapshot()?.epoch.clone()))
}

pub(crate) async fn daa(State(state): State<ApiState>) -> Result<Json<DaaInfo>, Failure> {
    Ok(Json(state.snapshot()?.daa.clone()))
}

pub(crate) async fn rates(State(state): State<ApiState>) -> Json<ChainRates> {
    Json(state.feed.rates())
}

pub(crate) async fn node_status(
    State(state): State<ApiState>,
) -> Result<Json<NodeStatus>, Failure> {
    let mut status = state.snapshot()?.node_status();
    let unknown = |rules: crate::chain::follow::NewerRules| tenrai_client_api::UnknownRules {
        height: rules.height,
        protocol_version: rules.protocol_version,
    };
    status.update_required = state.node.update_required().map(unknown);
    status.update_announced = state.node.update_announced().map(unknown);
    Ok(Json(status))
}

pub(crate) async fn node_info(State(state): State<ApiState>) -> Result<Json<NodeInfo>, Failure> {
    let snapshot = state.snapshot()?;
    let storage = state
        .chain
        .storage_status()
        .map_err(|_| Failure::unavailable("storage status is unavailable"))?;
    let history_floor = state
        .chain
        .sync_history_anchor_floor()
        .map_err(|_| Failure::unavailable("sync history is unavailable"))?;
    let identity =
        serde_json::from_str::<NodeIdentity>(&state.identity).map_err(|_| Failure::internal())?;
    Ok(Json(NodeInfo {
        api_version: ApiVersion::V1,
        network: snapshot.network,
        chain_id: snapshot.manifest.chain_id,
        protocol_version: snapshot.manifest.protocol_version,
        params_hash: snapshot.manifest.params_hash,
        node_version: env!("CARGO_PKG_VERSION").to_owned(),
        identity: identity.identity,
        storage_mode: match storage.mode {
            StorageMode::Full => StorageModeName::Full,
            StorageMode::Archive => StorageModeName::Archive,
            StorageMode::Pruned => StorageModeName::Pruned,
        },
        history_floor,
        address_index_height: state.feed.address_index_height(),
        finalized: snapshot.cut,
        started_at_millis: state.feed.started_at_millis(),
    }))
}

pub(crate) async fn identity(State(state): State<ApiState>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/json")],
        state.identity.as_str().to_owned(),
    )
}

pub(crate) async fn sync(State(state): State<ApiState>) -> Result<Json<SyncStatus>, Failure> {
    let height = state.snapshot()?.head.height();
    Ok(Json(live::sync_status(&state.node, height)))
}

pub(crate) async fn history_sync(
    State(state): State<ApiState>,
) -> Result<Json<HistorySyncStatus>, Failure> {
    let height = state.snapshot()?.head.height();
    Ok(Json(live::history_sync_status(&state.node, height)))
}

pub(crate) async fn peers(State(state): State<ApiState>) -> Json<PeerList> {
    Json(live::peer_list(&state.node))
}

pub(crate) async fn storage(State(state): State<ApiState>) -> Result<Json<StorageInfo>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    let status = state
        .chain
        .storage_status()
        .map_err(|_| Failure::unavailable("storage status is unavailable"))?;
    let private_rows = state
        .chain
        .store()
        .tsp2_rows_kept()
        .map_err(|_| Failure::unavailable("storage status is unavailable"))?;
    let compact_history_floor = state
        .chain
        .store()
        .retained_compact_history_floor(state.chain.genesis())
        .map_err(|_| Failure::unavailable("storage status is unavailable"))?;
    Ok(Json(StorageInfo {
        api_version: ApiVersion::V1,
        mode: match status.mode {
            StorageMode::Full => StorageModeName::Full,
            StorageMode::Archive => StorageModeName::Archive,
            StorageMode::Pruned => StorageModeName::Pruned,
        },
        finalized_height: state.snapshot()?.head.height(),
        body_history_floor: status.body_history_floor,
        compact_history_floor: Some(compact_history_floor),
        state_history_floor: state.chain.store().state_history_floor(),
        archive_capable: status.archive_capable,
        complete_history: status.body_history_floor == 0,
        history_days: state.chain.storage_config().prune_days(),
        canonical_history_days: state.chain.storage_config().body_history_days(),
        compact_history_days: state.chain.storage_config().prune_days(),
        started_from_snapshot: state
            .chain
            .recovery_snapshot_anchor()
            .map(|head| head.height()),
        private_notes_from: private_rows.first_note,
        private_spends_from_height: private_rows.first_spend_height,
        history_check: state.node.history_check().map(|report| HistoryCheck {
            phase: match report.phase {
                JournalPhase::Replaying => HistoryCheckPhase::Replaying,
                // Activation runs during startup, before this API opens.
                JournalPhase::Verified | JournalPhase::Activating => HistoryCheckPhase::Verified,
                JournalPhase::Failed => HistoryCheckPhase::Failed,
            },
            snapshot_height: report.snapshot_height,
            checked_height: report.checked_height,
        }),
    }))
}
