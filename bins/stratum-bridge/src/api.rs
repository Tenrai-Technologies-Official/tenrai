use crate::{
    bans::Bans,
    clients::ClientAdmission,
    stats::{BlockView, MinerView, Stats, Summary, WorkerView},
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use serde::{Deserialize, Serialize};
use std::{io, net::SocketAddr, sync::Arc};
use tenrai_mining::{api::Dashboard, history::HistoryView};

const MAX_BLOCKS: usize = 100;
const MAX_ADDRESS_BYTES: usize = 128;
const DASHBOARD: Dashboard = Dashboard {
    page: include_str!("../dashboard/index.html"),
    script: include_str!("../dashboard/app.js"),
    manifest: include_str!("../dashboard/manifest.webmanifest"),
};

#[derive(Clone)]
pub(crate) struct ApiState {
    pub(crate) stats: Arc<Stats>,
    pub(crate) admission: Arc<ClientAdmission>,
    pub(crate) bans: Arc<Bans>,
    pub(crate) explorer: Option<String>,
}

#[derive(Serialize)]
struct Overview {
    #[serde(flatten)]
    summary: Summary,
    explorer: Option<String>,
}

#[derive(Serialize)]
struct Workers {
    workers: Vec<WorkerView>,
}

#[derive(Serialize)]
struct Blocks {
    blocks: Vec<BlockView>,
}

#[derive(Serialize)]
struct AddressView {
    api_version: u8,
    address: String,
    verification_words: String,
}

#[derive(Deserialize)]
struct BlocksQuery {
    limit: Option<usize>,
}

pub(crate) async fn serve(
    bind: SocketAddr,
    state: ApiState,
    dashboard: bool,
) -> io::Result<SocketAddr> {
    tenrai_mining::api::serve(bind, router(state, dashboard)).await
}

fn router(state: ApiState, dashboard: bool) -> Router {
    let routes = Router::new()
        .route("/v1/stats", get(summary))
        .route("/v1/workers", get(workers))
        .route("/v1/miners/{address}", get(miner))
        .route("/v1/miners/{address}/history", get(miner_history))
        .route("/v1/address/{address}/words", get(address))
        .route("/v1/blocks", get(blocks))
        .route("/v1/history", get(history))
        .with_state(state);
    tenrai_mining::api::finish(routes, dashboard.then_some(DASHBOARD))
}

async fn summary(State(state): State<ApiState>) -> Json<Overview> {
    Json(Overview {
        summary: state
            .stats
            .summary(state.admission.connections(), state.bans.active()),
        explorer: state.explorer,
    })
}

async fn workers(State(state): State<ApiState>) -> Json<Workers> {
    Json(Workers {
        workers: state.stats.workers(),
    })
}

async fn miner(
    State(state): State<ApiState>,
    Path(address): Path<String>,
) -> Result<Json<MinerView>, StatusCode> {
    if address.len() > MAX_ADDRESS_BYTES || !address.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .stats
        .miner(&address)
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn address(Path(address): Path<String>) -> Result<Json<AddressView>, StatusCode> {
    if address.len() > MAX_ADDRESS_BYTES {
        return Err(StatusCode::BAD_REQUEST);
    }
    let verification_words =
        tenrai_mining::verification_words(&address).ok_or(StatusCode::BAD_REQUEST)?;
    Ok(Json(AddressView {
        api_version: 1,
        address,
        verification_words,
    }))
}

async fn miner_history(
    State(state): State<ApiState>,
    Path(address): Path<String>,
) -> Result<Json<HistoryView>, StatusCode> {
    if address.len() > MAX_ADDRESS_BYTES || !address.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .stats
        .miner_history(&address)
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn history(State(state): State<ApiState>) -> Result<Json<HistoryView>, StatusCode> {
    state
        .stats
        .history()
        .map(Json)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

async fn blocks(State(state): State<ApiState>, Query(query): Query<BlocksQuery>) -> Json<Blocks> {
    let limit = query.limit.unwrap_or(MAX_BLOCKS).min(MAX_BLOCKS);
    Json(Blocks {
        blocks: state.stats.blocks(limit),
    })
}

#[cfg(test)]
#[path = "tests/api.rs"]
mod tests;
