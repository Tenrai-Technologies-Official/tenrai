use crate::stats::{Snapshot, Stats};
use axum::{Json, Router, extract::State, http::StatusCode, routing::get};
use std::{io, net::SocketAddr, sync::Arc};
use tenrai_mining::{api::Dashboard, history::HistoryView};

const DASHBOARD: Dashboard = Dashboard {
    page: include_str!("../dashboard/index.html"),
    script: include_str!("../dashboard/app.js"),
    manifest: include_str!("../dashboard/manifest.webmanifest"),
};

pub(crate) async fn serve(
    bind: SocketAddr,
    stats: Arc<Stats>,
    dashboard: bool,
) -> io::Result<SocketAddr> {
    tenrai_mining::api::serve(bind, router(stats, dashboard)).await
}

fn router(stats: Arc<Stats>, dashboard: bool) -> Router {
    let routes = Router::new()
        .route("/v1/stats", get(summary))
        .route("/v1/history", get(history))
        .with_state(stats);
    tenrai_mining::api::finish(routes, dashboard.then_some(DASHBOARD))
}

async fn summary(State(stats): State<Arc<Stats>>) -> Json<Snapshot> {
    Json(stats.snapshot())
}

async fn history(State(stats): State<Arc<Stats>>) -> Result<Json<HistoryView>, StatusCode> {
    stats
        .history()
        .map(Json)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

#[cfg(test)]
#[path = "tests/api.rs"]
mod tests;
