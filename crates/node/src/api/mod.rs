#[path = "routes/address/mod.rs"]
mod address_routes;
#[path = "routes/block.rs"]
mod block_routes;
mod browser_access;
mod bulk_response;
#[path = "routes/chain.rs"]
mod chain_routes;
mod compact_history;
#[path = "routes/cut/mod.rs"]
mod cut_routes;
#[path = "routes/economics.rs"]
mod economics_routes;
mod error;
mod estimate;
mod feed;
mod feed_task;
#[path = "routes/finality.rs"]
mod finality_routes;
pub(crate) mod indexer;
#[path = "routes/key_registry.rs"]
mod key_registry_routes;
mod landing;
mod ledger_view;
mod listener;
mod live;
mod metrics;
mod pending;
#[path = "routes/pool.rs"]
mod pool_routes;
mod private_nullifier_keys;
#[path = "routes/private.rs"]
mod private_routes;
#[path = "routes/private_statement.rs"]
pub(crate) mod private_statement_routes;
#[path = "routes/private_submit.rs"]
mod private_submit_routes;
#[path = "routes/proof/mod.rs"]
mod proof_routes;
pub(crate) mod request_limit;
mod signing;
mod snapshot;
mod socket;
mod socket_topics;
mod spends;
#[path = "routes/staking.rs"]
mod staking_routes;
mod state;
pub(crate) mod submissions;
#[path = "routes/trace.rs"]
pub(crate) mod trace_routes;
#[path = "routes/transaction.rs"]
mod transaction_routes;
mod unbonding;
mod uptime;
mod validator_positions;

use crate::chain::api_limits::{RpcAdmission, RpcLimits};
use crate::p2p::host::NodeHost;
use axum::{
    Router,
    extract::{ConnectInfo, DefaultBodyLimit, Query, State, ws::WebSocketUpgrade},
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use feed::Feed;
use landing::LandingPage;
pub(crate) use state::ApiState;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tenrai_auth::api_envelope::ResponseSigner;
use tenrai_client_api::{
    ApiVersion, EventStreamQuery, Hash384Hex, Mldsa65PublicKeyHex, NodeIdentity, NodeIdentityHex,
    NodeKeyScheme,
};
use tenrai_primitives::{Hash384, params::node as params};
use tenrai_traidag::Network;
use tower_http::limit::RequestBodyLimitLayer;

const MAX_REQUEST_BYTES: usize = 128 * 1024;

pub use browser_access::{BrowserAccess, BrowserAccessError};
pub use live::sync_status;
pub use submissions::{Submissions, Submitted};

/// Operator choices for the public listener.
#[derive(Clone, Debug)]
pub struct PublicApi {
    pub browser_access: BrowserAccess,
    /// The overview page at `/` with the node's routes and limits.
    pub landing_page: bool,
    /// The index of outputs and history by address. Without it every address route answers that
    /// it is off, and no cut is held or read for it.
    pub address_index: bool,
}

impl Default for PublicApi {
    fn default() -> Self {
        Self {
            browser_access: BrowserAccess::default(),
            landing_page: true,
            address_index: true,
        }
    }
}

/// Mining control is never served through the public HTTP listener.
pub fn enforce_mining_control_bind(bind: SocketAddr) -> Result<(), std::io::Error> {
    if !is_loopback(bind.ip()) {
        return Err(std::io::Error::other(
            "the mining control listener must bind a loopback interface",
        ));
    }
    Ok(())
}

const fn is_loopback(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_loopback(),
        IpAddr::V6(address) => address.is_loopback(),
    }
}

pub fn identity_body(
    signer: &ResponseSigner,
    network: Network,
    chain_id: Hash384,
) -> Result<String, std::io::Error> {
    serde_json::to_string(&NodeIdentity {
        api_version: ApiVersion::V1,
        network: snapshot::client_network(network),
        chain_id: Hash384Hex::new(chain_id),
        identity: NodeIdentityHex::from_bytes(*signer.identity()),
        public_key: Mldsa65PublicKeyHex::from_bytes(*signer.public_key()),
        key_scheme: NodeKeyScheme::Mldsa65,
    })
    .map_err(std::io::Error::other)
}

const API_STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Signal the API runtime and give its store operations time to finish.
struct StopApi {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    ended: std::sync::mpsc::Receiver<()>,
}

impl Drop for StopApi {
    fn drop(&mut self) {
        drop(self.stop.take());
        let wait = API_STOP_WAIT + std::time::Duration::from_secs(1);
        if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = self.ended.recv_timeout(wait) {
            tracing::warn!("the API runtime did not stop in time; the node stops without it");
        }
    }
}

/// Serves the public API and a separate loopback-only mining-control API.
pub async fn serve_with_mining_control_limits(
    node: NodeHost,
    public_bind: SocketAddr,
    mining_bind: SocketAddr,
    signer: Arc<ResponseSigner>,
    limits: RpcLimits,
) -> Result<(), std::io::Error> {
    serve_with_mining_control_limits_and_public_api(
        node,
        public_bind,
        mining_bind,
        signer,
        limits,
        PublicApi::default(),
    )
    .await
}

/// The public API, its feed and the address index run on their own runtime, so API load cannot
/// take threads from consensus, P2P or mining control.
pub async fn serve_with_mining_control_limits_and_public_api(
    node: NodeHost,
    public_bind: SocketAddr,
    mining_bind: SocketAddr,
    signer: Arc<ResponseSigner>,
    limits: RpcLimits,
    public: PublicApi,
) -> Result<(), std::io::Error> {
    enforce_mining_control_bind(mining_bind)?;
    if !is_loopback(public_bind.ip()) {
        tracing::warn!(
            %public_bind,
            "the node API is reachable from other machines; publish it through tenrai-api or a TLS proxy"
        );
    }
    let mining_listener = tokio::net::TcpListener::bind(mining_bind).await?;
    let (public_router, mining_router, feed) =
        build_with_mining_control(node.clone(), signer, limits, public)?;
    let (stopped, public) = tokio::sync::oneshot::channel();
    let (stop, stop_asked) = tokio::sync::oneshot::channel::<()>();
    let (finished, ended) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("tenrai-api".to_owned())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(limits.worker_threads)
                .max_blocking_threads(limits.blocking_threads)
                .thread_name("tenrai-api")
                .on_thread_start(|| {
                    tenrai_traidag::read_purpose::set_thread_read_purpose(
                        tenrai_traidag::read_purpose::ReadPurpose::Api,
                    );
                })
                .enable_all()
                .build()
                .and_then(|runtime| {
                    let served = runtime.block_on(async move {
                        let listener = tokio::net::TcpListener::bind(public_bind).await?;
                        tokio::spawn(feed_task::run(node.clone(), Arc::clone(&feed)));
                        tokio::spawn(submissions::watch_mining_candidates(node.clone()));
                        let _nullifier_keys = private_nullifier_keys::Worker::start(node.clone());
                        if !feed.address_index_is_off() {
                            tokio::spawn(indexer::run(node, feed));
                        }
                        tokio::select! {
                            result = listener::serve(
                                listener,
                                public_router,
                                listener::Connections::new(
                                    limits.max_connections,
                                    limits.per_ip_connections,
                                ),
                                params::RPC_HEADER_TIMEOUT,
                            ) => result,
                            _ = stop_asked => Ok(()),
                        }
                    });
                    runtime.shutdown_timeout(API_STOP_WAIT);
                    served
                });
            let _ = stopped.send(result);
            drop(finished);
        })?;
    let _stop = StopApi {
        stop: Some(stop),
        ended,
    };

    tokio::select! {
        result = public => result.unwrap_or_else(|_| Err(std::io::Error::other("the API runtime stopped"))),
        result = axum::serve(
            mining_listener,
            mining_router.into_make_service_with_connect_info::<SocketAddr>(),
        ) => result,
    }
}

/// The public routes of `node` with its current view published, for tests outside this module.
#[cfg(test)]
pub(crate) fn test_router(node: NodeHost) -> Router {
    let seed = tenrai_auth::MlDsa65KeygenSeed::from_bytes([7; 32]);
    let signer = Arc::new(ResponseSigner::new(seed));
    let shared = node.shared_engine();
    let (router, feed) = build(node.clone(), signer, RpcLimits::default()).unwrap();
    {
        let engine = shared.read().unwrap();
        feed.store_snapshot(snapshot::build(engine.chain(), engine.work_anchor()).unwrap());
    }
    indexer::catch_up(&node, &feed).unwrap();
    router
}

/// The public API with its feed and address index as a node runs them, on `listener` until
/// `stop` fires, for measurements of a node under load.
#[cfg(test)]
pub(crate) async fn serve_public_until(
    node: NodeHost,
    listener: tokio::net::TcpListener,
    stop: tokio::sync::oneshot::Receiver<()>,
) -> Result<(), std::io::Error> {
    let seed = tenrai_auth::MlDsa65KeygenSeed::from_bytes([7; 32]);
    let signer = Arc::new(ResponseSigner::new(seed));
    let limits = RpcLimits::default();
    let (public_router, _, feed) =
        build_with_mining_control(node.clone(), signer, limits, PublicApi::default())?;
    tokio::spawn(feed_task::run(node.clone(), Arc::clone(&feed)));
    let _nullifier_keys = private_nullifier_keys::Worker::start(node.clone());
    if !feed.address_index_is_off() {
        tokio::spawn(indexer::run(node, feed));
    }
    tokio::select! {
        result = listener::serve(
            listener,
            public_router,
            listener::Connections::new(limits.max_connections, limits.per_ip_connections),
            params::RPC_HEADER_TIMEOUT,
        ) => result,
        _ = stop => Ok(()),
    }
}

#[cfg(test)]
fn build(
    node: NodeHost,
    signer: Arc<ResponseSigner>,
    limits: RpcLimits,
) -> Result<(Router, Arc<Feed>), std::io::Error> {
    let (state, signing, feed) = build_state(node, signer, limits)?;
    Ok((router(state, signing, BrowserAccess::default(), None), feed))
}

fn build_with_mining_control(
    node: NodeHost,
    signer: Arc<ResponseSigner>,
    limits: RpcLimits,
    public: PublicApi,
) -> Result<(Router, Router, Arc<Feed>), std::io::Error> {
    let identity = NodeIdentityHex::from_bytes(*signer.identity()).to_string();
    let (state, signing, feed) = build_state(node, signer, limits)?;
    state.chain.store().set_address_index(public.address_index);
    if !public.address_index {
        feed.turn_address_index_off();
    }
    let landing = public.landing_page.then(|| {
        LandingPage::new(&landing::Facts {
            identity: &identity,
            address_prefix: feed.address_network().hrp(),
            limits,
            listed_origins: !public.browser_access.is_empty(),
        })
    });
    Ok((
        router(
            state.clone(),
            signing.clone(),
            public.browser_access,
            landing,
        ),
        mining_control_router(state, signing.with_own_request_bodies()),
        feed,
    ))
}

fn build_state(
    node: NodeHost,
    signer: Arc<ResponseSigner>,
    limits: RpcLimits,
) -> Result<(ApiState, signing::Signing, Arc<Feed>), std::io::Error> {
    let network = node
        .rules()
        .map(|rules| rules.network())
        .map_err(std::io::Error::other)?;
    let chain_id = node.chain_id().map_err(std::io::Error::other)?;
    let feed = Feed::new(network.address_network());
    let chain = node.chain_store().map_err(std::io::Error::other)?;
    let templates = node.template_book().map_err(std::io::Error::other)?;
    let request_limiter = request_limit::RequestRateLimiter::new(
        limits.per_ip_requests_per_second,
        limits.per_ip_request_burst,
        limits.per_ip_bucket_entries,
    );
    let state = ApiState {
        chain,
        node,
        identity: Arc::new(identity_body(&signer, network, chain_id)?),
        admission: RpcAdmission::new(limits).map_err(std::io::Error::other)?,
        private_limiter: request_limiter
            .private_submissions(limits.per_ip_private_submissions_per_second),
        request_limiter,
        stream_limiter: request_limit::StreamLimiter::new(limits.per_ip_stream_slots),
        feed: Arc::clone(&feed),
        uptime: Arc::default(),
        templates,
    };
    let signing = signing::Signing::new(signer, chain_id, Arc::clone(&feed));
    Ok((state, signing, feed))
}

fn router(
    state: ApiState,
    signing: signing::Signing,
    browser_access: BrowserAccess,
    landing: Option<LandingPage>,
) -> Router {
    let request_bodies = signing.request_body_budget();
    // Allow proof-sized request bodies only on private submission routes.
    let private_submissions = Router::new()
        .route(
            "/v1/private/registrations",
            post(private_submit_routes::registration),
        )
        .route(
            "/v1/private/transfers",
            post(private_submit_routes::transfer),
        )
        .route("/v1/private/enters", post(private_submit_routes::enter))
        .route("/v1/private/exits", post(private_submit_routes::exit))
        // Raise Axum's 2 MiB JSON limit for hex-encoded proof frames.
        .layer(DefaultBodyLimit::max(
            signing::MAX_PRIVATE_REQUEST_BODY_BYTES,
        ))
        .layer(axum::middleware::from_fn_with_state(
            signing.clone(),
            signing::sign_private_responses,
        ))
        .layer(RequestBodyLimitLayer::new(
            signing::MAX_PRIVATE_REQUEST_BODY_BYTES,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.request_limiter.clone(),
            request_limit::enforce,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.private_limiter.clone(),
            request_limit::enforce,
        ))
        .with_state(state.clone());
    let routes = Router::new()
        .route("/health", get(chain_routes::health))
        .route("/v1/node/info", get(chain_routes::node_info))
        .route("/v1/node/status", get(chain_routes::node_status))
        .route("/v1/node/identity", get(chain_routes::identity))
        .route("/v1/node/sync", get(chain_routes::sync))
        .route("/v1/node/history-sync", get(chain_routes::history_sync))
        .route("/v1/node/peers", get(chain_routes::peers))
        .route("/v1/storage", get(chain_routes::storage))
        .route("/v1/chain/head", get(chain_routes::head))
        .route("/v1/chain/genesis", get(chain_routes::genesis))
        .route("/v1/chain/issuance", get(chain_routes::issuance))
        .route("/v1/chain/epoch", get(chain_routes::epoch))
        .route("/v1/chain/daa", get(chain_routes::daa))
        .route("/v1/chain/rates", get(chain_routes::rates))
        .route("/v1/economics/supply", get(economics_routes::supply))
        .route("/v1/economics/emission", get(economics_routes::emission))
        .route(
            "/v1/economics/estimate/mining",
            get(economics_routes::mining_estimate),
        )
        .route(
            "/v1/economics/estimate/staking",
            get(economics_routes::staking_estimate),
        )
        .route("/v1/fees/quote", get(economics_routes::fee_quote))
        .route("/v1/fees/estimate", get(economics_routes::fee_estimate))
        .route("/v1/private/status", get(private_routes::status))
        .route("/v1/private/anchor", get(private_submit_routes::anchor))
        .route("/v1/private/notes", get(private_submit_routes::notes))
        .route(
            "/v1/private/nullifier-keys",
            get(private_nullifier_keys::keys),
        )
        .route("/v1/private/records", get(private_submit_routes::records))
        .route(
            "/v1/private/nullifiers",
            get(private_submit_routes::nullifiers),
        )
        .route(
            "/v1/private/nullifier-updates",
            get(finality_routes::nullifier_update),
        )
        .route(
            "/v1/private/statements",
            get(private_statement_routes::statements),
        )
        .route(
            "/v1/private/statements/{digest}",
            get(private_statement_routes::statement),
        )
        .route(
            "/v1/private/cuts/{height}",
            get(private_statement_routes::cut_items),
        )
        .route("/v1/mempool", get(pool_routes::mempool))
        .route(
            "/v1/mempool/transactions",
            get(pool_routes::mempool_entries),
        )
        .route("/v1/mempool/pending", post(pool_routes::pending_payments))
        .route("/v1/work/pool", get(pool_routes::work_pool))
        .route("/v1/network/mining", get(pool_routes::network_mining))
        .route("/v1/transactions", post(transaction_routes::submit))
        .route(
            "/v1/transactions/status",
            post(transaction_routes::status_batch),
        )
        .route(
            "/v1/transactions/manifest",
            get(transaction_routes::manifest),
        )
        .route("/v1/transactions/recent", get(transaction_routes::recent))
        .route(
            "/v1/transactions/{id}",
            get(transaction_routes::transaction),
        )
        .route(
            "/v1/transactions/{id}/compact",
            get(compact_history::transaction),
        )
        .route(
            "/v1/transactions/{id}/status",
            get(transaction_routes::status),
        )
        .route(
            "/v1/transactions/{id}/status/stream",
            get(transaction_routes::status_stream),
        )
        .route("/v1/blocks/recent", get(block_routes::recent_blocks))
        .route("/v1/blocks/{id}", get(block_routes::block))
        .route("/v1/cuts", get(block_routes::cuts))
        .route("/v1/cuts/{height}", get(block_routes::cut))
        .route("/v1/cuts/{height}/addresses", get(cut_routes::addresses))
        .route("/v1/cuts/{height}/changes", get(cut_routes::changes))
        .route(
            "/v1/cuts/{height}/transactions",
            get(cut_routes::transactions),
        )
        .route("/v1/cuts/{height}/blocks", get(cut_routes::blocks))
        .route("/v1/staking/validators", get(staking_routes::validators))
        .route("/v1/staking/uptime", get(uptime::uptime))
        .route(
            "/v1/staking/validators/{id}/slash",
            get(staking_routes::validator_slash),
        )
        .route(
            "/v1/staking/validators/{id}",
            get(staking_routes::validator),
        )
        .route(
            "/v1/staking/validators/{id}/positions",
            get(validator_positions::validator_positions),
        )
        .route("/v1/staking/positions", post(staking_routes::positions_of))
        .route("/v1/staking/positions/{id}", get(staking_routes::position))
        .route("/v1/address/balances", post(address_routes::balances))
        .route("/v1/address/utxos", post(address_routes::utxo_batch))
        .route("/v1/address/changes", post(address_routes::changes))
        .route(
            "/v1/address/history-range",
            post(address_routes::history_ranges),
        )
        .route("/v1/finality/bridge", get(finality_routes::bridge))
        .route("/v1/finality/cuts/{height}", get(finality_routes::cut))
        .route("/v1/proofs/utxos", post(proof_routes::utxos))
        .route(
            "/v1/proofs/utxo-presence",
            post(proof_routes::utxo_presence::presence),
        )
        .route("/v1/proofs/keys", post(proof_routes::keys))
        .route("/v1/keys/registered", post(key_registry_routes::registered))
        .route("/v1/address/{address}/utxos", get(address_routes::utxos))
        .route(
            "/v1/address/{address}/balance",
            get(address_routes::balance),
        )
        .route(
            "/v1/address/{address}/history",
            get(address_routes::history),
        )
        .route("/v1/address/{address}/unbonding", get(unbonding::unbonding))
        .route("/v1/address/{address}/words", get(address_routes::words))
        .route("/v1/events", get(events))
        .layer(axum::middleware::from_fn_with_state(
            signing,
            signing::sign_responses,
        ))
        .layer(axum::middleware::from_fn_with_state(
            bulk_response::Budget::new(request_bodies),
            bulk_response::bound,
        ))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BYTES))
        .layer(axum::middleware::from_fn_with_state(
            state.request_limiter.clone(),
            request_limit::enforce,
        ))
        .with_state(state.clone());
    let inner = routes.clone();
    let socket_state = state.clone();
    let socket_routes = inner.clone();
    let socket = Router::new()
        .route(
            "/v1/ws",
            get(
                move |ConnectInfo(peer): ConnectInfo<SocketAddr>, upgrade: WebSocketUpgrade| {
                    socket::handler(socket_state.clone(), socket_routes.clone(), peer, upgrade)
                },
            ),
        )
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BYTES))
        .layer(axum::middleware::from_fn_with_state(
            state.request_limiter.clone(),
            request_limit::enforce,
        ));
    // Clone the RPC router for the socket before adding the landing page.
    let mut public = routes
        .merge(socket)
        .merge(private_submissions)
        .layer(browser_access.cors_layer())
        .layer(axum::middleware::from_fn_with_state(
            browser_access,
            browser_access::enforce,
        ));
    // Browsers may send an Origin header for public assets such as fonts.
    if let Some(landing) = landing {
        public = public.merge(landing.routes(state.clone()).layer(
            axum::middleware::from_fn_with_state(
                state.request_limiter.clone(),
                request_limit::enforce,
            ),
        ));
    }
    public
        .layer(axum::middleware::map_response(json_errors))
        .layer(axum::middleware::map_response(data_only))
}

fn mining_control_router(state: ApiState, signing: signing::Signing) -> Router {
    Router::new()
        .route("/v1/node/info", get(chain_routes::node_info))
        .route("/v1/node/sync", get(chain_routes::sync))
        .route("/v1/node/history-sync", get(chain_routes::history_sync))
        .route("/v1/chain/rates", get(chain_routes::rates))
        .route("/v1/events", get(events))
        .route("/v1/mining/templates", post(pool_routes::mining_template))
        .route("/v1/mining/candidates", post(pool_routes::mining_candidate))
        .route("/v1/trace/blocks", get(trace_routes::blocks))
        .layer(axum::middleware::from_fn_with_state(
            signing,
            signing::sign_responses,
        ))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BYTES))
        .with_state(state)
        .layer(axum::middleware::from_fn(browser_access::refuse_web_pages))
        .layer(axum::middleware::map_response(json_errors))
        .layer(axum::middleware::map_response(data_only))
}

async fn json_errors(response: Response) -> Response {
    let json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"application/json"));
    if json || !response.status().is_client_error() {
        return response;
    }
    error::Failure::rejected(response.status()).into_response()
}

/// Marks every answer as data that a browser must never render or run, unless it set its own policy.
async fn data_only(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert(HeaderValue::from_static(
            "default-src 'none'; frame-ancestors 'none'",
        ));
    response
}

async fn events(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(query): Query<EventStreamQuery>,
    upgrade: WebSocketUpgrade,
) -> impl IntoResponse {
    let lease = match state.admit_stream(peer.ip()) {
        Ok(lease) => lease,
        Err(failure) => return failure.into_response(),
    };
    crate::chain::stream::handler(
        state.node,
        state.admission,
        lease,
        query.after_height,
        upgrade,
    )
    .await
}

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
