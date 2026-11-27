use super::{
    NodeOutage, Outage,
    origin::{endpoint, node_url},
    waited,
};
use crate::{MiningTemplate, TemplateError, TemplateResponse};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::Duration;
use tenrai_client_api::{ChainRates, Network as ApiNetwork, NodeInfo, SyncStatus};
use tenrai_primitives::{
    Address, Hash384,
    params::{consensus::WORK_TRANSACTIONS, mining::WAIT_REMINDER},
};
use tenrai_traidag::{MinerTagError, Network, WorkBody, WorkHeader};
use thiserror::Error;
use url::Url;

const BUSY_RETRIES: u32 = 4;
const DEFAULT_RETRY_MILLIS: u64 = 250;
const MAX_THROTTLE: Duration = Duration::from_secs(60);
const WAIT_INTERVAL: Duration = Duration::from_secs(5);
// A 46 KiB work body takes twice that in JSON hex.
// Allow room for metadata and cap the entire response.
const MAX_NODE_REPLY_BYTES: usize = 1024 * 1024;
const MAX_NODE_ERROR_BYTES: usize = 16 * 1024;
const MAX_NODE_ERROR_CHARS: usize = 200;

#[derive(Clone)]
pub struct NodeClient {
    http: Client,
    base: Url,
}

#[derive(Clone, Copy, Debug)]
pub struct NodeChain {
    pub network: ApiNetwork,
    pub chain_id: Hash384,
    pub height: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Submission {
    Accepted,
    Known,
    Stale(String),
    Rejected(String),
}

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("{0}")]
    Url(String),
    #[error("node is unreachable: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("node response exceeds its {0}-byte limit")]
    ResponseTooLarge(usize),
    #[error("node returned invalid JSON: {0}")]
    ResponseJson(#[from] serde_json::Error),
    #[error("post-quantum TLS configuration failed: {0}")]
    PqTransport(#[from] tenrai_transport::TransportError),
    #[error("node answered {status}: {message}")]
    Status { status: StatusCode, message: String },
    #[error("node stayed busy")]
    Busy,
    #[error("the node asks to wait {} ms", .0.as_millis())]
    Throttled(Duration),
    #[error("node returned a block ID that does not match the submitted header")]
    BlockId,
    #[error(transparent)]
    Tag(#[from] MinerTagError),
    #[error("node sent an invalid template: {0}")]
    Template(#[from] TemplateError),
    #[error("node serves chain {actual}, not the pinned chain {pinned}")]
    ChainMismatch { pinned: Hash384, actual: Hash384 },
}

impl NodeChain {
    pub const fn consensus_network(&self) -> Network {
        consensus_network(self.network)
    }
}

pub const fn consensus_network(network: ApiNetwork) -> Network {
    match network {
        ApiNetwork::Development => Network::Development,
        ApiNetwork::Testnet => Network::Testnet,
        ApiNetwork::Testnet100 => Network::Testnet100,
        ApiNetwork::Mainnet => Network::Mainnet,
    }
}

#[derive(Serialize)]
struct TemplateRequest<'a> {
    payout: &'a str,
    max_transactions: usize,
}

#[derive(Serialize)]
struct CandidateRequest {
    header_hex: String,
    body_hex: String,
}

#[derive(Deserialize)]
struct CandidateResponse {
    block_id: String,
    status: String,
}

#[derive(Deserialize)]
struct ErrorDocument {
    message: String,
    retry_after_millis: Option<u64>,
}

impl NodeClient {
    pub fn new(url: &str) -> Result<Self, NodeError> {
        let base = node_url(url).map_err(NodeError::Url)?;
        let http = tenrai_transport::http_client_builder()?
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self { http, base })
    }

    pub fn url(&self) -> &Url {
        &self.base
    }

    pub async fn info(&self) -> Result<NodeInfo, NodeError> {
        self.get("v1/node/info").await
    }

    pub async fn sync(&self) -> Result<SyncStatus, NodeError> {
        self.get("v1/node/sync").await
    }

    /// Retries until the node answers; only a chain that differs from `pinned` is fatal.
    pub async fn wait_for_chain(&self, pinned: Option<Hash384>) -> Result<NodeChain, NodeError> {
        let mut outage = NodeOutage::new(Duration::ZERO, WAIT_REMINDER);
        loop {
            match self.info().await {
                Ok(info) => {
                    if let Some(failed) = outage.recovered() {
                        tracing::info!("node {} answers after {}", self.base, waited(failed));
                    }
                    let chain = NodeChain {
                        network: info.network,
                        chain_id: info.chain_id.hash(),
                        height: info.finalized.height,
                    };
                    return match pinned {
                        Some(pinned) if pinned != chain.chain_id => Err(NodeError::ChainMismatch {
                            pinned,
                            actual: chain.chain_id,
                        }),
                        _ => Ok(chain),
                    };
                }
                Err(error) => {
                    match outage.failed() {
                        Outage::Lasting(failed) => tracing::info!(
                            "still waiting for node {} after {}: {error}",
                            self.base,
                            waited(failed)
                        ),
                        Outage::Paused => tracing::warn!("waiting for node {}: {error}", self.base),
                        Outage::Brief | Outage::Quiet => {
                            tracing::debug!("waiting for node {}: {error}", self.base);
                        }
                    }
                    tokio::time::sleep(WAIT_INTERVAL).await;
                }
            }
        }
    }

    /// Explains missing work and includes sync progress when available.
    pub async fn why_waiting(&self, error: &NodeError) -> String {
        let reason = match error {
            NodeError::Status { message, .. } => message.clone(),
            NodeError::Transport(_) => format!(
                "the node at {} does not answer",
                self.base.as_str().trim_end_matches('/')
            ),
            other => other.to_string(),
        };
        match self.sync().await {
            Ok(status) if !status.synced => format!("{reason} ({})", sync_progress(&status)),
            _ => reason,
        }
    }

    pub async fn rates(&self) -> Result<ChainRates, NodeError> {
        self.get("v1/chain/rates").await
    }

    pub async fn mining_template(
        &self,
        chain: &NodeChain,
        payout: &Address,
        tag: &str,
    ) -> Result<MiningTemplate, NodeError> {
        self.template(chain, payout, tag, WORK_TRANSACTIONS as usize)
            .await
    }

    /// A template without transactions, which any number of blocks may carry.
    pub async fn empty_mining_template(
        &self,
        chain: &NodeChain,
        payout: &Address,
        tag: &str,
    ) -> Result<MiningTemplate, NodeError> {
        self.template(chain, payout, tag, 0).await
    }

    async fn template(
        &self,
        chain: &NodeChain,
        payout: &Address,
        tag: &str,
        max_transactions: usize,
    ) -> Result<MiningTemplate, NodeError> {
        let network = chain.consensus_network();
        let request = TemplateRequest {
            payout: &payout.to_text(network.address_network()),
            max_transactions,
        };
        let response = self
            .http
            .post(endpoint(&self.base, "v1/mining/templates"))
            .json(&request)
            .send()
            .await?;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            return Err(NodeError::Throttled(retry_after(&response)));
        }
        let response: TemplateResponse = decode(response).await?;
        let extranonce = crate::fresh_extranonce(tag)?;
        Ok(MiningTemplate::from_response(
            response,
            payout.lock(),
            chain.chain_id,
            network,
            extranonce,
        )?)
    }

    pub async fn submit(
        &self,
        header: &WorkHeader,
        body: &WorkBody,
    ) -> Result<Submission, NodeError> {
        let request = CandidateRequest {
            header_hex: hex::encode(header.encode()),
            body_hex: hex::encode(body.encode()),
        };
        for _ in 0..BUSY_RETRIES {
            let response = self
                .http
                .post(endpoint(&self.base, "v1/mining/candidates"))
                .json(&request)
                .send()
                .await?;
            let status = response.status();
            if status.is_success() {
                let answer: CandidateResponse = decode(response).await?;
                if Hash384::from_hex(&answer.block_id).ok() != Some(header.block_id()) {
                    return Err(NodeError::BlockId);
                }
                return Ok(match answer.status.as_str() {
                    "accepted" => Submission::Accepted,
                    "known" => Submission::Known,
                    other => Submission::Rejected(format!("unexpected status {other}")),
                });
            }
            let throttled =
                (status == StatusCode::TOO_MANY_REQUESTS).then(|| retry_after(&response));
            let error = error_document(response).await?;
            match status {
                StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS => {
                    let wait = throttled.unwrap_or(Duration::from_millis(
                        error.retry_after_millis.unwrap_or(DEFAULT_RETRY_MILLIS),
                    ));
                    tokio::time::sleep(wait.min(Duration::from_secs(2))).await;
                }
                StatusCode::CONFLICT => return Ok(Submission::Stale(error.message)),
                StatusCode::BAD_REQUEST => return Ok(Submission::Rejected(error.message)),
                status => {
                    return Err(NodeError::Status {
                        status,
                        message: error.message,
                    });
                }
            }
        }
        Err(NodeError::Busy)
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, NodeError> {
        let response = self.http.get(endpoint(&self.base, path)).send().await?;
        decode(response).await
    }
}

/// `height 120, no peers` or `height 1200, 340 cuts behind, 3 peers`.
pub fn sync_progress(status: &SyncStatus) -> String {
    if status.peers == 0 {
        return format!("height {}, no peers", status.finalized_height);
    }
    let cuts = if status.behind_by == 1 { "cut" } else { "cuts" };
    let peers = if status.peers == 1 { "peer" } else { "peers" };
    format!(
        "height {}, {} {cuts} behind, {} {peers}",
        status.finalized_height, status.behind_by, status.peers
    )
}

/// A public gateway that offers mining names in seconds how long a client waits.
fn retry_after(response: &reqwest::Response) -> Duration {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(Duration::from_secs(1), Duration::from_secs)
        .min(MAX_THROTTLE)
}

async fn decode<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, NodeError> {
    let status = response.status();
    if status.is_success() {
        let bytes = bounded_body(response, MAX_NODE_REPLY_BYTES).await?;
        return Ok(serde_json::from_slice(&bytes)?);
    }
    Err(NodeError::Status {
        status,
        message: error_document(response).await?.message,
    })
}

async fn bounded_body(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, NodeError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(NodeError::ResponseTooLarge(limit));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(NodeError::ResponseTooLarge(limit));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn error_document(response: reqwest::Response) -> Result<ErrorDocument, NodeError> {
    let status = response.status();
    let bytes = bounded_body(response, MAX_NODE_ERROR_BYTES).await?;
    let text = String::from_utf8_lossy(&bytes);
    let mut error: ErrorDocument = serde_json::from_str(&text).unwrap_or(ErrorDocument {
        message: if text.trim().is_empty() {
            status.to_string()
        } else {
            text.trim().to_owned()
        },
        retry_after_millis: None,
    });
    error.message = error.message.chars().take(MAX_NODE_ERROR_CHARS).collect();
    Ok(error)
}

#[cfg(test)]
#[path = "tests/client.rs"]
mod tests;
