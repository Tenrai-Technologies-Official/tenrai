use crate::printable;
use reqwest::{Client, Method, Response, header::HeaderMap};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeSet,
    net::IpAddr,
    time::{Duration, Instant},
};
use tenrai_auth::{
    ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES,
    api_envelope::{
        HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE, NODE_IDENTITY_BYTES,
        REQUEST_NONCE_BYTES, ResponseEnvelope, body_digest, fresh_nonce, node_identity, verify,
    },
};
use tenrai_client_api::{
    AddressBalances, AddressBatchRequest, AddressChanges, AddressChangesRequest,
    AddressHistoryPage, AddressUtxoBatch, AdmissionAnchor, ApiErrorReason, ApiVersion, EpochInfo,
    FeeEstimate, FinalityBridge, FinalizedCutProofAnswer, FinalizedUtxoProofRequest,
    FinalizedUtxoProofResponse, Hash384Hex, KeyReferenceBatch, MAX_ADDRESS_BATCH,
    MAX_STAKE_POSITION_PAGE_LIMIT, MAX_STATUS_BATCH, Network, NodeIdentity, NodeInfo,
    PendingPayments, PrivateAnchor, PrivateNotePage, PrivateNullifierKeyPage, PrivateNullifierPage,
    PrivateNullifierUpdate, PrivateRecordPage, PrivateStatement, PrivateSubmission,
    PrivateSubmissionReceipt, PrivateTransferStatus, StakePositionList, StakingEstimate,
    SyncStatus, TransactionManifest, TransactionStatus, TransactionStatusBatch,
    TransactionStatusBatchRequest, TransactionSubmissionReceipt, TransactionSubmissionRequest,
    TransactionView, UnbondingPositions, UtxoPage, ValidatorDetail, ValidatorList,
};
use tenrai_primitives::Hash384;
use thiserror::Error;
use url::Url;

mod private;
mod public_settlement;
pub(crate) use private::*;
pub use private::{RegistrationExecutionVerifier, StatementExecutionVerifier};
mod finality_budget;
pub use finality_budget::FinalityPollBudget;
pub use public_settlement::{
    PublicClosureOutcome, PublicSendVerifier, VerifiedPublicClosure, VerifiedPublicConflict,
    VerifiedPublicHead,
};

const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_MESSAGE_CHARS: usize = 512;
const BUSY_ATTEMPTS: u32 = 5;
const BUSY_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BUSY_BACKOFF: Duration = Duration::from_secs(2);
/// A busy service asking for a longer pause gets its refusal reported instead.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(10);

/// Key registrations observed at one finalized admission anchor.
///
/// A caller that builds a referenced witness must bind this anchor to the
/// finalized state from which it selected its inputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisteredKeyAvailability {
    pub admission_anchor: AdmissionAnchor,
    pub addresses: BTreeSet<String>,
}

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("the service URL must be an HTTP(S) address without credentials, query or fragment")]
    Url,
    #[error("a service outside this machine must use HTTPS")]
    RemotePlaintext,
    #[error("post-quantum TLS configuration failed: {0}")]
    Transport(#[from] tenrai_transport::TransportError),
    #[error("the service could not be reached: {0}")]
    Unreachable(String),
    #[error("the service answer is larger than {MAX_RESPONSE_BYTES} bytes")]
    TooLarge,
    #[error("the service answered {status}: {message}")]
    Refused {
        status: u16,
        message: String,
        authenticated: bool,
        retry_after: Option<Duration>,
        /// Transaction refusal reason parsed from HTTP 409.
        reason: Option<ApiErrorReason>,
    },
    #[error(
        "the service answer is not the expected document; it may run another version than this wallet: {0}"
    )]
    Document(String),
    #[error("the answer is not signed ({0} missing)")]
    Unsigned(&'static str),
    #[error("the answer was signed by another service than the pinned one")]
    Stranger,
    #[error("the answer's signature is invalid")]
    Signature,
    #[error("the service key does not match the identity it claims")]
    Identity,
    #[error("operating system randomness is unavailable")]
    Randomness,
}

impl ServiceError {
    pub const fn is_busy(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                status: 429 | 503,
                ..
            }
        )
    }

    /// Nothing was taken, for the first send of a transaction. Busy answers mean the same, so
    /// the retries in `submit` keep it first; the gateway answers 504 when the node may hold it.
    /// A send repeated after an unknown outcome must not use this, and a missing input needs
    /// `may_be_its_own_spend` checked first.
    pub const fn is_definite_submission_rejection(&self) -> bool {
        match self {
            Self::Refused {
                status,
                authenticated: true,
                reason,
                ..
            } => {
                let status = *status;
                (status >= 400 && status <= 499 && !matches!(status, 408 | 409 | 425 | 429))
                    || (status == 409
                        && matches!(
                            reason,
                            Some(ApiErrorReason::InputPooled | ApiErrorReason::InputMissing)
                        ))
            }
            _ => false,
        }
    }

    /// An input missing from the finalized UTXO set may be one an earlier copy of this very
    /// transaction spent, whose answer was lost; its status tells before the send is given up.
    pub const fn may_be_its_own_spend(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                status: 409,
                reason: Some(ApiErrorReason::InputMissing),
                ..
            }
        )
    }

    /// The node already holds this very transaction, so a send of it counts as submitted.
    pub const fn is_already_pooled(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                status: 409,
                authenticated: true,
                reason: Some(ApiErrorReason::AlreadyPooled),
                ..
            }
        )
    }

    /// Worth asking again later.
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Unreachable(_)) || self.is_busy()
    }

    /// The pause a refusing service asked for with `Retry-After` or `retry_after_millis`.
    pub const fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Refused { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Trust {
    pub identity: [u8; NODE_IDENTITY_BYTES],
    pub public_key: Box<[u8; ML_DSA65_PUBLIC_KEY_BYTES]>,
    pub chain_id: Hash384,
    pub network: Network,
}

impl Trust {
    pub fn identity_hex(&self) -> String {
        hex::encode(self.identity)
    }
}

#[derive(Clone)]
pub struct Service {
    http: Client,
    base: Url,
    trust: Option<Trust>,
}

impl Service {
    pub fn new(url: &str) -> Result<Self, ServiceError> {
        let mut base = Url::parse(url.trim()).map_err(|_| ServiceError::Url)?;
        if !matches!(base.scheme(), "http" | "https")
            || base.host_str().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(ServiceError::Url);
        }
        let host = base.host_str().expect("validated URL has a host");
        if base.scheme() == "http" && !is_loopback_host(host) {
            return Err(ServiceError::RemotePlaintext);
        }
        let path = base.path().trim_end_matches('/').to_owned();
        base.set_path(&path);
        let http = tenrai_transport::http_client_builder()?
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| ServiceError::Unreachable(error.to_string()))?;
        Ok(Self {
            http,
            base,
            trust: None,
        })
    }

    pub fn key(&self) -> String {
        self.base.as_str().trim_end_matches('/').to_owned()
    }

    pub fn encrypted(&self) -> bool {
        self.base.scheme() == "https" || self.base.host_str().is_some_and(is_loopback_host)
    }

    pub fn socket_url(&self) -> Url {
        let mut url = self.endpoint("/v1/ws");
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        let _ = url.set_scheme(scheme);
        url
    }

    pub fn trust(&self) -> Option<&Trust> {
        self.trust.as_ref()
    }

    pub fn pin(&mut self, trust: Trust) {
        self.trust = Some(trust);
    }

    pub async fn read_identity(&self) -> Result<Trust, ServiceError> {
        let identity: NodeIdentity = self
            .call(Method::GET, "/v1/node/identity", &[], None, false)
            .await?;
        let public_key = Box::new(*identity.public_key.as_bytes());
        if node_identity(&public_key) != *identity.identity.as_bytes() {
            return Err(ServiceError::Identity);
        }
        Ok(Trust {
            identity: *identity.identity.as_bytes(),
            public_key,
            chain_id: identity.chain_id.hash(),
            network: identity.network,
        })
    }

    fn endpoint(&self, path: &str) -> Url {
        let mut url = self.base.clone();
        url.set_path(&format!("{}{path}", self.base.path().trim_end_matches('/')));
        url
    }

    /// Retries a busy answer a few times, pausing at least as long as the service asks.
    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Vec<u8>>,
        signed: bool,
    ) -> Result<T, ServiceError> {
        let mut delay = BUSY_BACKOFF;
        for _ in 1..BUSY_ATTEMPTS {
            match self
                .attempt(method.clone(), path, query, body.clone(), signed)
                .await
            {
                Err(error) if error.is_busy() => {
                    let Some(wait) = pause(&error, delay) else {
                        return Err(error);
                    };
                    tracing::debug!(
                        "{method} {path}: the service is busy, asking again in {} ms",
                        wait.as_millis()
                    );
                    tokio::time::sleep(wait).await;
                    delay = (delay * 2).min(MAX_BUSY_BACKOFF);
                }
                answer => return answer,
            }
        }
        self.attempt(method, path, query, body, signed).await
    }

    async fn attempt<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Vec<u8>>,
        signed: bool,
    ) -> Result<T, ServiceError> {
        let mut url = self.endpoint(path);
        if !query.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query.iter().map(|(key, value)| (*key, value.as_str())));
        }
        let nonce = match (signed, &self.trust) {
            (true, Some(_)) => Some(fresh_nonce().map_err(|_| ServiceError::Randomness)?),
            _ => None,
        };
        let mut request = self
            .http
            .request(method.clone(), url.clone())
            .header("accept", "application/json");
        if let Some(nonce) = nonce {
            request = request.header(HEADER_NONCE, hex::encode(nonce));
        }
        if let Some(body) = &body {
            request = request
                .header("content-type", "application/json")
                .body(body.clone());
        }
        let started = Instant::now();
        let response = request.send().await.map_err(|error| {
            tracing::debug!("{method} {path} failed: {error}");
            ServiceError::Unreachable(error.to_string())
        })?;
        let status = response.status().as_u16();
        tracing::debug!(
            "{method} {path} answered {status} in {} ms",
            started.elapsed().as_millis()
        );
        let headers = response.headers().clone();
        let bytes = read_bounded(response).await?;
        let success = (200..300).contains(&status);
        let authenticated = if let (Some(nonce), Some(trust)) = (nonce, &self.trust) {
            let answer = Answer {
                method: method.as_str(),
                url: &url,
                request: body.as_deref().unwrap_or_default(),
                status,
                body: &bytes,
                headers: &headers,
            };
            let verified = verify_answer(trust, &self.base, &answer, nonce);
            if success {
                verified?;
                true
            } else {
                verified.is_ok()
            }
        } else {
            false
        };
        if !success {
            let document = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
            let message = document
                .as_ref()
                .and_then(|value| {
                    value["message"].as_str().map(|text| {
                        printable(&text.chars().take(MAX_MESSAGE_CHARS).collect::<String>())
                    })
                })
                .unwrap_or_else(|| "no reason given".to_owned());
            return Err(ServiceError::Refused {
                status,
                message,
                authenticated,
                retry_after: retry_after(document.as_ref(), &headers),
                reason: refusal_reason(document.as_ref()),
            });
        }
        let json = headers
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return Err(ServiceError::Document(
                "the service did not answer with JSON".to_owned(),
            ));
        }
        serde_json::from_slice(&bytes).map_err(|error| ServiceError::Document(error.to_string()))
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T, ServiceError> {
        self.call(Method::GET, path, query, None, true).await
    }

    async fn post<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ServiceError> {
        self.post_with_query(path, &[], body).await
    }

    async fn post_with_query<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        query: &[(&str, String)],
        body: &B,
    ) -> Result<T, ServiceError> {
        let body =
            serde_json::to_vec(body).map_err(|error| ServiceError::Document(error.to_string()))?;
        self.call(Method::POST, path, query, Some(body), true).await
    }

    pub async fn info(&self) -> Result<NodeInfo, ServiceError> {
        self.get("/v1/node/info", &[]).await
    }

    /// Whether the node behind the service has caught up with its peers.
    pub async fn sync(&self) -> Result<SyncStatus, ServiceError> {
        self.get("/v1/node/sync", &[]).await
    }

    pub async fn manifest(&self) -> Result<TransactionManifest, ServiceError> {
        self.get("/v1/transactions/manifest", &[]).await
    }

    /// Authenticated height-zero cut identity, including on a pruned service.
    pub async fn genesis_cut(&self) -> Result<tenrai_client_api::FinalizedCut, ServiceError> {
        let view: tenrai_client_api::CutView = self.get("/v1/cuts/0", &[]).await?;
        if view.cut.height != 0 || view.cut.cut_id.hash() == Hash384::ZERO {
            return Err(ServiceError::Document(
                "genesis cut answered an invalid height or identity".into(),
            ));
        }
        Ok(view.cut)
    }

    pub async fn fee_estimate(&self) -> Result<FeeEstimate, ServiceError> {
        self.get("/v1/fees/estimate", &[]).await
    }

    pub async fn utxos(&self, addresses: &[String]) -> Result<AddressUtxoBatch, ServiceError> {
        self.post("/v1/address/utxos", &batch(addresses)).await
    }

    pub async fn utxo_page(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError> {
        self.get(
            &format!("/v1/address/{address}/utxos"),
            &paged(limit, cursor),
        )
        .await
    }

    /// Each moving keyset page reports its current anchor; an old snapshot is never pinned.
    pub async fn utxo_page_after(
        &self,
        address: &str,
        after: Option<&str>,
        limit: u16,
    ) -> Result<UtxoPage, ServiceError> {
        let mut query = vec![("limit", limit.to_string())];
        if let Some(after) = after {
            if after.len() != 104
                || !after
                    .bytes()
                    .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
            {
                return Err(ServiceError::Document(
                    "moving after is not a canonical outpoint".into(),
                ));
            }
            query.push(("after", after.to_owned()));
        }
        self.get(&format!("/v1/address/{address}/utxos"), &query)
            .await
    }

    /// One bounded ascending event range; later finalized cuts never extend the requested target.
    pub async fn history_range(
        &self,
        address: &str,
        after: u64,
        target: u64,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<AddressHistoryPage, ServiceError> {
        if target < after {
            return Err(ServiceError::Document(
                "history target precedes its lower bound".into(),
            ));
        }
        let mut query = vec![
            ("after_height", after.to_string()),
            ("at_height", target.to_string()),
            ("limit", limit.to_string()),
        ];
        if let Some(cursor) = cursor {
            query.push(("cursor", cursor.to_owned()));
        }
        self.get(&format!("/v1/address/{address}/history"), &query)
            .await
    }

    /// Reads and locally verifies only the requested finalized outputs. A known
    /// output remains redeemable even when unrelated dust exceeds a page scan.
    pub async fn finalized_utxo_records(
        &self,
        request: &FinalizedUtxoProofRequest,
    ) -> Result<Vec<tenrai_traidag::UtxoRecord>, ServiceError> {
        request
            .validate()
            .map_err(|error| ServiceError::Document(error.to_string()))?;
        let trust = self.trust.as_ref().ok_or_else(|| {
            ServiceError::Document(
                "pin the service identity before requesting finalized output proofs".to_owned(),
            )
        })?;
        let response: FinalizedUtxoProofResponse = self.post("/v1/proofs/utxos", request).await?;
        verify_finalized_utxo_response(trust, request, &response)
    }

    pub async fn balances(&self, addresses: &[String]) -> Result<AddressBalances, ServiceError> {
        self.post("/v1/address/balances", &batch(addresses)).await
    }
}

#[cfg(test)]
mod tests;
