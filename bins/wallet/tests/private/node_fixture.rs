//! Mock service for testing wallet validation independently of response signatures.

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::StatusCode,
    response::Response,
};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tenrai_auth::api_envelope::{
    HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE, ResponseEnvelope,
    ResponseSigner, body_digest,
};
use tenrai_primitives::Hash384;

/// Response override for the next requests.
#[derive(Clone, Debug, Default)]
pub enum Lie {
    #[default]
    None,
    /// The head of the anchor names another state root.
    ChangedHead,
    /// The state of the anchor is another one.
    ChangedState,
    /// One byte of the proof of finality differs.
    ChangedFinalityProof,
    /// It serves no proof of finality.
    NoFinalityProof,
    /// It leaves the last note out of the log.
    HiddenNote,
    /// One byte of a capsule differs.
    ChangedCapsule,
    /// It serves the first note page only as far as this leaf, and then nothing.
    NotesEndAt(u64),
    /// Omit a spend from every source.
    HiddenSpend,
    /// It leaves one nullifier out of the proven pages, but the rows are honest.
    HiddenSpendInProofOnly,
    /// It answers as it did at an earlier cut: this anchor and this proof.
    OlderAnchor { anchor: Vec<u8>, proof: Vec<u8> },
}

struct Liar {
    upstream: SocketAddr,
    signer: ResponseSigner,
    chain_id: Hash384,
    lie: Mutex<Lie>,
    seen: Mutex<Vec<String>>,
    http: reqwest::Client,
}

#[derive(Clone)]
pub struct LyingNode {
    pub url: String,
    liar: Arc<Liar>,
}

impl LyingNode {
    pub async fn start(upstream: SocketAddr, signer: ResponseSigner, chain_id: Hash384) -> Self {
        tenrai_transport::install_pinned_provider().unwrap();
        let liar = Arc::new(Liar {
            upstream,
            signer,
            chain_id,
            lie: Mutex::new(Lie::None),
            seen: Mutex::new(Vec::new()),
            http: reqwest::Client::new(),
        });
        let router = Router::new()
            .fallback(forward)
            .with_state(Arc::clone(&liar));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self { url, liar }
    }

    pub fn lie(&self, lie: Lie) {
        *self.liar.lie.lock().unwrap() = lie;
    }

    pub fn clear_seen(&self) {
        self.liar.seen.lock().unwrap().clear();
    }

    /// The requests so far whose target starts with `prefix`.
    pub fn seen(&self, prefix: &str) -> Vec<String> {
        self.liar
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|target| target.starts_with(prefix))
            .cloned()
            .collect()
    }
}

fn flip_hex(text: &mut String, at: usize) {
    let mut bytes = hex::decode(text.as_str()).unwrap();
    let position = at.min(bytes.len() - 1);
    bytes[position] ^= 1;
    *text = hex::encode(bytes);
}

fn flip_field(document: &mut Value, field: &str, at: usize) {
    let mut text = document[field].as_str().unwrap().to_owned();
    flip_hex(&mut text, at);
    document[field] = json!(text);
}

fn without_first_nullifier(document: &mut Value, field: &str) {
    if let Some(rows) = document[field].as_array_mut()
        && !rows.is_empty()
    {
        rows.remove(0);
    }
}

/// A proof of spends without its first row, the nodes still there.
fn without_first_proven_row(document: &mut Value) {
    let bytes = hex::decode(document["proof"].as_str().unwrap()).unwrap();
    let rows = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    if rows == 0 {
        return;
    }
    let mut changed = (rows - 1).to_be_bytes().to_vec();
    changed.extend_from_slice(&bytes[4 + 48..]);
    document["proof"] = json!(hex::encode(changed));
}

fn lied(
    lie: &Lie,
    path: &str,
    target: &str,
    status: StatusCode,
    body: &[u8],
) -> Option<(StatusCode, Vec<u8>)> {
    let parsed = |body: &[u8]| serde_json::from_slice::<Value>(body).unwrap();
    let encoded = |document: Value| (StatusCode::OK, serde_json::to_vec(&document).unwrap());
    let not_found = || {
        let error = json!({"api_version": "v1", "code": "not_found", "message": "this node holds no such thing"});
        (StatusCode::NOT_FOUND, serde_json::to_vec(&error).unwrap())
    };
    if !status.is_success() {
        return None;
    }
    match (lie, path) {
        (Lie::ChangedHead, "/v1/private/anchor") => {
            let mut document = parsed(body);
            flip_field(&mut document, "head", 120);
            Some(encoded(document))
        }
        (Lie::ChangedState, "/v1/private/anchor") => {
            let mut document = parsed(body);
            flip_field(&mut document, "state", 60);
            Some(encoded(document))
        }
        (Lie::ChangedFinalityProof, _) if path.starts_with("/v1/finality/cuts/") => {
            let mut document = parsed(body);
            flip_field(&mut document, "proof", 400);
            Some(encoded(document))
        }
        (Lie::NoFinalityProof, _) if path.starts_with("/v1/finality/cuts/") => Some(not_found()),
        (Lie::HiddenNote, "/v1/private/notes") => {
            let mut document = parsed(body);
            let rows = document["notes"].as_array_mut().unwrap();
            rows.pop();
            Some(encoded(document))
        }
        (Lie::ChangedCapsule, "/v1/private/notes") => {
            let mut document = parsed(body);
            if let Some(row) = document["notes"].as_array_mut().unwrap().first_mut() {
                flip_field(row, "capsule", 200);
            }
            Some(encoded(document))
        }
        (Lie::NotesEndAt(leaf), "/v1/private/notes") => {
            let from: u64 = target
                .split(['?', '&'])
                .find_map(|part| part.strip_prefix("from="))
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            if from >= *leaf {
                return Some(not_found());
            }
            let mut document = parsed(body);
            let rows = document["notes"].as_array_mut().unwrap();
            rows.truncate((*leaf - from) as usize);
            Some(encoded(document))
        }
        (Lie::HiddenSpend, "/v1/private/nullifiers" | "/v1/private/nullifier-keys") => {
            let mut document = parsed(body);
            let field = if path.ends_with("-keys") {
                "keys"
            } else {
                "nullifiers"
            };
            without_first_nullifier(&mut document, field);
            Some(encoded(document))
        }
        (Lie::HiddenSpend | Lie::HiddenSpendInProofOnly, "/v1/private/nullifier-updates") => {
            let mut document = parsed(body);
            without_first_proven_row(&mut document);
            Some(encoded(document))
        }
        (Lie::OlderAnchor { anchor, .. }, "/v1/private/anchor") => {
            Some((StatusCode::OK, anchor.clone()))
        }
        (Lie::OlderAnchor { proof, .. }, _) if path.starts_with("/v1/finality/cuts/") => {
            Some((StatusCode::OK, proof.clone()))
        }
        _ => None,
    }
}

async fn forward(State(liar): State<Arc<Liar>>, request: Request) -> Response {
    let method = request.method().clone();
    let target = request
        .uri()
        .path_and_query()
        .map(|target| target.as_str().to_owned())
        .unwrap_or_default();
    let path = request.uri().path().to_owned();
    let nonce = request.headers().get(HEADER_NONCE).cloned();
    let content_type = request.headers().get("content-type").cloned();
    let body = to_bytes(request.into_body(), 8 << 20)
        .await
        .unwrap_or_default();
    liar.seen.lock().unwrap().push(target.clone());

    let mut upstream = liar
        .http
        .request(method.clone(), format!("http://{}{target}", liar.upstream))
        .body(body.clone());
    if let Some(nonce) = &nonce {
        upstream = upstream.header(HEADER_NONCE, nonce.clone());
    }
    if let Some(content_type) = &content_type {
        upstream = upstream.header("content-type", content_type.clone());
    }
    let answer = upstream.send().await.unwrap();
    let status = answer.status();
    let headers = answer.headers().clone();
    let answered = answer.bytes().await.unwrap().to_vec();

    let lie = liar.lie.lock().unwrap().clone();
    let (status, bytes, resigned) = match lied(&lie, &path, &target, status, &answered) {
        Some((status, bytes)) => (status, bytes, true),
        None => (status, answered, false),
    };
    let mut response = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    for name in [
        HEADER_IDENTITY,
        HEADER_NONCE,
        HEADER_HEIGHT,
        tenrai_auth::api_envelope::HEADER_VERSION,
    ] {
        if let Some(value) = headers.get(name) {
            response = response.header(name, value.clone());
        }
    }
    if resigned {
        if let Some(nonce) = nonce
            .as_ref()
            .and_then(|value| value.to_str().ok())
            .and_then(|text| hex::decode(text).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        {
            let height = headers
                .get(HEADER_HEIGHT)
                .and_then(|value| value.to_str().ok())
                .and_then(|text| text.parse().ok())
                .unwrap_or(0);
            let signature = liar
                .signer
                .sign(&ResponseEnvelope {
                    chain_id: liar.chain_id,
                    method: method.as_str(),
                    target: &target,
                    request_digest: body_digest(&body),
                    status: status.as_u16(),
                    response_digest: body_digest(&bytes),
                    identity: *liar.signer.identity(),
                    nonce,
                    tip_height: height,
                })
                .unwrap();
            response = response
                .header(HEADER_IDENTITY, hex::encode(liar.signer.identity()))
                .header(HEADER_NONCE, hex::encode(nonce))
                .header(HEADER_HEIGHT, height.to_string())
                .header(HEADER_SIGNATURE, hex::encode(signature))
                .header(
                    tenrai_auth::api_envelope::HEADER_VERSION,
                    tenrai_auth::api_envelope::ENVELOPE_VERSION.to_string(),
                );
        }
    } else if let Some(value) = headers.get(HEADER_SIGNATURE) {
        response = response.header(HEADER_SIGNATURE, value.clone());
    }
    response.body(Body::from(bytes)).unwrap()
}
