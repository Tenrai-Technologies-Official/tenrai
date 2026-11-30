use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::StatusCode,
    response::Response,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tenrai_auth::{
    MlDsa65KeygenSeed,
    api_envelope::{
        ENVELOPE_VERSION, HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE,
        HEADER_VERSION, ResponseEnvelope, ResponseSigner, body_digest,
    },
};
use tenrai_client_api::{
    AddressBalances, AddressBatchRequest, AddressChange, AddressChanges, AddressChangesRequest,
    AddressEvent, AddressEventKind, AddressHistoryPage, AddressUtxoBatch, AddressUtxos,
    AdmissionAnchor, ApiError, ApiErrorCode, ApiErrorReason, ApiVersion, AtomAmount, BalanceEntry,
    FeeEstimate, FeePriority, FeeSuggestion, FinalizedCut, Hash384Hex, InputView, KeyReference,
    KeyReferenceBatch, Mldsa65PublicKeyHex, Network, NodeIdentity, NodeIdentityHex, NodeInfo,
    NodeKeyScheme, ObservedWork, OutPointDto, OutputView, PendingPayment, PendingPayments,
    SpentOutput, StakePositionList, StorageModeName, SyncStatus, TransactionKind,
    TransactionLifecycle, TransactionLimitsDto, TransactionManifest, TransactionMassRulesDto,
    TransactionStatus, TransactionStatusBatch, TransactionStatusBatchRequest,
    TransactionSubmissionReceipt, TransactionSubmissionRequest, TransactionView, UtxoPage,
    UtxoPageAnchor, UtxoRecord, UtxoSource,
};
use tenrai_primitives::{
    Address, AddressNetwork, Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock,
    params::consensus::{MAX_TRANSACTION_VALIDITY_CUTS, MAX_TRANSPARENT_PAYLOAD_BYTES},
};
use tenrai_wallet::Rules;
use tenrai_wire::{
    AnchorInput, Mldsa65KeyResolver, verify_input_authorizations,
    verify_input_authorizations_with_resolver,
};

mod funding;
pub use funding::*;

pub(super) mod real;
pub use real::{start_real, start_real_paid};

mod scratch;
pub use scratch::Scratch;

pub const HEIGHT: u64 = 40;
pub const FUNDED_AT: u64 = 12;
pub const FUNDING: Hash384 = Hash384([0x5a; 48]);
pub const FUNDING_PAYLOAD: &str = "customer 42";
pub const FUNDING_SENDER: &str = "dtrai1sender";
pub const WORK_CONFIRMATIONS: u64 = 58;
pub const CHAIN: Hash384 = Hash384([0x11; 48]);
const WORK: Hash384 = Hash384([0x5d; 48]);

/// A profile folder without a wallet, so a test never opens or changes the developer's own.
pub fn profile() -> PathBuf {
    std::env::temp_dir().join(format!("tenrai-cli-profile-{}", std::process::id()))
}

impl Scratch {
    pub fn vault(&self) -> Vec<String> {
        vec![
            "--file".to_owned(),
            self.file("wallet.vault").display().to_string(),
            "--password-file".to_owned(),
            self.file("password").display().to_string(),
        ]
    }
}

#[derive(Clone)]
pub struct Funding {
    pub address: String,
    pub amount: u128,
    pub transaction_id: Hash384,
    pub output_index: u32,
    pub created_finalized_height: u64,
    pub source: UtxoSource,
}

impl Funding {
    pub fn new(
        address: String,
        amount: u128,
        transaction_id: Hash384,
        output_index: u32,
        created_finalized_height: u64,
    ) -> Self {
        Self {
            address,
            amount,
            transaction_id,
            output_index,
            created_finalized_height,
            source: UtxoSource::Regular,
        }
    }

    /// A genesis allocation of a real chain: created with the chain, at height 0.
    pub fn genesis(address: String, amount: u128, outpoint: tenrai_wire::OutPoint) -> Self {
        Self {
            source: UtxoSource::Genesis,
            ..Self::new(
                address,
                amount,
                outpoint.transaction_id,
                outpoint.output_index,
                0,
            )
        }
    }

    fn plain(address: String, amount: u128) -> Self {
        Self::new(address, amount, FUNDING, 0, FUNDED_AT)
    }
}

pub struct Shared {
    signer: ResponseSigner,
    node_identity: Option<[u8; 32]>,
    manifest: TransactionManifest,
    funded: Option<Funding>,
    additional_funding: Vec<Funding>,
    admission_anchor: Option<AdmissionAnchor>,
    registered_addresses: BTreeSet<String>,
    registered_keys: TestKeyResolver,
    pub pending: Mutex<Vec<PendingPayment>>,
    pub submitted: Mutex<Vec<Vec<u8>>>,
    pooled: Mutex<Vec<Hash384>>,
    /// Submissions answered busy before the next one is taken.
    pub busy_submissions: AtomicU64,
    /// While set, submissions are refused with this conflict.
    pub conflict: Mutex<Option<ApiErrorReason>>,
    pub forge: AtomicBool,
    pub hide_transactions: AtomicBool,
    /// Sync reads answered as catching up before the node counts as synced; `u64::MAX` for ever.
    pub behind_reads: AtomicU64,
    /// The real node behind the fake, which answers the proofs a wallet checks (`real.rs`).
    pub upstream: Mutex<Option<String>>,
}

#[derive(Default)]
struct TestKeyResolver(BTreeMap<SpendLock, [u8; MLDSA65_PUBLIC_KEY_BYTES]>);

impl Mldsa65KeyResolver for TestKeyResolver {
    fn resolve_mldsa65_public_key(
        &self,
        lock: SpendLock,
    ) -> Option<[u8; MLDSA65_PUBLIC_KEY_BYTES]> {
        self.0.get(&lock).copied()
    }
}

pub struct Fake {
    pub url: String,
    pub shared: Arc<Shared>,
}

impl Fake {
    pub fn identity(&self) -> String {
        hex::encode(self.shared.signer.identity())
    }

    /// The transaction that paid the wallet's coin.
    pub fn funding(&self) -> Hash384 {
        self.shared
            .funded
            .as_ref()
            .expect("the fake was started with a funded coin")
            .transaction_id
    }
}

pub async fn start(seed: u8, funded: Option<(String, u128)>) -> Fake {
    serve(
        seed,
        None,
        funded.map(|(address, amount)| Funding::plain(address, amount)),
        Vec::new(),
        manifest(),
        None,
        Vec::new(),
    )
    .await
}

pub async fn start_with_funding_and_manifest(
    seed: u8,
    funding: Funding,
    manifest: TransactionManifest,
) -> Fake {
    serve(
        seed,
        None,
        Some(funding),
        Vec::new(),
        manifest,
        None,
        Vec::new(),
    )
    .await
}

pub async fn start_with_fundings_and_manifest(
    seed: u8,
    fundings: Vec<Funding>,
    manifest: TransactionManifest,
) -> Fake {
    let Some((funding, additional_funding)) = fundings.split_first() else {
        panic!("a multisig test needs at least one funding output");
    };
    serve(
        seed,
        None,
        Some(funding.clone()),
        additional_funding.to_vec(),
        manifest,
        None,
        Vec::new(),
    )
    .await
}

pub async fn start_with_funding_manifest_and_registered_keys(
    seed: u8,
    funding: Funding,
    manifest: TransactionManifest,
    admission_anchor: AdmissionAnchor,
    public_keys: Vec<[u8; MLDSA65_PUBLIC_KEY_BYTES]>,
) -> Fake {
    serve(
        seed,
        None,
        Some(funding),
        Vec::new(),
        manifest,
        Some(admission_anchor),
        public_keys,
    )
    .await
}

pub async fn gateway(seed: u8, node_identity: [u8; 32]) -> Fake {
    serve(
        seed,
        Some(node_identity),
        None,
        Vec::new(),
        manifest(),
        None,
        Vec::new(),
    )
    .await
}

async fn serve(
    seed: u8,
    node_identity: Option<[u8; 32]>,
    funded: Option<Funding>,
    additional_funding: Vec<Funding>,
    manifest: TransactionManifest,
    admission_anchor: Option<AdmissionAnchor>,
    public_keys: Vec<[u8; MLDSA65_PUBLIC_KEY_BYTES]>,
) -> Fake {
    let mut registered_addresses = BTreeSet::new();
    let mut registered_keys = TestKeyResolver::default();
    for public_key in public_keys {
        let lock = SpendLock::for_mldsa65(&public_key);
        registered_addresses.insert(
            Address::from_mldsa65_public_key(&public_key)
                .to_text(manifest.network.address_network()),
        );
        registered_keys.0.insert(lock, public_key);
    }
    let shared = Arc::new(Shared {
        signer: ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([seed; 32])),
        node_identity,
        manifest,
        funded,
        additional_funding,
        admission_anchor,
        registered_addresses,
        registered_keys,
        pending: Mutex::new(Vec::new()),
        submitted: Mutex::new(Vec::new()),
        pooled: Mutex::new(Vec::new()),
        busy_submissions: AtomicU64::new(0),
        conflict: Mutex::new(None),
        forge: AtomicBool::new(false),
        hide_transactions: AtomicBool::new(false),
        behind_reads: AtomicU64::new(0),
        upstream: Mutex::new(None),
    });
    let router = Router::new()
        .fallback(handle)
        .with_state(Arc::clone(&shared));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Fake { url, shared }
}

async fn handle(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let method = request.method().as_str().to_owned();
    let target = request
        .uri()
        .path_and_query()
        .map(|target| target.as_str().to_owned())
        .unwrap_or_default();
    let path = request.uri().path().to_owned();
    let nonce = request
        .headers()
        .get(HEADER_NONCE)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| hex::decode(text).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    let body = to_bytes(request.into_body(), 1 << 20)
        .await
        .unwrap_or_default();
    let upstream = shared.upstream.lock().unwrap().clone();
    let (status, mut bytes) = match upstream {
        Some(upstream) if real::handed_through(&path) => {
            let answer = real::http()
                .request(
                    reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                    format!("{upstream}{target}"),
                )
                .header("content-type", "application/json")
                .body(body.to_vec())
                .send()
                .await
                .unwrap();
            let status = StatusCode::from_u16(answer.status().as_u16()).unwrap();
            (status, answer.bytes().await.unwrap().to_vec())
        }
        _ => {
            let (status, document) = shared.answer(&method, &path, &body);
            (status, serde_json::to_vec(&document).unwrap())
        }
    };
    let mut response = Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if let Some(nonce) = nonce {
        let signature = shared
            .signer
            .sign(&ResponseEnvelope {
                chain_id: shared.manifest.chain_id.hash(),
                method: &method,
                target: &target,
                request_digest: body_digest(&body),
                status: status.as_u16(),
                response_digest: body_digest(&bytes),
                identity: *shared.signer.identity(),
                nonce,
                tip_height: shared.manifest.finalized.height,
            })
            .unwrap();
        response = response
            .header(HEADER_IDENTITY, hex::encode(shared.signer.identity()))
            .header(HEADER_NONCE, hex::encode(nonce))
            .header(HEADER_HEIGHT, shared.manifest.finalized.height.to_string())
            .header(HEADER_SIGNATURE, hex::encode(signature))
            .header(HEADER_VERSION, ENVELOPE_VERSION.to_string());
        if shared.forge.load(Ordering::Relaxed) {
            bytes.push(b' ');
        }
    }
    response.body(Body::from(bytes)).unwrap()
}

fn json(value: impl Serialize) -> (StatusCode, Value) {
    (StatusCode::OK, serde_json::to_value(value).unwrap())
}

fn refuse(status: StatusCode, code: ApiErrorCode, message: &str) -> (StatusCode, Value) {
    (
        status,
        serde_json::to_value(ApiError::new(code, message.to_owned()).unwrap()).unwrap(),
    )
}

fn processing(transaction_id: Hash384Hex) -> TransactionStatus {
    TransactionStatus {
        api_version: ApiVersion::V1,
        transaction_id,
        lifecycle: TransactionLifecycle::Processing,
        observed_work: None,
        registered_cut: None,
        finalized_cut: None,
        failure: None,
    }
}

fn unknown_transaction() -> (StatusCode, Value) {
    refuse(
        StatusCode::NOT_FOUND,
        ApiErrorCode::NotFound,
        "unknown transaction",
    )
}

fn cut(height: u64) -> FinalizedCut {
    FinalizedCut {
        height,
        cut_id: Hash384Hex::new(Hash384([0x21; 48])),
        state_root: Hash384Hex::new(Hash384([0x22; 48])),
        validator_set_id: Hash384Hex::new(Hash384([0x23; 48])),
    }
}
