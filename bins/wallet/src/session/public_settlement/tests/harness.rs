use super::{fixture::Proofs, *};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, Response, StatusCode},
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use tenrai_auth::{
    MlDsa65KeygenSeed,
    api_envelope::{
        HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE, ResponseEnvelope,
        ResponseSigner, body_digest,
    },
};
use tenrai_client_api::{
    ApiVersion, Hash384Hex, Network, NodeIdentityHex, NodeInfo, StorageModeName,
};
static NEXT: AtomicU64 = AtomicU64::new(0);
const PASSWORD: &[u8] = b"native-public-journal-test-only";
struct Source {
    delay_posts: AtomicBool,
    replies: Mutex<BTreeMap<String, serde_json::Value>>,
    cut_after_first: Mutex<Option<serde_json::Value>>,
    current: Mutex<Proofs>,
    poison: Mutex<Option<fn(&mut serde_json::Value)>>,
    signer: ResponseSigner,
    posts: AtomicUsize,
    payment_wires: Mutex<Vec<String>>,
    cuts: AtomicUsize,
}
async fn answer(
    State(source): State<Arc<Source>>,
    method: Method,
    OriginalUri(target): OriginalUri,
    headers: HeaderMap,
    request: Bytes,
) -> Response<Body> {
    let path = target.path();
    let proofs = source.current.lock().unwrap().clone();
    let (mut status, mut document) = (
        StatusCode::OK,
        match path {
            "/v1/address/balances" => {
                serde_json::json!({"api_version":1,"indexed_height":proofs.head.height(),"balances":[]})
            }
            "/v1/address/changes" => serde_json::json!({"api_version":1,
                "after_height":serde_json::from_slice::<serde_json::Value>(&request).unwrap()["after_height"],
                "indexed_height":proofs.head.height(),"changes":[],"resync":[]}),
            "/v1/proofs/utxo-presence" => {
                proofs.presence(&serde_json::from_slice(&request).unwrap())
            }
            "/v1/transactions" | "/v1/private/registrations" => {
                if path == "/v1/private/registrations" {
                    let posted: serde_json::Value = serde_json::from_slice(&request).unwrap();
                    assert_eq!(posted["bytes"], hex::encode(&proofs.sent.wire));
                    assert!(proofs.sent.registration_frame().unwrap().is_some());
                } else {
                    let posted: serde_json::Value = serde_json::from_slice(&request).unwrap();
                    source
                        .payment_wires
                        .lock()
                        .unwrap()
                        .push(posted["wire_hex"].as_str().unwrap().to_owned());
                }
                source.posts.fetch_add(1, Ordering::SeqCst);
                serde_json::json!({"message":"uncertain original POST"})
            }
            "/v1/node/info" => serde_json::to_value(node_info(&proofs, &source.signer)).unwrap(),
            _ if path.starts_with("/v1/finality/cuts/") => {
                let previous = source.cuts.fetch_add(1, Ordering::SeqCst);
                if previous > 0 {
                    source
                        .cut_after_first
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| proofs.cut.clone())
                } else {
                    proofs.cut.clone()
                }
            }
            _ => serde_json::json!({"message":"no advisory history is required"}),
        },
    );
    if let Some(reply) = source.replies.lock().unwrap().get(path) {
        document = reply.clone();
    } else if matches!(path, "/v1/transactions" | "/v1/private/registrations") {
        status = StatusCode::GATEWAY_TIMEOUT;
    }
    if status == StatusCode::GATEWAY_TIMEOUT && source.delay_posts.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if path == "/v1/proofs/utxo-presence"
        && let Some(poison) = *source.poison.lock().unwrap()
    {
        poison(&mut document);
    }
    let body = serde_json::to_vec(&document).unwrap();
    let nonce = hex::decode(headers[HEADER_NONCE].to_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signature = source
        .signer
        .sign(&ResponseEnvelope {
            chain_id: proofs.sent.chain_id,
            method: method.as_str(),
            target: &target.to_string(),
            request_digest: body_digest(&request),
            status: status.as_u16(),
            response_digest: body_digest(&body),
            identity: *source.signer.identity(),
            nonce,
            tip_height: proofs.head.height(),
        })
        .unwrap();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header(HEADER_IDENTITY, hex::encode(source.signer.identity()))
        .header(HEADER_NONCE, hex::encode(nonce))
        .header(HEADER_HEIGHT, proofs.head.height().to_string())
        .header(HEADER_SIGNATURE, hex::encode(signature))
        .body(Body::from(body))
        .unwrap()
}
fn node_info(proofs: &Proofs, signer: &ResponseSigner) -> NodeInfo {
    NodeInfo {
        api_version: ApiVersion::V1,
        network: Network::Development,
        chain_id: Hash384Hex::new(proofs.sent.chain_id),
        protocol_version: proofs.head.protocol_version(),
        params_hash: Hash384Hex::new(proofs.head.params_hash()),
        node_version: "fixture".into(),
        identity: NodeIdentityHex::from_bytes(*signer.identity()),
        storage_mode: StorageModeName::Full,
        history_floor: 0,
        address_index_height: Some(proofs.head.height()),
        finalized: proofs.anchor(),
        started_at_millis: 0,
    }
}
pub(crate) struct Harness {
    pub vault: PathBuf,
    pub source: Proofs,
    url: String,
    server: Arc<Source>,
    task: tokio::task::JoinHandle<()>,
    directory: PathBuf,
}
impl Harness {
    pub async fn new(source: Proofs) -> Self {
        Self::with_wallet(|_| source).await
    }
    pub async fn with_wallet(make: impl FnOnce(&Wallet) -> Proofs) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "native-public-closure-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let vault = directory.join("fixture.vault");
        let wallet = Wallet::create(
            &vault,
            PASSWORD,
            tenrai_wallet::MnemonicWords::TwentyFour,
            "",
        )
        .unwrap()
        .into_wallet();
        let source = make(&wallet);
        drop(wallet);
        let server = Arc::new(Source {
            delay_posts: AtomicBool::new(false),
            replies: Mutex::new(BTreeMap::new()),
            cut_after_first: Mutex::new(None),
            current: Mutex::new(source.clone()),
            poison: Mutex::new(None),
            signer: ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([83; 32])),
            posts: AtomicUsize::new(0),
            payment_wires: Mutex::new(Vec::new()),
            cuts: AtomicUsize::new(0),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let router = Router::new().fallback(answer).with_state(server.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            vault,
            source,
            url,
            server,
            task,
            directory,
        }
    }
    pub fn acknowledge(&self, sent: &tenrai_wallet::Sent) {
        use tenrai_client_api::{TransactionLifecycle, TransactionSubmissionReceipt};
        let receipt = TransactionSubmissionReceipt {
            api_version: ApiVersion::V1,
            transaction_id: Hash384Hex::new(sent.transaction_id),
            lifecycle: TransactionLifecycle::Processing,
        };
        self.server.replies.lock().unwrap().insert(
            "/v1/transactions".into(),
            serde_json::to_value(receipt).unwrap(),
        );
    }

    pub fn payment_wires(&self) -> Vec<String> {
        self.server.payment_wires.lock().unwrap().clone()
    }

    pub fn serve_manifest(&self) {
        use tenrai_client_api::{
            AtomAmount, TransactionLimitsDto, TransactionManifest, TransactionMassRulesDto,
        };
        use tenrai_primitives::params::consensus::{
            MAX_TRANSACTION_VALIDITY_CUTS, MAX_TRANSPARENT_PAYLOAD_BYTES,
        };
        let profile = Basis::new().rules.at(self.source.head.height());
        let execution = profile.execution_rules();
        let ledger = execution.ledger();
        let manifest = TransactionManifest {
            api_version: ApiVersion::V1,
            network: Network::Development,
            chain_id: Hash384Hex::new(execution.chain_id()),
            protocol_version: execution.protocol_version(),
            params_hash: Hash384Hex::new(profile.params_hash()),
            ledger_rules_hash: Hash384Hex::new(ledger.hash()),
            finalized: self.source.anchor(),
            transaction_limits: TransactionLimitsDto::try_from_wire(ledger.transaction_limits())
                .unwrap(),
            transaction_mass_rules: TransactionMassRulesDto::from_wire(ledger.mass_rules()),
            minimum_fee_per_mass: AtomAmount::new(ledger.fee_rules().minimum_fee_per_mass),
            max_transaction_mass: execution
                .work_mass()
                .maximum_single_transaction_mass()
                .unwrap(),
            max_transparent_payload_bytes: MAX_TRANSPARENT_PAYLOAD_BYTES as u32,
            max_validity_cuts: MAX_TRANSACTION_VALIDITY_CUTS,
        };
        self.server.replies.lock().unwrap().insert(
            "/v1/transactions/manifest".into(),
            serde_json::to_value(manifest).unwrap(),
        );
    }
    pub fn registration_responses(&self, proofs: &Proofs, alternate_cut: bool) {
        *self.server.replies.lock().unwrap() = proofs.registration_views().into_iter().collect();
        *self.server.cut_after_first.lock().unwrap() = alternate_cut.then(|| proofs.cut.clone());
    }
    pub fn coin_snapshot(
        &self,
        addresses: &[String],
        owner: &str,
        record: tenrai_traidag::UtxoRecord,
    ) {
        self.coin_snapshots(addresses, owner, &[record]);
    }
    pub fn coin_snapshots(
        &self,
        addresses: &[String],
        owner: &str,
        records: &[tenrai_traidag::UtxoRecord],
    ) {
        let height = self.server.current.lock().unwrap().head.height();
        let total = records.iter().map(|record| record.amount()).sum::<u128>();
        let utxos = records.iter().map(|record| serde_json::json!({
            "outpoint":{"transaction_id":record.outpoint().transaction_id.to_hex(),"output_index":record.outpoint().output_index},
            "amount":record.amount().to_string(),"created_finalized_height":record.created_finalized_height(),"source":"regular"}))
            .collect::<Vec<_>>();
        let mut replies = self.server.replies.lock().unwrap();
        replies.insert(
            "/v1/address/balances".into(),
            serde_json::json!({"api_version":1,"indexed_height":height,
            "balances":addresses.iter().map(|address|serde_json::json!({"address":address,
                "balance":if address==owner{total.to_string()}else{"0".into()},
                "utxos":if address==owner{records.len()}else{0}})).collect::<Vec<_>>()}),
        );
        replies.insert(
            "/v1/address/utxos".into(),
            serde_json::json!({"api_version":1,"indexed_height":height,
            "addresses":[{"address":owner,"truncated":false,"utxos":utxos}]}),
        );
    }
    pub fn cuts(&self) -> usize {
        self.server.cuts.load(Ordering::SeqCst)
    }
    pub fn switch_source(&self, proofs: Proofs) {
        *self.server.current.lock().unwrap() = proofs;
    }
    pub fn poison_presence(&self, poison: fn(&mut serde_json::Value)) {
        *self.server.poison.lock().unwrap() = Some(poison);
    }
    pub fn delay_posts(&self) {
        self.server.delay_posts.store(true, Ordering::SeqCst);
    }
    pub async fn post_observed(&self) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.posts() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the peer never received the original POST");
    }
    pub fn posts(&self) -> usize {
        self.server.posts.load(Ordering::SeqCst)
    }
    pub async fn session(&self) -> Session {
        self.try_session().await.unwrap()
    }
    pub async fn try_session(&self) -> Result<Session> {
        let wallet = Wallet::open(&self.vault, PASSWORD)
            .unwrap()
            .unlock("")
            .unwrap();
        let mut service = Service::new(&self.url).unwrap();
        service.pin(tenrai_wallet::Trust {
            identity: *self.server.signer.identity(),
            public_key: Box::new(*self.server.signer.public_key()),
            chain_id: self.source.sent.chain_id,
            network: Network::Development,
        });
        let account = Account::discover(
            &wallet,
            &service,
            AddressNetwork::Development,
            0,
            tenrai_wallet::Scan {
                receive: None,
                change: None,
                gap: 1,
            },
        )
        .await
        .unwrap();
        let info = NodeInfo {
            api_version: ApiVersion::V1,
            network: Network::Development,
            chain_id: Hash384Hex::new(self.source.sent.chain_id),
            protocol_version: self.source.head.protocol_version(),
            params_hash: Hash384Hex::new(self.source.head.params_hash()),
            node_version: "fixture".into(),
            identity: NodeIdentityHex::from_bytes(*self.server.signer.identity()),
            storage_mode: StorageModeName::Full,
            history_floor: 0,
            address_index_height: Some(self.source.head.height()),
            finalized: self.source.anchor(),
            started_at_millis: 0,
        };
        let mut session = Session {
            wallet: crate::signing::SigningWallet::new(wallet),
            service,
            info,
            account,
            incoming: Incoming::default(),
            book: Book::load(&Book::path(&self.vault)).unwrap(),
            ignore_payloads: false,
            sync_wait: None,
            tip: self.source.head.height(),
            vault_file: self.vault.clone(),
            outbox: Outbox::default(),
            outbox_path: Outbox::path(&self.vault),
            resent: BTreeMap::new(),
            refund_ids: BTreeSet::new(),
            refund_points: BTreeSet::new(),
            private_points: BTreeSet::new(),
            private_journal_poison: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            registration_trust: Some(self.source.trust),
            public_state: PublicState::default(),
            public_spend_floor: 0,
            settled_spends: SettledSpends::default(),
        };
        session.reload_private_pending()?;
        session.reload_public_pending()?;
        Ok(session)
    }
}
impl Drop for Harness {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
