use super::*;
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, Response, StatusCode},
};
use serde_json::json;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use tenrai_auth::{
    MlDsa65KeygenSeed,
    api_envelope::{
        HEADER_HEIGHT, HEADER_IDENTITY, HEADER_NONCE, HEADER_SIGNATURE, HEADER_VERSION,
        ResponseEnvelope, ResponseSigner, body_digest,
    },
};
use tenrai_client_api::{ApiVersion, Hash384Hex, Network, NodeIdentityHex, StorageModeName};
use tenrai_wallet::{
    Coin, DerivationPath, FeePolicy, MnemonicWords, OperationSigners, Request, Rules, Scan, Trust,
};
use tenrai_wire::TxOutput;

static NEXT: AtomicU64 = AtomicU64::new(0);
const PASSWORD: &[u8] = b"request-recovery-test-only-password";
const CHAIN: Hash384 = Hash384([1; 48]);

struct Server {
    signer: ResponseSigner,
    proofs: public_settlement::tests::fixture::Proofs,
    wires: Mutex<Vec<String>>,
    live: Mutex<Option<live_outage::State>>,
    socket_opened: tokio::sync::Notify,
    socket_release: tokio::sync::Notify,
}

async fn answer(
    State(server): State<Arc<Server>>,
    method: Method,
    OriginalUri(target): OriginalUri,
    headers: HeaderMap,
    request: Bytes,
) -> Response<Body> {
    let target = target.to_string();
    if target == "/v1/ws" {
        let hold = server
            .live
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|state| state.hold_socket);
        server.socket_opened.notify_one();
        if hold {
            server.socket_release.notified().await;
        }
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::empty())
            .unwrap();
    }
    let supplied = proofs::reply(&server, &target, &request)
        .or_else(|| live_outage::reply(&server, &target, &request));
    let document = supplied
        .as_ref()
        .map(|answer| answer.document.clone())
        .unwrap_or_else(|| match target.split('?').next().unwrap() {
            "/v1/address/changes" => json!({"api_version":1,"after_height":0,
            "indexed_height":40,"changes":[],"resync":[]}),
            "/v1/address/balances" => json!({"api_version":1,"indexed_height":40,"balances":[]}),
            _ => json!({"message":"controlled signed refusal"}),
        });
    let status = if let Some(answer) = &supplied {
        answer.status
    } else if target == "/v1/transactions" {
        let value: serde_json::Value = serde_json::from_slice(&request).unwrap();
        let mut wires = server.wires.lock().unwrap();
        wires.push(value["wire_hex"].as_str().unwrap().to_owned());
        if wires.len() == 1 {
            StatusCode::GATEWAY_TIMEOUT
        } else {
            StatusCode::BAD_REQUEST
        }
    } else if target.starts_with("/v1/transactions/") || target.starts_with("/v1/finality/") {
        StatusCode::NOT_FOUND
    } else {
        assert!(
            target.starts_with("/v1/address/"),
            "unexpected fixture request: {target}"
        );
        StatusCode::OK
    };
    let mut response = serde_json::to_vec(&document).unwrap();
    let height = supplied.as_ref().map_or(40, |answer| answer.height);
    let nonce: [u8; 32] = hex::decode(headers[HEADER_NONCE].to_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let signature = server
        .signer
        .sign(&ResponseEnvelope {
            chain_id: CHAIN,
            method: method.as_str(),
            target: &target,
            request_digest: body_digest(&request),
            status: status.as_u16(),
            response_digest: body_digest(&response),
            identity: *server.signer.identity(),
            nonce,
            tip_height: height,
        })
        .unwrap();
    if supplied.as_ref().is_some_and(|answer| answer.bad_signature) {
        response.push(b' '); // The body no longer matches the authenticated digest.
    }
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header(HEADER_IDENTITY, hex::encode(server.signer.identity()))
        .header(HEADER_NONCE, hex::encode(nonce))
        .header(HEADER_HEIGHT, height.to_string())
        .header(HEADER_SIGNATURE, hex::encode(signature))
        .header(HEADER_VERSION, "1")
        .body(Body::from(response))
        .unwrap()
}

struct Fixture {
    directory: PathBuf,
    vault: PathBuf,
    base: String,
    server: Arc<Server>,
    task: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "tenrai_request_retry_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let vault = directory.join("test_only.vault");
        let wallet = Wallet::create(&vault, PASSWORD, MnemonicWords::TwentyFour, "")
            .unwrap()
            .into_wallet();
        let proofs = proofs::new(wallet.lock());
        drop(wallet);
        let server = Arc::new(Server {
            proofs,
            signer: ResponseSigner::new(MlDsa65KeygenSeed::from_bytes([171; 32])),
            wires: Mutex::new(Vec::new()),
            live: Mutex::new(None),
            socket_opened: tokio::sync::Notify::new(),
            socket_release: tokio::sync::Notify::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let router = Router::new().fallback(answer).with_state(server.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            directory,
            vault,
            base,
            server,
            task,
        }
    }

    async fn session(&self) -> Session {
        self.session_with(false).await
    }

    /// Opens a session with a persisted coin cache and the daemon's address gap.
    async fn retained_session(&self) -> Session {
        self.session_with(true).await
    }

    async fn session_with(&self, retained: bool) -> Session {
        let wallet = Wallet::open(&self.vault, PASSWORD)
            .unwrap()
            .unlock("")
            .unwrap();
        let mut service = Service::new(&self.base).unwrap();
        service.pin(Trust {
            identity: *self.server.signer.identity(),
            public_key: Box::new(*self.server.signer.public_key()),
            chain_id: CHAIN,
            network: Network::Development,
        });
        let mut account = Account::discover(
            &wallet,
            &service,
            AddressNetwork::Development,
            0,
            Scan {
                receive: None,
                change: None,
                gap: if retained {
                    tenrai_primitives::params::wallet::GAP_LIMIT
                } else {
                    1
                },
            },
        )
        .await
        .unwrap();
        if retained {
            account
                .retain_cache(&wallet, &service, &self.vault, &fixture_trust())
                .await
                .unwrap();
            account.refresh(&service).await.unwrap();
        } else {
            account.load_coins(&service).await.unwrap();
        }
        account.ensure_complete().unwrap();
        let info = proofs::info(&self.server);
        let outbox_path = Outbox::path(&self.vault);
        let mut session = Session {
            wallet: crate::signing::SigningWallet::new(wallet),
            service,
            info,
            account,
            incoming: Incoming::default(),
            book: Book::load(&Book::path(&self.vault)).unwrap(),
            ignore_payloads: false,
            sync_wait: None,
            tip: 40,
            vault_file: self.vault.clone(),
            outbox: Outbox::default(),
            outbox_path,
            resent: BTreeMap::new(),
            refund_ids: BTreeSet::new(),
            refund_points: BTreeSet::new(),
            private_points: BTreeSet::new(),
            private_journal_poison: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            registration_trust: Some(fixture_trust()),
            public_state: public_settlement::PublicState::default(),
            public_spend_floor: 0,
            settled_spends: SettledSpends::default(),
        };
        session.reload_private_pending().unwrap();
        session.reload_public_pending().unwrap();
        session
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.socket_release.notify_waiters();
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn fixture_trust() -> tenrai_traidag::TrustedGenesisFinalityBundle {
    proofs::trust()
}

fn profile() -> tenrai_traidag::ConsensusProfile {
    fixture_trust().rules().at(40)
}

#[tokio::test]
async fn signed_refusal_after_an_unknown_submission_never_releases_the_original_request() {
    let fixture = Fixture::new().await;
    let mut session = fixture.session().await;
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    let rules = Rules::from_profile(profile(), 40).unwrap();
    let coin = Coin {
        outpoint: OutPoint {
            transaction_id: Hash384([61; 48]),
            output_index: 0,
        },
        amount: 100_000_000_000,
        lock: session.wallet.get().unwrap().lock(),
        path: DerivationPath::DEFAULT,
    };
    let planned = tenrai_wallet::plan(
        &rules,
        &Request {
            coins: &[coin],
            payments: vec![TxOutput {
                amount: 100_000_000,
                lock: SpendLock::BURN,
            }],
            reserved: 0,
            released: 0,
            change: coin.lock,
            policy: FeePolicy::PerMass(rules.minimum_fee_per_mass()),
            payload: Vec::new(),
            operation: None,
            valid_from: 40,
            sweep: None,
            subtract_fee: false,
        },
    )
    .unwrap();
    let prepared = crate::transfer::prepare_verified(
        &mut session,
        &rules,
        &planned,
        crate::transfer::Outgoing {
            kind: "burn",
            sent: 100_000_000,
            signers: OperationSigners::none(),
            details: Vec::new(),
            request: Some("permanent_payment".to_owned()),
        },
    )
    .await
    .unwrap();
    session
        .begin_public_request(
            Some("permanent_payment"),
            crate::transfer::PublicIntent::burn("1", "minimum").unwrap(),
            None,
        )
        .unwrap();
    crate::transfer::reserve(&mut session, std::slice::from_ref(&prepared), &operation)
        .await
        .unwrap();
    let first = crate::transfer::send_reserved(&mut session, &prepared, &operation)
        .await
        .unwrap_err();
    assert!(
        first
            .downcast_ref::<crate::transfer::OutcomeUnknown>()
            .is_some()
    );
    let recovery = session
        .public_request_recovery("permanent_payment")
        .unwrap()
        .unwrap();
    let original = recovery
        .iter()
        .map(|entry| match entry {
            crate::private_pending::PublicRecovery::Active(sent) => sent.clone(),
            _ => panic!("a live unknown submission must retain its original bytes"),
        })
        .collect::<Vec<_>>();
    assert_eq!(original.len(), 1);
    assert_eq!(session.waiting().count(), 1);
    let refused = crate::transfer::send_reserved(&mut session, &prepared, &operation)
        .await
        .unwrap_err();
    assert!(
        refused
            .downcast_ref::<crate::transfer::OutcomeUnknown>()
            .is_some()
    );
    assert_eq!(
        session.waiting().count(),
        1,
        "even a signed 400 after POST never releases original holds"
    );
    assert_eq!(
        session
            .public_request_recovery("permanent_payment")
            .unwrap()
            .unwrap()
            .iter()
            .map(|entry| match entry {
                crate::private_pending::PublicRecovery::Active(sent) => sent.clone(),
                _ => panic!("unproven original was compacted"),
            })
            .collect::<Vec<_>>(),
        original
    );
    drop(session);
    let mut session = fixture.session().await;
    session
        .begin_public_request(
            Some("permanent_payment"),
            crate::transfer::PublicIntent::burn("1", "minimum").unwrap(),
            None,
        )
        .unwrap();
    assert!(
        crate::transfer::earlier(&mut session, Some("permanent_payment"), &operation)
            .await
            .unwrap_err()
            .downcast_ref::<crate::transfer::OutcomeUnknown>()
            .is_some()
    );
    let captured = fixture.server.wires.lock().unwrap().clone();
    assert_eq!(captured.len(), 3);
    assert!(
        captured
            .iter()
            .all(|wire| *wire == hex::encode(&original[0].wire))
    );
    assert_eq!(session.waiting().count(), 1);
    for tip in [original[0].valid_until, original[0].valid_until + 1] {
        session.tip = tip;
        assert!(
            crate::transfer::earlier(&mut session, Some("permanent_payment"), &operation)
                .await
                .unwrap_err()
                .downcast_ref::<crate::transfer::OutcomeUnknown>()
                .is_some()
        );
        assert_eq!(
            fixture.server.wires.lock().unwrap().len(),
            3,
            "an expiry locator never creates a later signed payment or proof of outcome"
        );
        assert_eq!(
            session.waiting().count(),
            1,
            "a cached tip cannot certify closure"
        );
        assert_eq!(
            session
                .public_request_recovery("permanent_payment")
                .unwrap()
                .unwrap()
                .iter()
                .map(|entry| match entry {
                    crate::private_pending::PublicRecovery::Active(sent) => sent.clone(),
                    _ => panic!("unproven original was compacted"),
                })
                .collect::<Vec<_>>(),
            original
        );
    }
    drop(operation);
    drop(session);
}

mod live_outage;

mod retained_cache;

mod archive_scope;

mod private_pending;

mod signed_exports;

mod proofs;
