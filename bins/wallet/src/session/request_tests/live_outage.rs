use super::*;
use std::time::Duration;
use tenrai_client_api::{
    AddressBatchRequest, AddressChangesRequest, TransactionStatusBatchRequest,
};
use tenrai_wallet::ServiceError;
use tokio::sync::{mpsc, oneshot};

pub(super) const FUNDS: u128 = 100_000_000_000;
const PAYMENT: u128 = 100_000_000;
const POLL_DEADLINE: Duration = Duration::from_secs(5);

pub(super) struct State {
    address: String,
    pub(super) height: u64,
    /// Paid at `incoming_at` to `incoming_to`, or else to `address` beside its first output:
    /// transaction, atoms and source.
    pub(super) incoming: Vec<(Hash384, u128, &'static str)>,
    pub(super) incoming_at: u64,
    pub(super) incoming_to: Option<String>,
    output: (Hash384, u32, u128),
    transaction: Option<Hash384>,
    pub(super) hold_socket: bool,
    refuse_once: bool,
    refusals: usize,
    bad_signature: bool,
}

pub(super) struct Reply {
    pub(super) document: serde_json::Value,
    pub(super) status: StatusCode,
    pub(super) height: u64,
    pub(super) bad_signature: bool,
}

// Live changes are signed advisories. The fixture certifies the original head.
// Exercise the session's HTTP settlement path during the outage.
pub(super) fn reply(server: &Server, target: &str, body: &[u8]) -> Option<Reply> {
    let mut guard = server.live.lock().unwrap();
    let state = guard.as_mut()?;
    if target == "/v1/transactions"
        || target.starts_with("/v1/transactions/") && target != "/v1/transactions/status"
    {
        return None;
    }
    let mut answer = Reply {
        document: json!({}),
        status: StatusCode::OK,
        height: state.height,
        bad_signature: state.bad_signature && target == "/v1/address/changes",
    };
    if state.refuse_once && target == "/v1/address/changes" {
        state.refuse_once = false;
        state.refusals += 1;
        answer.status = StatusCode::BAD_GATEWAY;
        answer.document = json!({"message":"controlled temporary HTTP read failure"});
        return Some(answer);
    }
    // No changes through this index for the requested address.
    if let Some(address) = target
        .strip_prefix("/v1/address/")
        .and_then(|rest| rest.split_once("/history?"))
        .map(|(address, _)| address)
    {
        assert!(
            address != state.address && address != receiver(state),
            "an address with news changes in pages"
        );
        answer.document = json!({"api_version":1,"address":address,"indexed_height":state.height,
            "history_from":0,"events":[],"next_cursor":null});
        return Some(answer);
    }
    answer.document = match target {
        "/v1/address/changes" => {
            let request: AddressChangesRequest = serde_json::from_slice(body).unwrap();
            let changes = if state.transaction.is_some()
                && request.after_height < state.height
                && request.addresses.contains(&state.address)
            {
                vec![
                    json!({"address":state.address,"finalized_height":state.height,
                    "received":[record(state)],
                    "spent":[{"transaction_id":Hash384([61;48]).to_hex(),"output_index":0}],
                    "balance":state.output.2.to_string(),"utxos":1}),
                ]
            } else if !state.incoming.is_empty()
                && request.after_height < state.incoming_at
                && request
                    .addresses
                    .iter()
                    .any(|address| address == receiver(state))
            {
                let (balance, utxos) = held(state, receiver(state));
                vec![
                    json!({"address":receiver(state),"finalized_height":state.incoming_at,
                    "received":incoming(state),"spent":[],
                    "balance":balance.to_string(),"utxos":utxos}),
                ]
            } else {
                Vec::new()
            };
            json!({"api_version":1,"after_height":request.after_height,
                "indexed_height":state.height,"changes":changes,"resync":[]})
        }
        "/v1/address/balances" => {
            let request: AddressBatchRequest = serde_json::from_slice(body).unwrap();
            let balances = request
                .addresses
                .iter()
                .map(|address| {
                    let (balance, utxos) = held(state, address);
                    json!({"address":address,"balance":balance.to_string(),"utxos":utxos})
                })
                .collect::<Vec<_>>();
            json!({"api_version":1,"indexed_height":state.height,"balances":balances})
        }
        "/v1/address/utxos" => {
            let request: AddressBatchRequest = serde_json::from_slice(body).unwrap();
            let addresses = request
                .addresses
                .iter()
                .map(|address| {
                    let mut records = Vec::new();
                    if address == &state.address {
                        records.push(record(state));
                    }
                    if address == receiver(state) {
                        records.extend(incoming(state));
                    }
                    json!({"address":address,"utxos":records,"truncated":false})
                })
                .collect::<Vec<_>>();
            json!({"api_version":1,"indexed_height":state.height,"addresses":addresses})
        }
        "/v1/mempool/pending" => {
            json!({"api_version":1,"finalized_height":state.height,"entries":[]})
        }
        "/v1/transactions/status" => {
            let request: TransactionStatusBatchRequest = serde_json::from_slice(body).unwrap();
            let statuses = request
                .transaction_ids
                .iter()
                .map(|id| {
                    assert_eq!(Some(id.hash()), state.transaction);
                    json!({"api_version":1,"transaction_id":id,"lifecycle":"finalized",
                    "observed_work":null,"registered_cut":null,
                    "finalized_cut":{"height":state.height,"cut_id":Hash384([4;48]).to_hex(),
                        "state_root":Hash384([5;48]).to_hex(),
                        "validator_set_id":Hash384([6;48]).to_hex()},"failure":null})
                })
                .collect::<Vec<_>>();
            json!({"api_version":1,"statuses":statuses,"unknown":[]})
        }
        _ => panic!("unexpected live fixture request: {target}"),
    };
    Some(answer)
}

fn record(state: &State) -> serde_json::Value {
    json!({"outpoint":{"transaction_id":state.output.0.to_hex(),"output_index":state.output.1},
        "amount":state.output.2.to_string(),"created_finalized_height":if state.transaction.is_some() { state.height } else { 0 },
        "source":if state.transaction.is_some() { "regular" } else { "genesis" }})
}

fn incoming(state: &State) -> Vec<serde_json::Value> {
    state
        .incoming
        .iter()
        .map(|(id, amount, source)| {
            json!({"outpoint":{"transaction_id":id.to_hex(),"output_index":0},
            "amount":amount.to_string(),"created_finalized_height":state.incoming_at,"source":source})
        })
        .collect()
}

fn receiver(state: &State) -> &str {
    state.incoming_to.as_deref().unwrap_or(&state.address)
}

/// What `address` holds: atoms and outputs.
fn held(state: &State, address: &str) -> (u128, usize) {
    let mut held = (0, 0);
    if address == state.address {
        held = (state.output.2, 1);
    }
    if address == receiver(state) {
        held.0 += state
            .incoming
            .iter()
            .map(|(_, amount, _)| amount)
            .sum::<u128>();
        held.1 += state.incoming.len();
    }
    held
}

struct Payment {
    id: Hash384,
    change_index: u32,
    change: u128,
    fee: u128,
}

async fn funded_fixture(hold_socket: bool) -> (Fixture, Session) {
    let fixture = Fixture::new().await;
    fund(&fixture, hold_socket);
    let mut session = fixture.session().await;
    session.account.load_coins(&session.service).await.unwrap();
    assert_eq!(session.available().unwrap(), FUNDS);
    (fixture, session)
}

/// The wallet's first address holds `FUNDS` from the genesis at height 40; returns that address.
pub(super) fn fund(fixture: &Fixture, hold_socket: bool) -> String {
    let wallet = Wallet::open(&fixture.vault, PASSWORD)
        .unwrap()
        .unlock("")
        .unwrap();
    let address = wallet
        .address_at(DerivationPath::DEFAULT)
        .unwrap()
        .to_text(AddressNetwork::Development);
    drop(wallet);
    *fixture.server.live.lock().unwrap() = Some(State {
        address: address.clone(),
        height: 40,
        output: (Hash384([61; 48]), 0, FUNDS),
        incoming: Vec::new(),
        incoming_at: 0,
        incoming_to: None,
        transaction: None,
        hold_socket,
        refuse_once: false,
        refusals: 0,
        bad_signature: false,
    });
    address
}

async fn payment(session: &mut Session, fixture: &Fixture) -> Payment {
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    let rules = Rules::from_profile(profile(), 40).unwrap();
    let coins = session.spendable().unwrap();
    let planned = tenrai_wallet::plan(
        &rules,
        &Request {
            coins: &coins,
            payments: vec![TxOutput {
                amount: PAYMENT,
                lock: SpendLock::BURN,
            }],
            reserved: 0,
            released: 0,
            change: coins[0].lock,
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
        session,
        &rules,
        &planned,
        crate::transfer::Outgoing {
            kind: "burn",
            sent: PAYMENT,
            signers: OperationSigners::none(),
            details: Vec::new(),
            request: None,
        },
    )
    .await
    .unwrap();
    crate::transfer::reserve(session, std::slice::from_ref(&prepared), &operation)
        .await
        .unwrap();
    assert_eq!(session.waiting().count(), 1);
    assert_eq!(session.available().unwrap(), 0);
    let (index, change) = planned
        .body
        .outputs()
        .iter()
        .enumerate()
        .find(|(_, output)| output.lock == coins[0].lock)
        .unwrap();
    assert_eq!(change.amount + PAYMENT + planned.fee, FUNDS);
    Payment {
        id: prepared.id,
        change_index: u32::try_from(index).unwrap(),
        change: change.amount,
        fee: planned.fee,
    }
}

struct Running {
    session: Arc<tokio::sync::Mutex<Session>>,
    events: mpsc::UnboundedReceiver<(&'static str, serde_json::Value)>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

fn follow(session: Session) -> Running {
    let session = Arc::new(tokio::sync::Mutex::new(session));
    let (events, receive) = mpsc::unbounded_channel();
    let sink: crate::live::Sink = Arc::new(move |kind, document| {
        let _ = events.send((kind, serde_json::to_value(document).unwrap()));
    });
    let (_extra, extra) = mpsc::unbounded_channel();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(crate::live::follow_with_refresh_for_test(
        Arc::clone(&session),
        sink,
        extra,
        async {
            let _ = stopped.await;
        },
    ));
    Running {
        session,
        events: receive,
        stop,
        task,
    }
}

async fn recovery_while_disconnected(hold_socket: bool, temporary_http_failure: bool) {
    let (fixture, mut session) = funded_fixture(hold_socket).await;
    let payment = payment(&mut session, &fixture).await;
    let id = payment.id;
    // Serve the signed payment's actual change and consumed input.
    // Their amounts must balance payment, fee and change exactly.
    {
        let mut guard = fixture.server.live.lock().unwrap();
        let state = guard.as_mut().unwrap();
        state.height = 41;
        state.transaction = Some(id);
        state.output = (id, payment.change_index, payment.change);
        state.refuse_once = temporary_http_failure;
    }
    let mut running = follow(session);
    tokio::time::timeout(POLL_DEADLINE, fixture.server.socket_opened.notified())
        .await
        .unwrap();
    tokio::time::timeout(POLL_DEADLINE, async {
        loop {
            let (kind, _) = running.events.recv().await.unwrap();
            assert_ne!(
                kind, "settled",
                "signed advisory JSON cannot substitute a genuine cut proof"
            );
            if running.session.lock().await.account.indexed_height() == 41 {
                break;
            }
        }
    })
    .await
    .unwrap();
    {
        let current = running.session.lock().await;
        assert_eq!(current.account.indexed_height(), 41);
        assert_eq!(
            current.waiting().count(),
            1,
            "an advisory finalized status cannot close its sealed original"
        );
        assert!(!current.reserved().is_empty());
        assert_eq!(current.available().unwrap(), payment.change);
        assert_eq!(current.available().unwrap() + PAYMENT + payment.fee, FUNDS);
        let spendable = current.spendable().unwrap();
        assert_eq!(spendable.len(), 1);
        assert_eq!(spendable[0].outpoint.transaction_id, id);
        assert_eq!(spendable[0].outpoint.output_index, payment.change_index);
        assert_eq!(
            Outbox::load(&current.outbox_path)
                .unwrap()
                .entries(CHAIN, 0)
                .count(),
            1
        );
    }
    assert!(
        !running.task.is_finished(),
        "the same follower must remain running"
    );
    assert_eq!(
        fixture
            .server
            .live
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .refusals,
        usize::from(temporary_http_failure)
    );
    running.stop.send(()).unwrap();
    tokio::time::timeout(POLL_DEADLINE, running.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn http_only_follower_catches_up_without_treating_advisory_finality_as_closure() {
    recovery_while_disconnected(false, false).await;
}

#[tokio::test]
async fn an_incomplete_websocket_handshake_does_not_block_conservative_http_catchup() {
    recovery_while_disconnected(true, false).await;
}

#[tokio::test]
async fn a_temporary_http_read_failure_is_retried_during_socket_backoff() {
    recovery_while_disconnected(false, true).await;
}

#[tokio::test]
async fn outage_polling_stops_on_a_broken_service_signature() {
    let (fixture, session) = funded_fixture(false).await;
    fixture
        .server
        .live
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .bad_signature = true;
    let running = follow(session);
    let result = tokio::time::timeout(POLL_DEADLINE, running.task)
        .await
        .unwrap()
        .unwrap();
    let error = result.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<tenrai_wallet::AccountError>(),
        Some(tenrai_wallet::AccountError::Service(
            ServiceError::Signature
        ))
    ));
    assert_eq!(running.session.lock().await.account.indexed_height(), 40);
}

#[tokio::test]
async fn an_empty_changes_page_still_advances_http_only_wallet_finality() {
    let (fixture, session) = funded_fixture(false).await;
    fixture.server.live.lock().unwrap().as_mut().unwrap().height = 41;
    let mut running = follow(session);
    tokio::time::timeout(POLL_DEADLINE, async {
        loop {
            if running.events.recv().await.unwrap().0 == "resync" {
                break;
            }
        }
    })
    .await
    .unwrap();
    {
        let current = running.session.lock().await;
        assert_eq!(current.account.indexed_height(), 41);
        assert_eq!(current.available().unwrap(), FUNDS);
        assert_eq!(current.waiting().count(), 0);
    }
    assert!(!running.task.is_finished());
    running.stop.send(()).unwrap();
    tokio::time::timeout(POLL_DEADLINE, running.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
