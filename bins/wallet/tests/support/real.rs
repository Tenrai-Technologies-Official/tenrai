//! Provide real development-chain finality and UTXO proofs to the test HTTP server.

use super::*;
use std::net::SocketAddr;
use tenrai_auth::ML_DSA65_SIGNING_RANDOMNESS_BYTES;
use tenrai_mining::{
    TenQContext, TenQMode,
    node::{NodeClient, Submission},
};
use tenrai_node::{
    CutEngine, EngineLock, NodeHost, RpcLimits, TraiDagChainStore, TraiDagManifest,
    development_seats, serve_traidag_http_with_mining_control,
};
use tenrai_traidag::{GenesisAllocation, GenesisAllocationManifest};
use tenrai_wire::{
    OpaquePayload, OutPoint, SPEND_CONTEXT, TransactionBody, TransactionType, TxOutput,
    WireTransaction, Witness,
};

/// The sender of a paid coin; only these tests' genesis funds it.
const SENDER_SEED: [u8; 32] = [0x46; 32];
/// Remaining sender funds reserved for fees.
const SENDER_SPARE: u128 = 100_000_000;
/// Receives the rewards of the blocks these tests mine.
const MINER_SEED: [u8; 32] = [0x6d; 32];

/// An HTTP client to the real node, with the TLS policy every Tenrai client installs first.
pub(super) fn http() -> reqwest::Client {
    tenrai_transport::install_pinned_provider().unwrap();
    reqwest::Client::new()
}

/// Proof routes served by the real node for local wallet verification.
pub(super) fn handed_through(path: &str) -> bool {
    path.starts_with("/v1/finality/") || path.starts_with("/v1/proofs/")
}

/// The fake in front of a real chain whose genesis pays `amount` to `address`; manifest in `scratch`.
pub async fn start_real(seed: u8, scratch: &Scratch, funded: (String, u128)) -> Fake {
    start_on_a_real_chain(seed, scratch, funded, &[], true).await
}

/// [`start_real`] with the wallet's coin paid in a real block at [`FUNDED_AT`], with a payload.
pub async fn start_real_paid(seed: u8, scratch: &Scratch, funded: (String, u128)) -> Fake {
    start_on_a_real_chain(seed, scratch, funded, &[], false).await
}

#[allow(
    dead_code,
    reason = "Only the daemon test uses fragmented genesis funding."
)]
pub async fn start_real_with_fundings(
    seed: u8,
    scratch: &Scratch,
    funds: &[(String, u128)],
) -> Fake {
    let (funded, additional) = funds.split_first().unwrap();
    start_on_a_real_chain(seed, scratch, funded.clone(), additional, true).await
}

async fn start_on_a_real_chain(
    seed: u8,
    scratch: &Scratch,
    (address, amount): (String, u128),
    additional: &[(String, u128)],
    genesis_coin: bool,
) -> Fake {
    let lock = Address::parse_for_network(&address, AddressNetwork::Development)
        .unwrap()
        .lock();
    let sender = MlDsa65KeygenSeed::from_bytes(SENDER_SEED);
    let sender_lock = SpendLock::for_mldsa65(sender.public_key().as_bytes());
    let (funded, held) = if genesis_coin {
        (lock, amount)
    } else {
        (sender_lock, amount + SENDER_SPARE)
    };
    let additional = additional
        .iter()
        .map(|(address, amount)| {
            let lock = Address::parse_for_network(address, AddressNetwork::Development)
                .unwrap()
                .lock();
            (address, lock, *amount)
        })
        .collect::<Vec<_>>();
    let document = funded_document(
        std::iter::once((funded, held))
            .chain(additional.iter().map(|(_, lock, amount)| (*lock, *amount))),
    );
    std::fs::write(scratch.file("manifest.json"), &document).unwrap();
    let manifest = TraiDagManifest::from_json(&document).unwrap();
    let outpoint = genesis_outpoint(&manifest, funded);
    let store = TraiDagChainStore::open(scratch.file("node"), &manifest).unwrap();
    let seats = development_seats(&store).unwrap();
    let engine = Arc::new(EngineLock::new(CutEngine::new(store, seats).unwrap()));
    let node = NodeHost::new(Arc::clone(&engine));
    let (public, mining) = (free_address(), free_address());
    let signer = Arc::new(ResponseSigner::new(MlDsa65KeygenSeed::from_bytes(
        [seed ^ 0x5a; 32],
    )));
    tokio::spawn(serve_traidag_http_with_mining_control(
        node.clone(),
        public,
        mining,
        signer,
        RpcLimits::default(),
    ));
    let upstream = format!("http://{public}");
    let client_http = http();
    for _ in 0..200 {
        if client_http
            .get(format!("{upstream}/v1/node/info"))
            .send()
            .await
            .is_ok_and(|answer| answer.status().is_success())
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let funding = if genesis_coin {
        advance_to(&engine, HEIGHT);
        Funding::genesis(address, amount, outpoint)
    } else {
        // Registered in one cut and run in the next, the payment lands exactly at FUNDED_AT.
        advance_to(&engine, FUNDED_AT - 2);
        let paying = payment(&engine, &sender, (outpoint, held), lock, amount);
        let id = paying.transaction_id();
        let answer = client_http
            .post(format!("{upstream}/v1/transactions"))
            .json(&TransactionSubmissionRequest {
                api_version: ApiVersion::V1,
                wire_hex: hex::encode(paying.canonical_bytes()),
            })
            .send()
            .await
            .unwrap();
        assert!(answer.status().is_success(), "the node took the payment");
        mine_one(mining).await;
        advance_to(&engine, FUNDED_AT);
        let status: TransactionStatus = client_http
            .get(format!("{upstream}/v1/transactions/{}/status", id.to_hex()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            status.finalized_cut.map(|cut| cut.height),
            Some(FUNDED_AT),
            "the paying cut is FUNDED_AT"
        );
        advance_to(&engine, HEIGHT);
        Funding::new(address, amount, id, 0, FUNDED_AT)
    };
    let client = client_manifest(&engine, &node);
    let fake = serve(
        seed,
        None,
        Some(funding),
        additional
            .into_iter()
            .map(|(address, lock, amount)| {
                Funding::genesis(address.clone(), amount, genesis_outpoint(&manifest, lock))
            })
            .collect(),
        client,
        None,
        Vec::new(),
    )
    .await;
    *fake.shared.upstream.lock().unwrap() = Some(upstream);
    fake
}

/// Finalizes empty cuts, and the blocks the pool holds, until the head is at `height`.
fn advance_to(engine: &Arc<EngineLock<CutEngine>>, height: u64) {
    let head = || {
        engine
            .read()
            .unwrap()
            .chain()
            .finalized_head()
            .unwrap()
            .height()
    };
    while head() < height {
        engine.write().unwrap().advance().unwrap();
    }
}

/// `amount` with the funding payload from `sender`'s coin to `to`, the rest back to the sender.
fn payment(
    engine: &Arc<EngineLock<CutEngine>>,
    sender: &MlDsa65KeygenSeed,
    (input, held): (OutPoint, u128),
    to: SpendLock,
    amount: u128,
) -> WireTransaction {
    let engine = engine.read().unwrap();
    let head = engine.chain().finalized_head().unwrap().height();
    let execution = engine.chain().rules().at(head + 1).execution_rules();
    let ledger = execution.ledger();
    let limits = ledger.transaction_limits();
    let key = sender.public_key();
    let back = SpendLock::for_mldsa65(key.as_bytes());
    let signed = |fee: u128| {
        let body = TransactionBody::with_payload(
            execution.protocol_version(),
            execution.chain_id(),
            ledger.hash(),
            TransactionType::Payment,
            head,
            head + 100,
            vec![input],
            vec![
                TxOutput { amount, lock: to },
                TxOutput {
                    amount: held - amount - fee,
                    lock: back,
                },
            ],
            OpaquePayload::new(FUNDING_PAYLOAD.as_bytes().to_vec()).unwrap(),
            None,
            limits,
        )
        .unwrap();
        let message = body.spend_message(0, held, back).unwrap();
        let signature = sender
            .sign(
                message.as_bytes(),
                SPEND_CONTEXT,
                [9; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
            )
            .unwrap();
        WireTransaction::new(
            body,
            vec![Witness::new(*key.as_bytes(), *signature.as_bytes())],
            limits,
        )
        .unwrap()
    };
    let mut fee = 1_000_000;
    loop {
        let wire = signed(fee);
        let mass = ledger.mass_rules().mass(&wire).unwrap();
        let needed = u128::from(mass) * ledger.fee_rules().minimum_fee_per_mass;
        if fee >= needed {
            return wire;
        }
        fee = needed;
    }
}

/// One block of the node's pool of payments, mined through its mining listener as a miner does.
async fn mine_one(mining: SocketAddr) {
    let client = NodeClient::new(&format!("http://{mining}")).unwrap();
    let chain = client.wait_for_chain(None).await.unwrap();
    let payout = Address::new(SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes(MINER_SEED)
            .public_key()
            .as_bytes(),
    ));
    let template = client
        .mining_template(&chain, &payout, "tests")
        .await
        .unwrap();
    let mut tenq =
        TenQContext::new(chain.consensus_network(), chain.chain_id, TenQMode::Light).unwrap();
    tenq.prepare_template(&template).unwrap();
    for nonce in 0_u32..1 << 20 {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = template.candidate_header(bytes);
        if tenq.meets_target_prepared(&template, &header).unwrap() {
            let submitted = client.submit(&header, template.body()).await.unwrap();
            assert_eq!(submitted, Submission::Accepted, "the node took the block");
            return;
        }
    }
    panic!("no nonce met the development target");
}

/// The development manifest with test funding taken from the treasury.
fn funded_document(fundings: impl IntoIterator<Item = (SpendLock, u128)>) -> Vec<u8> {
    let mut document: Value = serde_json::from_slice(include_bytes!(
        "../../../../config/development.traidag.json"
    ))
    .unwrap();
    document["chain_id"] = Value::String(CHAIN.to_hex());
    let allocations = document["allocations"].as_array_mut().unwrap();
    let funding = fundings.into_iter().collect::<Vec<_>>();
    let treasury = allocations
        .iter_mut()
        .max_by_key(|entry| entry["amount"].as_u64())
        .expect("the development manifest has a treasury allocation");
    let available = treasury["amount"].as_u64().unwrap();
    let amount = u64::try_from(funding.iter().map(|(_, amount)| amount).sum::<u128>()).unwrap();
    treasury["amount"] = Value::from(available.checked_sub(amount).unwrap());
    allocations.extend(funding.into_iter().map(|(lock, amount)| {
        serde_json::json!({
            "address": Address::new(lock).to_text(AddressNetwork::Development),
            "amount": u64::try_from(amount).unwrap(),
        })
    }));
    serde_json::to_vec(&document).unwrap()
}

fn genesis_outpoint(manifest: &TraiDagManifest, lock: SpendLock) -> tenrai_wire::OutPoint {
    let (rules, _) = manifest.build().unwrap();
    let network = manifest.network().unwrap();
    let allocations = manifest
        .allocations
        .iter()
        .map(|entry| {
            let owner = Address::parse_for_network(&entry.address, network.address_network())
                .unwrap()
                .lock();
            GenesisAllocation::new(owner, entry.amount).unwrap()
        })
        .collect();
    let allocations =
        GenesisAllocationManifest::new(rules.genesis().emission(), allocations).unwrap();
    let index = allocations
        .allocations()
        .iter()
        .position(|allocation| allocation.lock == lock)
        .unwrap();
    allocations.outpoint(index).unwrap()
}

/// The client manifest of the real chain at its head, as the node's own API describes it.
fn client_manifest(engine: &Arc<EngineLock<CutEngine>>, node: &NodeHost) -> TransactionManifest {
    let head = node.head().unwrap();
    let profile = engine.read().unwrap().chain().rules().at(head.height());
    let execution = profile.execution_rules();
    let mut client = manifest();
    client.chain_id = Hash384Hex::new(execution.chain_id());
    client.protocol_version = execution.protocol_version();
    client.params_hash = Hash384Hex::new(profile.params_hash());
    client.ledger_rules_hash = Hash384Hex::new(execution.ledger().hash());
    client.transaction_limits =
        TransactionLimitsDto::try_from_wire(execution.ledger().transaction_limits()).unwrap();
    client.transaction_mass_rules =
        TransactionMassRulesDto::from_wire(execution.ledger().mass_rules());
    client.minimum_fee_per_mass =
        AtomAmount::new(execution.ledger().fee_rules().minimum_fee_per_mass);
    client.max_transaction_mass = execution
        .work_mass()
        .maximum_single_transaction_mass()
        .unwrap();
    client.max_transparent_payload_bytes =
        u32::try_from(execution.work_body().max_transparent_payload_bytes).unwrap();
    client.max_validity_cuts = MAX_TRANSACTION_VALIDITY_CUTS;
    client.finalized = FinalizedCut {
        height: head.height(),
        cut_id: Hash384Hex::new(head.cut_id()),
        state_root: Hash384Hex::new(head.state_root()),
        validator_set_id: Hash384Hex::new(head.validator_set_id()),
    };
    client
}

fn free_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}
