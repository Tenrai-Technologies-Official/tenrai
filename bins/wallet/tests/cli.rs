mod support;

use serde_json::Value;
use std::{
    path::Path,
    process::{Command, Output},
    sync::{Arc, atomic::Ordering},
};
use support::Scratch;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_client_api::{
    AdmissionAnchor, AtomAmount, FinalizedCut, Hash384Hex, PendingOutput, PendingPayment,
    TransactionLimitsDto, TransactionManifest, TransactionMassRulesDto,
};
use tenrai_node::EngineLock;
use tenrai_node::{
    Acceptance, CutEngine, CutEngineError, HostError, NodeHost, TraiDagChainStore, TraiDagManifest,
    WorkPoolError, development_seats,
};
use tenrai_primitives::{
    Address, AddressNetwork, Hash384, SPEND_LOCK_BYTES, SpendLock,
    params::consensus::MAX_TRANSACTION_VALIDITY_CUTS, parse_trai_amount,
};
use tenrai_traidag::{
    GenesisAllocation, GenesisAllocationManifest, RewardLock, WorkBody, WorkHeader,
    WorkRegistrationError,
};
use tenrai_wire::{
    AnchorInput, NativeOperation, OutPoint, SPEND_CONTEXT, TransactionBody, TransactionType,
    TxOutput, ValidatorOverlayEndpoint, ValidatorOverlayHost, ValidatorOverlayRoute,
    WireTransaction, Witness, verify_input_authorizations, verify_operation_authorizations,
};

#[path = "cli/consolidation.rs"]
mod consolidation;
#[path = "cli/payments.rs"]
mod payments;
#[path = "cli/threshold.rs"]
mod threshold;

/// The fake node serves the development network.
const NETWORK: [&str; 2] = ["--network", "development"];

async fn wallet(arguments: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_tenrai-wallet"))
            .args(&arguments)
            .args(NETWORK)
            .env("LOCALAPPDATA", support::profile())
            .env("HOME", support::profile())
            .env_remove("TENRAI_WALLET_PASSWORD")
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

async fn json(command: &str, scratch: &Scratch, extra: &[&str]) -> Value {
    json_with_notes(command, scratch, extra).await.0
}

async fn json_with_notes(command: &str, scratch: &Scratch, extra: &[&str]) -> (Value, String) {
    let output = wallet(arguments(command, scratch, extra)).await;
    assert!(
        output.status.success(),
        "{command} failed with {}: {}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    (
        serde_json::from_slice(&output.stdout).unwrap(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

async fn failure(command: &str, scratch: &Scratch, extra: &[&str]) -> String {
    let output = wallet(arguments(command, scratch, extra)).await;
    assert!(!output.status.success(), "{command} unexpectedly succeeded");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

async fn json_arguments(arguments: Vec<String>) -> Value {
    let output = wallet(arguments).await;
    assert!(
        output.status.success(),
        "command failed with {}: {}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn arguments(command: &str, scratch: &Scratch, extra: &[&str]) -> Vec<String> {
    let mut arguments = vec![command.to_owned(), "--output".to_owned(), "json".to_owned()];
    if !matches!(
        command,
        "info"
            | "validators"
            | "status"
            | "validator-key-check"
            | "validator-heartbeat-fee-key-check"
    ) {
        arguments.extend(scratch.vault());
    }
    arguments.extend(extra.iter().map(|value| (*value).to_owned()));
    let manifest = scratch.file("manifest.json");
    if manifest.exists() {
        arguments.extend([
            "--genesis-manifest".to_owned(),
            manifest.display().to_string(),
        ]);
    }
    arguments
}

async fn created(scratch: &Scratch) -> String {
    let created = json("init", scratch, &[]).await;
    assert_eq!(
        created["recovery_phrase"]
            .as_str()
            .unwrap()
            .split(' ')
            .count(),
        24
    );
    created["first_address"]["address"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn assert_multisig_outputs(package: &Value, addresses: &[&str]) {
    let outputs = package["outputs"].as_array().expect("outputs are listed");
    assert_eq!(outputs.len(), addresses.len());
    for (index, (output, address)) in outputs.iter().zip(addresses).enumerate() {
        assert_eq!(output["index"].as_u64(), Some(index as u64));
        assert_eq!(text(&output["recipient"]), *address);
        assert_eq!(text(&output["lock"]).len(), SPEND_LOCK_BYTES * 2);
        assert!(!text(&output["amount"]).is_empty());
    }
}

const THRESHOLD_FUNDING: u128 = 5_000_000_000;

fn manifest_with_allocations(
    additions: &[(SpendLock, u128)],
) -> (TraiDagManifest, GenesisAllocationManifest) {
    let mut document: Value =
        serde_json::from_slice(include_bytes!("../../../config/development.traidag.json")).unwrap();
    document["chain_id"] = Value::String(support::CHAIN.to_hex());
    let allocations = document["allocations"].as_array_mut().unwrap();
    let treasury = allocations
        .iter_mut()
        .max_by_key(|entry| entry["amount"].as_u64())
        .expect("the development manifest has a treasury allocation");
    let available = treasury["amount"]
        .as_u64()
        .expect("development funding fits in u64");
    let added = additions
        .iter()
        .try_fold(0_u64, |total, (_, amount)| {
            total.checked_add(u64::try_from(*amount).ok()?)
        })
        .expect("the test allocations fit in u64");
    treasury["amount"] = Value::from(
        available
            .checked_sub(added)
            .expect("the treasury covers the test allocations"),
    );
    for (lock, amount) in additions {
        allocations.push(serde_json::json!({
            "address": Address::new(*lock).to_text(AddressNetwork::Development),
            "amount": amount,
        }));
    }

    let manifest = TraiDagManifest::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    let (rules, _) = manifest.build().unwrap();
    let network = manifest.network().unwrap();
    let allocations = manifest
        .allocations
        .iter()
        .map(|entry| {
            let lock = Address::parse_for_network(&entry.address, network.address_network())
                .unwrap()
                .lock();
            GenesisAllocation::new(lock, entry.amount).unwrap()
        })
        .collect();
    let allocations =
        GenesisAllocationManifest::new(rules.genesis().emission(), allocations).unwrap();
    (manifest, allocations)
}

fn manifest_and_admission_at_head(
    mut manifest: TransactionManifest,
    node: &NodeHost,
    engine: &Arc<EngineLock<CutEngine>>,
) -> (TransactionManifest, AdmissionAnchor) {
    let head = node.head().unwrap();
    let work_anchor = engine.read().unwrap().work_anchor().unwrap();
    assert_eq!(work_anchor.finalized_height(), head.height());
    assert_eq!(work_anchor.work_ref(), head.cut_id());
    manifest.finalized = FinalizedCut {
        height: head.height(),
        cut_id: Hash384Hex::new(head.cut_id()),
        state_root: Hash384Hex::new(head.state_root()),
        validator_set_id: Hash384Hex::new(head.validator_set_id()),
    };
    let admission_anchor = AdmissionAnchor {
        height: head.height(),
        cut_id: Hash384Hex::new(head.cut_id()),
        work_ref: Hash384Hex::new(work_anchor.work_ref()),
        state_root: Hash384Hex::new(head.state_root()),
    };
    (manifest, admission_anchor)
}

fn mine_template(node: &NodeHost, engine: &Arc<EngineLock<CutEngine>>) -> Hash384 {
    let template = engine
        .read()
        .unwrap()
        .work_template(SpendLock::key_mldsa65([0x95; 40]).unwrap(), 1)
        .unwrap();
    let body = {
        let engine = engine.read().unwrap();
        let rules = engine.chain().rules().genesis().execution_rules();
        WorkBody::from_bytes(&hex::decode(template.body_hex).unwrap(), rules.work_body()).unwrap()
    };

    for nonce in 0_u32..4_096 {
        let (anchor, rules) = {
            let engine = engine.read().unwrap();
            let anchor = engine.work_anchor().expect("a cut must be installed first");
            let rules = engine
                .chain()
                .rules()
                .at(anchor.finalized_height() + 1)
                .execution_rules();
            (anchor, rules)
        };
        let mut nonce_bytes = [0; 32];
        nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
        let header = WorkHeader::new(
            rules.chain_id(),
            anchor.work_ref(),
            body.parents_root(),
            body.payload_root(),
            u32::try_from(body.encode().len()).unwrap(),
            rules.work_mass().payload_mass(&body).unwrap(),
            RewardLock::key_mldsa65([0x71; 40]).unwrap(),
            nonce_bytes,
            [0; 32],
        )
        .unwrap();
        let block_id = header.block_id();
        match node.submit_live_work(header, body.clone()) {
            Ok(Acceptance::Accepted) => return block_id,
            Err(HostError::Engine(CutEngineError::Pool(WorkPoolError::Registration(
                WorkRegistrationError::TenQ(_),
            )))) => continue,
            result => panic!("work admission failed: {result:?}"),
        }
    }
    panic!("no nonce met the development target within the probe budget");
}

fn signed_payment_to(
    engine: &CutEngine,
    outpoint: OutPoint,
    amount: u128,
    owner: &MlDsa65KeygenSeed,
    recipient: SpendLock,
) -> WireTransaction {
    let rules = engine.chain().rules().genesis().execution_rules();
    let valid_from = engine.chain().finalized_head().unwrap().height();
    let owner_lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let build = |output_amount| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            TransactionType::Payment,
            valid_from,
            valid_from + MAX_TRANSACTION_VALIDITY_CUTS,
            vec![outpoint],
            vec![TxOutput {
                amount: output_amount,
                lock: recipient,
            }],
            None,
            rules.ledger().transaction_limits(),
        )
        .unwrap();
        let message = body.spend_message(0, amount, owner_lock).unwrap();
        let signature = owner
            .sign(message.as_bytes(), SPEND_CONTEXT, [0x3c; 32])
            .unwrap();
        WireTransaction::new(
            body,
            vec![Witness::inline(
                owner.public_key().to_bytes(),
                signature.to_bytes(),
            )],
            rules.ledger().transaction_limits(),
        )
        .unwrap()
    };

    let probe = build(amount - 1);
    let fee = u128::from(rules.ledger().mass_rules().mass(&probe).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    let transaction = build(amount - fee);
    assert_eq!(
        rules.ledger().mass_rules().mass(&transaction).unwrap(),
        rules.ledger().mass_rules().mass(&probe).unwrap(),
        "the fee calculation must use the encoded transaction mass"
    );
    transaction
}
