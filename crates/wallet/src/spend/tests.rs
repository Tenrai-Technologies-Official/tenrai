use super::*;
use crate::{AddressBranch, MnemonicWords};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tenrai_auth::MlDsa65KeygenSeed;

mod operations;
mod selection;

static NEXT: AtomicU64 = AtomicU64::new(0);

pub(super) struct Fixture {
    pub(super) wallet: Wallet,
    file: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
    }
}

pub(super) fn fixture() -> Fixture {
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let file = std::env::temp_dir().join(format!("tenrai-spend-{}-{serial}", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let wallet = Wallet::create(
        &file,
        b"correct horse battery staple",
        MnemonicWords::TwentyFour,
        "",
    )
    .unwrap()
    .into_wallet();
    Fixture { wallet, file }
}

fn id(marker: u8) -> String {
    format!("{marker:02x}").repeat(48)
}

fn manifest() -> TransactionManifest {
    let mut manifest: TransactionManifest = serde_json::from_value(serde_json::json!({
        "api_version": 1,
        "network": "development",
        "chain_id": id(1),
        "protocol_version": 1,
        "params_hash": id(2),
        "ledger_rules_hash": id(3),
        "finalized": { "height": 40, "cut_id": id(4), "state_root": id(5), "validator_set_id": id(6) },
        "transaction_limits": { "max_wire_bytes": 131072, "max_inputs": 16, "max_outputs": 16, "max_operation_bytes": 16384, "max_witnesses": 18, "max_signature_checks": 18 },
        "transaction_mass_rules": { "wire_byte_mass": 1, "input_mass": 100, "output_mass": 100, "witness_mass": 100, "operation_byte_mass": 1, "payload_byte_mass": 10 },
        "minimum_fee_per_mass": "2",
        "max_transaction_mass": 1000000,
        "max_transparent_payload_bytes": 1024,
        "max_validity_cuts": 1800
    }))
    .unwrap();
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    manifest
}

pub(super) fn rules() -> Rules {
    let manifest = manifest();
    Rules::from_manifest(&manifest).unwrap()
}

fn path(branch: AddressBranch, index: u32) -> DerivationPath {
    DerivationPath::new(0, branch, index).unwrap()
}

pub(super) fn lock(wallet: &Wallet, branch: AddressBranch, index: u32) -> SpendLock {
    wallet.lock_at(path(branch, index)).unwrap()
}

pub(super) fn coin(wallet: &Wallet, marker: u8, amount: u128) -> Coin {
    coin_at(wallet, marker, amount, AddressBranch::Receive, 0)
}

pub(super) fn coin_at(
    wallet: &Wallet,
    marker: u8,
    amount: u128,
    branch: AddressBranch,
    index: u32,
) -> Coin {
    Coin {
        outpoint: OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        },
        amount,
        lock: lock(wallet, branch, index),
        path: path(branch, index),
    }
}

pub(super) fn request<'a>(coins: &'a [Coin], change: SpendLock) -> Request<'a> {
    Request {
        coins,
        payments: Vec::new(),
        reserved: 0,
        released: 0,
        change,
        policy: FeePolicy::PerMass(2),
        payload: Vec::new(),
        operation: None,
        valid_from: 40,
        sweep: None,
        subtract_fee: false,
    }
}

pub(super) fn balance(planned: &Plan) -> u128 {
    let inputs = planned.inputs.iter().map(|coin| coin.amount).sum::<u128>();
    let outputs = planned
        .body
        .outputs()
        .iter()
        .map(|output| output.amount)
        .sum::<u128>();
    inputs + planned.released - outputs - planned.reserved
}
