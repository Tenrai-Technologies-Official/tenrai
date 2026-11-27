use super::*;
use crate::{
    FeePolicy, MnemonicWords, NativeCoin, NativeSweepRequest, build_native_sweep, sign_native_sweep,
};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tenrai_client_api::TransactionManifest;
use tenrai_primitives::native_hash;
use tenrai_wire::{TransactionBody, TxOutput};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    wallet: Wallet,
    file: PathBuf,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
    }
}

fn fixture() -> Fixture {
    let file = std::env::temp_dir().join(format!(
        "tenrai-refund-watch-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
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

fn rules() -> Rules {
    let id = |marker: u8| format!("{marker:02x}").repeat(48);
    let mut manifest: TransactionManifest = serde_json::from_value(serde_json::json!({
        "api_version":1,"network":"development","chain_id":id(1),"protocol_version":2,
        "params_hash":id(2),"ledger_rules_hash":id(3),
        "finalized":{"height":49,"cut_id":id(4),"state_root":id(5),"validator_set_id":id(6)},
        "transaction_limits":{"max_wire_bytes":47104,"max_inputs":8,"max_outputs":8,"max_operation_bytes":16384,"max_witnesses":8,"max_signature_checks":8},
        "transaction_mass_rules":{"wire_byte_mass":1,"input_mass":100,"output_mass":100,"witness_mass":100,"operation_byte_mass":1,"payload_byte_mass":10},
        "minimum_fee_per_mass":"1","max_transaction_mass":100000,"max_transparent_payload_bytes":1024,"max_validity_cuts":1800
    })).unwrap();
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    Rules::from_manifest(&manifest).unwrap()
}

fn intent(wallet: &Wallet) -> RefundWatchIntent {
    RefundWatchIntent {
        network: AddressNetwork::Development,
        genesis_id: Hash384([0x11; 48]),
        chain_id: Hash384([1; 48]),
        params_hash: Hash384([2; 48]),
        protocol_version: 2,
        outpoint: OutPoint {
            transaction_id: Hash384([7; 48]),
            output_index: 2,
        },
        descriptor: NativeLock::Htlc {
            claim: SpendLock::key_mldsa65([0x22; 40]).unwrap(),
            refund: wallet.lock(),
            hash: native_hash(&[42; 32]),
            refund_height: 50,
        },
        path: DerivationPath::DEFAULT,
        amount: 1_000_000,
        created_height: 40,
        max_fee: 100_000,
        nonce: [0x33; 32],
    }
}

fn refund_wire(wallet: &Wallet, intent: &RefundWatchIntent, rules: &Rules) -> Vec<u8> {
    let coins = [NativeCoin {
        outpoint: intent.outpoint,
        amount: intent.amount,
        lock: intent.descriptor.lock(),
        created_height: intent.created_height,
        descriptor: intent.descriptor,
        branch: NativeBranch::Refund,
        preimage: vec![],
        path: intent.path,
    }];
    let plan = build_native_sweep(
        rules,
        &NativeSweepRequest {
            coins: &coins,
            destination: intent.destination().unwrap(),
            policy: FeePolicy::PerMass(1),
            valid_from: 50,
            valid_until: 60,
            payload: vec![],
        },
    )
    .unwrap();
    sign_native_sweep(rules, &plan, wallet).unwrap().bytes
}

#[test]
fn enrolled_prepared_and_cancelled_records_round_trip_with_the_exact_original_wire() {
    let fixture = fixture();
    let intent = intent(&fixture.wallet);
    let rules = rules();
    let wire = refund_wire(&fixture.wallet, &intent, &rules);
    assert_eq!(wire.len(), MAX_REFUND_WATCH_WIRE_BYTES);
    for record in [
        RefundWatchRecord::Enroll {
            intent: intent.clone(),
        },
        RefundWatchRecord::Prepared {
            intent: intent.clone(),
            attempt: 1,
            wire: wire.clone(),
        },
        RefundWatchRecord::Cancel {
            intent: intent.clone(),
            attempt: 1,
            wire: Some(wire.clone()),
        },
        RefundWatchRecord::Cancel {
            intent: intent.clone(),
            attempt: 0,
            wire: None,
        },
    ] {
        let signed = fixture.wallet.authorize_refund_watch(&record).unwrap();
        signed.verify_prepared(&rules).unwrap();
        let decoded = SignedRefundWatchRecord::from_bytes(&signed.canonical_bytes()).unwrap();
        assert_eq!(decoded.record(), &record);
        assert_eq!(decoded.intent_id(), intent.intent_id());
        assert_eq!(decoded.wire(), record.wire());
        assert_eq!(
            decoded.pending_transaction().unwrap().is_some(),
            record.wire().is_some()
        );
        assert_eq!(decoded.canonical_bytes(), signed.canonical_bytes());
    }
}

#[test]
fn a_refund_watch_only_authorizes_the_owned_htlc_key_and_bounded_attempts() {
    let fixture = fixture();
    let intent = intent(&fixture.wallet);
    let wire = refund_wire(&fixture.wallet, &intent, &rules());
    let mut bad = intent.clone();
    bad.path = DerivationPath::new(1, AddressBranch::Receive, 0).unwrap();
    assert!(matches!(
        fixture
            .wallet
            .authorize_refund_watch(&RefundWatchRecord::Enroll { intent: bad }),
        Err(RefundWatchError::Owner)
    ));
    for mutate in [
        |i: &mut RefundWatchIntent| i.amount = 0,
        |i: &mut RefundWatchIntent| i.max_fee = 0,
        |i: &mut RefundWatchIntent| i.max_fee = i.amount,
        |i: &mut RefundWatchIntent| i.protocol_version = 1,
        |i: &mut RefundWatchIntent| i.genesis_id = Hash384::ZERO,
        |i: &mut RefundWatchIntent| i.chain_id = Hash384::ZERO,
        |i: &mut RefundWatchIntent| i.params_hash = Hash384::ZERO,
        |i: &mut RefundWatchIntent| {
            i.descriptor = NativeLock::Hashlock {
                owner: SpendLock::BURN,
                hash: [3; 32],
            }
        },
    ] {
        let mut bad = intent.clone();
        mutate(&mut bad);
        assert!(
            fixture
                .wallet
                .authorize_refund_watch(&RefundWatchRecord::Enroll { intent: bad })
                .is_err()
        );
    }
    for attempt in [0, MAX_REFUND_WATCH_ATTEMPTS + 1] {
        assert!(
            fixture
                .wallet
                .authorize_refund_watch(&RefundWatchRecord::Prepared {
                    intent: intent.clone(),
                    attempt,
                    wire: wire.clone()
                })
                .is_err()
        );
    }
    assert!(
        fixture
            .wallet
            .authorize_refund_watch(&RefundWatchRecord::Cancel {
                intent: intent.clone(),
                attempt: 1,
                wire: None
            })
            .is_err()
    );
    assert!(
        fixture
            .wallet
            .authorize_refund_watch(&RefundWatchRecord::Cancel {
                intent,
                attempt: 0,
                wire: Some(wire)
            })
            .is_err()
    );
}

#[test]
fn persisted_intent_fields_actions_and_other_signing_contexts_cannot_authorize_a_watch() {
    let fixture = fixture();
    let intent = intent(&fixture.wallet);
    let signed = fixture
        .wallet
        .authorize_refund_watch(&RefundWatchRecord::Enroll {
            intent: intent.clone(),
        })
        .unwrap();
    for mutate in [
        |i: &mut RefundWatchIntent| i.network = AddressNetwork::Testnet,
        |i: &mut RefundWatchIntent| i.genesis_id = Hash384([0x44; 48]),
        |i: &mut RefundWatchIntent| i.chain_id = Hash384([0x45; 48]),
        |i: &mut RefundWatchIntent| i.params_hash = Hash384([0x46; 48]),
        |i: &mut RefundWatchIntent| i.protocol_version = 3,
        |i: &mut RefundWatchIntent| i.outpoint.output_index += 1,
        |i: &mut RefundWatchIntent| i.amount += 1,
        |i: &mut RefundWatchIntent| i.created_height += 1,
        |i: &mut RefundWatchIntent| i.max_fee += 1,
        |i: &mut RefundWatchIntent| i.nonce[0] ^= 1,
        |i: &mut RefundWatchIntent| {
            i.path = DerivationPath::new(0, AddressBranch::Change, 1).unwrap()
        },
    ] {
        let mut altered = signed.clone();
        if let RefundWatchRecord::Enroll { intent } = &mut altered.record {
            mutate(intent);
        }
        assert!(matches!(altered.verify(), Err(RefundWatchError::Signature)));
    }
    let mut cancelled = signed.clone();
    cancelled.record = RefundWatchRecord::Cancel {
        intent: intent.clone(),
        attempt: 0,
        wire: None,
    };
    assert!(matches!(
        cancelled.verify(),
        Err(RefundWatchError::Signature)
    ));
    for purpose in [
        SigningPurpose::Spend,
        SigningPurpose::Operation,
        SigningPurpose::Possession,
        SigningPurpose::Validator,
        SigningPurpose::AddressProof,
    ] {
        let mut oracle = signed.clone();
        let (_, signature) = fixture
            .wallet
            .sign_at(intent.path, oracle.record.message().as_bytes(), purpose)
            .unwrap();
        *oracle.signature = signature;
        assert!(matches!(oracle.verify(), Err(RefundWatchError::Signature)));
    }
    let encoded = signed.canonical_bytes();
    for cut in 0..encoded.len() {
        assert!(SignedRefundWatchRecord::from_bytes(&encoded[..cut]).is_err());
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(SignedRefundWatchRecord::from_bytes(&trailing).is_err());
    assert!(SignedRefundWatchRecord::from_bytes(&vec![0; MAX_RECORD_BYTES + 1]).is_err());
    let mut unsupported = encoded;
    unsupported[MAGIC.len()] = 3;
    assert!(SignedRefundWatchRecord::from_bytes(&unsupported).is_err());
}

#[test]
fn even_valid_spend_signatures_cannot_redirect_or_inflate_the_authorized_refund() {
    let fixture = fixture();
    let intent = intent(&fixture.wallet);
    let rules = rules();
    let wire = refund_wire(&fixture.wallet, &intent, &rules);
    let original = checked_wire(&intent, &wire).unwrap();
    let original_body = original.body();
    for (destination, output_amount, from, outpoint, chain, payload) in [
        (
            SpendLock::BURN,
            original_body.outputs()[0].amount,
            50,
            intent.outpoint,
            intent.chain_id,
            vec![],
        ),
        (
            intent.destination().unwrap(),
            intent.amount + 1,
            50,
            intent.outpoint,
            intent.chain_id,
            vec![],
        ),
        (
            intent.destination().unwrap(),
            intent.amount - intent.max_fee - 1,
            50,
            intent.outpoint,
            intent.chain_id,
            vec![],
        ),
        (
            intent.destination().unwrap(),
            original_body.outputs()[0].amount,
            49,
            intent.outpoint,
            intent.chain_id,
            vec![],
        ),
        (
            intent.destination().unwrap(),
            original_body.outputs()[0].amount,
            50,
            OutPoint {
                output_index: 3,
                ..intent.outpoint
            },
            intent.chain_id,
            vec![],
        ),
        (
            intent.destination().unwrap(),
            original_body.outputs()[0].amount,
            50,
            intent.outpoint,
            Hash384([0x77; 48]),
            vec![],
        ),
        (
            intent.destination().unwrap(),
            original_body.outputs()[0].amount,
            50,
            intent.outpoint,
            intent.chain_id,
            vec![1],
        ),
    ] {
        let body = TransactionBody::with_payload(
            2,
            chain,
            rules.rules_hash(),
            TransactionType::Payment,
            from,
            60,
            vec![outpoint],
            vec![TxOutput {
                amount: output_amount,
                lock: destination,
            }],
            tenrai_wire::OpaquePayload::new(payload).unwrap(),
            None,
            rules.wire_limits(),
        )
        .unwrap();
        let (key, sig) = fixture
            .wallet
            .sign_at(
                intent.path,
                body.spend_message(0, intent.amount, intent.descriptor.lock())
                    .unwrap()
                    .as_bytes(),
                SigningPurpose::Spend,
            )
            .unwrap();
        let witness = Witness::native(
            intent.descriptor,
            NativeBranch::Refund,
            vec![],
            key.to_bytes(),
            sig,
        )
        .unwrap();
        let changed = WireTransaction::new(body, vec![witness], rules.wire_limits())
            .unwrap()
            .canonical_bytes();
        assert!(
            fixture
                .wallet
                .authorize_refund_watch(&RefundWatchRecord::Prepared {
                    intent: intent.clone(),
                    attempt: 1,
                    wire: changed
                })
                .is_err()
        );
    }
    let prepared = fixture
        .wallet
        .authorize_refund_watch(&RefundWatchRecord::Prepared {
            intent: intent.clone(),
            attempt: 1,
            wire,
        })
        .unwrap();
    prepared.verify_prepared(&rules).unwrap();
    let mut foreign_rules = rules;
    foreign_rules.network = AddressNetwork::Testnet;
    assert!(matches!(
        prepared.verify_prepared(&foreign_rules),
        Err(RefundWatchError::Rules)
    ));
}
