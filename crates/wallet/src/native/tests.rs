use super::*;
use crate::{AddressBranch, MnemonicWords};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tenrai_client_api::TransactionManifest;
use tenrai_primitives::{Hash384, native_hash};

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
        "tenrai-native-{}-{}",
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

fn rules(protocol: u16) -> Rules {
    let id = |marker: u8| format!("{marker:02x}").repeat(48);
    let mut manifest: TransactionManifest = serde_json::from_value(serde_json::json!({
        "api_version":1,"network":"development","chain_id":id(1),"protocol_version":protocol,
        "params_hash":id(2),"ledger_rules_hash":id(3),
        "finalized":{"height":40,"cut_id":id(4),"state_root":id(5),"validator_set_id":id(6)},
        "transaction_limits":{"max_wire_bytes":47104,"max_inputs":8,"max_outputs":8,"max_operation_bytes":16384,"max_witnesses":8,"max_signature_checks":8},
        "transaction_mass_rules":{"wire_byte_mass":1,"input_mass":100,"output_mass":100,"witness_mass":100,"operation_byte_mass":1,"payload_byte_mass":10},
        "minimum_fee_per_mass":"1","max_transaction_mass":100000,"max_transparent_payload_bytes":1024,"max_validity_cuts":1800
    })).unwrap();
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    Rules::from_manifest(&manifest).unwrap()
}

fn coin(descriptor: NativeLock) -> NativeCoin {
    NativeCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([7; 48]),
            output_index: 0,
        },
        amount: 1_000_000,
        lock: descriptor.lock(),
        created_height: 40,
        descriptor,
        branch: NativeBranch::Claim,
        preimage: vec![],
        path: DerivationPath::DEFAULT,
    }
}

fn request(coins: &[NativeCoin]) -> NativeSweepRequest<'_> {
    NativeSweepRequest {
        coins,
        destination: SpendLock::BURN,
        policy: FeePolicy::PerMass(2),
        valid_from: 41,
        valid_until: 90,
        payload: vec![],
    }
}

fn timelock() -> NativeLock {
    NativeLock::Timelock {
        owner: SpendLock::BURN,
        not_before_height: 41,
    }
}

#[test]
fn conditional_sweep_fee_includes_every_native_witness_byte() {
    let rules = rules(2);
    let plain = [coin(timelock())];
    let plan = build_native_sweep(&rules, &request(&plain)).unwrap();
    let quoted = dummy_transaction(&rules, plan.body.clone(), &plan.inputs).unwrap();
    assert_eq!(plan.mass(), rules.mass_rules().mass(&quoted).unwrap());
    assert_eq!(plan.fee(), u128::from(plan.mass()) * 2);
    assert_eq!(plan.body.outputs()[0].amount + plan.fee(), plain[0].amount);
    let mut secret = coin(NativeLock::Hashlock {
        owner: SpendLock::BURN,
        hash: native_hash(&[42; 64]),
    });
    secret.preimage = vec![42; 64];
    let hash = build_native_sweep(&rules, &request(&[secret])).unwrap();
    assert_eq!(hash.mass() - plan.mass(), (75 - 51 + 64) as u64);
}

#[test]
fn duplicate_unfinalized_foreign_zero_and_overflow_inputs_fail_closed() {
    let rules = rules(2);
    let base = coin(timelock());
    assert!(matches!(
        build_native_sweep(&rules, &request(&[base.clone(), base.clone()])),
        Err(NativeSpendError::DuplicateOutpoint)
    ));
    for (field, expected) in [(0, "zero"), (1, "finality"), (2, "lock")] {
        let mut altered = base.clone();
        match field {
            0 => altered.amount = 0,
            1 => altered.created_height = 41,
            _ => altered.lock = SpendLock::BURN,
        }
        let result = build_native_sweep(&rules, &request(&[altered]));
        match expected {
            "zero" => assert!(matches!(result, Err(NativeSpendError::ZeroAmount))),
            "finality" => assert!(matches!(result, Err(NativeSpendError::Unfinalized))),
            _ => assert!(matches!(result, Err(NativeSpendError::ForeignLock))),
        }
    }
    let mut first = base.clone();
    first.amount = u128::MAX;
    let mut second = base;
    second.outpoint.output_index = 1;
    assert!(matches!(
        build_native_sweep(&rules, &request(&[first, second])),
        Err(NativeSpendError::Arithmetic)
    ));
}

#[test]
fn activation_validity_and_conditions_are_enforced_before_signing() {
    let coins = [coin(timelock())];
    assert!(matches!(
        build_native_sweep(&rules(1), &request(&coins)),
        Err(NativeSpendError::NotActivated)
    ));
    let rules = rules(2);
    let mut req = request(&coins);
    req.valid_from = 40;
    assert!(matches!(
        build_native_sweep(&rules, &req),
        Err(NativeSpendError::StaleValidity)
    ));
    req.valid_from = 41;
    req.valid_until = 40;
    assert!(matches!(
        build_native_sweep(&rules, &req),
        Err(NativeSpendError::Condition(
            NativeLockError::InvalidValidityInterval
        ))
    ));
    req.valid_until = 41 + 1801;
    assert!(matches!(
        build_native_sweep(&rules, &req),
        Err(NativeSpendError::Spend(SpendError::Transaction(
            TransactionError::ValidityWindowTooLong
        )))
    ));
    let delayed = [coin(NativeLock::Timelock {
        owner: SpendLock::BURN,
        not_before_height: 42,
    })];
    assert!(matches!(
        build_native_sweep(&rules, &request(&delayed)),
        Err(NativeSpendError::Condition(NativeLockError::Timelocked))
    ));
}

#[test]
fn fee_and_resource_limits_cannot_silently_reduce_the_selected_inputs() {
    let rules = rules(2);
    let base = coin(timelock());
    let mut dust = base.clone();
    dust.amount = 1;
    assert!(matches!(
        build_native_sweep(&rules, &request(&[dust])),
        Err(NativeSpendError::Dust)
    ));
    let coins = [base.clone()];
    let mut req = request(&coins);
    req.policy = FeePolicy::Total(1);
    assert!(matches!(
        build_native_sweep(&rules, &req),
        Err(NativeSpendError::FeeTooLow { .. })
    ));
    req.policy = FeePolicy::PerMass(u128::MAX);
    assert!(matches!(
        build_native_sweep(&rules, &req),
        Err(NativeSpendError::Arithmetic)
    ));
    let too_many = (0..9)
        .map(|index| {
            let mut coin = base.clone();
            coin.outpoint.output_index = index;
            coin
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        build_native_sweep(&rules, &request(&too_many)),
        Err(NativeSpendError::Transaction(
            TransactionError::TooManyInputs
        ))
    ));
}

#[test]
fn signed_htlc_claim_and_refund_bind_the_original_native_output_and_branch_key() {
    let fixture = fixture();
    let rules = rules(2);
    let claim_path = DerivationPath::DEFAULT;
    let refund_path = DerivationPath::new(0, AddressBranch::Receive, 1).unwrap();
    let descriptor = NativeLock::Htlc {
        claim: fixture.wallet.lock_at(claim_path).unwrap(),
        refund: fixture.wallet.lock_at(refund_path).unwrap(),
        hash: native_hash(&[42; 32]),
        refund_height: 50,
    };
    let mut input = coin(descriptor);
    input.preimage = vec![42; 32];
    let coins = [input.clone()];
    let mut req = request(&coins);
    req.valid_until = 49;
    let plan = build_native_sweep(&rules, &req).unwrap();
    let signed = sign_native_sweep(&rules, &plan, &fixture.wallet).unwrap();
    assert_eq!(signed.mass, plan.mass());
    let anchors = [AnchorInput {
        amount: input.amount,
        lock: input.lock,
    }];
    verify_input_authorizations(&signed.transaction, &anchors).unwrap();
    assert!(
        verify_input_authorizations(
            &signed.transaction,
            &[AnchorInput {
                amount: input.amount + 1,
                lock: input.lock
            }]
        )
        .is_err()
    );
    input.branch = NativeBranch::Refund;
    input.preimage.clear();
    let coins = [input.clone()];
    let mut req = request(&coins);
    req.valid_from = 50;
    req.valid_until = 90;
    let wrong = build_native_sweep(&rules, &req).unwrap();
    assert!(matches!(
        sign_native_sweep(&rules, &wrong, &fixture.wallet),
        Err(NativeSpendError::Verification)
    ));
    input.path = refund_path;
    let coins = [input];
    req.coins = &coins;
    let refund = build_native_sweep(&rules, &req).unwrap();
    sign_native_sweep(&rules, &refund, &fixture.wallet).unwrap();
}
