use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use tenrai_primitives::{AddressNetwork, SpendLock, native_hash};
use tenrai_wallet::{MnemonicWords, Wallet};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    directory: PathBuf,
    vault: PathBuf,
    wallet: Wallet,
}

impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "tenrai-refund-registry-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let vault = directory.join("test-only.seed");
        let wallet = Wallet::create(
            &vault,
            b"refund-watch-test-only-password",
            MnemonicWords::TwentyFour,
            "",
        )
        .unwrap()
        .into_wallet();
        Self {
            directory,
            vault,
            wallet,
        }
    }

    fn intent(&self) -> RefundWatchIntent {
        RefundWatchIntent {
            network: AddressNetwork::Development,
            genesis_id: Hash384([0x11; 48]),
            chain_id: Hash384([0x22; 48]),
            params_hash: Hash384([0x33; 48]),
            protocol_version: 2,
            outpoint: OutPoint {
                transaction_id: Hash384([0x55; 48]),
                output_index: 1,
            },
            descriptor: NativeLock::Htlc {
                claim: SpendLock::key_mldsa65([0x44; 40]).unwrap(),
                refund: self.wallet.lock(),
                hash: native_hash(&[42; 32]),
                refund_height: 50,
            },
            path: DerivationPath::DEFAULT,
            amount: 1_000_000,
            created_height: 40,
            max_fee: 100_000,
            nonce: [0x66; 32],
        }
    }

    fn enrollment(&self) -> SignedRefundWatchRecord {
        self.wallet
            .authorize_refund_watch(&RefundWatchRecord::Enroll {
                intent: self.intent(),
            })
            .unwrap()
    }

    fn write_external(&self, value: serde_json::Value) {
        std::fs::write(
            Store::path(&self.vault),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn signed_registry_survives_reopening_as_a_private_keyless_file() {
    let fixture = Fixture::new();
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    let enrollment = fixture.enrollment();
    let mut registry = Store::load(&fixture.vault).unwrap();
    registry.replace(enrollment.clone()).unwrap();
    registry.save(&operation).unwrap();
    drop(registry);

    let path = Store::path(&fixture.vault);
    let private = tenrai_platform::open_private_read_file(&path).unwrap();
    tenrai_platform::validate_private_file(&private).unwrap();
    drop(private);
    let encoded = std::fs::read_to_string(&path).unwrap();
    for secret_field in ["password", "entropy", "private_key", "passphrase"] {
        assert!(!encoded.contains(secret_field));
    }
    assert!(!encoded.contains("refund-watch-test-only-password"));
    let restored = Store::load(&fixture.vault).unwrap();
    assert_eq!(restored.jobs.len(), 1);
    assert_eq!(
        restored.jobs[0].canonical_bytes(),
        enrollment.canonical_bytes()
    );
    assert_eq!(
        restored
            .find(enrollment.intent_id())
            .unwrap()
            .intent()
            .destination()
            .unwrap(),
        fixture.wallet.lock()
    );
    assert!(std::fs::read_dir(&fixture.directory).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".tmp")
    }));
}

#[test]
fn editing_the_persisted_fee_cap_or_refund_destination_does_not_authorize_a_change() {
    let fixture = Fixture::new();
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    let enrollment = fixture.enrollment();
    let mut registry = Store::load(&fixture.vault).unwrap();
    registry.replace(enrollment.clone()).unwrap();
    registry.save(&operation).unwrap();
    let original = enrollment.canonical_bytes();
    let cap = enrollment.intent().max_fee.to_be_bytes();
    let fee_offset = original
        .windows(cap.len())
        .position(|bytes| bytes == cap)
        .unwrap();
    let owner = fixture.wallet.lock();
    let refund_offset = original
        .windows(owner.as_bytes().len())
        .position(|bytes| bytes == owner.as_bytes())
        .unwrap();
    for offset in [
        fee_offset + cap.len() - 1,
        refund_offset + owner.as_bytes().len() - 1,
    ] {
        let mut tampered = original.clone();
        tampered[offset] ^= 1;
        fixture.write_external(serde_json::json!({"format":1,"records":[hex::encode(tampered)]}));
        assert!(Store::load(&fixture.vault).is_err());
    }
    fixture.write_external(serde_json::json!({"format":1,"records":[hex::encode(&original)]}));
    let verified = Store::load(&fixture.vault).unwrap();
    assert_eq!(verified.jobs[0].intent().max_fee, 100_000);
    assert_eq!(verified.jobs[0].intent().destination().unwrap(), owner);
}

#[test]
fn unknown_fields_duplicate_outputs_and_resource_bounds_fail_closed() {
    let fixture = Fixture::new();
    let enrollment = fixture.enrollment();
    let encoded = hex::encode(enrollment.canonical_bytes());
    let mut same_output = fixture.intent();
    same_output.nonce[0] ^= 1;
    let other_job = fixture
        .wallet
        .authorize_refund_watch(&RefundWatchRecord::Enroll {
            intent: same_output,
        })
        .unwrap();
    for invalid in [
        serde_json::json!({"format":1,"records":[encoded.clone()],"auto_unlock":true}),
        serde_json::json!({"format":2,"records":[encoded.clone()]}),
        serde_json::json!({"format":1,"records":[encoded.clone(),encoded.clone()]}),
        serde_json::json!({"format":1,"records":[encoded.clone(),hex::encode(other_job.canonical_bytes())]}),
        serde_json::json!({"format":1,"records":vec![encoded; LIMIT+1]}),
        serde_json::json!({"format":1,"records":["a".repeat(MAX_RECORD_HEX+2)]}),
    ] {
        fixture.write_external(invalid);
        assert!(Store::load(&fixture.vault).is_err());
    }
    std::fs::write(
        Store::path(&fixture.vault),
        vec![b' '; MAX_FILE_BYTES as usize + 1],
    )
    .unwrap();
    assert!(Store::load(&fixture.vault).is_err());
}

#[test]
fn signed_cancellation_survives_restart_and_a_field_edit_cannot_reactivate_it() {
    let fixture = Fixture::new();
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    let enrollment = fixture.enrollment();
    let cancelled = fixture
        .wallet
        .authorize_refund_watch(&RefundWatchRecord::Cancel {
            intent: enrollment.intent().clone(),
            attempt: 0,
            wire: None,
        })
        .unwrap();
    let mut registry = Store::load(&fixture.vault).unwrap();
    registry.replace(enrollment).unwrap();
    registry.replace(cancelled.clone()).unwrap();
    registry.save(&operation).unwrap();
    drop(registry);
    let restored = Store::load(&fixture.vault).unwrap();
    assert_eq!(
        restored.jobs[0].canonical_bytes(),
        cancelled.canonical_bytes()
    );
    assert!(matches!(
        restored.jobs[0].record(),
        RefundWatchRecord::Cancel { wire: None, .. }
    ));

    let mut reset = cancelled.canonical_bytes();
    let action = b"TRAI_RFW1".len();
    assert_eq!(reset[action], 2);
    reset[action] = 0; // The same valid fields now request Enroll, with the old Cancel signature.
    fixture.write_external(serde_json::json!({"format":1,"records":[hex::encode(reset)]}));
    assert!(Store::load(&fixture.vault).is_err());
}

#[test]
fn prepared_refund_checkpoint_keeps_exact_wire_and_deterministic_operational_metadata() {
    use tenrai_wallet::{
        FeePolicy, NativeCoin, NativeSweepRequest, Rules, build_native_sweep, sign_native_sweep,
    };
    let fixture = Fixture::new();
    let operation = OperationLock::acquire(&fixture.vault).unwrap();
    let mut manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../../../config/development.traidag.json")).unwrap();
    manifest["chain_id"] = serde_json::json!(fixture.intent().chain_id.to_hex());
    let (rules, _) = tenrai_traidag::GenesisManifest::from_json(manifest.to_string().as_bytes())
        .unwrap()
        .build()
        .unwrap();
    let profile = rules.at(50);
    let rules = Rules::from_profile(profile, 49).unwrap();
    let mut intent = fixture.intent();
    intent.params_hash = profile.params_hash();
    intent.protocol_version = profile.execution_rules().protocol_version();
    let coin = NativeCoin {
        outpoint: intent.outpoint,
        amount: intent.amount,
        lock: intent.descriptor.lock(),
        created_height: intent.created_height,
        descriptor: intent.descriptor,
        branch: tenrai_primitives::NativeBranch::Refund,
        preimage: vec![],
        path: intent.path,
    };
    let plan = build_native_sweep(
        &rules,
        &NativeSweepRequest {
            coins: &[coin],
            destination: intent.destination().unwrap(),
            policy: FeePolicy::PerMass(rules.minimum_fee_per_mass()),
            valid_from: 50,
            valid_until: 60,
            payload: vec![],
        },
    )
    .unwrap();
    let signed = sign_native_sweep(&rules, &plan, &fixture.wallet).unwrap();
    let checkpoint = fixture
        .wallet
        .authorize_refund_watch(&RefundWatchRecord::Prepared {
            intent,
            attempt: 1,
            wire: signed.bytes.clone(),
        })
        .unwrap();
    checkpoint.verify_prepared(&rules).unwrap();
    let mut registry = Store::load(&fixture.vault).unwrap();
    registry.replace(checkpoint.clone()).unwrap();
    registry.save(&operation).unwrap();
    let reopened = Store::load(&fixture.vault)
        .unwrap()
        .find(checkpoint.intent_id())
        .unwrap()
        .clone();
    assert_eq!(reopened.canonical_bytes(), checkpoint.canonical_bytes());
    assert_eq!(reopened.wire().unwrap(), signed.bytes);
    let first = authority::prepared(&checkpoint).unwrap();
    let second = authority::prepared(&reopened).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.created_at_millis, 0);
    assert_eq!(
        first.request_artifact().unwrap(),
        second.request_artifact().unwrap()
    );
    assert_eq!(authority::request(reopened.intent()).len(), 64);
    crate::journal::check_request_id(&authority::request(reopened.intent())).unwrap();
}
