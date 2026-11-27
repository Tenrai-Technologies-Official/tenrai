use super::*;
use crate::MnemonicWords;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tenrai_client_api::TransactionManifest;
use tenrai_primitives::Hash384;
use tenrai_wire::{AnchorInput, Witness, verify_input_authorizations};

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

pub(super) fn fixture(label: &str) -> Fixture {
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let file = std::env::temp_dir().join(format!(
        "tenrai-multisig-{label}-{}-{serial}",
        std::process::id()
    ));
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

fn rules() -> Rules {
    let mut manifest: TransactionManifest = serde_json::from_value(serde_json::json!({
        "api_version": 1,
        "network": "development",
        "chain_id": id(1),
        "protocol_version": 1,
        "params_hash": id(2),
        "ledger_rules_hash": id(3),
        "finalized": { "height": 40, "cut_id": id(4), "state_root": id(5), "validator_set_id": id(6) },
        "transaction_limits": { "max_wire_bytes": 131072, "max_inputs": 8, "max_outputs": 8, "max_operation_bytes": 16384, "max_witnesses": 8, "max_signature_checks": 8 },
        "transaction_mass_rules": { "wire_byte_mass": 1, "input_mass": 100, "output_mass": 100, "witness_mass": 100, "operation_byte_mass": 1, "payload_byte_mass": 10 },
        "minimum_fee_per_mass": "1",
        "max_transaction_mass": 131072,
        "max_transparent_payload_bytes": 1024,
        "max_validity_cuts": 1800
    }))
    .unwrap();
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    Rules::from_manifest(&manifest).unwrap()
}

pub(super) fn descriptor(members: &[&Wallet]) -> ThresholdDescriptor {
    ThresholdDescriptor::new(
        2,
        members
            .iter()
            .map(|wallet| wallet.public_key().to_bytes())
            .collect(),
    )
    .unwrap()
}

fn package(
    rules: &Rules,
    descriptor: &ThresholdDescriptor,
    destination: SpendLock,
) -> MultisigPackage {
    let coin = MultisigCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([0x71; 48]),
            output_index: 0,
        },
        amount: 1_000_000,
    };
    build_payment_package(
        rules,
        &MultisigPaymentRequest {
            descriptor,
            coins: &[coin],
            payments: vec![TxOutput {
                amount: 100_000,
                lock: destination,
            }],
            change: destination,
            policy: FeePolicy::PerMass(2),
            payload: b"invoice 42".to_vec(),
            valid_from: rules.finalized_height,
        },
    )
    .unwrap()
    .package
}

#[test]
fn a_two_of_three_package_combines_offline_signatures_and_reaches_the_wire_verifier() {
    let first = fixture("first");
    let second = fixture("second");
    let third = fixture("third");
    let rules = rules();
    let descriptor = descriptor(&[&first.wallet, &second.wallet, &third.wallet]);
    let unsigned = package(&rules, &descriptor, third.wallet.lock());

    let first_signed = unsigned
        .clone()
        .sign_member(&first.wallet, DerivationPath::DEFAULT)
        .unwrap();
    let second_signed = unsigned
        .clone()
        .sign_member(&second.wallet, DerivationPath::DEFAULT)
        .unwrap();
    assert_eq!(first_signed.signature_count(), 1);
    assert_eq!(first_signed.missing_signature_count(), 1);
    assert!(matches!(
        first_signed.complete(&rules),
        Err(MultisigError::Incomplete { missing: 1 })
    ));

    let combined = MultisigPackage::combine(vec![first_signed, second_signed]).unwrap();
    assert!(combined.is_complete());
    let signed = combined.complete(&rules).unwrap();
    assert_eq!(signed.mass, package_mass(&combined, &rules).unwrap());
    let anchors = vec![AnchorInput {
        amount: 1_000_000,
        lock: SpendLock::for_threshold_mldsa65(&descriptor),
    }];
    assert_eq!(
        verify_input_authorizations(&signed.transaction, &anchors),
        Ok(())
    );
}

#[test]
fn referenced_packages_measure_and_complete_with_the_descriptor_resolver() {
    let first = fixture("referenced-first");
    let second = fixture("referenced-second");
    let third = fixture("referenced-third");
    let rules = rules();
    let descriptor = descriptor(&[&first.wallet, &second.wallet, &third.wallet]);
    let coin = MultisigCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([0x72; 48]),
            output_index: 0,
        },
        amount: 1_000_000,
    };
    let inline = build_payment_package(
        &rules,
        &MultisigPaymentRequest {
            descriptor: &descriptor,
            coins: &[coin],
            payments: vec![TxOutput {
                amount: 100_000,
                lock: third.wallet.lock(),
            }],
            change: third.wallet.lock(),
            policy: FeePolicy::PerMass(2),
            payload: Vec::new(),
            valid_from: rules.finalized_height,
        },
    )
    .unwrap();
    let referenced = build_payment_package_with_profile(
        &rules,
        &MultisigPaymentRequest {
            descriptor: &descriptor,
            coins: &[coin],
            payments: vec![TxOutput {
                amount: 100_000,
                lock: third.wallet.lock(),
            }],
            change: third.wallet.lock(),
            policy: FeePolicy::PerMass(2),
            payload: Vec::new(),
            valid_from: rules.finalized_height,
        },
        MultisigWitnessProfile::referenced(&descriptor),
    )
    .unwrap();
    assert!(referenced.mass < inline.mass);

    let first_signed = referenced
        .package
        .clone()
        .sign_member(&first.wallet, DerivationPath::DEFAULT)
        .unwrap();
    let second_signed = referenced
        .package
        .sign_member(&second.wallet, DerivationPath::DEFAULT)
        .unwrap();
    let complete = MultisigPackage::combine(vec![first_signed, second_signed]).unwrap();
    assert!(matches!(
        complete.complete(&rules),
        Err(MultisigError::ReferencedResolverRequired)
    ));

    let signed = complete.complete_with_descriptor_resolver(&rules).unwrap();
    assert_eq!(signed.mass, referenced.mass);
    assert!(matches!(
        signed.transaction.witnesses()[0],
        Witness::ThresholdReferenced { .. }
    ));
}

#[test]
fn a_multisig_package_rejects_an_unrepresentable_validity_window() {
    let first = fixture("validity-first");
    let second = fixture("validity-second");
    let third = fixture("validity-third");
    let rules = rules();
    let descriptor = descriptor(&[&first.wallet, &second.wallet, &third.wallet]);
    let coin = MultisigCoin {
        outpoint: OutPoint {
            transaction_id: Hash384([0x73; 48]),
            output_index: 0,
        },
        amount: 1_000_000,
    };

    assert!(matches!(
        build_payment_package(
            &rules,
            &MultisigPaymentRequest {
                descriptor: &descriptor,
                coins: &[coin],
                payments: vec![TxOutput {
                    amount: 100_000,
                    lock: third.wallet.lock(),
                }],
                change: third.wallet.lock(),
                policy: FeePolicy::PerMass(2),
                payload: Vec::new(),
                valid_from: u64::MAX,
            },
        ),
        Err(MultisigError::Arithmetic)
    ));
}

#[test]
fn a_three_of_five_package_requires_three_distinct_members() {
    let first = fixture("three-first");
    let second = fixture("three-second");
    let third = fixture("three-third");
    let fourth = fixture("three-fourth");
    let fifth = fixture("three-fifth");
    let rules = rules();
    let descriptor = ThresholdDescriptor::new(
        3,
        [
            first.wallet.public_key().to_bytes(),
            second.wallet.public_key().to_bytes(),
            third.wallet.public_key().to_bytes(),
            fourth.wallet.public_key().to_bytes(),
            fifth.wallet.public_key().to_bytes(),
        ]
        .to_vec(),
    )
    .unwrap();
    let unsigned = package(&rules, &descriptor, fifth.wallet.lock());
    let first_signed = unsigned
        .clone()
        .sign_member(&first.wallet, DerivationPath::DEFAULT)
        .unwrap();
    let second_signed = unsigned
        .clone()
        .sign_member(&second.wallet, DerivationPath::DEFAULT)
        .unwrap();
    let two_members = MultisigPackage::combine(vec![first_signed, second_signed]).unwrap();
    assert!(matches!(
        two_members.complete(&rules),
        Err(MultisigError::Incomplete { missing: 1 })
    ));
    let third_signed = unsigned
        .sign_member(&third.wallet, DerivationPath::DEFAULT)
        .unwrap();
    let complete = MultisigPackage::combine(vec![two_members, third_signed]).unwrap();
    let signed = complete.complete(&rules).unwrap();
    assert_eq!(
        verify_input_authorizations(
            &signed.transaction,
            &[AnchorInput {
                amount: 1_000_000,
                lock: SpendLock::for_threshold_mldsa65(&descriptor),
            }],
        ),
        Ok(())
    );
}

#[test]
fn a_package_round_trip_preserves_its_template_and_rejects_tampered_signatures() {
    let first = fixture("round-trip-first");
    let second = fixture("round-trip-second");
    let third = fixture("round-trip-third");
    let rules = rules();
    let descriptor = descriptor(&[&first.wallet, &second.wallet, &third.wallet]);
    let signed = package(&rules, &descriptor, third.wallet.lock())
        .sign_member(&first.wallet, DerivationPath::DEFAULT)
        .unwrap();
    let bytes = signed.canonical_bytes().unwrap();
    let decoded = MultisigPackage::from_bytes(&bytes, &rules).unwrap();
    assert_eq!(decoded.template_digest(), signed.template_digest());
    assert_eq!(decoded.canonical_bytes().unwrap(), bytes);

    let mut tampered = bytes;
    *tampered.last_mut().unwrap() ^= 1;
    assert!(matches!(
        MultisigPackage::from_bytes(&tampered, &rules),
        Err(MultisigError::InvalidSignature)
    ));
}

#[test]
fn package_combining_rejects_duplicate_signers_and_other_templates() {
    let first = fixture("combine-first");
    let second = fixture("combine-second");
    let third = fixture("combine-third");
    let outsider = fixture("combine-outsider");
    let rules = rules();
    let descriptor = descriptor(&[&first.wallet, &second.wallet, &third.wallet]);
    let unsigned = package(&rules, &descriptor, third.wallet.lock());
    let first_signed = unsigned
        .clone()
        .sign_member(&first.wallet, DerivationPath::DEFAULT)
        .unwrap();

    assert!(matches!(
        unsigned.sign_member(&outsider.wallet, DerivationPath::DEFAULT),
        Err(MultisigError::NotMember)
    ));
    assert!(matches!(
        MultisigPackage::combine(vec![first_signed.clone(), first_signed.clone()]),
        Err(MultisigError::DuplicateSignature { input: 0 })
    ));

    let other = build_payment_package(
        &rules,
        &MultisigPaymentRequest {
            descriptor: &descriptor,
            coins: &[MultisigCoin {
                outpoint: OutPoint {
                    transaction_id: Hash384([0x71; 48]),
                    output_index: 0,
                },
                amount: 1_000_000,
            }],
            payments: vec![TxOutput {
                amount: 100_001,
                lock: third.wallet.lock(),
            }],
            change: third.wallet.lock(),
            policy: FeePolicy::PerMass(2),
            payload: b"invoice 42".to_vec(),
            valid_from: rules.finalized_height,
        },
    )
    .unwrap()
    .package
    .sign_member(&second.wallet, DerivationPath::DEFAULT)
    .unwrap();
    assert!(matches!(
        MultisigPackage::combine(vec![first_signed, other]),
        Err(MultisigError::DifferentPackage)
    ));
}

#[test]
fn descriptor_files_are_canonical_and_bounded() {
    let first = fixture("descriptor-first");
    let second = fixture("descriptor-second");
    let third = fixture("descriptor-third");
    let descriptor = descriptor(&[&first.wallet, &second.wallet, &third.wallet]);
    let bytes = encode_multisig_descriptor(&descriptor).unwrap();
    assert_eq!(decode_multisig_descriptor(&bytes).unwrap(), descriptor);
    let mut trailing = bytes;
    trailing.push(0);
    assert!(matches!(
        decode_multisig_descriptor(&trailing),
        Err(MultisigError::Descriptor)
    ));
}
