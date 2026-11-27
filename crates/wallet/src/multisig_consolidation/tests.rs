use super::*;
use crate::{DerivationPath, MnemonicWords, Wallet};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tenrai_client_api::TransactionManifest;
use tenrai_primitives::Hash384;
use tenrai_wire::{AnchorInput, Witness, verify_input_authorizations};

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

fn fixture(label: &str) -> Fixture {
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let file = std::env::temp_dir().join(format!(
        "tenrai-multisig-consolidation-{label}-{}-{serial}",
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

fn rules(max_transaction_mass: u64) -> Rules {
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
        "max_transaction_mass": max_transaction_mass,
        "max_transparent_payload_bytes": 1024,
        "max_validity_cuts": 1800
    }))
    .unwrap();
    manifest.ledger_rules_hash =
        tenrai_client_api::Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    Rules::from_manifest(&manifest).unwrap()
}

fn two_of_three(members: [&Wallet; 3]) -> ThresholdDescriptor {
    ThresholdDescriptor::new(
        2,
        members
            .into_iter()
            .map(|wallet| wallet.public_key().to_bytes())
            .collect(),
    )
    .unwrap()
}

fn three_of_five(members: [&Wallet; 5]) -> ThresholdDescriptor {
    ThresholdDescriptor::new(
        3,
        members
            .into_iter()
            .map(|wallet| wallet.public_key().to_bytes())
            .collect(),
    )
    .unwrap()
}

fn coins(
    descriptor: &ThresholdDescriptor,
    amounts: &[u128],
    marker: u8,
) -> Vec<FinalizedMultisigCoin> {
    let lock = SpendLock::for_threshold_mldsa65(descriptor);
    amounts
        .iter()
        .enumerate()
        .map(|(index, amount)| FinalizedMultisigCoin {
            outpoint: OutPoint {
                transaction_id: Hash384([marker.wrapping_add(u8::try_from(index).unwrap()); 48]),
                output_index: u32::try_from(index).unwrap(),
            },
            amount: *amount,
            lock,
        })
        .collect()
}

fn request<'a>(
    descriptor: &'a ThresholdDescriptor,
    coins: &'a [FinalizedMultisigCoin],
    witness_profile: MultisigWitnessProfile,
) -> MultisigConsolidationRequest<'a> {
    MultisigConsolidationRequest {
        descriptor,
        coins,
        policy: FeePolicy::PerMass(2),
        witness_profile,
        valid_from: 40,
        max_inputs: usize::MAX,
    }
}

#[test]
fn a_two_of_three_consolidation_is_bounded_self_paying_and_signable() {
    let first = fixture("two-first");
    let second = fixture("two-second");
    let third = fixture("two-third");
    let rules = rules(131_072);
    let descriptor = two_of_three([&first.wallet, &second.wallet, &third.wallet]);
    let coins = coins(
        &descriptor,
        &[700_000, 800_000, 900_000, 1_000_000, 1_100_000],
        0x20,
    );

    let plan = build_multisig_consolidation_package(
        &rules,
        &request(&descriptor, &coins, MultisigWitnessProfile::Inline),
    )
    .unwrap();
    assert_eq!(plan.package.input_count(), 4);
    assert_eq!(plan.package.body().outputs().len(), 1);
    assert_eq!(
        plan.package.body().outputs()[0].lock,
        SpendLock::for_threshold_mldsa65(&descriptor)
    );
    assert!(plan.package.body().payload().is_empty());
    assert!(plan.package.body().operation().is_none());
    assert!(
        plan.package
            .body()
            .inputs()
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );

    let input_total = plan.package.input_amounts().iter().sum::<u128>();
    assert_eq!(
        input_total - plan.package.body().outputs()[0].amount,
        plan.fee
    );
    assert_eq!(plan.package.fee().unwrap(), plan.fee);
    assert_eq!(plan.fee, u128::from(plan.mass) * 2);

    let input_amounts = plan.package.input_amounts().to_vec();
    let first_signed = plan
        .package
        .clone()
        .sign_member(&first.wallet, DerivationPath::DEFAULT)
        .unwrap();
    let second_signed = plan
        .package
        .clone()
        .sign_member(&second.wallet, DerivationPath::DEFAULT)
        .unwrap();
    let complete = MultisigPackage::combine(vec![first_signed, second_signed]).unwrap();
    let signed = complete.complete(&rules).unwrap();
    assert_eq!(signed.mass, plan.mass);
    assert_eq!(
        verify_input_authorizations(
            &signed.transaction,
            &input_amounts
                .iter()
                .map(|amount| AnchorInput {
                    amount: *amount,
                    lock: SpendLock::for_threshold_mldsa65(&descriptor),
                })
                .collect::<Vec<_>>(),
        ),
        Ok(())
    );
}

#[test]
fn a_three_of_five_referenced_consolidation_uses_its_actual_lower_mass() {
    let first = fixture("three-first");
    let second = fixture("three-second");
    let third = fixture("three-third");
    let fourth = fixture("three-fourth");
    let fifth = fixture("three-fifth");
    let rules = rules(131_072);
    let descriptor = three_of_five([
        &first.wallet,
        &second.wallet,
        &third.wallet,
        &fourth.wallet,
        &fifth.wallet,
    ]);
    let coins = coins(&descriptor, &[1_000_000, 1_100_000], 0x30);

    let inline = build_multisig_consolidation_package(
        &rules,
        &request(&descriptor, &coins, MultisigWitnessProfile::Inline),
    )
    .unwrap();
    let referenced = build_multisig_consolidation_package(
        &rules,
        &request(
            &descriptor,
            &coins,
            MultisigWitnessProfile::referenced(&descriptor),
        ),
    )
    .unwrap();
    assert!(referenced.mass < inline.mass);
    assert_eq!(referenced.fee, u128::from(referenced.mass) * 2);
    assert_eq!(referenced.package.body().outputs().len(), 1);

    let signatures = [&first.wallet, &second.wallet, &third.wallet].map(|wallet| {
        referenced
            .package
            .clone()
            .sign_member(wallet, DerivationPath::DEFAULT)
            .unwrap()
    });
    let complete = MultisigPackage::combine(signatures.to_vec()).unwrap();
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
fn selection_is_identical_for_every_input_permutation() {
    let first = fixture("permutation-first");
    let second = fixture("permutation-second");
    let third = fixture("permutation-third");
    let rules = rules(131_072);
    let descriptor = two_of_three([&first.wallet, &second.wallet, &third.wallet]);
    let ordered = coins(
        &descriptor,
        &[900_000, 100_000, 700_000, 300_000, 500_000],
        0x40,
    );
    let mut permuted = ordered.clone();
    permuted.rotate_left(2);
    permuted.reverse();

    let left = build_multisig_consolidation_package(
        &rules,
        &request(&descriptor, &ordered, MultisigWitnessProfile::Inline),
    )
    .unwrap();
    let right = build_multisig_consolidation_package(
        &rules,
        &request(&descriptor, &permuted, MultisigWitnessProfile::Inline),
    )
    .unwrap();
    assert_eq!(
        left.package.canonical_bytes().unwrap(),
        right.package.canonical_bytes().unwrap()
    );
    assert_eq!(left.fee, right.fee);
    assert_eq!(left.mass, right.mass);
}

#[test]
fn foreign_duplicate_zero_and_overflowing_inputs_are_refused() {
    let first = fixture("invalid-first");
    let second = fixture("invalid-second");
    let third = fixture("invalid-third");
    let rules = rules(131_072);
    let descriptor = two_of_three([&first.wallet, &second.wallet, &third.wallet]);
    let mut foreign = coins(&descriptor, &[1_000_000, 1_000_000], 0x50);
    foreign[1].lock = SpendLock::BURN;
    assert!(matches!(
        build_multisig_consolidation_package(
            &rules,
            &request(&descriptor, &foreign, MultisigWitnessProfile::Inline),
        ),
        Err(MultisigConsolidationError::ForeignLock)
    ));

    let mut duplicate = coins(&descriptor, &[1_000_000, 1_000_000], 0x51);
    duplicate[1].outpoint = duplicate[0].outpoint;
    assert!(matches!(
        build_multisig_consolidation_package(
            &rules,
            &request(&descriptor, &duplicate, MultisigWitnessProfile::Inline),
        ),
        Err(MultisigConsolidationError::DuplicateOutpoint)
    ));

    let zero = coins(&descriptor, &[0, 1_000_000], 0x52);
    assert!(matches!(
        build_multisig_consolidation_package(
            &rules,
            &request(&descriptor, &zero, MultisigWitnessProfile::Inline),
        ),
        Err(MultisigConsolidationError::ZeroAmount)
    ));

    let overflow = coins(&descriptor, &[u128::MAX, u128::MAX], 0x53);
    assert!(matches!(
        build_multisig_consolidation_package(
            &rules,
            &request(&descriptor, &overflow, MultisigWitnessProfile::Inline),
        ),
        Err(MultisigConsolidationError::Arithmetic)
    ));
}

#[test]
fn insufficient_dust_and_heavy_consolidations_are_not_emitted() {
    let first = fixture("limits-first");
    let second = fixture("limits-second");
    let third = fixture("limits-third");
    let descriptor = two_of_three([&first.wallet, &second.wallet, &third.wallet]);
    let normal_rules = rules(131_072);

    let one = coins(&descriptor, &[1_000_000], 0x60);
    assert!(matches!(
        build_multisig_consolidation_package(
            &normal_rules,
            &request(&descriptor, &one, MultisigWitnessProfile::Inline),
        ),
        Err(MultisigConsolidationError::Insufficient)
    ));

    let dust = coins(&descriptor, &[1, 1], 0x61);
    assert!(matches!(
        build_multisig_consolidation_package(
            &normal_rules,
            &request(&descriptor, &dust, MultisigWitnessProfile::Inline),
        ),
        Err(MultisigConsolidationError::Dust)
    ));

    let heavy = coins(&descriptor, &[1_000_000, 1_000_000], 0x62);
    assert!(matches!(
        build_multisig_consolidation_package(
            &rules(1),
            &request(&descriptor, &heavy, MultisigWitnessProfile::Inline),
        ),
        Err(MultisigConsolidationError::TooHeavy)
    ));
}
