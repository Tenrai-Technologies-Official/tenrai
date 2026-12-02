use super::*;
use tenrai_client_api::{
    ApiVersion, AtomAmount, FeeEstimate, FeeSuggestion, FinalizedCut, Hash384Hex, Network,
    NodeIdentityHex, NodeInfo, StorageModeName, TransactionLimitsDto, TransactionManifest,
    TransactionMassRulesDto,
};
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES,
    params::consensus::{MAX_TRANSACTION_VALIDITY_CUTS, MAX_TRANSPARENT_PAYLOAD_BYTES},
};

#[test]
fn compound_wave_fits_the_current_open_limit() {
    assert_eq!(compound_capacity(128, 0), MAX_COMPOUND_TRANSFERS_PER_RUN);
    assert_eq!(compound_capacity(128, 63), MAX_COMPOUND_TRANSFERS_PER_RUN);
    assert_eq!(compound_capacity(128, 127), 1);
    assert_eq!(compound_capacity(128, 128), 0);
    assert_eq!(compound_capacity(128, 129), 0);
}

fn address() -> Address {
    Address::from_mldsa65_public_key(&[9; MLDSA65_PUBLIC_KEY_BYTES])
}

fn manifest() -> TransactionManifest {
    let mut manifest = TransactionManifest {
        api_version: ApiVersion::V1,
        network: Network::Development,
        chain_id: Hash384Hex::new(Hash384([1; 48])),
        protocol_version: 1,
        params_hash: Hash384Hex::new(Hash384([2; 48])),
        ledger_rules_hash: Hash384Hex::new(Hash384::ZERO),
        finalized: FinalizedCut {
            height: 40,
            cut_id: Hash384Hex::new(Hash384([3; 48])),
            state_root: Hash384Hex::new(Hash384([4; 48])),
            validator_set_id: Hash384Hex::new(Hash384([5; 48])),
        },
        transaction_limits: TransactionLimitsDto {
            max_wire_bytes: 46 * 1024,
            max_inputs: 8,
            max_outputs: 8,
            max_operation_bytes: 10_000,
            max_witnesses: 10,
            max_signature_checks: 10,
        },
        transaction_mass_rules: TransactionMassRulesDto {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
        minimum_fee_per_mass: AtomAmount::new(1),
        max_transaction_mass: 200_000,
        max_transparent_payload_bytes: MAX_TRANSPARENT_PAYLOAD_BYTES as u32,
        max_validity_cuts: MAX_TRANSACTION_VALIDITY_CUTS,
    };
    manifest.ledger_rules_hash =
        Hash384Hex::new(Rules::expected_ledger_rules_hash(&manifest).unwrap());
    manifest
}

fn rules() -> Rules {
    Rules::from_manifest(&manifest()).unwrap()
}

fn node_info(manifest: &TransactionManifest) -> NodeInfo {
    NodeInfo {
        api_version: ApiVersion::V1,
        network: manifest.network,
        chain_id: manifest.chain_id,
        protocol_version: manifest.protocol_version,
        params_hash: manifest.params_hash,
        node_version: "test".to_owned(),
        identity: NodeIdentityHex::from_bytes([0; 32]),
        storage_mode: StorageModeName::Full,
        history_floor: 0,
        address_index_height: Some(manifest.finalized.height),
        finalized: manifest.finalized,
        started_at_millis: 1,
    }
}

fn quote(priority: FeePriority, fee_per_mass: u128) -> FeeEstimate {
    FeeEstimate {
        api_version: ApiVersion::V1,
        finalized_height: 40,
        minimum_fee_per_mass: AtomAmount::new(1),
        max_transaction_mass: 200_000,
        pooled_mass: 0,
        suggestions: [
            (FeePriority::Minimum, 1),
            (FeePriority::Normal, 2),
            (FeePriority::Priority, 5),
        ]
        .into_iter()
        .map(|(candidate, rate)| FeeSuggestion {
            priority: candidate,
            fee_per_mass: AtomAmount::new(if candidate == priority {
                fee_per_mass
            } else {
                rate
            }),
            mass_ahead: 0,
        })
        .collect(),
    }
}

#[test]
fn automatic_fee_quotes_are_bound_to_the_committed_rules() {
    let rules = rules();
    assert_eq!(
        fee_policy_from_estimate(&rules, FeePriority::Normal, &quote(FeePriority::Normal, 4))
            .unwrap(),
        FeePolicy::PerMass(4)
    );
    let error =
        fee_policy_from_estimate(&rules, FeePriority::Normal, &quote(FeePriority::Normal, 5))
            .unwrap_err();
    assert!(error.to_string().contains("automatic fee ceiling"));
    assert_eq!(
        fee_policy_from_estimate(
            &rules,
            FeePriority::Priority,
            &quote(FeePriority::Priority, 16),
        )
        .unwrap(),
        FeePolicy::PerMass(16)
    );
    assert!(
        fee_policy_from_estimate(
            &rules,
            FeePriority::Priority,
            &quote(FeePriority::Priority, 17),
        )
        .is_err()
    );

    let mut inconsistent = quote(FeePriority::Normal, 2);
    inconsistent.minimum_fee_per_mass = AtomAmount::new(2);
    assert!(fee_policy_from_estimate(&rules, FeePriority::Normal, &inconsistent).is_err());

    let mut inconsistent = quote(FeePriority::Normal, 2);
    inconsistent.max_transaction_mass -= 1;
    assert!(fee_policy_from_estimate(&rules, FeePriority::Normal, &inconsistent).is_err());
}

#[test]
fn automatic_fee_quotes_require_one_consistent_rate_per_priority() {
    let rules = rules();

    let mut stale = quote(FeePriority::Normal, 2);
    stale.finalized_height -= 1;
    assert!(fee_policy_from_estimate(&rules, FeePriority::Normal, &stale).is_err());

    let mut missing = quote(FeePriority::Normal, 2);
    missing.suggestions.pop();
    assert!(fee_policy_from_estimate(&rules, FeePriority::Normal, &missing).is_err());

    let mut duplicate = quote(FeePriority::Normal, 2);
    duplicate.suggestions.push(FeeSuggestion {
        priority: FeePriority::Normal,
        fee_per_mass: AtomAmount::new(2),
        mass_ahead: 0,
    });
    assert!(fee_policy_from_estimate(&rules, FeePriority::Normal, &duplicate).is_err());

    let inconsistent = quote(FeePriority::Priority, 1);
    assert!(fee_policy_from_estimate(&rules, FeePriority::Priority, &inconsistent).is_err());
}

#[test]
fn manifest_and_node_information_must_describe_the_same_profile() {
    let manifest = manifest();
    let info = node_info(&manifest);
    assert!(rules_from_manifest(&manifest, &info).is_ok());

    let mut different_params = info.clone();
    different_params.params_hash = Hash384Hex::new(Hash384([9; 48]));
    assert!(rules_from_manifest(&manifest, &different_params).is_err());

    let mut different_version = info.clone();
    different_version.protocol_version += 1;
    assert!(rules_from_manifest(&manifest, &different_version).is_err());

    let mut different_network = info.clone();
    different_network.network = Network::Testnet;
    assert!(rules_from_manifest(&manifest, &different_network).is_err());

    let mut different_chain = info;
    different_chain.chain_id = Hash384Hex::new(Hash384([8; 48]));
    assert!(rules_from_manifest(&manifest, &different_chain).is_err());
}

#[test]
fn recipients_are_addresses_or_payment_uris_of_the_connected_network() {
    let target = address();
    let text = target.to_text(AddressNetwork::Development);
    assert_eq!(
        recipient(&text, AddressNetwork::Development).unwrap(),
        target
    );
    let uri = target.to_payment_uri(AddressNetwork::Development);
    assert_eq!(
        recipient(&uri, AddressNetwork::Development).unwrap(),
        target
    );
    assert_eq!(
        recipient(&text, AddressNetwork::Mainnet)
            .unwrap_err()
            .to_string(),
        "the recipient is a development address; this wallet is on mainnet"
    );
    let mut typo = text.clone().into_bytes();
    let last = typo.len() - 1;
    typo[last] = if typo[last] == b'q' { b'p' } else { b'q' };
    let typo = String::from_utf8(typo).unwrap();
    assert!(
        recipient(&typo, AddressNetwork::Development)
            .unwrap_err()
            .to_string()
            .contains("checksum does not match")
    );
    assert!(
        recipient(&text.to_uppercase(), AddressNetwork::Development)
            .unwrap_err()
            .to_string()
            .contains("lower case")
    );
    assert!(recipient("", AddressNetwork::Development).is_err());
    assert!(recipient(&"x".repeat(400), AddressNetwork::Development).is_err());
}

#[test]
fn batch_recipients_are_bounded_and_parsed_without_rounding() {
    let target = address();
    let text = target.to_text(AddressNetwork::Development);
    let second = Address::from_mldsa65_public_key(&[8; MLDSA65_PUBLIC_KEY_BYTES]);
    let uri = second.to_payment_uri(AddressNetwork::Development);
    let values = vec![format!("{text}=1.25"), format!("{uri}=0.00000001")];
    let (payments, payloads) = batch_recipients(&values, AddressNetwork::Development, 8).unwrap();
    assert!(payloads.is_empty());
    assert_eq!(payments.len(), 2);
    assert_eq!(payments[0].lock, target.lock());
    assert_eq!(payments[0].amount, 125_000_000);
    assert_eq!(payments[1].lock, second.lock());
    assert_eq!(payments[1].amount, 1);
    assert_eq!(payment_total(&payments).unwrap(), 125_000_001);

    assert!(batch_recipients(&[], AddressNetwork::Development, 8).is_err());
    assert!(batch_recipients(std::slice::from_ref(&text), AddressNetwork::Development, 8).is_err());
    assert!(batch_recipients(&[format!("{text}=0")], AddressNetwork::Development, 8,).is_err());
    assert!(batch_recipients(&[format!("{text}=1=")], AddressNetwork::Development, 8,).is_err());
    assert!(
        batch_recipients(
            &[format!("{text}=1=pay\u{202e}lp")],
            AddressNetwork::Development,
            8
        )
        .is_err()
    );
    assert!(
        batch_recipients(
            &[format!("{text}=1"), format!("trai-dev:{text}=2")],
            AddressNetwork::Development,
            8,
        )
        .is_err()
    );
}

#[test]
fn each_recipient_can_carry_its_own_payload_for_its_output() {
    let first = address().to_text(AddressNetwork::Development);
    let second = Address::from_mldsa65_public_key(&[8; MLDSA65_PUBLIC_KEY_BYTES])
        .to_text(AddressNetwork::Development);
    let third = Address::from_mldsa65_public_key(&[10; MLDSA65_PUBLIC_KEY_BYTES])
        .to_text(AddressNetwork::Development);
    let values = vec![
        format!("{first}=1=Rent"),
        format!("{second}=2"),
        format!("{third}=3=Invoice 7 = paid"),
    ];
    let (payments, payloads) = batch_recipients(&values, AddressNetwork::Development, 8).unwrap();
    assert_eq!(payments.len(), 3);
    let outputs = payloads
        .iter()
        .map(|entry| entry.output)
        .collect::<Vec<_>>();
    assert_eq!(outputs, [0, 2]);
    assert_eq!(payloads[1].payload, b"Invoice 7 = paid");

    let encoded = batch_payload(Vec::new(), &payloads).unwrap();
    assert_eq!(
        tenrai_primitives::decode_recipient_payloads(&encoded),
        Some(payloads.clone())
    );
    assert_eq!(batch_payload(b"for all".to_vec(), &[]).unwrap(), b"for all");
    assert!(batch_payload(b"for all".to_vec(), &payloads).is_err());
}

#[test]
fn batch_recipients_leave_room_for_change() {
    let text = address().to_text(AddressNetwork::Development);
    let values = (0..8).map(|_| format!("{text}=1")).collect::<Vec<_>>();
    let error = batch_recipients(&values, AddressNetwork::Development, 8).unwrap_err();
    assert!(error.to_string().contains("at most 7 recipients"));
}

#[test]
fn batch_payment_total_rejects_overflow() {
    let lock = address().lock();
    let payments = [
        TxOutput {
            amount: u128::MAX,
            lock,
        },
        TxOutput { amount: 1, lock },
    ];
    assert!(payment_total(&payments).is_err());
}

#[test]
fn a_burn_pays_the_burn_lock_and_nothing_else() {
    let (payments, outgoing) = burn_payment("1.5", Some("burn-1".to_owned())).unwrap();
    assert_eq!(
        payments,
        vec![TxOutput {
            amount: 150_000_000,
            lock: SpendLock::BURN,
        }]
    );
    assert_eq!(outgoing.kind, "burn");
    assert_eq!(outgoing.sent, 150_000_000);
    assert!(burn_payment("0", None).is_err());
    assert!(burn_payment("1.000000001", None).is_err());
}

#[test]
fn payloads_come_from_hex_or_text() {
    assert_eq!(payload(Some("00ff"), None).unwrap(), [0x00, 0xff]);
    assert_eq!(payload(None, Some("hi")).unwrap(), b"hi");
    assert!(payload(None, None).unwrap().is_empty());
    assert!(payload(Some("0"), None).is_err());
    assert!(payload(Some("zz"), None).is_err());
    assert!(payload(Some("00"), Some("a")).is_err());
    assert!(payload(None, Some("pay\u{202e}lp")).is_err());
    assert!(payload(None, Some("\u{1b}[2J")).is_err());
    assert!(payload(None, Some(&format!("z{}", "\u{336}".repeat(8)))).is_err());
    assert_eq!(payload(Some("1b5b324a"), None).unwrap(), b"\x1b[2J");
}

#[test]
fn a_kind_reads_as_a_title() {
    assert_eq!(prepare::title("payment"), "Payment");
    assert_eq!(prepare::title("batch_payment"), "Batch payment");
    assert_eq!(prepare::title(""), "");
}
