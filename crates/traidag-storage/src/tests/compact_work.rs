use super::*;
use crate::rocks::{epoch_snapshot_tests::profile, test_support::validator_endpoint};
use tenrai_primitives::{MLDSA65_PUBLIC_KEY_BYTES, SpendLock, ThresholdPolicy, native_hash};
use tenrai_traidag::{
    IndexedSignature, MLDSA65_SIGNATURE_BYTES, NativeOperation, OutPoint, TransactionType, TxOutput,
};

const HEIGHT: u64 = 150;

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn rules() -> RuleSchedule {
    profile().into()
}

// These are structural storage fixtures. Placeholder signatures are never asserted valid.
fn transaction_body(
    marker: u8,
    inputs: u8,
    operation: Option<NativeOperation>,
    validity: (u64, u64),
    context: Option<Hash384>,
) -> TransactionBody {
    let execution = rules().at(HEIGHT).execution_rules();
    let transaction_type = operation
        .as_ref()
        .map_or(TransactionType::Payment, NativeOperation::transaction_type);
    TransactionBody::new(
        execution.protocol_version(),
        execution.chain_id(),
        context.unwrap_or_else(|| execution.ledger().hash()),
        transaction_type,
        validity.0,
        validity.1,
        (0..inputs)
            .map(|index| OutPoint {
                transaction_id: hash(marker + index),
                output_index: u32::from(index),
            })
            .collect(),
        vec![
            TxOutput {
                amount: 1_000_000,
                lock: SpendLock::key_mldsa65([31; 40]).unwrap(),
            },
            TxOutput {
                amount: 100_000,
                lock: SpendLock::key_mldsa65([32; 40]).unwrap(),
            },
        ],
        operation,
        execution.work_body().transaction_limits,
    )
    .unwrap()
}

fn transaction(body: TransactionBody, witnesses: Vec<Witness>) -> WireTransaction {
    WireTransaction::new(
        body,
        witnesses,
        rules()
            .at(HEIGHT)
            .execution_rules()
            .work_body()
            .transaction_limits,
    )
    .unwrap()
}

fn payment(marker: u8) -> WireTransaction {
    transaction(
        transaction_body(marker, 1, None, (100, 199), None),
        vec![Witness::referenced([marker; MLDSA65_SIGNATURE_BYTES])],
    )
}

fn work(transactions: Vec<WireTransaction>) -> (WorkHeader, WorkBody) {
    let execution = rules().at(HEIGHT).execution_rules();
    let body = WorkBody::new(
        ParentSet::new(vec![hash(200)]).unwrap(),
        transactions,
        execution.work_body(),
    )
    .unwrap();
    let header = WorkHeader::new(
        execution.chain_id(),
        hash(201),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        execution.work_mass().payload_mass(&body).unwrap(),
        SpendLock::key_mldsa65([33; 40]).unwrap(),
        [202; 32],
        [203; 32],
    )
    .unwrap();
    body.validate_header(&header, execution.work_mass())
        .unwrap();
    (header, body)
}

fn projection(transactions: Vec<WireTransaction>) -> (WorkHeader, WorkBody, CompactWork) {
    let (header, body) = work(transactions);
    let compact = CompactWork::from_validated(&body, rules(), HEIGHT).unwrap();
    (header, body, compact)
}

fn assert_preserved(header: &WorkHeader, body: &WorkBody, compact: &CompactWork) {
    let encoded = compact.encode();
    let restored = CompactWork::decode(&encoded, header, rules(), HEIGHT).unwrap();
    assert_eq!(restored, *compact);
    assert_eq!(restored.parents(), body.parents());
    assert_eq!(restored.transactions().len(), body.transactions().len());
    for (projected, original) in restored.transactions().iter().zip(body.transactions()) {
        assert_eq!(projected.body(), original.body());
        assert_eq!(projected.body().transaction_id(), original.transaction_id());
        assert_eq!(projected.witness_id(), original.witness_id());
        assert_eq!(
            usize::try_from(projected.wire_bytes()).unwrap(),
            original.canonical_bytes().len()
        );
        assert_eq!(
            usize::try_from(projected.witnesses()).unwrap(),
            original.witnesses().len()
        );
        assert_eq!(
            projected.signature_checks(),
            original.signature_check_count()
        );
        assert_eq!(
            projected.mass(),
            rules()
                .at(HEIGHT)
                .execution_rules()
                .work_mass()
                .transaction
                .mass(original)
                .unwrap()
        );
    }
}

#[test]
fn empty_and_standard_work_preserve_original_public_fields() {
    for count in [0_u8, 1, 10] {
        let (header, body, compact) =
            projection((0..count).map(|index| payment(10 + index)).collect());
        assert_preserved(&header, &body, &compact);
    }
}

#[test]
fn context_sharing_preserves_distinct_wire_body_contexts() {
    let first = payment(11);
    let second = transaction(
        transaction_body(12, 1, None, (100, 199), Some(hash(204))),
        vec![Witness::referenced([12; MLDSA65_SIGNATURE_BYTES])],
    );
    // Transactions in one WorkBody can bind separate rule hashes.
    // The local projection must preserve each hash.
    let (header, body, compact) = projection(vec![first, second]);
    assert_ne!(
        body.transactions()[0].body().rules_hash(),
        body.transactions()[1].body().rules_hash()
    );
    assert_preserved(&header, &body, &compact);
}

#[test]
fn input_counts_and_threshold_authorizations_are_distinct_from_witness_count() {
    let two_inputs = transaction(
        transaction_body(20, 2, None, (100, 199), None),
        vec![
            Witness::referenced([21; MLDSA65_SIGNATURE_BYTES]),
            Witness::referenced([22; MLDSA65_SIGNATURE_BYTES]),
        ],
    );
    let threshold = transaction(
        transaction_body(30, 1, None, (100, 199), None),
        vec![Witness::threshold_referenced(
            ThresholdPolicy::TwoOfThree,
            vec![
                SpendLock::key_mldsa65([1; 40]).unwrap(),
                SpendLock::key_mldsa65([2; 40]).unwrap(),
                SpendLock::key_mldsa65([3; 40]).unwrap(),
            ],
            vec![
                IndexedSignature::new(0, [23; MLDSA65_SIGNATURE_BYTES]),
                IndexedSignature::new(2, [24; MLDSA65_SIGNATURE_BYTES]),
            ],
        )],
    );
    let (header, body, compact) = projection(vec![two_inputs, threshold]);
    assert_eq!(compact.transactions()[1].witnesses(), 1);
    assert_eq!(compact.transactions()[1].signature_checks(), 2);
    assert_preserved(&header, &body, &compact);
}

#[test]
fn operation_authorities_survive_one_and_two_extra_witness_cases() {
    let owner = SpendLock::key_mldsa65([7; 40]).unwrap();
    let operations = [
        (
            NativeOperation::Register {
                consensus_public_key: [51; MLDSA65_PUBLIC_KEY_BYTES],
                endpoint: validator_endpoint(41),
                owner_lock: owner,
                reward_lock: owner,
                self_bond_amount: 1_000_000,
                commission_bps: 100,
            },
            3,
        ),
        (
            NativeOperation::Rotate {
                validator_id: hash(42),
                expected_owner_nonce: 1,
                new_consensus_public_key: [52; MLDSA65_PUBLIC_KEY_BYTES],
                endpoint: validator_endpoint(43),
            },
            3,
        ),
        (
            NativeOperation::Endpoint {
                validator_id: hash(44),
                expected_owner_nonce: 1,
                expected_consensus_key_version: 1,
                consensus_public_key: [53; MLDSA65_PUBLIC_KEY_BYTES],
                endpoint: validator_endpoint(45),
            },
            3,
        ),
        (
            NativeOperation::Exit {
                validator_id: hash(46),
                expected_owner_nonce: 1,
            },
            2,
        ),
        (
            NativeOperation::Heartbeat {
                validator_id: hash(47),
                expected_consensus_key_version: 1,
                expected_heartbeat_epoch: 1,
            },
            2,
        ),
    ];
    for (operation, count) in operations {
        let body = transaction_body(40, 1, Some(operation), (100, 199), None);
        let tx = transaction(
            body,
            (0..count)
                .map(|index| Witness::referenced([60 + index; MLDSA65_SIGNATURE_BYTES]))
                .collect(),
        );
        let (header, body, compact) = projection(vec![tx]);
        assert_eq!(compact.transactions()[0].witnesses(), u32::from(count));
        assert_preserved(&header, &body, &compact);
    }
}

fn htlc(branch: NativeBranch, inputs: u8) -> (WireTransaction, NativeLock, Vec<u8>) {
    let public_key = [71; MLDSA65_PUBLIC_KEY_BYTES];
    let owner = SpendLock::for_mldsa65(&public_key);
    let secret = vec![72; 32];
    let descriptor = NativeLock::Htlc {
        claim: owner,
        refund: owner,
        hash: native_hash(&secret),
        refund_height: 200,
    };
    let (validity, preimage) = match branch {
        NativeBranch::Claim => ((100, 199), secret),
        NativeBranch::Refund => ((200, 210), Vec::new()),
    };
    let body = transaction_body(70, inputs, None, validity, None);
    let witnesses = (0..inputs)
        .map(|_| {
            Witness::native(
                descriptor,
                branch,
                preimage.clone(),
                public_key,
                [73; MLDSA65_SIGNATURE_BYTES],
            )
            .unwrap()
        })
        .collect();
    (transaction(body, witnesses), descriptor, preimage)
}

#[test]
fn htlc_claim_keeps_the_public_secret_and_refund_keeps_its_empty_branch() {
    for branch in [NativeBranch::Claim, NativeBranch::Refund] {
        let (tx, descriptor, preimage) = htlc(branch, 2);
        let (header, body, compact) = projection(vec![tx]);
        assert_preserved(&header, &body, &compact);
        let spends = compact.transactions()[0].native_spends();
        assert_eq!(spends.len(), 2);
        for (index, spend) in spends.iter().enumerate() {
            assert_eq!(spend.input_index(), u32::try_from(index).unwrap());
            assert_eq!(spend.descriptor(), descriptor);
            assert_eq!(spend.branch(), branch);
            assert_eq!(spend.preimage(), preimage);
        }
    }
}

#[test]
fn direct_signature_and_inline_public_key_bytes_are_absent_from_the_projection() {
    let public_key = [81; MLDSA65_PUBLIC_KEY_BYTES];
    let signature = [82; MLDSA65_SIGNATURE_BYTES];
    let tx = transaction(
        transaction_body(80, 1, None, (100, 199), None),
        vec![Witness::inline(public_key, signature)],
    );
    let (header, body, compact) = projection(vec![tx]);
    let full = body.encode();
    let encoded = compact.encode();
    assert!(
        full.windows(signature.len())
            .any(|window| window == signature)
    );
    assert!(
        full.windows(public_key.len())
            .any(|window| window == public_key)
    );
    assert!(
        !encoded
            .windows(signature.len())
            .any(|window| window == signature)
    );
    assert!(
        !encoded
            .windows(public_key.len())
            .any(|window| window == public_key)
    );
    assert!(encoded.len() < full.len());
    assert_preserved(&header, &body, &compact);
}

#[test]
fn every_truncation_and_trailing_byte_is_rejected_without_panicking() {
    let (header, _, compact) = projection(vec![payment(91)]);
    let encoded = compact.encode();
    for length in 0..encoded.len() {
        let result = std::panic::catch_unwind(|| {
            CompactWork::decode(&encoded[..length], &header, rules(), HEIGHT)
        });
        assert!(result.is_ok(), "decoder panicked at prefix {length}");
        assert!(result.unwrap().is_err(), "decoder accepted prefix {length}");
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(CompactWork::decode(&trailing, &header, rules(), HEIGHT).is_err());
}

#[test]
fn invalid_version_count_body_length_and_oversized_input_are_bounded() {
    let (header, _, compact) = projection(vec![payment(92)]);
    let encoded = compact.encode();
    let mut bad = encoded.clone();
    bad[0] = 255;
    assert!(CompactWork::decode(&bad, &header, rules(), HEIGHT).is_err());
    let mut parents = Encoder::default();
    compact.parents().encode(&mut parents);
    let count_offset = 1 + parents.finish().len();
    let mut bad = encoded.clone();
    bad[count_offset..count_offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(CompactWork::decode(&bad, &header, rules(), HEIGHT).is_err());
    let first_body_length = count_offset + 4 + BODY_CONTEXT_BYTES + 1;
    let mut bad = encoded.clone();
    bad[first_body_length..first_body_length + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(CompactWork::decode(&bad, &header, rules(), HEIGHT).is_err());
    let max = rules()
        .at(HEIGHT)
        .execution_rules()
        .work_body()
        .max_body_bytes;
    assert!(CompactWork::decode(&vec![0; max + 4097], &header, rules(), HEIGHT).is_err());
}

#[test]
fn corrupted_public_counters_and_witness_receipts_fail_header_checks() {
    let (header, _, compact) = projection(vec![payment(93)]);
    let mut invalid = Vec::new();
    let mut bad = compact.clone();
    bad.transactions[0].wire_bytes += 1;
    invalid.push(bad);
    let mut bad = compact.clone();
    bad.transactions[0].mass += 1;
    invalid.push(bad);
    let mut bad = compact.clone();
    bad.transactions[0].witnesses += 1;
    invalid.push(bad);
    let mut bad = compact.clone();
    bad.transactions[0].signature_checks = 0;
    invalid.push(bad);
    let mut bad = compact;
    bad.transactions[0].witness_id = hash(94);
    invalid.push(bad);
    for bad in invalid {
        assert!(CompactWork::decode(&bad.encode(), &header, rules(), HEIGHT).is_err());
    }
}

#[test]
fn malformed_native_secret_branch_and_input_order_are_rejected() {
    let (tx, _, _) = htlc(NativeBranch::Claim, 2);
    let (header, _, compact) = projection(vec![tx]);
    let mut invalid = Vec::new();
    let mut bad = compact.clone();
    let _ = bad.transactions[0].native_spends[0].preimage.pop();
    invalid.push(bad);
    let mut bad = compact.clone();
    bad.transactions[0].native_spends[0].branch = NativeBranch::Refund;
    invalid.push(bad);
    let mut bad = compact.clone();
    bad.transactions[0].native_spends[0].input_index = 2;
    invalid.push(bad);
    let mut bad = compact;
    bad.transactions[0].native_spends[1].input_index = 0;
    invalid.push(bad);
    for bad in invalid {
        assert!(CompactWork::decode(&bad.encode(), &header, rules(), HEIGHT).is_err());
    }
}

#[test]
fn a_failed_native_attempt_retains_its_supplied_preimage_as_history() {
    let (tx, descriptor, mut preimage) = htlc(NativeBranch::Claim, 1);
    preimage[0] ^= 1;
    let witness = Witness::native(
        descriptor,
        NativeBranch::Claim,
        preimage.clone(),
        [71; MLDSA65_PUBLIC_KEY_BYTES],
        [73; MLDSA65_SIGNATURE_BYTES],
    )
    .unwrap();
    let tx = transaction(tx.body().clone(), vec![witness]);
    let (header, body, compact) = projection(vec![tx]);
    assert_preserved(&header, &body, &compact);
    assert_eq!(
        compact.transactions()[0].native_spends()[0].preimage(),
        preimage
    );
}

#[test]
fn duplicate_transaction_ids_and_foreign_chain_bodies_are_rejected() {
    let (header, _, compact) = projection(vec![payment(95), payment(96)]);
    let mut duplicate = compact.clone();
    duplicate.transactions[1].body = duplicate.transactions[0].body.clone();
    assert!(CompactWork::decode(&duplicate.encode(), &header, rules(), HEIGHT).is_err());
    let tx = &compact.transactions[0].body;
    let foreign = TransactionBody::new(
        tx.protocol_version(),
        hash(97),
        tx.rules_hash(),
        tx.transaction_type(),
        tx.valid_from_height(),
        tx.valid_until_height(),
        tx.inputs().to_vec(),
        tx.outputs().to_vec(),
        tx.operation().cloned(),
        rules()
            .at(HEIGHT)
            .execution_rules()
            .work_body()
            .transaction_limits,
    )
    .unwrap();
    let mut bad = compact;
    bad.transactions[0].body = foreign;
    assert!(CompactWork::decode(&bad.encode(), &header, rules(), HEIGHT).is_err());
}

#[test]
fn original_header_chain_parents_length_mass_and_payload_root_remain_bound() {
    let (header, body, compact) = projection(vec![payment(98)]);
    let execution = rules().at(HEIGHT).execution_rules();
    for field in 0..5 {
        let changed = WorkHeader::new(
            if field == 0 {
                hash(99)
            } else {
                execution.chain_id()
            },
            hash(201),
            if field == 1 {
                hash(100)
            } else {
                body.parents_root()
            },
            if field == 2 {
                hash(101)
            } else {
                body.payload_root()
            },
            header.payload_length() + u32::from(field == 3),
            header.payload_mass() + u64::from(field == 4),
            SpendLock::key_mldsa65([33; 40]).unwrap(),
            [202; 32],
            [203; 32],
        )
        .unwrap();
        assert!(CompactWork::decode(&compact.encode(), &changed, rules(), HEIGHT).is_err());
    }
}

#[test]
fn report_canonical_full_and_compact_sizes_without_assuming_disk_compression() {
    const MASK_FRAME_BYTES: usize = 4 + 1 + 4 + 32;
    for count in [1_u8, 10] {
        let (header, body, compact) =
            projection((0..count).map(|index| payment(110 + index)).collect());
        assert_preserved(&header, &body, &compact);
        let full_bytes = body.encode().len();
        let compact_bytes = compact.encode().len();
        assert!(compact_bytes < full_bytes);
        println!(
            "compact_work count={count} full_canonical={full_bytes} compact_local={compact_bytes} local_mask_frame={MASK_FRAME_BYTES} full_plus_mask={} compact_plus_mask={}",
            full_bytes + MASK_FRAME_BYTES,
            compact_bytes + MASK_FRAME_BYTES,
        );
    }
}

#[test]
fn opposing_per_transaction_mass_changes_cannot_preserve_a_valid_receipt() {
    let (header, _, compact) = projection(vec![payment(11), payment(12)]);
    let mut changed = compact.clone();
    changed.transactions[0].mass += 1;
    changed.transactions[1].mass -= 1;
    assert_eq!(
        compact.transactions.iter().map(|tx| tx.mass).sum::<u64>(),
        changed.transactions.iter().map(|tx| tx.mass).sum::<u64>(),
    );
    assert!(CompactWork::decode(&changed.encode(), &header, rules(), HEIGHT).is_err());
}
