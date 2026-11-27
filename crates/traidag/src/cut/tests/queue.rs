use super::*;
use crate::{
    ExecutionIdentity, ExecutionRulesError, FeeRules, LedgerRules, Network, OpaquePayload,
    OutPoint, ParentSet, RewardLock, Target, TenQError, TenQProfile, TransactionBody,
    TransactionLimits, TransactionMassRules, TransactionType, TxOutput, WORK_HEADER_VERSION,
    Witness, WorkBodyError, WorkBodyLimits, WorkHeader, WorkMassRules,
};
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock};

fn chain_id() -> Hash384 {
    Hash384([1; 48])
}

fn work_profile_id() -> Hash384 {
    Hash384([2; 48])
}

fn transaction_limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 20_000,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

fn ledger() -> LedgerRules {
    LedgerRules::new(
        transaction_limits(),
        TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 2,
            output_mass: 3,
            witness_mass: 4,
            operation_byte_mass: 5,
            payload_byte_mass: 6,
        },
        FeeRules {
            minimum_fee_per_mass: 1,
        },
    )
    .unwrap()
}

fn body_limits() -> WorkBodyLimits {
    WorkBodyLimits {
        max_body_bytes: 20_000,
        max_transactions: 4,
        max_authorizations: 4,
        max_transparent_payload_bytes: 1_024,
        transaction_limits: transaction_limits(),
    }
}

fn rules(work_body: WorkBodyLimits) -> ExecutionRules {
    let ledger = ledger();
    ExecutionRules::new(
        ExecutionIdentity::new(
            Network::Development,
            chain_id(),
            WORK_HEADER_VERSION,
            TenQProfile::Test,
            work_profile_id(),
        ),
        ledger,
        work_body,
        WorkMassRules {
            base_body_mass: 1,
            parent_mass: 2,
            max_payload_mass: 100_000,
            transaction: ledger.mass_rules(),
        },
    )
    .unwrap()
}

fn transaction(marker: u8, payload: Vec<u8>) -> crate::WireTransaction {
    transaction_with_validity(marker, 1, 1, payload)
}

fn transaction_with_validity(
    marker: u8,
    valid_from_height: u64,
    valid_until_height: u64,
    payload: Vec<u8>,
) -> crate::WireTransaction {
    let limits = transaction_limits();
    let body = TransactionBody::with_payload(
        1,
        chain_id(),
        Hash384([3; 48]),
        TransactionType::Payment,
        valid_from_height,
        valid_until_height,
        vec![OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([4; 40]).unwrap(),
        }],
        OpaquePayload::new(payload).unwrap(),
        None,
        limits,
    )
    .unwrap();
    crate::WireTransaction::new(
        body,
        vec![Witness::new(
            [5; MLDSA65_PUBLIC_KEY_BYTES],
            [marker; crate::MLDSA65_SIGNATURE_BYTES],
        )],
        limits,
    )
    .unwrap()
}

fn body(transactions: Vec<crate::WireTransaction>, limits: WorkBodyLimits) -> WorkBody {
    WorkBody::new(ParentSet::new(Vec::new()).unwrap(), transactions, limits).unwrap()
}

fn anchor(work_ref: Hash384, profile: Hash384) -> ResolvedWorkAnchor {
    ResolvedWorkAnchor::test_anchor_with(
        chain_id(),
        work_ref,
        4,
        Target::from_be_bytes([u8::MAX; 32]).unwrap(),
        Hash384([6; 48]),
        profile,
    )
}

fn header(body: &WorkBody, rules: ExecutionRules, work_ref: Hash384, marker: u8) -> WorkHeader {
    WorkHeader::new(
        chain_id(),
        work_ref,
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(body).unwrap(),
        RewardLock::key_mldsa65([7; 40]).unwrap(),
        [marker; 32],
        [marker.wrapping_add(1); 32],
    )
    .unwrap()
}

fn cache(rules: ExecutionRules, anchor: ResolvedWorkAnchor) -> TenQCache {
    TenQCache::prepare(rules.tenq_anchor(anchor).unwrap()).unwrap()
}

fn admitted_work(marker: u8) -> RegisteredWork {
    let work_limits = body_limits();
    let rules = rules(work_limits);
    let work_ref = Hash384([marker.wrapping_add(8); 48]);
    let anchor = anchor(work_ref, work_profile_id());
    let body = body(vec![transaction(marker, Vec::new())], work_limits);
    let header = header(&body, rules, work_ref, marker);
    RegisteredWork::admit(5, &header, &body, anchor, rules, &cache(rules, anchor)).unwrap()
}

fn test_work(marker: u8, anchor_height: u64, registration_height: u64) -> RegisteredWork {
    RegisteredWork::test_registered(TestRegisteredWork {
        block_id: Hash384([marker; 48]),
        work_ref: Hash384([marker.wrapping_add(1); 48]),
        anchor_height,
        registration_profile_id: Hash384([marker.wrapping_add(2); 48]),
        registration_height,
        encoded_bytes: 10,
        logical_mass: 20,
        authorizations: 1,
    })
}

fn queue_limits() -> QueueLimits {
    QueueLimits {
        max_entries: 8,
        max_encoded_bytes: 20_000,
    }
}

#[test]
fn admission_derives_every_committed_resource() {
    let work_limits = body_limits();
    let rules = rules(work_limits);
    let work_ref = Hash384([8; 48]);
    let anchor = anchor(work_ref, work_profile_id());
    let body = body(vec![transaction(9, vec![1, 2])], work_limits);
    let header = header(&body, rules, work_ref, 9);
    let registered =
        RegisteredWork::admit(5, &header, &body, anchor, rules, &cache(rules, anchor)).unwrap();

    assert_eq!(registered.block_id(), header.block_id());
    assert_eq!(registered.work_ref(), work_ref);
    assert_eq!(registered.anchor_height(), anchor.finalized_height());
    assert_eq!(
        registered.registration_profile_id(),
        anchor.registration_profile_id()
    );
    assert_eq!(registered.registration_height(), 5);
    assert_eq!(
        registered.encoded_bytes(),
        u64::from(header.payload_length())
    );
    assert_eq!(registered.logical_mass(), header.payload_mass());
    assert_eq!(registered.authorizations(), 1);

    let queue = RegistrationQueue::default()
        .after_execution_and_registration(0, Hash384([10; 48]), 5, vec![registered], queue_limits())
        .unwrap();
    assert_eq!(queue.entries()[0].registered(), registered);
    assert_eq!(queue.entries()[0].registration_height(), 5);
}

#[test]
fn verified_work_can_be_bound_to_another_height_in_its_anchor_window() {
    let limits = body_limits();
    let rules = rules(limits);
    let work_ref = Hash384([8; 48]);
    let resolved_anchor = anchor(work_ref, work_profile_id());
    let body = body(vec![transaction(9, Vec::new())], limits);
    let header = header(&body, rules, work_ref, 9);
    let verified = VerifiedWork::admit(
        &header,
        &body,
        resolved_anchor,
        rules,
        &cache(rules, resolved_anchor),
    )
    .unwrap();

    let availability = crate::AvailabilityDescriptor::from_verified(verified).unwrap();
    assert_eq!(availability.block_id(), header.block_id());
    assert_eq!(availability.work_ref(), work_ref);
    assert_eq!(
        availability.anchor_height(),
        resolved_anchor.finalized_height()
    );
    assert_eq!(
        availability.registration_profile_id(),
        resolved_anchor.registration_profile_id()
    );

    let rebound = verified
        .register_at(6, resolved_anchor)
        .expect("the anchor window remains open");
    assert_eq!(rebound.registration_height(), 6);
    assert_eq!(rebound.block_id(), verified.block_id());
    assert_eq!(rebound.work_ref(), verified.work_ref());

    assert_eq!(
        verified.register_at(4, resolved_anchor),
        Err(WorkRegistrationError::RegistrationOutsideWindow)
    );
    assert_eq!(
        verified.register_at(6, anchor(Hash384([9; 48]), work_profile_id())),
        Err(WorkRegistrationError::AnchorMismatch)
    );
}

#[test]
fn registration_waits_for_the_latest_transaction_valid_from_height() {
    let limits = body_limits();
    let rules = rules(limits);
    let work_ref = Hash384([8; 48]);
    let resolved_anchor = anchor(work_ref, work_profile_id());
    let transaction = transaction_with_validity(9, 6, 12, Vec::new());
    let transaction_id = transaction.transaction_id();
    let body = body(vec![transaction], limits);
    let header = header(&body, rules, work_ref, 9);
    assert_eq!(
        RegisteredWork::admit(
            5,
            &header,
            &body,
            resolved_anchor,
            rules,
            &cache(rules, resolved_anchor),
        ),
        Err(WorkRegistrationError::TransactionNotYetValid {
            transaction_id,
            valid_from_height: 6,
            registration_height: 5,
        })
    );
    let verified = VerifiedWork::admit(
        &header,
        &body,
        resolved_anchor,
        rules,
        &cache(rules, resolved_anchor),
    )
    .unwrap();

    assert_eq!(
        verified.register_at(5, resolved_anchor),
        Err(WorkRegistrationError::TransactionNotYetValid {
            transaction_id,
            valid_from_height: 6,
            registration_height: 5,
        })
    );
    assert!(verified.register_at(6, resolved_anchor).is_ok());
}

#[test]
fn admission_accepts_header_bound_unknown_parents() {
    let limits = body_limits();
    let rules = rules(limits);
    let work_ref = Hash384([8; 48]);
    let resolved_anchor = anchor(work_ref, work_profile_id());
    let parents = ParentSet::new(vec![Hash384([0x31; 48]), Hash384([0x72; 48])]).unwrap();
    let body = WorkBody::new(parents.clone(), vec![transaction(9, Vec::new())], limits).unwrap();
    let header = header(&body, rules, work_ref, 9);

    assert_eq!(header.parents_root(), body.parents_root());
    let registered = RegisteredWork::admit(
        5,
        &header,
        &body,
        resolved_anchor,
        rules,
        &cache(rules, resolved_anchor),
    )
    .expect("unknown parents are not registration dependencies");

    assert_eq!(registered.block_id(), header.block_id());
    assert_eq!(body.parents().as_slice(), parents.as_slice());
}

#[test]
fn admission_rejects_bad_anchor_and_header_bindings() {
    let limits = body_limits();
    let rules = rules(limits);
    let work_ref = Hash384([8; 48]);
    let resolved_anchor = anchor(work_ref, work_profile_id());
    let body = body(vec![transaction(9, Vec::new())], limits);
    let valid_header = header(&body, rules, work_ref, 9);
    let cache = cache(rules, resolved_anchor);

    let wrong_reference = header(&body, rules, Hash384([11; 48]), 9);
    assert_eq!(
        RegisteredWork::admit(5, &wrong_reference, &body, resolved_anchor, rules, &cache),
        Err(WorkRegistrationError::TenQ(
            TenQError::WorkReferenceMismatch
        ))
    );

    let wrong_profile = anchor(work_ref, Hash384([12; 48]));
    assert_eq!(
        RegisteredWork::admit(5, &valid_header, &body, wrong_profile, rules, &cache),
        Err(WorkRegistrationError::Rules(
            ExecutionRulesError::WorkAnchorProfile
        ))
    );

    let bad_length = WorkHeader::new(
        chain_id(),
        work_ref,
        body.parents_root(),
        body.payload_root(),
        valid_header.payload_length() + 1,
        valid_header.payload_mass(),
        valid_header.reward_lock(),
        valid_header.nonce(),
        valid_header.extranonce(),
    )
    .unwrap();
    assert_eq!(
        RegisteredWork::admit(5, &bad_length, &body, resolved_anchor, rules, &cache),
        Err(WorkRegistrationError::Body(
            WorkBodyError::PayloadLengthMismatch
        ))
    );

    assert_eq!(
        RegisteredWork::admit(4, &valid_header, &body, resolved_anchor, rules, &cache),
        Err(WorkRegistrationError::RegistrationOutsideWindow)
    );
}

#[test]
fn admission_applies_the_active_body_authorization_and_payload_limits() {
    let permissive = body_limits();
    let body = body(
        vec![transaction(9, vec![1, 2]), transaction(10, Vec::new())],
        permissive,
    );
    let base_rules = rules(permissive);
    let work_ref = Hash384([8; 48]);
    let anchor = anchor(work_ref, work_profile_id());
    let header = header(&body, base_rules, work_ref, 9);
    let cache = cache(base_rules, anchor);

    let mut authorization_limits = permissive;
    authorization_limits.max_authorizations = 1;
    let authorization_rules = rules(authorization_limits);
    assert_eq!(
        RegisteredWork::admit(5, &header, &body, anchor, authorization_rules, &cache),
        Err(WorkRegistrationError::Body(
            WorkBodyError::TooManyAuthorizations
        ))
    );

    let mut payload_limits = permissive;
    payload_limits.max_transparent_payload_bytes = 1;
    let payload_rules = rules(payload_limits);
    assert_eq!(
        RegisteredWork::admit(5, &header, &body, anchor, payload_rules, &cache),
        Err(WorkRegistrationError::Body(
            WorkBodyError::TransparentPayloadTooLarge
        ))
    );

    let mut byte_limits = permissive;
    byte_limits.max_body_bytes = body.encode().len() - 1;
    let byte_rules = rules(byte_limits);
    assert_eq!(
        RegisteredWork::admit(5, &header, &body, anchor, byte_rules, &cache),
        Err(WorkRegistrationError::Body(WorkBodyError::BodyTooLarge))
    );
}

#[test]
fn duplicate_admitted_work_is_rejected_by_the_queue() {
    let registered = admitted_work(9);
    assert_eq!(
        RegistrationQueue::default().after_execution_and_registration(
            0,
            Hash384([10; 48]),
            5,
            vec![registered, registered],
            queue_limits(),
        ),
        Err(QueueError::DuplicateRegistration)
    );
}

#[test]
fn batch_order_is_anchor_then_priority_then_id() {
    let previous_cut = Hash384([9; 48]);
    let queue = RegistrationQueue::default()
        .after_execution_and_registration(
            0,
            previous_cut,
            7,
            vec![test_work(3, 2, 7), test_work(1, 1, 7), test_work(2, 1, 7)],
            queue_limits(),
        )
        .unwrap();

    let mut expected = vec![test_work(1, 1, 7), test_work(2, 1, 7), test_work(3, 2, 7)];
    expected.sort_unstable_by_key(|entry| {
        (
            entry.anchor_height(),
            entry.registration_priority(previous_cut),
            entry.block_id(),
        )
    });
    assert_eq!(
        queue
            .entries()
            .iter()
            .map(|entry| entry.registered())
            .collect::<Vec<_>>(),
        expected
    );
}

#[test]
fn execution_removes_only_the_committed_prefix() {
    let first = test_work(1, 1, 1);
    let second = test_work(2, 1, 1);
    let queue = RegistrationQueue::new(
        vec![
            QueueEntry::from_registered(first),
            QueueEntry::from_registered(second),
        ],
        queue_limits(),
    )
    .unwrap();
    let next = queue
        .after_execution_and_registration(1, Hash384([3; 48]), 2, Vec::new(), queue_limits())
        .unwrap();
    assert_eq!(next.entries(), &[QueueEntry::from_registered(second)]);
}

#[test]
fn queue_entry_has_a_fixed_canonical_layout() {
    let registered = RegisteredWork::test_registered(TestRegisteredWork {
        block_id: Hash384([1; 48]),
        work_ref: Hash384([2; 48]),
        anchor_height: 0x0102_0304_0506_0708,
        registration_profile_id: Hash384([3; 48]),
        registration_height: 0x1112_1314_1516_1718,
        encoded_bytes: 10,
        logical_mass: 20,
        authorizations: 1,
    });
    let entry = QueueEntry::from_registered(registered);
    let encoded = entry.encode();

    assert_eq!(encoded.len(), QUEUE_ENTRY_BYTES);
    assert_eq!(&encoded[..48], &[1; 48]);
    assert_eq!(&encoded[48..96], &[2; 48]);
    assert_eq!(&encoded[96..104], &0x0102_0304_0506_0708_u64.to_be_bytes());
    assert_eq!(&encoded[104..152], &[3; 48]);
    assert_eq!(&encoded[152..160], &10_u64.to_be_bytes());
    assert_eq!(&encoded[160..168], &20_u64.to_be_bytes());
    assert_eq!(&encoded[168..172], &1_u32.to_be_bytes());
    assert_eq!(&encoded[172..180], &0x1112_1314_1516_1718_u64.to_be_bytes());
    assert_eq!(QueueEntry::from_bytes(&encoded), Ok(entry));
    assert_eq!(
        QueueEntry::from_bytes(&encoded[..QUEUE_ENTRY_BYTES - 1]),
        Err(QueueError::WrongEntryLength)
    );
    let mut extended = encoded.to_vec();
    extended.push(0);
    assert_eq!(
        QueueEntry::from_bytes(&extended),
        Err(QueueError::WrongEntryLength)
    );
}

#[test]
fn queue_bytes_round_trip_with_the_same_committed_root() {
    let queue = RegistrationQueue::new(
        vec![
            QueueEntry::from_registered(test_work(1, 2, 4)),
            QueueEntry::from_registered(test_work(2, 3, 5)),
        ],
        queue_limits(),
    )
    .unwrap();

    let encoded = queue.encode();
    let decoded = RegistrationQueue::from_bytes(&encoded, queue_limits()).unwrap();

    assert_eq!(decoded, queue);
    assert_eq!(decoded.encode(), encoded);
    assert_eq!(decoded.root(), queue.root());
    assert_eq!(
        RegistrationQueue::load(&encoded, queue_limits(), queue.root()),
        Ok(queue)
    );
}

#[test]
fn queue_decoder_rejects_noncanonical_or_uncommitted_data() {
    let entry = QueueEntry::from_registered(test_work(1, 2, 4));
    let queue = RegistrationQueue::new(vec![entry], queue_limits()).unwrap();
    let encoded = queue.encode();

    let mut malformed = encoded.clone();
    malformed.push(0);
    assert_eq!(
        RegistrationQueue::from_bytes(&malformed, queue_limits()),
        Err(QueueError::WrongQueueLength)
    );

    let duplicate = [entry.encode(), entry.encode()].concat();
    assert_eq!(
        RegistrationQueue::from_bytes(&duplicate, queue_limits()),
        Err(QueueError::AlreadyQueued)
    );

    let limited = QueueLimits {
        max_entries: 0,
        ..queue_limits()
    };
    assert_eq!(
        RegistrationQueue::from_bytes(&encoded, limited),
        Err(QueueError::EntryLimit)
    );
    let byte_limited = QueueLimits {
        max_encoded_bytes: 9,
        ..queue_limits()
    };
    assert_eq!(
        RegistrationQueue::from_bytes(&encoded, byte_limited),
        Err(QueueError::ByteLimit)
    );
    assert_eq!(
        RegistrationQueue::load(&encoded, queue_limits(), Hash384([9; 48])),
        Err(QueueError::RootMismatch)
    );
}

#[test]
fn queue_root_binds_the_order_and_all_entry_fields() {
    let first = QueueEntry::from_registered(test_work(1, 1, 2));
    let second = QueueEntry::from_registered(test_work(2, 3, 4));
    let queue = RegistrationQueue::new(vec![first, second], queue_limits()).unwrap();
    let reordered = RegistrationQueue::new(vec![second, first], queue_limits()).unwrap();
    let changed = RegistrationQueue::new(
        vec![first, QueueEntry::from_registered(test_work(2, 3, 5))],
        queue_limits(),
    )
    .unwrap();

    let entries: Vec<_> = queue
        .entries()
        .iter()
        .copied()
        .map(QueueEntry::encode)
        .collect();
    let items: Vec<&[u8]> = entries.iter().map(|entry| entry.as_slice()).collect();

    assert_eq!(
        queue.root(),
        crate::collection_root(QUEUE_ROOT_DOMAIN, &items).unwrap()
    );
    assert_ne!(queue.root(), reordered.root());
    assert_ne!(queue.root(), changed.root());
}

#[test]
fn empty_queue_root_has_a_stable_collection_vector() {
    let root = RegistrationQueue::default().root();

    assert_eq!(
        root,
        crate::collection_root(QUEUE_ROOT_DOMAIN, &[]).unwrap()
    );
    assert_eq!(
        root.to_hex(),
        "a7e6d2eedc8db5cf335e072244d05de5075305e567f1f8b524db4c63d1a3ecdfc35071b0d6f76f4a45595d3595ba749a"
    );
}

#[test]
fn queue_rejects_a_registration_height_that_was_not_admitted() {
    let registered = test_work(1, 1, 4);
    assert_eq!(
        RegistrationQueue::default().after_execution_and_registration(
            0,
            Hash384([9; 48]),
            5,
            vec![registered],
            queue_limits(),
        ),
        Err(QueueError::RegistrationHeightMismatch)
    );
}

#[test]
fn queue_rejects_an_entry_with_conflicting_registration_heights() {
    let registered = test_work(1, 1, 4);
    assert_eq!(
        RegistrationQueue::new(vec![QueueEntry::new(registered, 5)], queue_limits()),
        Err(QueueError::RegistrationHeightMismatch)
    );
}

#[test]
fn usage_is_derived_with_checked_integer_totals() {
    let registrations = [test_work(1, 1, 4), test_work(2, 1, 4), test_work(3, 2, 4)];
    assert_eq!(
        RegistrationQueue::registration_usage(&registrations),
        Ok(crate::RegistrationBatchUsage {
            blocks: 3,
            encoded_bytes: 30,
            logical_mass: 60,
            authorizations: 3,
        })
    );

    let queue = RegistrationQueue::new(
        registrations
            .into_iter()
            .map(QueueEntry::from_registered)
            .collect(),
        queue_limits(),
    )
    .unwrap();
    assert_eq!(
        queue.post_cut_usage(),
        Ok(crate::PostCutQueueUsage {
            blocks: 3,
            encoded_bytes: 30,
        })
    );
}
