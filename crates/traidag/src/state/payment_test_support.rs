use super::*;
use crate::cut::{FinalizedAnchorDescriptor, FinalizedAnchorIndex};
use crate::patricia::MemoryNodeStore;
use crate::pos::PendingExitQueue;
use crate::pos::PosMemoryNodeStore;
use crate::{
    ActiveCommittee, ActiveValidator, Certificate, CommitteeLimits, ConsensusProfile, CutCandidate,
    CutCommitment, CutStateBatch, EpochRules, EpochSnapshotLimits, FeeRules, FinalizedHead,
    KeyRegistry, KeyRegistryMemoryNodeStore, LedgerRules, OutPoint, PosState, SPEND_CONTEXT,
    StakeExecutionContext, StateCommitment, Target, TransactionBody, TransactionLimits,
    TransactionMassRules, TransactionType, TxOutput, UnbondingPolicy, UtxoMap, UtxoMemoryNodeStore,
    UtxoRecord, UtxoSource, ValueRoot, Vote, VoteBody, VotePhase, WireTransaction, Witness,
};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{Hash384, SpendLock};

pub(crate) const CHAIN_ID: Hash384 = Hash384([7; 48]);
pub(crate) const VERSION: u16 = 1;

pub(crate) fn limits() -> TransactionLimits {
    TransactionLimits {
        max_wire_bytes: 20_000,
        max_inputs: 8,
        max_outputs: 8,
        max_operation_bytes: 10_000,
        max_witnesses: 10,
        max_signature_checks: 10,
    }
}

pub(crate) fn ledger(minimum_fee_per_mass: u128) -> LedgerRules {
    LedgerRules::new(
        limits(),
        TransactionMassRules {
            wire_byte_mass: 1,
            input_mass: 1,
            output_mass: 1,
            witness_mass: 1,
            operation_byte_mass: 1,
            payload_byte_mass: 1,
        },
        FeeRules {
            minimum_fee_per_mass,
        },
    )
    .unwrap()
}

pub(crate) fn rules(minimum_fee_per_mass: u128) -> PaymentRules {
    PaymentRules::new(CHAIN_ID, VERSION, ledger(minimum_fee_per_mass)).unwrap()
}

fn outpoint(marker: u8, index: u32) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([marker; 48]),
        output_index: index,
    }
}

pub(crate) fn record(marker: u8, amount: u128, key: &MlDsa65KeygenSeed) -> UtxoRecord {
    UtxoRecord::new(
        outpoint(marker, 0),
        amount,
        SpendLock::for_mldsa65(key.public_key().as_bytes()),
        0,
        UtxoSource::Genesis,
    )
    .unwrap()
}

pub(crate) fn map_with(records: &[UtxoRecord]) -> (UtxoMap, UtxoMemoryNodeStore) {
    let mut map = UtxoMap::empty();
    let mut store = UtxoMemoryNodeStore::default();
    for record in records {
        let update = map.insert(&store, *record).unwrap();
        map = map.apply_to_memory_store(&mut store, &update).unwrap();
    }
    (map, store)
}

pub(crate) fn empty_key_registry() -> (KeyRegistry, KeyRegistryMemoryNodeStore) {
    (KeyRegistry::empty(), KeyRegistryMemoryNodeStore::default())
}

pub(crate) type TestCutStateBatch<'a> = CutStateBatch<
    'a,
    'a,
    'a,
    UtxoMemoryNodeStore,
    KeyRegistryMemoryNodeStore,
    MemoryNodeStore,
    MemoryNodeStore,
    crate::ordered_index::OrderedIndexMemoryNodeStore,
>;

pub(crate) fn payment_batch<'a>(
    rules: PaymentRules,
    finalized_height: u64,
    utxos: UtxoMap,
    key_registry: KeyRegistry,
    utxo_store: &'a UtxoMemoryNodeStore,
    key_store: &'a KeyRegistryMemoryNodeStore,
    stake_store: &'a PosMemoryNodeStore,
) -> TestCutStateBatch<'a> {
    let context = StakeExecutionContext::for_test(
        rules,
        finalized_height,
        UnbondingPolicy::new(2, 1).expect("fixed test unbonding policy"),
        EpochRules::new(3, 2).expect("fixed test epoch rules"),
        EpochSnapshotLimits::new(8, 8, 8, 4).expect("fixed test snapshot limits"),
    )
    .expect("fixed payment execution context");
    payment_batch_with_context(
        context,
        utxos,
        key_registry,
        utxo_store,
        key_store,
        stake_store,
    )
}

pub(crate) fn payment_batch_for_profile<'a>(
    profile: ConsensusProfile,
    finalized_height: u64,
    utxos: UtxoMap,
    key_registry: KeyRegistry,
    utxo_store: &'a UtxoMemoryNodeStore,
    key_store: &'a KeyRegistryMemoryNodeStore,
    stake_store: &'a PosMemoryNodeStore,
) -> TestCutStateBatch<'a> {
    let context = StakeExecutionContext::from_profile(profile, finalized_height)
        .expect("validated profile builds a payment execution context");
    payment_batch_with_context(
        context,
        utxos,
        key_registry,
        utxo_store,
        key_store,
        stake_store,
    )
}

fn payment_batch_with_context<'a>(
    context: StakeExecutionContext,
    utxos: UtxoMap,
    key_registry: KeyRegistry,
    utxo_store: &'a UtxoMemoryNodeStore,
    key_store: &'a KeyRegistryMemoryNodeStore,
    stake_store: &'a PosMemoryNodeStore,
) -> TestCutStateBatch<'a> {
    CutStateBatch::new(
        context,
        utxos,
        key_registry,
        PosState::empty(),
        utxo_store,
        key_store,
        stake_store.validator_reader(),
        stake_store.position_reader(),
        stake_store.pending_exit_reader(),
    )
}

pub(crate) fn signed_payment(
    rules: PaymentRules,
    inputs: &[(&MlDsa65KeygenSeed, UtxoRecord)],
    output: TxOutput,
    valid_from_height: u64,
    valid_until_height: u64,
    randomness: u8,
) -> WireTransaction {
    signed_payment_outputs(
        rules,
        inputs,
        vec![output],
        valid_from_height,
        valid_until_height,
        randomness,
    )
}

pub(crate) fn signed_payment_outputs(
    rules: PaymentRules,
    inputs: &[(&MlDsa65KeygenSeed, UtxoRecord)],
    outputs: Vec<TxOutput>,
    valid_from_height: u64,
    valid_until_height: u64,
    randomness: u8,
) -> WireTransaction {
    signed_payment_with_witnesses(
        rules,
        inputs,
        outputs,
        valid_from_height,
        valid_until_height,
        randomness,
        false,
    )
}

pub(crate) fn referenced_payment(
    rules: PaymentRules,
    inputs: &[(&MlDsa65KeygenSeed, UtxoRecord)],
    output: TxOutput,
    valid_from_height: u64,
    valid_until_height: u64,
    randomness: u8,
) -> WireTransaction {
    signed_payment_with_witnesses(
        rules,
        inputs,
        vec![output],
        valid_from_height,
        valid_until_height,
        randomness,
        true,
    )
}

fn signed_payment_with_witnesses(
    rules: PaymentRules,
    inputs: &[(&MlDsa65KeygenSeed, UtxoRecord)],
    outputs: Vec<TxOutput>,
    valid_from_height: u64,
    valid_until_height: u64,
    randomness: u8,
    referenced: bool,
) -> WireTransaction {
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        TransactionType::Payment,
        valid_from_height,
        valid_until_height,
        inputs.iter().map(|(_, record)| record.outpoint()).collect(),
        outputs,
        None,
        limits(),
    )
    .unwrap();
    let witnesses = inputs
        .iter()
        .enumerate()
        .map(|(index, (key, record))| {
            let message = body
                .spend_message(
                    u32::try_from(index).unwrap(),
                    record.amount(),
                    record.lock(),
                )
                .unwrap();
            let signature = key
                .sign(
                    message.as_bytes(),
                    SPEND_CONTEXT,
                    [randomness.wrapping_add(index as u8); ML_DSA65_SIGNING_RANDOMNESS_BYTES],
                )
                .unwrap();
            if referenced {
                Witness::referenced(*signature.as_bytes())
            } else {
                Witness::inline(*key.public_key().as_bytes(), *signature.as_bytes())
            }
        })
        .collect();
    WireTransaction::new(body, witnesses, limits()).unwrap()
}

pub(crate) fn output(amount: u128, key: &MlDsa65KeygenSeed) -> TxOutput {
    TxOutput {
        amount,
        lock: SpendLock::for_mldsa65(key.public_key().as_bytes()),
    }
}

pub(crate) fn anchor_for(map: &UtxoMap, key_registry: &KeyRegistry, marker: u8) -> PaymentAnchor {
    let key = MlDsa65KeygenSeed::from_bytes([marker; 32]);
    let committee = ActiveCommittee::new(
        CHAIN_ID,
        VERSION,
        1,
        vec![ActiveValidator {
            validator_id: Hash384([marker.wrapping_add(1); 48]),
            consensus_public_key: key.public_key().to_bytes(),
            endpoint: crate::test_support::validator_endpoint(marker),
            weight: 1,
        }],
        CommitteeLimits {
            max_active_validators: 64,
            required_coverage_bps: 10_000,
        },
    )
    .unwrap();
    let previous = FinalizedHead::test_head(
        CHAIN_ID,
        VERSION,
        0,
        Hash384([marker.wrapping_add(2); 48]),
        Hash384([marker.wrapping_add(3); 48]),
        committee.validator_set_id(),
        Hash384([marker.wrapping_add(4); 48]),
    );
    let state = StateCommitment::new(
        VERSION,
        1,
        ValueRoot::new(Hash384([marker.wrapping_add(5); 48]), 1),
        Hash384([marker.wrapping_add(6); 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([marker.wrapping_add(7); 48]),
        Hash384([marker.wrapping_add(8); 48]),
        key_registry.root(),
        Hash384([marker.wrapping_add(9); 48]),
        PendingExitQueue::empty().root(),
        Hash384([marker.wrapping_add(10); 48]),
        Hash384([marker.wrapping_add(11); 48]),
        Hash384([marker.wrapping_add(12); 48]),
        Hash384([marker.wrapping_add(16); 48]),
        Hash384([marker.wrapping_add(13); 48]),
        Hash384([marker.wrapping_add(14); 48]),
        Hash384([marker.wrapping_add(15); 48]),
        previous.params_hash(),
    );
    let candidate = CutCandidate::new(
        CutCommitment::new(
            CHAIN_ID,
            VERSION,
            1,
            previous.pacing_slot() + 1,
            previous.cut_id(),
            Hash384([marker.wrapping_add(16); 48]),
            Hash384([marker.wrapping_add(17); 48]),
            state.root(),
            committee.validator_set_id(),
            previous.params_hash(),
            Hash384([marker.wrapping_add(18); 48]),
            Hash384([marker.wrapping_add(19); 48]),
            Hash384([marker.wrapping_add(20); 48]),
            crate::ParentPrecommitReceipt::not_sampled().id(),
        ),
        state,
    )
    .unwrap();
    let commitment = candidate.commitment();
    let vote = Vote::sign(
        VoteBody::new(
            CHAIN_ID,
            VERSION,
            committee.validator_set_id(),
            commitment.height(),
            1,
            VotePhase::Precommit,
            candidate.id(),
        ),
        0,
        &key,
        [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap();
    let certified = crate::CertifiedCut::verify(
        candidate,
        Certificate::from_votes(vec![vote]).unwrap(),
        previous,
        previous.rules(),
        &committee,
    )
    .unwrap();
    let head = certified.head();
    let descriptor = FinalizedAnchorDescriptor::new(
        head.cut_id(),
        head.height(),
        head.cut_id(),
        Target::from_be_bytes([marker.max(1); 32]).unwrap(),
        1,
        2,
        Hash384([marker.wrapping_add(19); 48]),
        Hash384([marker.wrapping_add(20); 48]),
        Hash384([marker.wrapping_add(21); 48]),
    )
    .unwrap();
    let mut index = FinalizedAnchorIndex::new(CHAIN_ID).unwrap();
    index.install(&certified, descriptor).unwrap();
    let resolved = index
        .resolve(descriptor.work_ref(), head.height() + 1)
        .unwrap();
    PaymentAnchor::new(resolved, map.root(), key_registry.root()).unwrap()
}
