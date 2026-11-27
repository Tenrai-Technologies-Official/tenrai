use super::*;
use crate::cut::TestRegisteredWork;
use crate::ordered_index::{
    OrderedIndexError, OrderedIndexNodeReader, OrderedIndexValidationLimits,
};
use crate::patricia::{MapError, NodeReader, ValidationLimits};
use crate::pos::{ValidatorPositionIndex, ValidatorPositionIndexUpdate};
use crate::state::StagedNodeReader;
use crate::{
    AttendanceState, BlockStatus, CommitteeLimits, EpochState, FinalizedAnchorDescriptor,
    KeyRegistry, OutPoint, PosState, RegisteredWork, SettlementLimits, SettlementState,
    SlashForfeitureRecord, StakePositionKind, StakePositionLifecycle, StakePositionRecord, Target,
    UtxoMap, UtxoRecord, UtxoSource, ValidatorLifecycle, ValidatorRecord,
    validator_position_index_contains,
};
use std::collections::BTreeMap;
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES, SPEND_LOCK_COMMITMENT_BYTES, SpendLock,
};

#[derive(Default)]
struct NodeStore {
    nodes: BTreeMap<Hash384, Vec<u8>>,
}

impl NodeStore {
    fn from_nodes(nodes: Vec<(Hash384, Vec<u8>)>) -> Self {
        Self {
            nodes: nodes.into_iter().collect(),
        }
    }
}

impl NodeReader for NodeStore {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

impl OrderedIndexNodeReader for NodeStore {
    fn read_ordered_index_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, OrderedIndexError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

fn profile() -> crate::ConsensusProfile {
    crate::cut::profile_tests::profile(CommitteeLimits {
        max_active_validators: 1,
        required_coverage_bps: 10_000,
    })
}

fn settlement() -> SettlementState {
    SettlementState::empty(SettlementLimits::new(4, 3, 3, 3).unwrap(), 1).unwrap()
}

fn retain(
    staged: BTreeMap<Hash384, Vec<u8>>,
    utxos: &UtxoMap,
    stakes: &PosState,
    settlement: &SettlementState,
    epoch_state: &EpochState,
) -> Result<Vec<(Hash384, Vec<u8>)>, StagedNodeCompactionError> {
    let keys = KeyRegistry::empty();
    let attendance = AttendanceState::empty();
    let block_status = BlockStatus::empty();
    compact_final_state_nodes(
        staged,
        FinalStateNodeRoots {
            rules: profile().into(),
            utxos,
            key_registry: &keys,
            attendance: &attendance,
            stakes,
            block_status: &block_status,
            settlement,
            epoch_state,
        },
    )
}

fn stage<'a>(
    staged: &mut BTreeMap<Hash384, Vec<u8>>,
    nodes: impl Iterator<Item = (Hash384, &'a [u8])>,
) {
    staged.extend(nodes.map(|(id, bytes)| (id, bytes.to_vec())));
}

fn record(marker: u8) -> UtxoRecord {
    UtxoRecord::new(
        OutPoint {
            transaction_id: Hash384([marker; 48]),
            output_index: 0,
        },
        u128::from(marker) + 1,
        SpendLock::key_mldsa65([marker; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        1,
        UtxoSource::Regular,
    )
    .unwrap()
}

#[test]
fn compacts_sequential_utxo_updates_and_supports_a_successor_after_restart() {
    let base = NodeStore::default();
    let mut staged = BTreeMap::new();
    let mut utxos = UtxoMap::empty();

    for marker in [1, 2, 3] {
        let update = {
            let reader = StagedNodeReader::new(&base, &staged);
            utxos.insert(&reader, record(marker)).unwrap()
        };
        utxos = utxos.apply(&update).unwrap();
        stage(&mut staged, update.nodes());
    }

    let staged_count = staged.len();
    let compacted = retain(
        staged,
        &utxos,
        &PosState::empty(),
        &settlement(),
        &EpochState::empty(),
    )
    .unwrap();
    assert!(compacted.len() < staged_count);

    let persisted = NodeStore::from_nodes(compacted);
    utxos
        .validate_records(&persisted, ValidationLimits { max_nodes: 64 })
        .unwrap();
    for marker in [1, 2, 3] {
        assert_eq!(
            utxos.get(&persisted, record(marker).outpoint()).unwrap(),
            Some(record(marker))
        );
    }

    let successor_update = utxos.insert(&persisted, record(4)).unwrap();
    let successor = utxos.apply(&successor_update).unwrap();
    let mut reopened_nodes = persisted.nodes;
    stage(&mut reopened_nodes, successor_update.nodes());
    let reopened = NodeStore {
        nodes: reopened_nodes,
    };
    assert_eq!(
        successor.get(&reopened, record(4).outpoint()).unwrap(),
        Some(record(4))
    );
}

fn pos_state_with_nested_index(
    base: &NodeStore,
    staged: &mut BTreeMap<Hash384, Vec<u8>>,
) -> (PosState, Hash384, Hash384) {
    let validator_id = Hash384([11; 48]);
    let position_id = Hash384([12; 48]);
    let index = ValidatorPositionIndex::empty(validator_id)
        .insert(base, position_id, 4)
        .unwrap();
    let validator = ValidatorRecord::new_with_position_index(
        validator_id,
        SpendLock::key_mldsa65([13; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        1,
        1,
        [14; MLDSA65_PUBLIC_KEY_BYTES],
        crate::test_support::validator_endpoint(14),
        position_id,
        index.root(),
        ValidatorLifecycle::Eligible,
        0,
        None,
    )
    .unwrap();
    let position = StakePositionRecord::new(
        position_id,
        validator.owner_lock(),
        SpendLock::key_mldsa65([15; SPEND_LOCK_COMMITMENT_BYTES]).unwrap(),
        validator_id,
        0,
        100,
        0,
        StakePositionKind::SelfBond,
        StakePositionLifecycle::Bonded,
    )
    .unwrap();
    let initial = PosState::empty();
    let mut overlay = initial.overlay(base, base, base);
    overlay.insert_validator(validator).unwrap();
    overlay
        .insert_position(
            position,
            tenrai_primitives::params::staking::MAX_STAKE_POSITIONS,
        )
        .unwrap();
    let update = overlay
        .finish()
        .unwrap()
        .with_validator_position_updates(vec![ValidatorPositionIndexUpdate::new(
            validator_id,
            index,
        )]);
    let state = initial.apply(&update).unwrap();
    stage(staged, update.validator_nodes());
    stage(staged, update.stake_nodes());
    stage(staged, update.validator_position_nodes());
    stage(staged, update.pending_exit_nodes());
    (state, validator_id, position_id)
}

#[test]
fn retains_nested_validator_position_index_nodes() {
    let base = NodeStore::default();
    let mut staged = BTreeMap::new();
    let (stakes, validator_id, position_id) = pos_state_with_nested_index(&base, &mut staged);

    let persisted = NodeStore::from_nodes(
        retain(
            staged,
            &UtxoMap::empty(),
            &stakes,
            &settlement(),
            &EpochState::empty(),
        )
        .unwrap(),
    );
    stakes
        .validate_structure(
            &persisted,
            &persisted,
            &persisted,
            ValidationLimits { max_nodes: 64 },
        )
        .unwrap();
    let validator = stakes.validator(&persisted, validator_id).unwrap().unwrap();
    assert!(
        validator_position_index_contains(
            &persisted,
            validator_id,
            validator.live_position_index_root(),
            position_id,
        )
        .unwrap()
    );
}

#[test]
fn retains_staged_state_referenced_by_an_epoch_snapshot() {
    let base = NodeStore::default();
    let mut staged = BTreeMap::new();
    let (stakes, validator_id, position_id) = pos_state_with_nested_index(&base, &mut staged);
    let initial = EpochState::empty();
    let update = {
        let reader = StagedNodeReader::new(&base, &staged);
        initial
            .bootstrap_genesis(profile().into(), &stakes, &reader, &reader, &reader)
            .unwrap()
    };
    let epoch_state = initial.apply(&update).unwrap();
    stage(&mut staged, update.nodes());

    let persisted = NodeStore::from_nodes(
        retain(
            staged,
            &UtxoMap::empty(),
            &PosState::empty(),
            &settlement(),
            &epoch_state,
        )
        .unwrap(),
    );
    epoch_state
        .validate_for_finalized_height(profile().into(), &persisted, 0)
        .unwrap();
    stakes
        .validate_structure(
            &persisted,
            &persisted,
            &persisted,
            ValidationLimits { max_nodes: 64 },
        )
        .unwrap();
    let validator = stakes.validator(&persisted, validator_id).unwrap().unwrap();
    assert!(
        validator_position_index_contains(
            &persisted,
            validator_id,
            validator.live_position_index_root(),
            position_id,
        )
        .unwrap()
    );
}

fn target(marker: u64) -> Target {
    let mut bytes = [0_u8; 32];
    bytes[24..].copy_from_slice(&marker.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn anchor() -> FinalizedAnchorDescriptor {
    FinalizedAnchorDescriptor::new(
        Hash384([1; 48]),
        1,
        Hash384([1; 48]),
        target(2),
        1,
        96,
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
    )
    .unwrap()
}

fn registered(anchor: FinalizedAnchorDescriptor, marker: u8) -> RegisteredWork {
    RegisteredWork::test_registered(TestRegisteredWork {
        block_id: Hash384([marker; 48]),
        work_ref: anchor.work_ref(),
        anchor_height: anchor.finalized_height(),
        registration_profile_id: anchor.registration_profile_id(),
        registration_height: anchor.finalized_height() + 1,
        encoded_bytes: 1,
        logical_mass: 1,
        authorizations: 1,
    })
}

#[test]
fn retains_nested_settlement_member_index_nodes() {
    let base = NodeStore::default();
    let mut staged = BTreeMap::new();
    let anchor = anchor();
    let mut state = settlement();

    let update = state.schedule_anchor(&base, anchor, 10).unwrap();
    state = state.apply(&update).unwrap();
    staged.extend(update.nodes());
    for marker in [6, 7] {
        let update = {
            let reader = StagedNodeReader::new(&base, &staged);
            state
                .register_work(&reader, registered(anchor, marker))
                .unwrap()
        };
        state = state.apply(&update).unwrap();
        staged.extend(update.nodes());
    }

    let persisted = NodeStore::from_nodes(
        retain(
            staged,
            &UtxoMap::empty(),
            &PosState::empty(),
            &state,
            &EpochState::empty(),
        )
        .unwrap(),
    );
    state
        .validate_records(
            &persisted,
            ValidationLimits { max_nodes: 64 },
            OrderedIndexValidationLimits { max_nodes: 64 },
        )
        .unwrap();
    assert_eq!(
        state
            .anchor_record(&persisted, anchor.finalized_height())
            .unwrap()
            .unwrap()
            .member_count(),
        2
    );
}

#[test]
fn retains_forfeiture_position_index_nodes() {
    let base = NodeStore::default();
    let mut staged = BTreeMap::new();
    let validator_id = Hash384([21; 48]);
    let position_id = Hash384([22; 48]);
    let index = ValidatorPositionIndex::empty(validator_id)
        .insert(&base, position_id, 4)
        .unwrap();
    let index_root = index.root();
    stage(&mut staged, index.nodes());

    let mut state = settlement();
    let forfeiture = SlashForfeitureRecord::new(
        validator_id,
        position_id,
        Hash384([23; 48]),
        1,
        2,
        3,
        index_root,
        1,
        100,
    )
    .unwrap();
    let update = {
        let reader = StagedNodeReader::new(&base, &staged);
        state.record_slash_forfeiture(&reader, forfeiture).unwrap()
    };
    state = state.apply(&update).unwrap();
    staged.extend(update.nodes());

    let persisted = NodeStore::from_nodes(
        retain(
            staged,
            &UtxoMap::empty(),
            &PosState::empty(),
            &state,
            &EpochState::empty(),
        )
        .unwrap(),
    );
    assert!(
        validator_position_index_contains(&persisted, validator_id, index_root, position_id)
            .unwrap()
    );
}

#[test]
fn rejects_malformed_reachable_staged_nodes() {
    let base = NodeStore::default();
    let utxos = UtxoMap::empty();
    let update = utxos.insert(&base, record(1)).unwrap();
    let utxos = utxos.apply(&update).unwrap();
    let mut staged = BTreeMap::new();
    stage(&mut staged, update.nodes());
    staged.get_mut(&utxos.root()).unwrap()[0] ^= 0xff;

    assert!(
        retain(
            staged,
            &utxos,
            &PosState::empty(),
            &settlement(),
            &EpochState::empty(),
        )
        .is_err()
    );
}
