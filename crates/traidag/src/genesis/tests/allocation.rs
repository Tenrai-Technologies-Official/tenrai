use super::*;
use tenrai_primitives::{
    SPEND_LOCK_COMMITMENT_BYTES,
    params::economics::{DEVELOPER_ALLOCATION_ATOMS, TOTAL_SUPPLY_ATOMS},
};

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; SPEND_LOCK_COMMITMENT_BYTES]).unwrap()
}

fn allocations() -> Vec<GenesisAllocation> {
    let first = DEVELOPER_ALLOCATION_ATOMS / 3;
    vec![
        GenesisAllocation::new(lock(9), first).unwrap(),
        GenesisAllocation::new(lock(3), DEVELOPER_ALLOCATION_ATOMS - first).unwrap(),
    ]
}

#[test]
fn genesis_allocations_reject_native_locks_even_when_constructed_directly() {
    let native = SpendLock::native_v1([7; SPEND_LOCK_COMMITMENT_BYTES]);
    assert_eq!(
        GenesisAllocation::new(native, 1),
        Err(GenesisAllocationError::InvalidLock)
    );
    assert_eq!(
        GenesisAllocationManifest::new(
            EmissionPolicy::tenrai_release().unwrap(),
            vec![GenesisAllocation {
                lock: native,
                amount: DEVELOPER_ALLOCATION_ATOMS
            }],
        ),
        Err(GenesisAllocationError::InvalidLock)
    );
}

#[test]
fn release_allocation_is_canonical_and_authenticated() {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let manifest = GenesisAllocationManifest::new(policy, allocations()).unwrap();
    let state = manifest.build_utxo_state().unwrap();

    assert_eq!(policy.total_supply_atoms(), TOTAL_SUPPLY_ATOMS);
    assert_eq!(DEVELOPER_ALLOCATION_ATOMS * 10, TOTAL_SUPPLY_ATOMS);
    assert_eq!(manifest.total_atoms(), DEVELOPER_ALLOCATION_ATOMS);
    assert_eq!(state.value_root().subtotal(), DEVELOPER_ALLOCATION_ATOMS);
    assert!(manifest.allocations()[0].lock < manifest.allocations()[1].lock);
    assert!(state.authenticated_nodes().next().is_some());
    assert!(state.records().iter().all(|record| {
        record.source() == UtxoSource::Genesis && record.created_finalized_height() == 0
    }));
    assert!(state.verify().is_ok());
}

#[test]
fn ordering_does_not_change_the_manifest_or_outpoints() {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let first = GenesisAllocationManifest::new(policy, allocations()).unwrap();
    let mut reversed = allocations();
    reversed.reverse();
    let second = GenesisAllocationManifest::new(policy, reversed).unwrap();

    assert_eq!(first, second);
    assert_eq!(first.commitment(), second.commitment());
    assert_eq!(first.outpoint(0), second.outpoint(0));
    assert_eq!(first.outpoint(1), second.outpoint(1));
    assert_ne!(first.outpoint(0), first.outpoint(1));
}

#[test]
fn message_is_committed_without_becoming_a_utxo_payload() {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    let manifest = GenesisAllocationManifest::new(policy, allocations()).unwrap();

    assert_eq!(
        GENESIS_MESSAGE,
        "Non qui parum habet, sed qui plus cupit, pauper est."
    );
    assert_eq!(manifest.message_commitment(), genesis_message_commitment());
    assert_ne!(manifest.commitment(), manifest.message_commitment());
    assert_ne!(
        manifest.commitment(),
        allocation_commitment(policy, Hash384::ZERO, manifest.allocations())
    );
}

#[test]
fn rejects_invalid_totals_and_duplicate_locks() {
    let policy = EmissionPolicy::tenrai_release().unwrap();
    assert_eq!(
        GenesisAllocation::new(lock(1), 0),
        Err(GenesisAllocationError::ZeroAmount)
    );
    assert_eq!(
        GenesisAllocationManifest::new(
            policy,
            vec![GenesisAllocation {
                lock: lock(1),
                amount: 0,
            }],
        ),
        Err(GenesisAllocationError::ZeroAmount)
    );
    assert_eq!(
        GenesisAllocationManifest::new(
            policy,
            vec![GenesisAllocation::new(lock(1), 1).unwrap(); MAX_GENESIS_ALLOCATIONS + 1],
        ),
        Err(GenesisAllocationError::AllocationLimit)
    );

    let duplicate = vec![
        GenesisAllocation::new(lock(1), DEVELOPER_ALLOCATION_ATOMS / 2).unwrap(),
        GenesisAllocation::new(lock(1), DEVELOPER_ALLOCATION_ATOMS / 2).unwrap(),
    ];
    assert_eq!(
        GenesisAllocationManifest::new(policy, duplicate),
        Err(GenesisAllocationError::DuplicateLock)
    );

    let short = vec![GenesisAllocation::new(lock(1), 1).unwrap()];
    assert_eq!(
        GenesisAllocationManifest::new(policy, short),
        Err(GenesisAllocationError::AllocationTotal)
    );

    let excessive = vec![GenesisAllocation::new(lock(1), DEVELOPER_ALLOCATION_ATOMS + 1).unwrap()];
    assert_eq!(
        GenesisAllocationManifest::new(policy, excessive),
        Err(GenesisAllocationError::AllocationExceedsPolicy)
    );
}
