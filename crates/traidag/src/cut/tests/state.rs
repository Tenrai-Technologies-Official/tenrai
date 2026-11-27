use super::*;

#[test]
fn state_root_has_a_stable_canonical_vector() {
    let state = StateCommitment::new(
        0x1234,
        0x0102_0304_0506_0708,
        ValueRoot::new(Hash384([1; 48]), 0x1112_1314_1516_1718),
        Hash384([2; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([3; 48]),
        Hash384([4; 48]),
        Hash384([5; 48]),
        Hash384([6; 48]),
        PendingExitQueue::empty().root(),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        Hash384([10; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
        Hash384([14; 48]),
    );
    assert_eq!(
        state.root().to_hex(),
        "3dbaf21b1cece627d93eae23c47ace75d16ba68ba7babeed2fa5a8fce9648c5c6e7c00b962642526edaabb2742d9b1fe"
    );
    assert_eq!(state.encode().len(), STATE_COMMITMENT_BYTES);
    assert_eq!(StateCommitment::from_bytes(&state.encode()), Ok(state));
    assert_eq!(
        StateCommitment::from_bytes(&state.encode()[..STATE_COMMITMENT_BYTES - 1]),
        Err(StateCommitmentError::WrongLength)
    );
}

#[test]
fn state_root_binds_every_committed_component() {
    let state = StateCommitment::new(
        1,
        2,
        ValueRoot::new(Hash384([3; 48]), 4),
        Hash384([5; 48]),
        crate::AvailabilityQueue::empty_root(),
        Hash384([6; 48]),
        Hash384([7; 48]),
        Hash384([8; 48]),
        Hash384([9; 48]),
        PendingExitQueue::empty().root(),
        Hash384([10; 48]),
        Hash384([11; 48]),
        Hash384([12; 48]),
        Hash384([13; 48]),
        Hash384([14; 48]),
        Hash384([15; 48]),
        Hash384([16; 48]),
        Hash384([17; 48]),
    );
    let variants = [
        StateCommitment {
            protocol_version: 16,
            ..state
        },
        StateCommitment {
            height: 17,
            ..state
        },
        StateCommitment {
            utxo: ValueRoot::new(Hash384([18; 48]), 19),
            ..state
        },
        StateCommitment {
            queue_root: Hash384([20; 48]),
            ..state
        },
        StateCommitment {
            availability_queue_root: Hash384([33; 48]),
            ..state
        },
        StateCommitment {
            block_status_root: Hash384([21; 48]),
            ..state
        },
        StateCommitment {
            validator_registry_root: Hash384([22; 48]),
            ..state
        },
        StateCommitment {
            key_registry_root: Hash384([23; 48]),
            ..state
        },
        StateCommitment {
            stake_state_root: Hash384([24; 48]),
            ..state
        },
        StateCommitment {
            attendance_root: Hash384([35; 48]),
            ..state
        },
        StateCommitment {
            proposer_priority_root: Hash384([25; 48]),
            ..state
        },
        StateCommitment {
            epoch_state_root: Hash384([26; 48]),
            ..state
        },
        StateCommitment {
            emission_root: Hash384([27; 48]),
            ..state
        },
        StateCommitment {
            emission_accounting_root: Hash384([28; 48]),
            ..state
        },
        StateCommitment {
            daa_root: Hash384([29; 48]),
            ..state
        },
        StateCommitment {
            settlement_root: Hash384([30; 48]),
            ..state
        },
        StateCommitment {
            compute_root: Hash384([31; 48]),
            ..state
        },
        StateCommitment {
            params_hash: Hash384([32; 48]),
            ..state
        },
    ];

    for variant in variants {
        assert_ne!(variant.root(), state.root());
    }
}
