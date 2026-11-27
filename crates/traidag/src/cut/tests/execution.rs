use super::*;
use crate::cut::queue::{RegisteredWork, TestRegisteredWork};

fn entry(marker: u8, bytes: u64) -> QueueEntry {
    QueueEntry::from_registered(RegisteredWork::test_registered(TestRegisteredWork {
        block_id: Hash384([marker; 48]),
        work_ref: Hash384([0; 48]),
        anchor_height: 0,
        registration_profile_id: Hash384([0; 48]),
        registration_height: 1,
        encoded_bytes: bytes,
        logical_mass: 1,
        authorizations: 1,
    }))
}

fn limits() -> ExecutionLimits {
    ExecutionLimits {
        max_blocks: 3,
        max_encoded_bytes: 10,
        max_logical_mass: 3,
        max_authorizations: 3,
    }
}

#[test]
fn prefix_stops_at_the_first_entry_that_does_not_fit() {
    let queue = [entry(1, 4), entry(2, 8), entry(3, 1)];
    let prefix = select_execution_prefix(&queue, limits()).unwrap();
    assert_eq!(prefix.entries, vec![queue[0]]);
    assert_eq!(prefix.usage.encoded_bytes, 4);
}

#[test]
fn execution_order_is_seeded_but_set_root_is_sorted() {
    let set = ExecutionSet::new(vec![Hash384([1; 48]), Hash384([2; 48])]).unwrap();
    let execution_id = set.execution_id(Hash384([3; 48]), 1, 4, Hash384([5; 48]));
    assert_eq!(set.as_slice(), &[Hash384([1; 48]), Hash384([2; 48])]);
    assert_eq!(set.ordered(execution_id).len(), 2);
    assert_eq!(
        ExecutionSet::new(vec![Hash384([2; 48]), Hash384([1; 48])]),
        Err(ExecutionError::NotSorted)
    );
}
