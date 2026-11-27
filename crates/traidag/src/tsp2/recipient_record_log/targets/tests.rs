use super::*;
use crate::tsp2::{Tsp2OwnerAuthorizationCommitment, recipient_record_log::Tsp2RecipientRecordLog};
use tenrai_auth::ML_KEM768_PUBLIC_KEY_BYTES;
use tenrai_primitives::MLDSA65_PUBLIC_KEY_BYTES;

fn owner(index: u64) -> SpendLock {
    let mut key = [0; MLDSA65_PUBLIC_KEY_BYTES];
    key[..8].copy_from_slice(&index.to_be_bytes());
    SpendLock::for_mldsa65(&key)
}

fn record(index: u64) -> Tsp2RecipientRecord {
    let marker = (index % 64 + 1) as u8;
    let mut key = [0; ML_KEM768_PUBLIC_KEY_BYTES];
    key[2] = marker;
    Tsp2RecipientRecord::new(
        key,
        Tsp2OwnerAuthorizationCommitment::from_hash384(Hash384([marker + 1; 48])).unwrap(),
    )
    .unwrap()
}

#[test]
fn selected_frontier_paths_match_the_full_reference_without_retaining_global_records() {
    let targets = [owner(0), owner(777), owner(1_023), owner(1_500)];
    let mut selected = Tsp2RecipientRecordTargets::new(&targets).unwrap();
    let mut full = Tsp2RecipientRecordLog::empty();
    for index in 0..1_024 {
        let row = record(index);
        selected.append(index, owner(index), row.clone()).unwrap();
        full.append(owner(index), row).unwrap();
        assert_eq!(selected.selected.len(), 4);
        assert_eq!(selected.state(), full.state());
        if index % 127 == 0 || index == 1_023 {
            for (wanted, target) in [(0, targets[0]), (777, targets[1]), (1_023, targets[2])] {
                if wanted <= index {
                    let path = selected.witness(target).unwrap().unwrap();
                    path.verify_against_state(full.state()).unwrap();
                    assert_eq!(path, full.membership_witness(wanted).unwrap());
                } else {
                    assert!(selected.witness(target).unwrap().is_none());
                }
            }
        }
    }
    assert!(selected.witness(targets[3]).unwrap().is_none());
    assert!(
        selected.witness(owner(2_000)).is_err(),
        "unselected is not proven absent"
    );
    assert!(selected.supports(&[targets[0], targets[3]]));
    selected.retain(&[targets[0], targets[3]]);
    assert_eq!(selected.selected.len(), 2);
    assert!(!selected.supports(&[targets[1]]));
}

#[test]
fn missing_reordered_duplicate_and_too_many_target_records_fail_closed() {
    assert!(Tsp2RecipientRecordTargets::new(&[]).is_err());
    assert!(Tsp2RecipientRecordTargets::new(&[owner(0), owner(0)]).is_err());
    assert!(Tsp2RecipientRecordTargets::new(&(0..33).map(owner).collect::<Vec<_>>()).is_err());
    let mut selected = Tsp2RecipientRecordTargets::new(&[owner(0)]).unwrap();
    assert!(selected.append(1, owner(1), record(1)).is_err());
    selected.append(0, owner(0), record(0)).unwrap();
    let correct = selected.state().clone();
    assert!(selected.append(0, owner(0), record(0)).is_err());
    assert!(selected.append(1, owner(0), record(1)).is_err());
    assert_eq!(selected.state(), &correct);
    let mut changed = Tsp2RecipientRecordTargets::new(&[owner(0)]).unwrap();
    changed.append(0, owner(0), record(1)).unwrap();
    assert_ne!(changed.state(), &correct);
    let mut other = Tsp2RecipientRecordTargets::new(&[owner(0)]).unwrap();
    other.append(0, owner(1), record(0)).unwrap();
    assert_ne!(other.state(), &correct);
}
