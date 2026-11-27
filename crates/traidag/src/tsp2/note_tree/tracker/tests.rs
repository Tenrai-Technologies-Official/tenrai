use super::super::Tsp2NoteTree;
use super::*;

fn hash(index: u64, part: u8) -> Hash384 {
    let mut bytes = [part; 48];
    bytes[..8].copy_from_slice(&(index + 1).to_be_bytes());
    Hash384(bytes)
}

#[test]
fn tracked_paths_match_the_full_tree_after_every_append() {
    let mut tree = Tsp2NoteTree::empty();
    let mut tracker = Tsp2NoteTreeTracker::from_state(Tsp2NoteTreeState::empty()).unwrap();
    let tracked = [0_u64, 1, 2, 5, 31, 32, 64, 100, 127, 128, 255];
    for index in 0..300_u64 {
        let leaf = (hash(index, 1), hash(index, 2), hash(index, 3));
        tree.append(leaf.0, leaf.1, leaf.2).unwrap();
        let appended = tracker
            .append(leaf.0, leaf.1, leaf.2, tracked.contains(&index))
            .unwrap();
        assert_eq!(appended, index);
        assert_eq!(tracker.state(), &tree.state());
        for &leaf_index in tracked.iter().filter(|&&leaf_index| leaf_index <= index) {
            assert!(
                tracker.membership_witness(leaf_index).unwrap()
                    == tree.membership_witness(leaf_index).unwrap(),
                "leaf {leaf_index} after {index}"
            );
        }
    }
}

#[test]
fn a_tracker_started_late_tracks_later_leaves() {
    let mut tree = Tsp2NoteTree::empty();
    for index in 0..77_u64 {
        tree.append(hash(index, 1), hash(index, 2), hash(index, 3))
            .unwrap();
    }
    let mut tracker = Tsp2NoteTreeTracker::from_state(tree.state()).unwrap();
    for index in 77..200_u64 {
        let leaf = (hash(index, 1), hash(index, 2), hash(index, 3));
        tree.append(leaf.0, leaf.1, leaf.2).unwrap();
        tracker
            .append(leaf.0, leaf.1, leaf.2, index % 9 == 0)
            .unwrap();
    }
    assert_eq!(tracker.tracked().count(), 14);
    for leaf_index in tracker.tracked().collect::<Vec<_>>() {
        assert!(
            tracker.membership_witness(leaf_index).unwrap()
                == tree.membership_witness(leaf_index).unwrap()
        );
    }
    assert!(matches!(
        tracker.membership_witness(10),
        Err(Tsp2NoteTreeError::LeafNotTracked)
    ));
}

#[test]
fn a_saved_path_comes_back_only_at_its_state() {
    let mut tracker = Tsp2NoteTreeTracker::from_state(Tsp2NoteTreeState::empty()).unwrap();
    for index in 0..40_u64 {
        tracker
            .append(hash(index, 1), hash(index, 2), hash(index, 3), index == 17)
            .unwrap();
    }
    let siblings = *tracker.siblings(17).unwrap();
    let mut restored = Tsp2NoteTreeTracker::from_state(tracker.state().clone()).unwrap();
    restored
        .restore_path(17, hash(17, 1), hash(17, 2), hash(17, 3), siblings)
        .unwrap();
    assert!(restored.membership_witness(17).unwrap() == tracker.membership_witness(17).unwrap());

    let mut other = Tsp2NoteTreeTracker::from_state(tracker.state().clone()).unwrap();
    assert!(
        other
            .restore_path(18, hash(17, 1), hash(17, 2), hash(17, 3), siblings)
            .is_err()
    );
    assert!(
        other
            .restore_path(17, hash(18, 1), hash(17, 2), hash(17, 3), siblings)
            .is_err()
    );
    let mut changed = siblings;
    changed[3] = hash(99, 9);
    assert!(
        other
            .restore_path(17, hash(17, 1), hash(17, 2), hash(17, 3), changed)
            .is_err()
    );
    assert_eq!(other.tracked().count(), 0);
}

#[test]
fn a_forgotten_leaf_has_no_path() {
    let mut tracker = Tsp2NoteTreeTracker::from_state(Tsp2NoteTreeState::empty()).unwrap();
    tracker
        .append(hash(0, 1), hash(0, 2), hash(0, 3), true)
        .unwrap();
    tracker.forget(0);
    assert!(matches!(
        tracker.membership_witness(0),
        Err(Tsp2NoteTreeError::LeafNotTracked)
    ));
}
