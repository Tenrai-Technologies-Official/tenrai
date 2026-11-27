use super::*;

#[test]
fn the_lane_counts_value_in_and_out() {
    let lane = Tsp2LaneState::empty().advance(500, 0).unwrap();
    let lane = lane.advance(100, 250).unwrap();
    assert_eq!(lane.confidential_atoms(), 350);
    assert_eq!(lane.advance(0, 351), Err(Tsp2LaneStateError::Underflow));
    assert_eq!(
        Tsp2LaneState::from_canonical_bytes(&lane.canonical_bytes()),
        Ok(lane)
    );
    assert_ne!(lane.root(), Tsp2LaneState::empty().root());
    assert_eq!(
        Tsp2LaneState::from_canonical_bytes(&[0; 3]),
        Err(Tsp2LaneStateError::Malformed)
    );
}
