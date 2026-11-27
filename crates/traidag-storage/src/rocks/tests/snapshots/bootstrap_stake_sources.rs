use super::checkpoint_before;

/// The cases of the payout's own exit entitlement, for the interval of cuts 101 to 200.
#[test]
fn exits_inside_the_interval_read_the_cut_before_them() {
    let head = 500;
    assert_eq!(checkpoint_before(101, 101, 200, head), None, "opening cut");
    assert_eq!(checkpoint_before(102, 101, 200, head), Some(101));
    assert_eq!(checkpoint_before(200, 101, 200, head), Some(199));
    assert_eq!(
        checkpoint_before(201, 101, 200, head),
        None,
        "after the interval"
    );
    assert_eq!(
        checkpoint_before(50, 101, 200, head),
        None,
        "before the interval"
    );
}

#[test]
fn the_snapshot_head_and_later_cuts_are_the_node_s_own() {
    assert_eq!(checkpoint_before(150, 101, 200, 150), Some(149));
    assert_eq!(checkpoint_before(151, 101, 200, 150), None);
    assert_eq!(checkpoint_before(160, 101, 200, 150), None);
}
