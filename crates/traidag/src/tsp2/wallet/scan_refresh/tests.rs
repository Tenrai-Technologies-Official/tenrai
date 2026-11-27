use super::*;

#[test]
fn rows_for_a_new_wallet_and_a_gap_that_costs_more_proven() {
    // Nothing checked yet: every row.
    assert!(by_keys(0, 0, 0, false, false));
    assert!(by_keys(3, 10, 0, false, false));
    // A gap of one page is proven by every node.
    assert!(!by_keys(504, 1_000, 50, false, false));
    // A larger gap is proven while it is a small share of the history.
    assert!(!by_keys(505, 505 * 24, 50, false, false));
    assert!(by_keys(505, 505 * 24 - 1, 50, false, false));
    // A node that serves one way only gets that way.
    assert!(by_keys(3, 10, 50, true, false));
    assert!(!by_keys(3, 10, 0, false, true));
    assert!(!by_keys(5_000, 6_000, 50, false, true));
}
