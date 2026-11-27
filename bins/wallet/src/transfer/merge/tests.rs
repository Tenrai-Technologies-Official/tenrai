use super::*;

#[test]
fn compound_capacity_stops_at_the_run_limit() {
    assert_eq!(
        compound_capacity(0).unwrap(),
        MAX_COMPOUND_TRANSFERS_PER_RUN
    );
    assert_eq!(
        compound_capacity(MAX_COMPOUND_TRANSFERS_PER_RUN).unwrap(),
        0
    );
    assert!(compound_capacity(MAX_COMPOUND_TRANSFERS_PER_RUN + 1).is_err());
}
