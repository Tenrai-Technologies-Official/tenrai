use super::*;

/// Days of 10 cuts from genesis, then of 4 from height 30, then of 6 from height 38.
fn changing() -> DayCalendar {
    static ALL: [DayAnchor; 3] = [
        DayAnchor::new(0, 0, 10),
        DayAnchor::new(30, 3, 4),
        DayAnchor::new(38, 5, 6),
    ];
    DayCalendar::in_schedule(ALL[1], &ALL)
}

#[test]
fn a_chain_with_one_rule_set_counts_days_from_genesis() {
    let days = DayCalendar::from_genesis(10);

    assert_eq!(days.day_at(0), 0);
    assert_eq!(days.day_at(9), 0);
    assert_eq!(days.day_at(10), 1);
    assert_eq!(days.offset_in_day(27), 7);
    assert!(!days.starts_day(0));
    assert!(!days.starts_day(9));
    assert!(days.starts_day(10));
    assert_eq!(days.day_start(0), Some(0));
    assert_eq!(days.day_start(3), Some(30));
    assert_eq!(days.day_length(7), Some(10));
    assert_eq!(days.day_start(u64::MAX), None);
}

#[test]
fn every_height_is_counted_by_the_days_of_its_own_rules() {
    let days = changing();

    assert_eq!(days.own(), DayAnchor::new(30, 3, 4));
    assert_eq!(days.day_at(29), 2);
    assert_eq!(days.day_at(30), 3);
    assert_eq!(days.day_at(33), 3);
    assert_eq!(days.day_at(34), 4);
    assert_eq!(days.day_at(37), 4);
    assert_eq!(days.day_at(38), 5);
    assert_eq!(days.day_at(44), 6);
    assert_eq!(days.offset_in_day(29), 9);
    assert_eq!(days.offset_in_day(35), 1);
    assert_eq!(days.offset_in_day(43), 5);
    assert!(days.starts_day(20));
    assert!(days.starts_day(30));
    assert!(days.starts_day(34));
    assert!(!days.starts_day(40));
    assert!(days.starts_day(44));
    assert_eq!(days.day_start(2), Some(20));
    assert_eq!(days.day_start(4), Some(34));
    assert_eq!(days.day_start(6), Some(44));
    assert_eq!(days.day_length(2), Some(10));
    assert_eq!(days.day_length(3), Some(4));
    assert_eq!(days.day_length(4), Some(4));
    assert_eq!(days.day_length(5), Some(6));
}

#[test]
fn an_interval_ends_with_the_cut_that_begins_the_next_day() {
    let days = changing();

    assert_eq!(days.interval_of_cut(0), None);
    assert_eq!(days.interval_of_cut(1), Some(0));
    assert_eq!(days.interval_of_cut(10), Some(0));
    assert_eq!(days.interval_of_cut(11), Some(1));
    assert_eq!(days.interval_of_cut(30), Some(2));
    assert_eq!(days.interval_of_cut(31), Some(3));
    assert_eq!(days.interval_of_cut(34), Some(3));
    assert_eq!(days.interval_of_cut(35), Some(4));
    assert_eq!(days.interval_source_height(0), None);
    assert_eq!(days.interval_source_height(30), Some(20));
    assert_eq!(days.interval_source_height(31), Some(30));
    assert_eq!(days.interval_source_height(39), Some(38));
    assert!(days.closes_interval_at(30));
    assert!(!days.closes_interval_at(31));
    assert!(days.closes_interval_at(38));
    assert_eq!(days.interval_end(2), Some(30));
    assert_eq!(days.interval_end(3), Some(34));
    assert_eq!(days.interval_end(5), Some(44));
}

#[test]
fn the_next_day_start_is_the_anchor_until_it_is_reached() {
    let anchor = DayAnchor::new(30, 3, 4);

    assert_eq!(anchor.next_start(12), Some((30, 3)));
    assert_eq!(anchor.next_start(30), Some((30, 3)));
    assert_eq!(anchor.next_start(31), Some((34, 4)));
    assert_eq!(anchor.next_start(34), Some((34, 4)));
    assert_eq!(anchor.next_start(u64::MAX), None);
}
