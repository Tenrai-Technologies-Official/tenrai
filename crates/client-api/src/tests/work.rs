use crate::{MAX_WORK_CONFIRMATIONS, WorkTally};

#[test]
fn a_cut_counts_its_own_blocks_and_every_later_one() {
    let mut tally = WorkTally::default();
    for height in 1..=3 {
        tally.note(height, 200);
    }
    assert_eq!(tally.confirmations(3), Some(200));
    assert_eq!(tally.confirmations(1), Some(600));
    assert_eq!(tally.confirmations(0), Some(600));
    assert_eq!(tally.confirmations(4), None);
}

#[test]
fn counting_stops_at_the_cap_and_keeps_only_what_it_needs() {
    let mut tally = WorkTally::default();
    for height in 100..=700 {
        tally.note(height, 200);
    }
    assert_eq!(tally.confirmations(700), Some(200));
    assert_eq!(tally.confirmations(202), Some(99_800));
    assert_eq!(tally.confirmations(201), Some(MAX_WORK_CONFIRMATIONS));
    assert_eq!(tally.confirmations(150), Some(MAX_WORK_CONFIRMATIONS));
}

#[test]
fn a_short_count_does_not_guess_about_older_cuts() {
    let mut tally = WorkTally::default();
    for height in 500..=510 {
        tally.note(height, 10);
    }
    assert_eq!(tally.confirmations(505), Some(60));
    assert_eq!(tally.confirmations(400), None);
}

#[test]
fn a_repeated_cut_is_ignored_and_a_gap_starts_over() {
    let mut tally = WorkTally::default();
    tally.note(10, 5);
    tally.note(11, 5);
    tally.note(11, 50);
    assert_eq!(tally.confirmations(10), Some(10));
    tally.note(14, 7);
    assert_eq!(tally.confirmations(14), Some(7));
    assert_eq!(tally.confirmations(11), None);
}

#[test]
fn a_restart_reads_back_only_as_far_as_the_cap() {
    let mut reads = 0;
    let tally = WorkTally::from_newest((1..=700).rev().map(|height| {
        reads += 1;
        (height, 200)
    }));
    assert_eq!(reads, 500);
    assert_eq!(tally.confirmations(700), Some(200));
    assert_eq!(tally.confirmations(10), Some(MAX_WORK_CONFIRMATIONS));

    let young = WorkTally::from_newest((1..=3).rev().map(|height| (height, 7)));
    assert_eq!(young.confirmations(0), Some(21));
}
