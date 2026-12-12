use super::*;
#[test]
fn retained_pages_leave_room_for_one_bounded_rollback_journal() {
    let maximum = 128 * GIB;
    for page in [512u64, 1024, 2048, 4096, 8192, 16384, 32768, 65536] {
        for sector in [512u64, 1024, 2048, 4096, 8192, 16384, 32768, 65536] {
            let main = page_budget(maximum, page, Some(sector)) * page;
            assert!(
                main + JOURNAL_ROOM + sector + 8 * MIB <= maximum,
                "page={page} sector={sector}"
            );
            assert!(main + page + JOURNAL_ROOM + sector + 8 * MIB > maximum);
        }
    }
    assert_eq!(page_budget(maximum, 4096, None), maximum / 4096);
    assert_eq!(page_budget(JOURNAL_ROOM, 4096, Some(4096)), 0);
}
#[test]
fn a_large_cache_counts_its_own_file_and_can_still_grow() {
    // The pool wallet of 2026-12-11: 5,758,023 pages of 4 KiB on a 436 GB volume.
    let held = 5_758_023 * 4096;
    let reserve = default_reserve(436_000_000_000);
    for free in [94_400_000_000u64, 78_000_000_000, 40_000_000_000] {
        let pages = page_budget(room(held, free, reserve), 4096, Some(4096));
        assert!(pages * 4096 > held + 20_000_000_000, "free={free}");
        assert!(
            pages * 4096 + JOURNAL_ROOM + 4096 + 8 * MIB + reserve <= held + free,
            "free={free}"
        );
    }
    // Free space below the reserve leaves no growth at all.
    let pages = page_budget(room(held, 10 * GIB, 16 * GIB), 4096, Some(4096));
    assert!(pages * 4096 < held);
}
#[test]
fn the_reserve_follows_the_volume_not_the_space_free_at_the_start() {
    assert_eq!(default_reserve(436_000_000_000), 436_000_000_000 / 32);
    assert_eq!(default_reserve(4 * GIB), 512 * MIB);
    assert_eq!(default_reserve(10_000 * GIB), 32 * GIB);
}
#[test]
fn the_room_stops_at_the_ceiling_and_a_transaction_needs_reserve_plus_journal() {
    assert_eq!(room(100 * GIB, 100 * GIB, GIB), CEILING);
    assert_eq!(room(10 * GIB, 5 * GIB, 8 * GIB), 10 * GIB);
    assert_eq!(room(0, 5 * GIB, GIB), 4 * GIB);
    assert_eq!(
        transaction_room(3 * GIB, 4096).unwrap(),
        3 * GIB + JOURNAL_ROOM + 4096 + 8 * MIB
    );
    assert!(transaction_room(u64::MAX, 4096).is_err());
}
