use super::*;

const GB: u64 = 1_000_000_000;

#[test]
fn a_start_that_cannot_hold_its_check_stops_before_the_download_with_both_sizes() {
    let package = 30 * GB;
    let room = SnapshotRoom::download(package, 0, GB);
    assert_eq!(room.least(), 30 * GB + 60 * GB + GB);
    let error = room.require(Path::new("data"), 80 * GB).unwrap_err();
    assert_eq!(error.step, SnapshotRoomStep::Download);
    assert_eq!((error.needed, error.free), (91 * GB, 80 * GB));
    let text = error.to_string();
    assert!(
        text.contains("91.0 GB") && text.contains("80.0 GB"),
        "{text}"
    );
    assert!(room.require(Path::new("data"), 91 * GB).is_ok());
}

#[test]
fn what_is_downloaded_already_counts_against_the_room_a_download_needs() {
    let package = 30 * GB;
    assert_eq!(
        SnapshotRoom::download(package, 20 * GB, GB).least(),
        10 * GB + 60 * GB + GB
    );
    assert_eq!(
        SnapshotRoom::download(package, package, GB).least(),
        SnapshotRoom::check(package, GB).least()
    );
    assert_eq!(
        SnapshotRoom::download(package, 2 * package, GB).least(),
        SnapshotRoom::check(package, GB).least()
    );
}

#[test]
fn a_check_with_less_than_twice_its_package_free_does_not_start() {
    let package = 30_068_721_675;
    let free = 51_700 * 1024 * 1024 * 1024 / 1000;
    let error = SnapshotRoom::check(package, 1 << 30)
        .require(Path::new("full"), free)
        .unwrap_err();
    assert_eq!(error.step, SnapshotRoomStep::Check);
    assert!(error.needed > free);
}

#[test]
fn the_install_needs_the_checked_state_again() {
    let room = SnapshotRoom::install(40 * GB, GB);
    assert_eq!(room.least(), 41 * GB);
    assert_eq!(
        room.require(Path::new("slot"), 40 * GB).unwrap_err().step,
        SnapshotRoomStep::Install
    );
    assert!(room.require(Path::new("slot"), 41 * GB).is_ok());
}

#[test]
fn sizes_near_the_limit_of_the_counter_do_not_wrap() {
    assert_eq!(
        SnapshotRoom::download(u64::MAX, 0, u64::MAX).least(),
        u64::MAX
    );
    assert_eq!(SnapshotRoom::install(u64::MAX, 1).least(), u64::MAX);
    assert!(
        SnapshotRoom::check(u64::MAX, 0)
            .require(Path::new("data"), u64::MAX - 1)
            .is_err()
    );
}
