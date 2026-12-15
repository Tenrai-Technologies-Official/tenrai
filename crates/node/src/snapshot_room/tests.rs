use super::*;

const GB: u64 = 1_000_000_000;

#[test]
fn a_start_that_cannot_hold_its_check_stops_before_the_download_with_both_sizes() {
    let package = 30 * GB;
    let room = SnapshotRoom::download(package, 0, GB);
    assert_eq!(room.least(), 30 * GB + 87 * GB + GB);
    let error = room.require(Path::new("data"), 100 * GB).unwrap_err();
    assert_eq!(error.step, SnapshotRoomStep::Download);
    assert_eq!((error.needed, error.free), (118 * GB, 100 * GB));
    let text = error.to_string();
    assert!(
        text.contains("118.0 GB") && text.contains("100.0 GB"),
        "{text}"
    );
    assert!(room.require(Path::new("data"), 118 * GB).is_ok());
}

#[test]
fn what_is_downloaded_already_counts_against_the_room_a_download_needs() {
    let package = 30 * GB;
    assert_eq!(
        SnapshotRoom::download(package, 20 * GB, GB).least(),
        10 * GB + 87 * GB + GB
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
fn a_check_that_would_fill_the_disk_before_the_install_is_done_does_not_start() {
    let package = 30_068_721_675;
    let reserve = 1 << 30;
    let peak = 37_310_000_000 + 48_820_000_000;
    let room = SnapshotRoom::check(package, reserve);
    assert!(room.least() > peak + reserve);
    for free in [66_500_000_000, 78_800_000_000, peak + reserve] {
        let error = room.require(Path::new("full"), free).unwrap_err();
        assert_eq!(error.step, SnapshotRoomStep::Check);
        assert!(error.needed > free);
    }
    assert!(room.require(Path::new("full"), 90 * GB).is_ok());
}

#[test]
fn the_install_needs_each_node_with_its_keys() {
    let room = SnapshotRoom::install(22 * GB, 150_000_000, GB);
    assert_eq!(
        room.least(),
        22 * GB + 150_000_000 * STORE_BYTES_PER_NODE + GB
    );
    assert_eq!(
        room.require(Path::new("slot"), 47 * GB).unwrap_err().step,
        SnapshotRoomStep::Install
    );
    assert!(room.require(Path::new("slot"), 50 * GB).is_ok());
}

#[test]
fn sizes_near_the_limit_of_the_counter_do_not_wrap() {
    assert_eq!(
        SnapshotRoom::download(u64::MAX, 0, u64::MAX).least(),
        u64::MAX
    );
    assert_eq!(
        SnapshotRoom::install(u64::MAX, u64::MAX, 1).least(),
        u64::MAX
    );
    assert!(
        SnapshotRoom::check(u64::MAX, 0)
            .require(Path::new("data"), u64::MAX - 1)
            .is_err()
    );
}
