use super::*;

#[test]
fn a_quiet_interval_logs_nothing() {
    assert_eq!(Tally::new(Finds::Blocks).take(), None);
}

#[test]
fn blocks_are_summed_up_with_their_heights() {
    let tally = Tally::new(Finds::Blocks);
    tally.accepted(true, Some(963));
    tally.accepted(true, Some(962));
    tally.stale();
    assert_eq!(
        tally.take(),
        Some((
            false,
            "3 blocks in the last 5s: 2 accepted at heights 962-963, 1 stale".into()
        ))
    );
    tally.accepted(true, Some(970));
    assert_eq!(
        tally.take().unwrap().1,
        "1 block in the last 5s: 1 accepted at height 970"
    );
}

#[test]
fn rejections_carry_the_last_reason_and_raise_the_level() {
    let tally = Tally::new(Finds::Shares);
    tally.accepted(true, None);
    tally.accepted(false, None);
    tally.rejected("stale job".into());
    tally.rejected("submission rate limit exceeded".into());
    assert_eq!(
        tally.take(),
        Some((
            true,
            "4 shares in the last 5s: 2 accepted, 2 rejected (submission rate limit exceeded), 1 block"
                .into()
        ))
    );
    assert_eq!(tally.take(), None);
}

#[test]
fn a_full_log_file_moves_aside() {
    let path = std::env::temp_dir().join(format!("tenrai-console-{}.log", std::process::id()));
    let mut old = path.clone().into_os_string();
    old.push(".old");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&old);
    let mut log = RotatingFile::open(&path, 100).unwrap();
    log.write_all(&[b'a'; 80]).unwrap();
    log.write_all(&[b'b'; 40]).unwrap();
    log.flush().unwrap();
    drop(log);
    assert_eq!(fs::read(&old).unwrap(), [b'a'; 80]);
    assert_eq!(fs::read(&path).unwrap(), [b'b'; 40]);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&old);
}
