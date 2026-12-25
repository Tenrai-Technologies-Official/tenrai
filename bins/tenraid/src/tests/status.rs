use super::*;

const TICK: Duration = Duration::from_secs(10);

fn peers(connected: u32, synced: bool, best_height: Option<u64>) -> Option<Peers> {
    Some(Peers {
        connected,
        outbound: connected as usize / 2,
        synced,
        best_height,
        ..Peers::default()
    })
}

fn at(height: u64, peers: Option<Peers>) -> Sample {
    Sample {
        height,
        blocks: 500,
        waiting_transactions: Some(2),
        peers,
        ..Sample::default()
    }
}

fn syncing(height: u64, best: u64, received_bytes: u64) -> Sample {
    at(
        height,
        Some(Peers {
            received_bytes,
            queued_cuts: 12,
            queued_blocks: 340,
            ..peers(3, false, Some(best)).unwrap()
        }),
    )
}

#[test]
fn a_lone_development_node_shows_height_cuts_blocks_and_transactions() {
    let line = line(
        Sample {
            height: 120,
            new_cuts: 4,
            blocks: 1,
            waiting_transactions: Some(1),
            peers: None,
        },
        None,
        TICK,
    );
    assert_eq!(
        line,
        "height 120, 4 new cuts and 1 block in the last 10s, 1 transaction waiting"
    );
}

#[test]
fn a_synced_node_shows_its_peers() {
    let line = line(
        Sample {
            height: 120,
            new_cuts: 1,
            blocks: 125,
            waiting_transactions: Some(0),
            peers: peers(8, true, Some(120)),
        },
        None,
        TICK,
    );
    assert_eq!(
        line,
        "height 120, 1 new cut and 125 blocks in the last 10s, 0 transactions waiting, 8 peers (4 outbound)"
    );
}

#[test]
fn the_monitor_counts_new_cuts_since_the_last_line() {
    let mut monitor = Monitor::new(EpochRules::tenrai_daily(1_000).unwrap());
    monitor.observe(at(10, None), TICK);
    assert_eq!(
        monitor.observe(at(14, None), TICK),
        [Line::Info(
            "height 14, 4 new cuts and 500 blocks in the last 10s, 2 transactions waiting".into()
        )]
    );
}

#[test]
fn the_monitor_reports_a_new_epoch_once() {
    let mut monitor = Monitor::new(EpochRules::tenrai_daily(100).unwrap());
    monitor.observe(at(98, None), TICK);
    let lines = monitor.observe(at(103, None), TICK);
    assert_eq!(lines[0], Line::Info("epoch 1 started at height 100".into()));
    assert_eq!(monitor.observe(at(107, None), TICK).len(), 1);
}

#[test]
fn syncing_shows_progress_time_left_download_rate_and_queues() {
    let mut monitor = Monitor::new(EpochRules::tenrai_daily(1_000_000).unwrap());
    let lines = monitor.observe(syncing(1_000, 5_000, 0), TICK);
    assert_eq!(
        lines[0],
        Line::Info("syncing from height 1000 to verified cut 5000".into())
    );

    let lines = monitor.observe(syncing(2_000, 5_000, 84_000_000), TICK);
    assert_eq!(
        lines,
        [Line::Info(
            "syncing to verified cut 5000, height 2000, 25% of verified range, about 30 s to this cut, 1000 new cuts and 500 blocks in the last 10s, downloading at 8.4 MB/s, 12 cuts and 340 blocks queued, 2 transactions waiting, 3 peers (1 outbound)"
                .into()
        )]
    );
}

#[test]
fn the_estimate_accounts_for_peers_that_keep_growing() {
    let mut monitor = Monitor::new(EpochRules::tenrai_daily(1_000_000).unwrap());
    monitor.observe(syncing(1_000, 5_000, 0), TICK);
    let lines = monitor.observe(syncing(1_200, 5_100, 0), TICK);
    assert!(
        matches!(&lines[0], Line::Info(text) if text.contains("about 7 min to this cut")),
        "{lines:?}"
    );
}

#[test]
fn a_newer_target_once_a_minute_does_not_upset_the_estimate() {
    let mut monitor = Monitor::new(EpochRules::tenrai_daily(1_000_000).unwrap());
    monitor.observe(syncing(1_000, 4_000, 0), TICK);
    // 1.5 new cuts a second against a target that moves by 24 every sixth line.
    for step in 1..=60 {
        let (height, best) = (1_000 + 15 * step, 4_000 + 24 * (step / 6));
        let seconds = monitor
            .observe(syncing(height, best, 0), TICK)
            .iter()
            .find_map(|line| match line {
                Line::Info(text) => text.split_once("about ")?.1.split_once(" min to this cut"),
                Line::Warn(_) => None,
            })
            .and_then(|(minutes, _)| minutes.parse::<u64>().ok())
            .map(|minutes| minutes * 60)
            .unwrap_or_else(|| panic!("no estimate in minutes at height {height}"));
        let steady = (best - height) as f64 / 1.1;
        assert!(
            (0.6 * steady..1.6 * steady).contains(&(seconds as f64)),
            "{seconds} s at height {height}, steady {steady:.0} s"
        );
    }
}

#[test]
fn sync_progress_is_scoped_to_verified_cuts() {
    let mut monitor = Monitor::new(EpochRules::tenrai_daily(1_000_000).unwrap());
    monitor.observe(syncing(10, 90, 0), TICK);
    monitor.observe(syncing(50, 90, 0), TICK);
    let lines = monitor.observe(at(90, peers(2, true, Some(90))), TICK);
    assert_eq!(
        lines[0],
        Line::Info("applied verified cuts through height 90, 80 cuts in 20 s".into())
    );

    let lines = monitor.observe(syncing(91, 120, 0), TICK);
    assert_eq!(
        lines[0],
        Line::Info("syncing again from height 91 to verified cut 120".into())
    );
}

#[test]
fn a_node_a_few_cuts_behind_its_peers_follows_without_sync_lines() {
    let mut monitor = Monitor::new(EpochRules::tenrai_daily(1_000_000).unwrap());
    monitor.observe(at(100, peers(3, true, Some(100))), TICK);
    for (height, best, synced) in [(103, 104, false), (106, 106, true), (108, 116, false)] {
        let lines = monitor.observe(at(height, peers(3, synced, Some(best))), TICK);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            matches!(&lines[0], Line::Info(text) if text.starts_with(&format!("height {height}, "))),
            "{lines:?}"
        );
    }

    let lines = monitor.observe(at(108, peers(3, false, Some(117))), TICK);
    assert_eq!(
        lines[0],
        Line::Info("syncing again from height 108 to verified cut 117".into())
    );
}

#[test]
fn elapsed_time_includes_missed_ticks_and_disconnects() {
    let mut monitor = Monitor::new(EpochRules::tenrai_daily(1_000).unwrap());
    monitor.observe(syncing(10, 90, 0), TICK);
    let lines = monitor.observe(at(20, None), TICK * 2);
    assert!(matches!(&lines[0], Line::Info(text) if text.contains("in the last 20s")));
    let lines = monitor.observe(at(90, peers(2, true, Some(90))), TICK);
    assert_eq!(
        lines[0],
        Line::Info("applied verified cuts through height 90, 80 cuts in 30 s".into())
    );
}

#[test]
fn a_node_without_peers_warns() {
    let mut monitor = Monitor::new(EpochRules::tenrai_daily(1_000).unwrap());
    let lines = monitor.observe(at(7, peers(0, false, None)), TICK);
    assert_eq!(
        lines,
        [Line::Warn(
            "height 7, 0 new cuts and 500 blocks in the last 10s, 2 transactions waiting, no peers connected"
                .into()
        )]
    );
}

#[test]
fn submissions_are_summed_up_and_silent_when_there_were_none() {
    assert_eq!(
        submitted("transaction", &Submitted::default(), TALLY_EVERY),
        None
    );
    assert_eq!(
        submitted(
            "block",
            &Submitted {
                accepted: 13,
                known: 1,
                ..Submitted::default()
            },
            TALLY_EVERY * 2
        ),
        Some(Line::Info(
            "14 blocks submitted in the last 10s: 13 accepted, 1 already known".into()
        ))
    );
    assert_eq!(
        submitted(
            "transaction",
            &Submitted {
                accepted: 2,
                rejected: 1,
                last_rejection: Some("the fee is too low"),
                ..Submitted::default()
            },
            TALLY_EVERY
        ),
        Some(Line::Warn(
            "3 transactions submitted in the last 5s: 2 accepted, 1 rejected (the fee is too low)"
                .into()
        ))
    );
}

#[test]
fn durations_and_rates_read_naturally() {
    assert_eq!(duration(45), "45 s");
    assert_eq!(duration(61), "2 min");
    assert_eq!(duration(4_000), "1 h 6 min");
    assert_eq!(rate(4_200), "5 kB/s");
    assert_eq!(rate(8_400_000), "8.4 MB/s");
}
