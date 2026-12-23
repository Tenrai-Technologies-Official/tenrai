use super::*;
use std::time::Duration;
use tenrai_mining::stratum::ShareDifficulty;

fn settings() -> VardiffSettings {
    VardiffSettings {
        start: ShareDifficulty::from_u64(1_000),
        min: ShareDifficulty::from_u64(10),
        max: None,
        share_interval: Duration::from_secs(10),
        public: false,
        allow_above_network: false,
    }
}

fn flood(vardiff: &mut Vardiff, start: Instant, shares: u64) {
    for share in 0..shares {
        let weight = vardiff.difficulty().clone();
        vardiff.record(start + Duration::from_millis(share), &weight);
    }
}

#[test]
fn a_flood_raises_the_difficulty_by_a_bounded_step() {
    let start = Instant::now();
    let mut vardiff = Vardiff::new(settings(), start);
    let mut changed = None;
    for share in 0..12 {
        let weight = vardiff.difficulty().clone();
        changed = vardiff.record(start + Duration::from_millis(20 * share), &weight);
    }
    assert_eq!(changed, Some(ShareDifficulty::from_u64(4_000)));
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(4_000));
}

#[test]
fn silence_lowers_the_difficulty_down_to_the_floor() {
    let start = Instant::now();
    let mut vardiff = Vardiff::new(settings(), start);
    assert!(vardiff.retarget(start + Duration::from_secs(60)).is_none());
    let mut now = start;
    for _ in 0..6 {
        now += Duration::from_secs(130);
        vardiff.retarget(now);
    }
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(10));
}

#[test]
fn the_difficulty_stops_at_the_network_difficulty() {
    let start = Instant::now();
    let mut vardiff = Vardiff::new(settings(), start);
    let ceiling = ShareDifficulty::from_u64(16);
    vardiff.set_ceiling(&ceiling);
    assert_eq!(vardiff.difficulty(), &ceiling);
    flood(&mut vardiff, start, 200);
    assert_eq!(vardiff.difficulty(), &ceiling);
    vardiff.set_ceiling(&ShareDifficulty::from_u64(1_000_000));
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(1_000));
    flood(&mut vardiff, start + Duration::from_secs(1), 12);
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(4_000));
}

#[test]
fn a_configured_maximum_caps_vardiff() {
    let start = Instant::now();
    let mut vardiff = Vardiff::new(
        VardiffSettings {
            max: Some(ShareDifficulty::from_u64(2_000)),
            ..settings()
        },
        start,
    );
    vardiff.set_ceiling(&ShareDifficulty::from_u64(1_000_000));
    flood(&mut vardiff, start, 200);
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(2_000));
}

#[test]
fn a_fixed_difficulty_is_kept_below_the_network() {
    let start = Instant::now();
    let mut vardiff = Vardiff::new(settings(), start);
    vardiff.fix(&ShareDifficulty::from_u64(5_000));
    assert!(vardiff.is_fixed());
    flood(&mut vardiff, start, 200);
    assert!(vardiff.retarget(start + Duration::from_secs(600)).is_none());
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(5_000));
    vardiff.set_ceiling(&ShareDifficulty::from_u64(100));
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(100));
    vardiff.set_ceiling(&ShareDifficulty::from_u64(1_000_000));
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(5_000));
    vardiff.fix(&ShareDifficulty::from_u64(1));
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(10));
}

#[test]
fn an_opted_in_bridge_keeps_its_share_difficulty_when_the_block_target_changes() {
    let start = Instant::now();
    let mut vardiff = Vardiff::new(
        VardiffSettings {
            allow_above_network: true,
            max: Some(ShareDifficulty::from_u64(2_000)),
            ..settings()
        },
        start,
    );
    let easy_block = target_for(&ShareDifficulty::from_u64(100));
    let hard_block = target_for(&ShareDifficulty::from_u64(10_000));
    assert_eq!(
        vardiff.target_for_job(easy_block),
        target_for(&ShareDifficulty::from_u64(1_000))
    );
    vardiff.fix(&ShareDifficulty::from_u64(5_000));
    let fixed = target_for(&ShareDifficulty::from_u64(2_000));
    assert_eq!(vardiff.target_for_job(easy_block), fixed);
    assert_eq!(vardiff.target_for_job(hard_block), fixed);
}

#[test]
fn a_rate_on_target_keeps_the_difficulty() {
    let start = Instant::now();
    let mut vardiff = Vardiff::new(settings(), start);
    for share in 1..=60 {
        let weight = vardiff.difficulty().clone();
        assert_eq!(
            vardiff.record(start + Duration::from_secs(10 * share), &weight),
            None
        );
    }
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(1_000));
}

struct Random(u64);

impl Random {
    fn uniform(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) as f64 + 0.5) / (1_u64 << 53) as f64
    }
}

/// Four hours of shares at random intervals and a tick a second; returns seconds per share and
/// changes per hour after the first half hour.
fn simulate(hashrate: f64, seed: u64) -> (f64, f64) {
    let start = Instant::now();
    let mut vardiff = Vardiff::new(
        VardiffSettings {
            start: ShareDifficulty::from_u64(65_536),
            min: ShareDifficulty::from_u64(50),
            max: None,
            share_interval: Duration::from_secs(20),
            public: false,
            allow_above_network: false,
        },
        start,
    );
    let mut random = Random(seed * 7_919);
    let mut wait =
        |difficulty: &ShareDifficulty| -random.uniform().ln() * difficulty.as_f64() / hashrate;
    let mut next = wait(vardiff.difficulty());
    let (warm, end) = (1_800.0, 4.0 * 3_600.0);
    let (mut shares, mut changes) = (0_u32, 0_u32);
    let mut second = 0.0;
    while second < end {
        second += 1.0;
        while next <= second {
            let weight = vardiff.difficulty().clone();
            let changed = vardiff.record(start + Duration::from_secs_f64(next), &weight);
            if next >= warm {
                shares += 1;
                changes += u32::from(changed.is_some());
            }
            next += wait(vardiff.difficulty());
        }
        if vardiff
            .retarget(start + Duration::from_secs_f64(second))
            .is_some()
        {
            next = second + wait(vardiff.difficulty());
            changes += u32::from(second >= warm);
        }
    }
    let counted = end - warm;
    (
        counted / f64::from(shares),
        f64::from(changes) * 3_600.0 / counted,
    )
}

#[test]
fn the_share_rate_settles_on_the_interval() {
    for hashrate in [700.0, 50_000.0, 5_000_000.0] {
        let runs: Vec<(f64, f64)> = (1..=12).map(|seed| simulate(hashrate, seed)).collect();
        let seconds = runs.iter().map(|run| run.0).sum::<f64>() / runs.len() as f64;
        let changes = runs.iter().map(|run| run.1).sum::<f64>() / runs.len() as f64;
        assert!(
            (18.0..=22.0).contains(&seconds),
            "{hashrate} H/s: {seconds} s per share"
        );
        assert!(changes < 2.0, "{hashrate} H/s: {changes} changes an hour");
    }
}

#[test]
fn public_fixed_work_has_a_floor_and_only_moves_up_under_sustained_load() {
    let now = Instant::now();
    let mut vardiff = Vardiff::new(
        VardiffSettings {
            public: true,
            ..settings()
        },
        now,
    );
    vardiff.fix(&ShareDifficulty::from_u64(1));
    let start = ShareDifficulty::from_u64(1_000);
    assert_eq!(vardiff.difficulty(), &start);
    assert!(vardiff.retarget(now + Duration::from_secs(600)).is_none());
    flood(&mut vardiff, now, 12);
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(4_000));
    let network = ShareDifficulty::from_u64(500);
    vardiff.set_ceiling(&network);
    assert_eq!(vardiff.difficulty(), &network);
    vardiff.set_ceiling(&ShareDifficulty::from_u64(50_000));
    assert_eq!(vardiff.difficulty(), &ShareDifficulty::from_u64(4_000));
}

#[test]
fn only_public_jobs_with_an_easier_share_target_use_the_check_budget() {
    let mut policy = settings();
    let block = [2; 32];
    assert!(!policy.limit_share_checks([3; 32], block));
    policy.public = true;
    assert!(!policy.limit_share_checks([1; 32], block));
    assert!(!policy.limit_share_checks(block, block));
    assert!(policy.limit_share_checks([3; 32], block));
}
