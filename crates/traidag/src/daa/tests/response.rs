use super::*;
use tenrai_primitives::Hash384;

const SEGMENT_ID: Hash384 = Hash384([7; 48]);
const PROFILE_ID: Hash384 = Hash384([9; 48]);
const EXPECTED: u32 = 125;
const HALF_LIFE: u64 = 22_500;
const CUTS_PER_MINUTE: f64 = 24.0;
const HOUR: u64 = 1_440;
const INITIAL: u64 = 1 << 50;
const MAXIMUM: u64 = 1 << 58;

fn target(value: u64) -> Target {
    let mut bytes = [0; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    Target::from_be_bytes(bytes).unwrap()
}

fn target_value(target: Target) -> u64 {
    u64::from_be_bytes(target.to_be_bytes()[24..].try_into().unwrap())
}

fn controller(initial: u64, cap: u32) -> DaaControllerState {
    let parameters = DaaParameters::new(
        target(initial),
        target(MAXIMUM),
        u64::from(EXPECTED),
        1,
        HALF_LIFE,
    )
    .unwrap();
    let capacity = AdmissionCapacityProfile::new(
        PROFILE_ID,
        RegistrationBatchLimits {
            blocks: cap,
            encoded_bytes: u64::MAX,
            logical_mass: u64::MAX,
            authorizations: u32::MAX,
        },
        AdmissionQueueLimits {
            blocks: u32::MAX,
            encoded_bytes: u64::MAX,
        },
        MaximumSingleBlock {
            encoded_bytes: 1,
            logical_mass: 1,
            authorizations: 1,
        },
    )
    .unwrap();
    DaaControllerState::new(parameters, capacity, SEGMENT_ID, 0).unwrap()
}

/// Xorshift with Poisson draws; the normal approximation above 64 is plenty for a rate test.
struct Noise(u64);

impl Noise {
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1_u64 << 53) as f64
    }

    fn poisson(&mut self, mean: f64) -> u64 {
        if mean <= 0.0 {
            return 0;
        }
        if mean < 64.0 {
            let limit = (-mean).exp();
            let mut product = self.unit();
            let mut count = 0;
            while product > limit {
                product *= self.unit();
                count += 1;
            }
            return count;
        }
        let normal = (-2.0 * self.unit().max(f64::MIN_POSITIVE).ln()).sqrt()
            * (std::f64::consts::TAU * self.unit()).cos();
        (mean + mean.sqrt() * normal).round().max(0.0) as u64
    }
}

/// Each phase is (cuts, hashrate as a multiple of 125 blocks a cut at `INITIAL`); returns the rate per cut.
fn run(mut state: DaaControllerState, phases: &[(u64, f64)], seed: u64) -> Vec<f64> {
    let cap = state.observation_block_cap();
    let mut noise = Noise(seed);
    let mut rates = Vec::new();
    let mut height = 0;
    for &(cuts, hashrate) in phases {
        for _ in 0..cuts {
            height += 1;
            let rate = hashrate * target_value(state.target()) as f64 / INITIAL as f64;
            let found = noise.poisson(rate * f64::from(EXPECTED));
            let registered = u32::try_from(found.min(u64::from(cap))).unwrap();
            let registration = [ValidatedAnchorRegistration::new(
                height - 1,
                SEGMENT_ID,
                PROFILE_ID,
                registered,
            )];
            let registrations: &[ValidatedAnchorRegistration] =
                if registered == 0 { &[] } else { &registration };
            state = state
                .apply_finalized_cut(FinalizedDaaCut::new(
                    height,
                    SEGMENT_ID,
                    PROFILE_ID,
                    RegistrationBatchUsage {
                        blocks: registered,
                        encoded_bytes: 0,
                        logical_mass: 0,
                        authorizations: 0,
                    },
                    PostCutQueueUsage {
                        blocks: 0,
                        encoded_bytes: 0,
                    },
                    registrations,
                ))
                .unwrap()
                .0;
            rates.push(rate);
        }
    }
    rates
}

struct Response {
    settle_minutes: Option<f64>,
    low: f64,
    high: f64,
    jitter: f64,
}

/// From cut `from`: minutes until the rate stays within 10 %, its range after that, last-hour spread.
fn response(rates: &[f64], from: usize) -> Response {
    let after = &rates[from..];
    let band = 0.9..=1.1;
    let settle_minutes = match after.iter().rposition(|rate| !band.contains(rate)) {
        None => Some(0.0),
        Some(last) if last + 1 < after.len() => Some((last + 1) as f64 / CUTS_PER_MINUTE),
        Some(_) => None,
    };
    let entered = after
        .iter()
        .position(|rate| band.contains(rate))
        .unwrap_or(after.len());
    let settled = &after[entered..];
    let low = settled.iter().copied().fold(f64::INFINITY, f64::min);
    let high = settled.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let tail = &after[after.len().saturating_sub(HOUR as usize)..];
    let mean = tail.iter().sum::<f64>() / tail.len() as f64;
    let jitter =
        (tail.iter().map(|rate| (rate - mean).powi(2)).sum::<f64>() / tail.len() as f64).sqrt();
    Response {
        settle_minutes,
        low,
        high,
        jitter,
    }
}

struct Scenario {
    name: &'static str,
    initial: u64,
    phases: Vec<(u64, f64)>,
}

fn scenarios() -> Vec<Scenario> {
    let warm = (600, 1.0);
    vec![
        Scenario {
            name: "steady",
            initial: INITIAL,
            phases: vec![warm, (4 * HOUR, 1.0)],
        },
        Scenario {
            name: "hashrate x10",
            initial: INITIAL,
            phases: vec![warm, (6 * HOUR, 10.0)],
        },
        Scenario {
            name: "hashrate x100",
            initial: INITIAL,
            phases: vec![warm, (8 * HOUR, 100.0)],
        },
        Scenario {
            name: "hashrate /10",
            initial: INITIAL,
            phases: vec![(6 * HOUR, 10.0), (4 * HOUR, 1.0)],
        },
        Scenario {
            name: "hashrate /1000",
            initial: INITIAL,
            phases: vec![(6 * HOUR, 1_000.0), (12 * HOUR, 1.0)],
        },
        Scenario {
            name: "idle 1 h, then back",
            initial: INITIAL,
            phases: vec![warm, (HOUR, 0.0), (6 * HOUR, 1.0)],
        },
        Scenario {
            name: "idle 8 h, then back",
            initial: INITIAL,
            phases: vec![warm, (8 * HOUR, 0.0), (24 * HOUR, 1.0)],
        },
        Scenario {
            name: "at limit, idle 12 h, x8",
            initial: MAXIMUM,
            phases: vec![
                (12 * HOUR, 0.0),
                (24 * HOUR, 8.0 * INITIAL as f64 / MAXIMUM as f64),
            ],
        },
    ]
}

#[test]
#[ignore = "prints the controller response table"]
fn controller_response_report() {
    println!(
        "{:<26} {:>4} {:>12} {:>8} {:>8} {:>8}",
        "scenario", "cap", "settle min", "low", "high", "jitter"
    );
    for cap in [192, 250] {
        for scenario in scenarios() {
            let rates = run(
                controller(scenario.initial, cap),
                &scenario.phases,
                0x5eed_1234_abcd,
            );
            let from = scenario.phases[..scenario.phases.len() - 1]
                .iter()
                .map(|(cuts, _)| *cuts as usize)
                .sum();
            let result = response(&rates, from);
            println!(
                "{:<26} {:>4} {:>12} {:>8.3} {:>8.3} {:>8.4}",
                scenario.name,
                cap,
                result
                    .settle_minutes
                    .map_or_else(|| "never".to_owned(), |minutes| format!("{minutes:.1}")),
                result.low,
                result.high,
                result.jitter
            );
        }
    }
}

/// Constant hashrate for 50 blocks a second; every `every` cuts one cut lasts `long` times as long.
/// Returns registered blocks a second over the last hour as a share of the target, and the target.
fn stalled(every: u64, long: f64, cap: u32, seed: u64) -> (f64, f64) {
    let mut state = controller(INITIAL, cap);
    let cap = state.observation_block_cap();
    let mut noise = Noise(seed);
    let (mut blocks, mut seconds) = (0_u64, 0.0);
    let total = 8 * HOUR;
    for height in 1..=total {
        let length = if height % every == 0 { long } else { 1.0 };
        let rate = target_value(state.target()) as f64 / INITIAL as f64;
        let found = noise.poisson(rate * f64::from(EXPECTED) * length);
        let registered = u32::try_from(found.min(u64::from(cap))).unwrap();
        if height > total - HOUR {
            blocks += u64::from(registered);
            seconds += 2.5 * length;
        }
        let registration = [ValidatedAnchorRegistration::new(
            height - 1,
            SEGMENT_ID,
            PROFILE_ID,
            registered,
        )];
        let registrations: &[ValidatedAnchorRegistration] =
            if registered == 0 { &[] } else { &registration };
        state = state
            .apply_finalized_cut(FinalizedDaaCut::new(
                height,
                SEGMENT_ID,
                PROFILE_ID,
                RegistrationBatchUsage {
                    blocks: registered,
                    encoded_bytes: 0,
                    logical_mass: 0,
                    authorizations: 0,
                },
                PostCutQueueUsage {
                    blocks: 0,
                    encoded_bytes: 0,
                },
                registrations,
            ))
            .unwrap()
            .0;
    }
    let difficulty = INITIAL as f64 / target_value(state.target()) as f64;
    (blocks as f64 / seconds / 50.0, difficulty)
}

#[test]
#[ignore = "prints how slow cuts move the block rate"]
fn stalled_cuts_report() {
    println!(
        "{:<34} {:>12} {:>12}",
        "cut pattern", "blocks/s", "difficulty"
    );
    for (every, long) in [
        (1, 1.0),
        (40, 4.0),
        (40, 12.0),
        (20, 12.0),
        (10, 4.0),
        (4, 2.0),
    ] {
        let (rate, difficulty) = stalled(every, long, 250, 0x5eed_1234_abcd);
        println!(
            "{:<34} {:>11.1}% {:>12.3}",
            format!("every {every}th cut lasts {long}x"),
            rate * 100.0,
            difficulty
        );
    }
}

/// Measures block rate recovery after a temporary hashrate spike.
#[test]
#[ignore = "prints how the block rate recovers after a hashrate spike leaves"]
fn hashrate_spike_report() {
    println!(
        "{:<20} {:>8} {:>10} {:>12} {:>12} {:>12}",
        "spike", "low", "low at min", "to 50 % min", "to 80 % min", "settle min"
    );
    for factor in [2.0, 4.0, 10.0, 20.0, 40.0] {
        for minutes in [30_u64, 80] {
            let spike = minutes * 24;
            let rates = run(
                controller(INITIAL, 250),
                &[(HOUR, 1.0), (spike, factor), (6 * HOUR, 1.0)],
                0x5eed_1234_abcd,
            );
            let from = usize::try_from(HOUR + spike).unwrap();
            let after = &rates[from..];
            let (low_at, low) = after.iter().copied().enumerate().fold(
                (0, f64::INFINITY),
                |lowest, (index, rate)| {
                    if rate < lowest.1 {
                        (index, rate)
                    } else {
                        lowest
                    }
                },
            );
            let back = |share: f64| {
                after[low_at..]
                    .iter()
                    .position(|rate| *rate >= share)
                    .map_or_else(
                        || "never".to_owned(),
                        |index| format!("{:.1}", (low_at + index) as f64 / CUTS_PER_MINUTE),
                    )
            };
            println!(
                "{:<20} {:>8.3} {:>10.1} {:>12} {:>12} {:>12}",
                format!("x{factor} for {minutes} min"),
                low,
                low_at as f64 / CUTS_PER_MINUTE,
                back(0.5),
                back(0.8),
                response(&rates, from)
                    .settle_minutes
                    .map_or_else(|| "never".to_owned(), |minutes| format!("{minutes:.1}")),
            );
        }
    }
}
