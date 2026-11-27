use super::*;

/// Stakes that fall with the rank: the first holds a fifth of the total, the first three more than
/// a third, the last forty together a fifth.
const fn falling_stakes() -> [u128; 64] {
    let mut stakes = [0; 64];
    let mut index = 0;
    while index < 64 {
        stakes[index] = 1_000_000 / (index as u128 + 1);
        index += 1;
    }
    stakes
}

/// One validator with more than a third of the stake, the others alike.
const fn one_large_stake() -> [u128; 64] {
    let mut stakes = [1; 64];
    stakes[0] = 34;
    stakes
}

static FALLING_STAKES: [u128; 64] = falling_stakes();
static ONE_LARGE_STAKE: [u128; 64] = one_large_stake();

struct Outage {
    name: &'static str,
    first: u32,
    count: u32,
    stakes: &'static [u128],
    outside_stake: u128,
    goes_on: bool,
}

const SCENARIOS: [Outage; 8] = [
    Outage {
        name: "21 of 64 equal",
        first: 43,
        count: 21,
        stakes: &[],
        outside_stake: 0,
        goes_on: true,
    },
    Outage {
        name: "22 of 64 equal",
        first: 42,
        count: 22,
        stakes: &[],
        outside_stake: 0,
        goes_on: false,
    },
    Outage {
        name: "the 2 largest, 31.6 % of the stake",
        first: 0,
        count: 2,
        stakes: &FALLING_STAKES,
        outside_stake: 0,
        goes_on: true,
    },
    Outage {
        name: "the 3 largest, 38.6 % of the stake",
        first: 0,
        count: 3,
        stakes: &FALLING_STAKES,
        outside_stake: 0,
        goes_on: false,
    },
    Outage {
        name: "the 40 smallest, 20.4 % of the stake",
        first: 24,
        count: 40,
        stakes: &FALLING_STAKES,
        outside_stake: 0,
        goes_on: true,
    },
    Outage {
        name: "one with over a third of the stake",
        first: 0,
        count: 1,
        stakes: &ONE_LARGE_STAKE,
        outside_stake: 0,
        goes_on: false,
    },
    Outage {
        name: "10 of 64 equal, a fifth of the stake outside",
        first: 54,
        count: 10,
        stakes: &[],
        outside_stake: 16,
        goes_on: true,
    },
    Outage {
        name: "11 of 64 equal, a fifth of the stake outside",
        first: 53,
        count: 11,
        stakes: &[],
        outside_stake: 16,
        goes_on: false,
    },
];

/// Finality stops when the stake that is up falls below the quorum of all eligible stake, however
/// many validators that takes: 22 of 64 equal ones, the 3 largest, one with over a third, or 11 of
/// 64 with a fifth of the eligible stake outside the committee. Short of that the others go on,
/// even without the 40 smallest. Once they are back, every member finalizes every height.
#[test]
#[ignore = "signs and checks thousands of ML-DSA votes"]
fn finality_stops_by_stake_and_not_by_the_number_of_validators() {
    let (from, until) = (Duration::from_secs(6), Duration::from_secs(36));
    // A certificate from before the outage can still take effect when its cut interval ends.
    let settled = from + Duration::from_millis(u64::from(CUT_MILLIS) + 500);
    for (scenario, seed) in SCENARIOS.iter().zip(35..) {
        let faults = Faults {
            outage: Some((scenario.first, scenario.count, from, until)),
            stakes: scenario.stakes,
            outside_stake: scenario.outside_stake,
            ..Faults::default()
        };
        let reports = run(64, 16, faults, seed);
        print(scenario.name, 64, 16, &reports);
        for (flow, report) in &reports {
            let during = report
                .first
                .iter()
                .filter(|(_, at)| **at > from && **at < until)
                .map(|(height, at)| (*height, *at))
                .collect::<Vec<_>>();
            let after_settling = during.iter().filter(|(_, at)| *at > settled).count();
            println!(
                "{}, {flow:?}: {after_settling} heights while they were down, first {:?}, worst {:?}",
                scenario.name,
                during.first(),
                report.worst_finality,
            );
            if scenario.goes_on {
                assert!(after_settling >= 3, "{}, {flow:?}", scenario.name);
            } else {
                assert_eq!(after_settling, 0, "{}, {flow:?}", scenario.name);
            }
        }
    }
}
