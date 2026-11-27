use tenrai_primitives::Hash384;
use tenrai_traidag::OperatingWorkProfile;
use tenrai_traidag::consensus_profile::canonical;
use tenrai_traidag::{Network, OutPoint};

/// One input is one authorization. The block rate and block size give the nominal payment rate;
/// the authorization budget of a cut is twice that, so bursts and backlogs drain.
struct Envelope {
    interval_millis: u32,
    blocks_per_second: u32,
    transactions_per_block: u32,
    max_execution_blocks: u32,
    batch_authorizations: u32,
    batch_bytes: u64,
    batch_mass: u64,
}

fn envelope(network: Network) -> Envelope {
    let operating = canonical::operating_work(network);
    let (batch_bytes, batch_mass, batch_authorizations) = canonical::batch_limits(operating);
    Envelope {
        interval_millis: operating.rate().target_cut_interval_millis(),
        blocks_per_second: operating.rate().work_blocks_per_second(),
        transactions_per_block: operating
            .transaction_throughput()
            .transactions_per_work_block(),
        max_execution_blocks: operating.execution_block_cap(),
        batch_authorizations,
        batch_bytes,
        batch_mass,
    }
}

impl Envelope {
    fn nominal_payments_per_second(&self) -> u64 {
        u64::from(self.blocks_per_second) * u64::from(self.transactions_per_block)
    }

    fn ceiling_payments_per_second(&self) -> u64 {
        u64::from(self.batch_authorizations) * 1_000 / u64::from(self.interval_millis)
    }
}

#[test]
fn the_release_profile_carries_five_hundred_payments_a_second() {
    let release = envelope(Network::Development);
    assert_eq!(release.interval_millis, 2_500);
    assert_eq!(release.nominal_payments_per_second(), 500);
    assert_eq!(release.batch_authorizations, 2_500);
    assert_eq!(
        release.ceiling_payments_per_second(),
        1_000,
        "a cut drains twice its nominal work"
    );
}

#[test]
fn a_thousand_payments_a_second_is_the_testnet_hundred_profile() {
    let hundred = envelope(Network::Testnet100);
    assert_eq!(hundred.interval_millis, 1_500);
    assert_eq!(
        hundred.nominal_payments_per_second(),
        1_000,
        "the load target is this profile's design point"
    );
    assert_eq!(hundred.batch_authorizations, 3_000);
    assert_eq!(hundred.ceiling_payments_per_second(), 2_000);
}

#[test]
#[ignore = "measurement; run with --ignored --test-threads=1"]
fn capacity_envelope() {
    println!(
        "\n{:<14} {:>10} {:>10} {:>10} {:>12} {:>12} {:>10}",
        "profile", "cut ms", "max blocks", "auth/cut", "bytes/cut", "mass/cut", "ceiling/s"
    );
    for (name, network) in [
        ("release", Network::Development),
        ("testnet-100", Network::Testnet100),
    ] {
        let e = envelope(network);
        println!(
            "{:<14} {:>10} {:>10} {:>10} {:>12} {:>12} {:>10}",
            name,
            e.interval_millis,
            e.max_execution_blocks,
            e.batch_authorizations,
            e.batch_bytes,
            e.batch_mass,
            e.ceiling_payments_per_second(),
        );
    }
    let hundred = OperatingWorkProfile::testnet_100();
    println!(
        "\nwork blocks per second {}, transactions per block {}",
        hundred.rate().work_blocks_per_second(),
        hundred
            .transaction_throughput()
            .transactions_per_work_block(),
    );
}

mod packing {
    use super::*;
    use crate::p2p::load_fixture::funded;
    use crate::p2p::payments::{Funded, KeyProfile, encoded_bytes, lock_of, one_in_two_out};
    use tenrai_traidag::{ParentSet, WorkBody};

    struct Packed {
        transaction_bytes: usize,
        per_body: u32,
        body_bytes: usize,
        blocks_per_cut: u32,
        per_cut: u32,
    }

    fn pack(network: Network, keys: KeyProfile) -> Packed {
        let fixture = funded(2, 1_000_000_000);
        let profile = fixture
            .manifest
            .build()
            .expect("the genesis builds")
            .0
            .genesis();
        let rules = profile.execution_rules();
        let body_limits = rules.work_body();

        let build = |amount: u128| {
            let input = Funded {
                outpoint: OutPoint {
                    transaction_id: Hash384([11; 48]),
                    output_index: 0,
                },
                amount,
                owner: 0,
            };
            one_in_two_out(
                profile,
                &fixture.spenders,
                &input,
                lock_of(&fixture.spenders[1]),
                1_000,
                1,
                keys,
            )
        };

        let transaction_bytes = encoded_bytes(&build(1_000_000));
        let parents = ParentSet::new(Vec::new()).expect("no parents");

        let mut transactions = Vec::new();
        let mut per_body = 0_u32;
        let mut body_bytes = 0;
        for index in 0..body_limits.max_transactions {
            transactions.push(build(1_000_000 + u128::from(index) * 2));
            match WorkBody::new(parents.clone(), transactions.clone(), body_limits) {
                Ok(body) => {
                    per_body = index + 1;
                    body_bytes = body.encode().len();
                }
                Err(_) => break,
            }
        }

        let operating = canonical::operating_work(network);
        let (batch_bytes, _, batch_authorizations) = canonical::batch_limits(operating);
        let by_bytes = u32::try_from(batch_bytes / body_bytes as u64).expect("a block count");
        let by_authorizations = batch_authorizations / per_body;
        let blocks_per_cut = by_bytes
            .min(by_authorizations)
            .min(operating.execution_block_cap());
        Packed {
            transaction_bytes,
            per_body,
            body_bytes,
            blocks_per_cut,
            per_cut: blocks_per_cut * per_body,
        }
    }

    #[test]
    fn the_registered_profile_reaches_the_design_point_and_the_inline_one_does_not() {
        let registered = pack(Network::Testnet100, KeyProfile::Registered);
        assert_eq!(
            registered.per_cut, 3_000,
            "registered keys fill the authorization budget, twice the 1,500 of a nominal cut"
        );

        let first_use = pack(Network::Testnet100, KeyProfile::FirstUse);
        assert!(
            first_use.per_cut < registered.per_cut,
            "an inline public key leaves room for fewer payments in each block"
        );
    }

    #[test]
    #[ignore = "measurement; run with --ignored --test-threads=1"]
    fn packing_profiles() {
        println!(
            "\n{:<14} {:<12} {:>9} {:>9} {:>11} {:>11} {:>9} {:>11}",
            "network",
            "keys",
            "tx bytes",
            "tx/body",
            "body bytes",
            "blocks/cut",
            "tx/cut",
            "payments/s"
        );
        for (name, network) in [
            ("release", Network::Development),
            ("testnet-100", Network::Testnet100),
        ] {
            for (label, keys) in [
                ("registered", KeyProfile::Registered),
                ("first-use", KeyProfile::FirstUse),
            ] {
                let packed = pack(network, keys);
                let interval = canonical::operating_work(network)
                    .rate()
                    .target_cut_interval_millis();
                println!(
                    "{:<14} {:<12} {:>9} {:>9} {:>11} {:>11} {:>9} {:>11}",
                    name,
                    label,
                    packed.transaction_bytes,
                    packed.per_body,
                    packed.body_bytes,
                    packed.blocks_per_cut,
                    packed.per_cut,
                    u64::from(packed.per_cut) * 1_000 / u64::from(interval),
                );
            }
        }
    }
}

/// The cadence may move; what it buys in real time may not.
mod profiles {
    use super::*;
    use tenrai_primitives::params::consensus::{DAA_HALF_LIFE_MILLIS, DAY_MILLIS};

    fn shape(network: Network) -> (u32, u32, u64, u64, u64) {
        let work = canonical::operating_work(network);
        (
            work.rate().target_cut_interval_millis(),
            work.rate().work_blocks_per_second(),
            work.accounting_interval_cuts(),
            work.daa_half_life_work_blocks(),
            u64::from(work.transaction_throughput().transactions_per_work_block()),
        )
    }

    #[test]
    fn accounting_still_covers_one_day() {
        for network in [Network::Mainnet, Network::Testnet100] {
            let (cut, _, accounting, _, _) = shape(network);
            assert_eq!(
                accounting * u64::from(cut),
                DAY_MILLIS,
                "{network:?} accounting drifted off a day"
            );
        }
    }

    #[test]
    fn the_daa_half_life_is_the_same_span_on_both() {
        for network in [Network::Mainnet, Network::Testnet100] {
            let (_, _, _, half, _) = shape(network);
            let work = canonical::operating_work(network);
            assert_eq!(
                work.daa_half_life_millis(),
                Ok(DAA_HALF_LIFE_MILLIS),
                "{network:?} half-life drifted"
            );
            assert_eq!(
                half * 1_000,
                u64::from(work.rate().work_blocks_per_second()) * DAA_HALF_LIFE_MILLIS,
                "{network:?} half-life units drifted"
            );
        }
    }

    #[test]
    fn each_profile_reaches_its_stated_rate() {
        for (network, blocks, payments) in [
            (Network::Mainnet, 50_u64, 500_u64),
            (Network::Testnet100, 100, 1_000),
        ] {
            let (cut, bps, _, _, per_block) = shape(network);
            assert_eq!(u64::from(bps), blocks, "{network:?} block rate");

            let per_cut = u64::from(bps) * u64::from(cut) / 1_000;
            let envelope = envelope(network);
            assert_eq!(
                u64::from(envelope.batch_authorizations),
                2 * per_cut * per_block,
                "{network:?} authorizations must cover twice the blocks a cut carries"
            );
            assert_eq!(
                envelope.nominal_payments_per_second(),
                payments,
                "{network:?} payment rate"
            );
        }
    }

    /// Unbonding and epoch length are counted in cuts but mean a duration.
    #[test]
    fn height_based_delays_still_mean_the_same_time() {
        let mut spans = Vec::new();
        for network in [Network::Mainnet, Network::Testnet100] {
            let profile = crate::p2p::load_fixture::profile_for(network);
            let cut = u64::from(
                canonical::operating_work(network)
                    .rate()
                    .target_cut_interval_millis(),
            );
            spans.push((
                network,
                profile.unbonding_policy().delay_finalized_cuts() * cut,
                profile.epoch_rules().cuts_per_epoch() * cut,
            ));
        }
        let (_, unbonding, epoch) = spans[0];
        for (network, delay, length) in &spans {
            assert_eq!(*delay, unbonding, "{network:?} unbonding span moved");
            assert_eq!(*length, epoch, "{network:?} epoch span moved");
        }
        assert_eq!(epoch, DAY_MILLIS);
    }

    #[test]
    fn a_cadence_change_does_not_move_the_money() {
        let mut periods = Vec::new();
        for network in [Network::Mainnet, Network::Testnet100] {
            let emission = canonical::emission(network).expect("an emission policy");
            let work = canonical::operating_work(network);
            let interval = u128::from(work.accounting_interval_cuts());
            periods.push((
                network,
                emission.initial_subsidy_atoms() * interval,
                emission.total_supply_atoms(),
            ));
        }
        let (_, first, supply) = periods[0];
        for (network, released, total) in &periods {
            assert_eq!(
                *released, first,
                "{network:?} releases a different first period"
            );
            assert_eq!(*total, supply, "{network:?} has a different supply");
        }
    }

    #[test]
    fn a_cut_can_execute_and_register_everything_it_carries() {
        for network in [Network::Mainnet, Network::Testnet100] {
            let work = canonical::operating_work(network);
            let per_cut = u64::from(work.rate().work_blocks_per_second())
                * u64::from(work.rate().target_cut_interval_millis())
                / 1_000;
            assert!(
                u64::from(work.execution_block_cap()) >= per_cut,
                "{network:?} cannot execute a full cut"
            );
            assert!(
                u64::from(work.registration_block_cap()) >= per_cut,
                "{network:?} cannot register a full cut"
            );
        }
    }
}
