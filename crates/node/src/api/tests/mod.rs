use super::{enforce_mining_control_bind, estimate, metrics::RateMeter, snapshot};
use std::net::SocketAddr;
use tenrai_client_api::FeePriority;

mod finality;
mod index;
mod landing;
mod pending;
mod routes;
mod signing;
mod socket;
mod spends;
mod stop;
mod unbonding;
mod validator_positions;
mod watch;

#[test]
fn rejected_work_gets_a_reason_that_names_work() {
    use super::error::work_failure;
    use crate::chain::{engine::CutEngineError, work_pool::WorkPoolError};
    use crate::p2p::host::HostError;
    use axum::{http::StatusCode, response::IntoResponse};

    let answer = |error: WorkPoolError| {
        let failure = work_failure(HostError::Engine(CutEngineError::Pool(error)));
        (
            failure.into_response().status(),
            failure.document().message.as_str().to_owned(),
        )
    };
    let (status, message) = answer(WorkPoolError::Full);
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(message.contains("work pool is full"), "{message}");
    let (status, message) = answer(WorkPoolError::MissingCache);
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(message, "the node rejected the work block");
    let (status, message) = answer(WorkPoolError::Registration(
        tenrai_traidag::WorkRegistrationError::TransactionNotYetValid {
            transaction_id: tenrai_primitives::Hash384::ZERO,
            valid_from_height: 2,
            registration_height: 1,
        },
    ));
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        message,
        "a transaction in the work block is not valid at this height"
    );
    let (status, message) = answer(WorkPoolError::Availability(
        tenrai_traidag::AvailabilityTransitionError::NoRemainingRegistrationHeight,
    ));
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a late block is stale, not invalid"
    );
    assert!(message.contains("came too late"), "{message}");
    // A block mined here that the pool's reserve refuses is stale, not invalid.
    let reserve = work_failure(HostError::Work(WorkPoolError::Full));
    let message = reserve.document().message.as_str().to_owned();
    assert_eq!(reserve.into_response().status(), StatusCode::CONFLICT);
    assert!(message.contains("work pool is full"), "{message}");
    let busy = work_failure(HostError::Busy).into_response().status();
    assert_eq!(busy, StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn a_refused_private_statement_names_what_became_of_it() {
    use super::private_submit_routes::refused;
    use crate::chain::engine::CutEngineError;
    use tenrai_client_api::ApiErrorReason;
    use tenrai_traidag::tsp2::chain::Tsp2ArtifactError;
    use tenrai_traidag::tsp2::private_pool::Tsp2PoolError;

    let reason = |error| {
        refused(CutEngineError::PrivatePool(error))
            .document()
            .reason
    };
    assert_eq!(
        reason(Tsp2PoolError::Known),
        Some(ApiErrorReason::AlreadyPooled)
    );
    assert_eq!(
        reason(Tsp2PoolError::SpentInPool),
        Some(ApiErrorReason::NotePooled)
    );
    assert_eq!(
        reason(Tsp2PoolError::SpentFinal),
        Some(ApiErrorReason::NoteSpent)
    );
    assert_eq!(
        reason(Tsp2PoolError::InputInPool),
        Some(ApiErrorReason::InputPooled)
    );
    assert_eq!(
        reason(Tsp2PoolError::Registered),
        Some(ApiErrorReason::AlreadyRegistered)
    );
    assert_eq!(
        reason(Tsp2PoolError::Artifact(Tsp2ArtifactError::InputSpent)),
        Some(ApiErrorReason::InputMissing)
    );
    assert_eq!(reason(Tsp2PoolError::Full), None);
    assert_eq!(reason(Tsp2PoolError::Verification("no".to_owned())), None);
}

#[test]
fn a_refused_transaction_names_what_became_of_it() {
    use super::error::{Failure, work_failure};
    use crate::chain::{
        engine::CutEngineError, mempool::MempoolError,
        transaction_admission::TransactionAdmissionError, work_pool::WorkPoolError,
    };
    use crate::p2p::host::HostError;
    use tenrai_client_api::ApiErrorReason;
    use tenrai_traidag::{PaymentError, StakeAdmissionError};

    let reason = |error: HostError| Failure::from(error).document().reason;
    let admission = |error| HostError::Engine(CutEngineError::TransactionAdmission(error));
    assert_eq!(
        reason(HostError::Mempool(MempoolError::Duplicate)),
        Some(ApiErrorReason::AlreadyPooled)
    );
    assert_eq!(
        reason(HostError::Engine(CutEngineError::Mempool(
            MempoolError::InputConflict
        ))),
        Some(ApiErrorReason::InputPooled)
    );
    assert_eq!(
        reason(admission(TransactionAdmissionError::Payment(
            PaymentError::MissingAnchorInput
        ))),
        Some(ApiErrorReason::InputMissing)
    );
    assert_eq!(
        reason(admission(TransactionAdmissionError::Stake(
            StakeAdmissionError::Payment(PaymentError::MissingAnchorInput)
        ))),
        Some(ApiErrorReason::InputMissing)
    );
    assert_eq!(reason(HostError::Mempool(MempoolError::Full)), None);
    assert_eq!(reason(admission(TransactionAdmissionError::Expired)), None);
    assert_eq!(
        work_failure(HostError::Engine(CutEngineError::Pool(
            WorkPoolError::AlreadyRejected
        )))
        .document()
        .reason,
        None,
        "work conflicts carry no transaction reason"
    );
}

#[test]
fn mining_control_requires_a_loopback_bind() {
    assert!(enforce_mining_control_bind(SocketAddr::from(([127, 0, 0, 1], 28702))).is_ok());
    assert!(enforce_mining_control_bind("[::1]:28702".parse().unwrap()).is_ok());
    assert!(enforce_mining_control_bind(SocketAddr::from(([203, 0, 113, 9], 28702))).is_err());
}

#[test]
fn rate_windows_exclude_the_current_partial_second() {
    let mut meter = RateMeter::default();
    let base = 1_000_000_000;
    for second in 0..60 {
        for _ in 0..100 {
            meter.record_received(base + second * 1_000);
        }
        meter.record_transaction(base + second * 1_000);
    }
    meter.record_received(base + 60_000);

    let windows = meter.windows(base + 60_500);
    let rates = windows
        .iter()
        .map(|window| (window.seconds, window.received_blocks_per_second))
        .collect::<Vec<_>>();
    assert_eq!(
        rates,
        vec![(1, 100.0), (10, 100.0), (30, 100.0), (60, 100.0)]
    );
    assert!(
        windows
            .iter()
            .all(|window| window.transactions_per_second == 1.0)
    );
}

#[test]
fn slots_from_an_older_minute_do_not_leak_into_windows() {
    let mut meter = RateMeter::default();
    meter.record_received(5_000);
    let windows = meter.windows(5_000 + 64_000 + 500);
    assert!(
        windows
            .iter()
            .all(|window| window.received_blocks_per_second == 0.0)
    );
}

#[test]
fn cut_intervals_average_the_finalization_times() {
    let mut meter = RateMeter::default();
    assert_eq!(meter.average_cut_interval_millis(), None);
    for index in 0..5 {
        meter.record_cut(index + 1, 10_000 + index * 2_500, 3, 2, None);
    }
    assert_eq!(meter.average_cut_interval_millis(), Some(2_500.0));
}

#[test]
fn block_rates_use_whole_cuts_across_wall_clock_boundaries() {
    let mut meter = RateMeter::default();
    for (index, (time, registered, executed)) in [
        (37_998, 81, 88),
        (40_498, 60, 81),
        (42_998, 74, 60),
        (45_500, 41, 74),
        (48_002, 80, 41),
    ]
    .into_iter()
    .enumerate()
    {
        meter.record_cut(index as u64 + 78_814, time, registered, executed, None);
    }
    let rate = |now| {
        meter
            .windows(now)
            .into_iter()
            .find(|window| window.seconds == 10)
            .unwrap()
    };
    assert_eq!(rate(48_002).registered_blocks_per_second, 255.0 / 10.004);
    assert_eq!(rate(49_999).executed_blocks_per_second, 256.0 / 10.004);
    assert_eq!(rate(58_003).registered_blocks_per_second, 0.0);
}

#[test]
fn block_rates_do_not_bridge_missing_cuts_or_recount_duplicates() {
    let mut meter = RateMeter::default();
    meter.record_cut(1, 10_000, 10, 5, Some(100.0));
    meter.record_cut(3, 15_000, 10, 5, Some(100.0));
    assert_eq!(meter.network_hashrate(15_000), 0.0);
    assert_eq!(meter.windows(15_000)[1].registered_blocks_per_second, 0.0);
    meter.record_cut(4, 17_500, 20, 10, Some(200.0));
    meter.record_cut(4, 18_000, 100, 100, Some(1_000.0));
    assert_eq!(meter.network_hashrate(18_000), 80.0);
    assert_eq!(meter.windows(18_000)[1].registered_blocks_per_second, 8.0);
    assert_eq!(meter.average_cut_interval_millis(), Some(2_500.0));
    meter.record_cut(5, 17_499, 10, 5, Some(100.0));
    assert_eq!(meter.network_hashrate(17_500), 0.0);
    assert_eq!(meter.average_cut_interval_millis(), None);
}

#[test]
fn hashrate_prices_each_registration_at_its_own_anchor() {
    use super::feed_task::anchor_hashes;
    use tenrai_primitives::Hash384;

    let a = Hash384([1; 48]);
    let b = Hash384([2; 48]);
    let registrations = [(7, a), (8, b), (7, a)];
    let mut lookups = 0;
    let hashes = anchor_hashes(registrations.into_iter(), |height| {
        lookups += 1;
        let mut target = [255; 32];
        target[0] = if height == 7 { 127 } else { 31 };
        Some((if height == 7 { a } else { b }, target))
    });
    assert_eq!(hashes, Some(2.0 + 8.0 + 2.0));
    assert_eq!(lookups, 2);
    assert_eq!(anchor_hashes(registrations.into_iter(), |_| None), None);
    assert_eq!(
        anchor_hashes(registrations.into_iter(), |_| Some((a, [255; 32]))),
        None
    );

    let mut meter = RateMeter::default();
    meter.record_cut(9, 1_000, 1, 0, Some(100.0));
    meter.record_cut(10, 3_000, 3, 1, hashes);
    meter.record_cut(11, 5_000, 1, 3, Some(16.0));
    assert_eq!(meter.network_hashrate(5_000), 7.0);
    meter.record_cut(12, 6_000, 0, 1, Some(0.0));
    assert_eq!(meter.network_hashrate(6_000), 5.6);
    meter.record_cut(13, 7_000, 1, 0, None);
    assert_eq!(meter.network_hashrate(7_000), 0.0);
    meter.record_cut(14, 8_000, 1, 1, Some(4.0));
    assert_eq!(meter.network_hashrate(8_000), 4.0);
    assert_eq!(meter.network_hashrate(69_000), 0.0);
}

#[test]
fn hashrate_recovers_the_same_work_from_a_reopened_store() {
    use super::{block_routes::stored_summary, feed_task::registered_hashes};
    use crate::chain::engine::tests::{directory, engine, mine_to};

    let path = directory("api-historical-hashrate");
    let mut node = engine(&path);
    node.advance().unwrap();
    let target = node.work_anchor().unwrap().daa_target().to_be_bytes();
    mine_to(&mut node, 2, [7; 40], 0);
    mine_to(&mut node, 2, [8; 40], 1);
    node.advance().unwrap();
    let summary = stored_summary(node.chain(), 2).unwrap();
    assert_eq!(summary.registered_blocks, 2);
    let expected = Some(2.0 * snapshot::expected_hashes(target));
    assert_eq!(registered_hashes(node.chain(), summary.cut, 2), expected);
    assert_eq!(registered_hashes(node.chain(), summary.cut, 1), None);
    drop(node);
    let reopened = engine(&path);
    assert_eq!(
        registered_hashes(reopened.chain(), summary.cut, 2),
        expected
    );
}

#[test]
fn a_joining_miner_gets_its_share_of_the_work_subsidy() {
    let outlook = estimate::mining(100.0, 300.0, 100, 1.0, 1_000_000);
    assert_eq!(outlook.network_share, 0.25);
    assert_eq!(outlook.expected_blocks_per_day, 0.25 * 100.0 * 86_400.0);
    assert_eq!(outlook.expected_reward_per_day, 250_000);

    let idle = estimate::mining(0.0, 0.0, 100, 1.0, 1_000_000);
    assert_eq!(idle.network_share, 0.0);
    assert_eq!(idle.expected_reward_per_day, 0);
    assert!(!estimate::valid_hash_rate(f64::NAN));
    assert!(!estimate::valid_hash_rate(-1.0));
}

#[test]
fn below_the_target_rate_a_miner_finds_blocks_at_its_own_pace() {
    let outlook = estimate::mining(100.0, 300.0, 100, 10.0, 1_000_000);
    assert_eq!(outlook.expected_blocks_per_day, 100.0 / 10.0 * 86_400.0);
    assert_eq!(outlook.expected_reward_per_day, 250_000);
}

#[test]
fn staking_rewards_follow_the_bonded_share() {
    let outlook = estimate::staking(100, 300, 4_000);
    assert_eq!(outlook.expected_reward_per_day, 1_000);
    assert_eq!(
        outlook.annual_percentage_rate,
        1_000.0 * 365.0 / 100.0 * 100.0
    );
    assert_eq!(estimate::staking(0, 300, 4_000).expected_reward_per_day, 0);
}

#[test]
fn fee_suggestions_outbid_the_mass_ahead_of_the_next_cut() {
    let entries = [(1_000, 100), (800, 100), (500, 100), (300, 100)];
    let suggestions = estimate::fee_suggestions(&entries, 2, 250);

    assert_eq!(suggestions[0].priority, FeePriority::Minimum);
    assert_eq!(suggestions[0].fee_per_mass.atoms(), 2);
    assert_eq!(suggestions[1].priority, FeePriority::Normal);
    assert_eq!(suggestions[1].fee_per_mass.atoms(), 6);
    assert_eq!(suggestions[1].mass_ahead, 200);
    assert_eq!(suggestions[2].priority, FeePriority::Priority);
    assert_eq!(suggestions[2].fee_per_mass.atoms(), 11);

    let empty = estimate::fee_suggestions(&[], 2, 250);
    assert!(
        empty
            .iter()
            .all(|suggestion| suggestion.fee_per_mass.atoms() == 2)
    );
}

#[test]
fn expected_hashes_follow_the_inclusive_target() {
    let mut half = [0_u8; 32];
    half[0] = 0x7f;
    half[1..].fill(0xff);
    assert_eq!(snapshot::expected_hashes(half), 2.0);
    assert_eq!(snapshot::expected_hashes([0xff; 32]), 1.0);
}
