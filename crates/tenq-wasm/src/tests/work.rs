use super::*;
use serde_json::json;
use tenrai_primitives::{AddressNetwork, Hash384};
use tenrai_traidag::RewardLock;

const CHAIN: [u8; 48] = [0xde; 48];
const EASY: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const NONE: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn address(key: u8, network: AddressNetwork) -> String {
    Address::new(RewardLock::key_mldsa65([key; 40]).unwrap()).to_text(network)
}

#[test]
fn native_reward_addresses_are_refused_before_a_mining_session_opens() {
    let native = Address::new(RewardLock::native_v1([7; 40])).to_text(AddressNetwork::Development);
    for allow_pool in [false, true] {
        let error = Work::new(&native, allow_pool)
            .err()
            .expect("native reward must be refused");
        assert!(error.contains("direct or threshold"));
    }
}

fn header(pays: u8) -> WorkHeader {
    WorkHeader::new(
        Hash384(CHAIN),
        Hash384([1; 48]),
        Hash384([2; 48]),
        Hash384([3; 48]),
        0,
        0,
        RewardLock::key_mldsa65([pays; 40]).unwrap(),
        [0; 32],
        [7; 32],
    )
    .unwrap()
}

fn notice(pays: u8, block_target: &str) -> String {
    notice_at(pays, block_target, 5)
}

fn notice_at(pays: u8, block_target: &str, registration_height: u64) -> String {
    json!({
        "job_id": "job-1",
        "header": hex::encode(header(pays).encode()),
        "share_target": EASY,
        "target": block_target,
        "registration_height": registration_height,
        "network": "development",
        "clean": true,
    })
    .to_string()
}

const NEXT_STARTS: u64 = engine::EPOCH_HEIGHTS + 1;

fn work(key: u8, allow_pool: bool, pool: Option<u8>) -> Work {
    let mut work = Work::new(&address(key, AddressNetwork::Development), allow_pool).unwrap();
    let mut result = json!({ "protocol": PROTOCOL, "nonce_prefix": "abcd" , "pow_algorithm_id": engine::ALGORITHM_ID, "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)});
    if let Some(pool) = pool {
        result["pool_address"] = address(pool, AddressNetwork::Development).into();
    }
    work.subscribed(&result.to_string()).unwrap();
    work
}

#[test]
fn a_share_carries_the_nonce_and_value_tenrai_miner_would() {
    let mut work = work(4, false, None);
    assert!(work.notify(&notice(4, NONE)).unwrap());
    let found = work.search(3, 10, 5).unwrap().unwrap();
    assert_eq!(found.counter, 10);
    assert_eq!(found.job_id, "job-1");
    assert!(!found.block);
    assert_eq!(&found.nonce[..8], &10_u64.to_le_bytes());
    assert_eq!(&found.nonce[8..12], &3_u32.to_le_bytes());
    assert_eq!(&found.nonce[30..], &[0xab, 0xcd]);

    let mut preimage = header(4).pow_preimage();
    preimage[engine::OFF_NONCE..engine::OFF_NONCE + NONCE_BYTES].copy_from_slice(&found.nonce);
    let seed = engine::epoch_seed(engine::PROFILE_TEST, &CHAIN, 0).unwrap();
    let cache = engine::make_cache(engine::PROFILE_TEST, &CHAIN, 0).unwrap();
    let dataset = engine::make_dataset(engine::PROFILE_TEST, &cache, &seed).unwrap();
    let full = engine::evaluate(engine::PROFILE_TEST, &preimage, &seed, &dataset).unwrap();
    let light = engine::evaluate_light(engine::PROFILE_TEST, &preimage, &seed, &cache).unwrap();
    assert_eq!(found.value, full);
    assert_eq!(found.value, light);
    assert_eq!(
        work.preimage(3).unwrap()[engine::OFF_NONCE + 8..],
        preimage[engine::OFF_NONCE + 8..]
    );

    assert!(
        !work.notify(&notice(4, EASY)).unwrap(),
        "same epoch, same tables"
    );
    assert!(work.check(3, 10).unwrap().unwrap().block);
}

#[test]
fn harder_shares_keep_their_own_difficulty_without_hiding_blocks() {
    let mut work = work(4, false, None);
    let mut message: serde_json::Value = serde_json::from_str(&notice(4, EASY)).unwrap();
    message["share_target"] = json!(NONE);
    work.notify(&message.to_string()).unwrap();
    let job = work.job().unwrap();
    assert_eq!(job.share_target, [0; 32]);
    assert_eq!(job.target, job.block_target);
    assert!(work.check(3, 10).unwrap().unwrap().block);
}

#[test]
fn work_for_another_address_needs_a_pool_that_announced_it() {
    let refused = work(4, false, None).notify(&notice(5, NONE)).unwrap_err();
    assert!(refused.contains("pays another address"), "{refused}");

    let mut pool = work(4, true, Some(5));
    assert!(pool.notify(&notice(5, NONE)).is_ok());
    assert!(pool.notify(&notice(4, NONE)).is_ok());
    let wrong = pool.notify(&notice(6, NONE)).unwrap_err();
    assert!(wrong.contains("than it announced"), "{wrong}");

    let mut solo = Work::new(&address(4, AddressNetwork::Development), false).unwrap();
    let answer = json!({ "protocol": PROTOCOL, "nonce_prefix": "", "pool_address": address(5, AddressNetwork::Development) , "pow_algorithm_id": engine::ALGORITHM_ID, "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)});
    assert!(
        solo.subscribed(&answer.to_string())
            .unwrap_err()
            .contains("allow pool work")
    );
}

#[test]
fn the_subscribe_answer_and_the_job_are_checked() {
    let mut work = Work::new(&address(4, AddressNetwork::Development), false).unwrap();
    for answer in [
        json!({ "protocol": "tenrai-mining-v2", "nonce_prefix": "ab" , "pow_algorithm_id": engine::ALGORITHM_ID, "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)}),
        json!({ "protocol": PROTOCOL, "nonce_prefix": "000102030405060708" , "pow_algorithm_id": engine::ALGORITHM_ID, "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)}),
        json!({ "protocol": PROTOCOL, "nonce_prefix": "zz" , "pow_algorithm_id": engine::ALGORITHM_ID, "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)}),
        json!({ "protocol": PROTOCOL , "pow_algorithm_id": engine::ALGORITHM_ID, "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)}),
    ] {
        assert!(work.subscribed(&answer.to_string()).is_err(), "{answer}");
    }
    assert!(work.value(0, 0).is_err());

    let mut work = self::work(4, false, None);
    let good: serde_json::Value = serde_json::from_str(&notice(4, NONE)).unwrap();
    for (field, value) in [
        ("header", json!("00")),
        ("network", json!("moon")),
        ("target", json!("ff")),
        ("share_target", json!(NONE.replace('0', "x"))),
        ("registration_height", json!(0)),
        ("job_id", json!("")),
        ("job_id", json!("j".repeat(129))),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        assert!(work.notify(&bad.to_string()).is_err(), "{field}");
    }
    let mut testnet = Work::new(&address(4, AddressNetwork::Testnet), false).unwrap();
    testnet
        .subscribed(&json!({ "protocol": PROTOCOL, "nonce_prefix": "" , "pow_algorithm_id": engine::ALGORITHM_ID, "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)}).to_string())
        .unwrap();
    assert!(
        testnet
            .notify(&notice(4, NONE))
            .unwrap_err()
            .contains("not an address of the development network")
    );
}

#[test]
fn hostile_input_is_refused_before_any_work() {
    let long = "d".repeat(200);
    for address in ["", "trai1", "<script>", long.as_str()] {
        assert!(Work::new(address, false).is_err(), "{address}");
    }
    let mut work = work(4, false, None);
    let padded = format!("{}{}", notice(4, NONE), " ".repeat(MAX_MESSAGE_BYTES));
    assert!(work.notify(&padded).unwrap_err().contains("over"));
    assert!(work.subscribed(&" ".repeat(MAX_MESSAGE_BYTES + 1)).is_err());
    let answer = json!({"protocol": PROTOCOL, "nonce_prefix": "abcd", "pow_algorithm_id": engine::ALGORITHM_ID, "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)});
    work.subscribed(&answer.to_string()).unwrap();
    work.notify(&notice(4, NONE)).unwrap();
    assert!(work.search(0, 0, MAX_SEARCH + 1).is_err());
}

#[test]
fn difficulty_counts_expected_hashes() {
    assert_eq!(difficulty(&[0xff; 32]), 1.0);
    let mut half = [0xff; 32];
    half[0] = 0x7f;
    assert!((difficulty(&half) - 2.0).abs() < 1e-9);
}

#[test]
fn light_mode_hashes_from_the_cache_and_builds_nothing() {
    let mut work = work(4, false, None);
    work.set_full(false);
    work.notify(&notice(4, NONE)).unwrap();
    assert!(work.dataset().is_none());
    assert!(!work.build_dataset().unwrap());
    let light = work.value(3, 10).unwrap();

    work.set_full(true);
    while work.build_dataset().unwrap() {}
    for _ in 0..1000 {
        if work.dataset().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(
        work.dataset().is_some(),
        "full mode uses the dataset once it is built"
    );
    assert_eq!(work.value(3, 10).unwrap(), light);
}

#[test]
fn the_next_epoch_is_prepared_ahead_and_taken_over_ready() {
    let mut work = work(4, false, None);
    work.notify(&notice_at(4, NONE, NEXT_STARTS - TENQ_PREFETCH_HEIGHTS - 1))
        .unwrap();
    assert_eq!(work.ahead_due(), None);

    work.notify(&notice_at(4, NONE, NEXT_STARTS - TENQ_PREFETCH_HEIGHTS))
        .unwrap();
    assert_eq!(work.ahead_due(), Some(1));
    while work.prepare_ahead().unwrap() {}
    let ahead: *const Tables = work.ahead().unwrap();
    assert!(work.ahead().unwrap().dataset().is_some());

    assert!(work.notify(&notice_at(4, NONE, NEXT_STARTS)).unwrap());
    assert!(std::ptr::eq(work.tables().unwrap(), ahead));
    assert!(work.ahead().is_none());
    assert!(
        work.dataset().is_some(),
        "the dataset built ahead is used at once"
    );
    assert_eq!(work.ahead_due(), None);
}

#[test]
fn nothing_is_prepared_ahead_when_it_is_switched_off() {
    let mut work = work(4, false, None);
    work.set_prefetch(false);
    work.notify(&notice_at(4, NONE, NEXT_STARTS - 10)).unwrap();
    assert_eq!(work.ahead_due(), None);
    assert!(!work.prepare_ahead().unwrap());
    assert!(work.ahead().is_none());
}

#[test]
fn light_mode_prepares_only_the_next_cache() {
    let mut work = work(4, false, None);
    work.set_full(false);
    work.notify(&notice_at(4, NONE, NEXT_STARTS - 10)).unwrap();
    assert!(!work.prepare_ahead().unwrap());
    let ahead = work.ahead().unwrap();
    assert_eq!(ahead.epoch, 1);
    assert!(!ahead.cache.is_empty());
    assert_eq!(ahead.progress(), 0.0);
}

#[test]
fn search_counters_never_wrap_even_when_the_first_counter_would_find_a_share() {
    let mut work = work(4, false, None);
    work.notify(&notice(4, EASY)).unwrap();
    assert!(work.search(3, u64::MAX, 2).err().unwrap().contains("range"));
    let last = work.search(3, u64::MAX, 1).unwrap().unwrap();
    assert_eq!(last.counter, u64::MAX);
    assert_eq!(&last.nonce[..8], &u64::MAX.to_le_bytes());
    assert!(work.search(3, u64::MAX, 0).unwrap().is_none());
}

#[test]
fn work_identity_is_required_before_job_or_cache_creation() {
    let answer = json!({"protocol": PROTOCOL, "nonce_prefix": "ab", "pow_algorithm_id": engine::ALGORITHM_ID,
        "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)});
    for (field, wrong) in [
        ("pow_algorithm_id", json!(engine::ALGORITHM_ID + 1)),
        ("spec_revision", json!(engine::SPEC_REVISION - 1)),
        ("chain_id", json!("00".repeat(48))),
        ("chain_id", json!("de".repeat(47))),
    ] {
        let mut work = Work::new(&address(4, AddressNetwork::Development), false).unwrap();
        let mut bad = answer.clone();
        bad[field] = wrong;
        assert!(work.subscribed(&bad.to_string()).is_err(), "{field}");
        assert!(work.notify(&notice(4, EASY)).is_err());
        assert!(work.tables().is_none());
        assert!(work.job().is_none());
    }
    for field in ["pow_algorithm_id", "spec_revision", "chain_id"] {
        let mut work = Work::new(&address(4, AddressNetwork::Development), false).unwrap();
        let mut bad = answer.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(work.subscribed(&bad.to_string()).is_err());
        assert!(work.notify(&notice(4, EASY)).is_err());
        assert!(work.tables().is_none());
    }
    let mut work = Work::new(&address(4, AddressNetwork::Development), false).unwrap();
    let mut another = answer;
    another["chain_id"] = json!("ef".repeat(48));
    work.subscribed(&another.to_string()).unwrap();
    assert!(
        work.notify(&notice(4, EASY))
            .unwrap_err()
            .contains("another chain")
    );
    assert!(work.tables().is_none());
}

#[test]
fn mainnet_subscribe_requires_the_compiled_genesis_chain() {
    let mut work = Work::new(&address(4, AddressNetwork::Mainnet), false).unwrap();
    let mut answer = json!({"protocol": PROTOCOL, "nonce_prefix": "ab", "pow_algorithm_id": engine::ALGORITHM_ID,
        "spec_revision": engine::SPEC_REVISION, "chain_id": hex::encode(CHAIN)});
    assert!(work.subscribed(&answer.to_string()).is_err());
    assert!(work.tables().is_none());
    answer["chain_id"] = json!(tenrai_primitives::params::network::MAINNET_CHAIN_ID);
    work.subscribed(&answer.to_string()).unwrap();
    assert!(
        work.tables().is_none(),
        "subscribe never builds epoch tables"
    );
}

#[test]
fn invalid_targets_stop_old_work_before_epoch_tables_can_change() {
    let mut work = work(4, false, None);
    work.set_full(false);
    work.notify(&notice(4, NONE)).unwrap();
    let original = Arc::clone(work.tables.as_ref().unwrap());
    for field in ["share_target", "target"] {
        work.notify(&notice(4, NONE)).unwrap();
        assert!(work.job().is_some());
        let mut bad: serde_json::Value =
            serde_json::from_str(&notice_at(4, NONE, NEXT_STARTS)).unwrap();
        bad[field] = json!("ff");
        let error = work.notify(&bad.to_string()).unwrap_err();
        assert!(error.contains("not 32 bytes"), "{error}");
        assert!(work.job().is_none());
        assert!(work.value(0, 0).is_err());
        assert!(Arc::ptr_eq(&original, work.tables.as_ref().unwrap()));
        assert_eq!(work.tables().unwrap().epoch, 0);
    }
    work.notify(&notice_at(4, NONE, NEXT_STARTS)).unwrap();
    assert!(work.job().is_some());
    assert_eq!(work.tables().unwrap().epoch, 1);
}
