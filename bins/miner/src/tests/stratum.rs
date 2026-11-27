use super::*;
use crate::benchmark::synthetic_preimage;
use tenrai_mining::{console::Finds, stratum::PROTOCOL};
use tenrai_primitives::Hash384;
use tenrai_primitives::params::network::Ports;

const ADDRESS: &str =
    "dtrai1qyq3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs45vp8k";

fn settings() -> StratumSettings {
    StratumSettings {
        pools: Vec::new(),
        chain_id: None,
        mining_address: ADDRESS.into(),
        tag: "Tenrai Ref v0.1.0".into(),
        login: format!("{ADDRESS}.rig"),
        worker: "rig".into(),
        password: String::new(),
        allow_pool: false,
        tls_ca: None,
        retry_delay: Duration::from_secs(5),
    }
}

fn cpu_stats() -> Stats {
    Stats::new(
        vec![("CPU".into(), None, false)],
        Finds::Shares,
        TenQMode::Full,
    )
}

fn shared<'a>(settings: &'a StratumSettings, work: &'a Work, stats: &'a Stats) -> Shared<'a> {
    Shared {
        settings,
        tenq_mode: TenQMode::Full,
        tenq_prefetch: true,
        work,
        stats,
    }
}

fn session<'a>(
    shared: &'a Shared<'a>,
    pool: &'a Pool,
    tenq: &'a mut Option<TenQContext>,
) -> Session<'a> {
    Session {
        shared,
        pool,
        tenq,
        prefix: None,
        chain_id: None,
        pool_address: None,
        notice: None,
        recent: VecDeque::new(),
        pending: BTreeMap::new(),
        sent: VecDeque::new(),
        next_id: AUTHORIZE_ID + 1,
        job_at: None,
        idle_since: None,
    }
}

fn find(block: bool) -> Solution {
    Solution {
        device: 0,
        serial: 0,
        job_id: "ab".repeat(48),
        block,
        nonce: [0; 32],
    }
}

fn recent(single_block: bool) -> Recent {
    Recent {
        id: "ab".repeat(48),
        serial: 0,
        height: 0,
        single_block,
        spent: false,
    }
}

fn pool() -> Pool {
    Pool::parse("stratum+tcp://127.0.0.1:28720", Ports::MAINNET).unwrap()
}

fn notice() -> JobNotice {
    notice_paying(ADDRESS)
}

fn notice_paying(address: &str) -> JobNotice {
    let payout = tenrai_primitives::Address::parse(address)
        .unwrap()
        .address
        .lock();
    let preimage = synthetic_preimage(Hash384([9; 48]), 1, payout).unwrap();
    let mut block_target = [u8::MAX; 32];
    block_target[0] = 0x0f;
    JobNotice {
        job_id: "ab".repeat(48),
        header: hex::encode(&preimage[11..]),
        share_target: "ff".repeat(32),
        target: hex::encode(block_target),
        registration_height: 1,
        network: "development".into(),
        clean: true,
        single_block: false,
    }
}

fn subscribed() -> ServerMessage {
    ServerMessage::reply(
        json!(SUBSCRIBE_ID),
        json!({"protocol": PROTOCOL, "nonce_prefix": "0007", "pow_algorithm_id": TENQ_ALGORITHM_ID, "spec_revision": TENQ_SPEC_REVISION, "chain_id": "09".repeat(48)}),
    )
}

#[tokio::test]
async fn a_notice_becomes_prefixed_work_and_a_find_becomes_a_submit() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session
        .handle(ServerMessage::SetTarget("ff".repeat(32)))
        .await
        .unwrap();
    assert!(work.current().is_none(), "no work before the first notice");
    session
        .handle(ServerMessage::Notify(notice()))
        .await
        .unwrap();

    let job = work.current().unwrap();
    assert_eq!(job.prefix, [0, 7]);
    assert_eq!(job.target, [u8::MAX; 32]);
    assert_eq!(job.block_target[0], 0x0f);
    let value = job.value(1, 5).unwrap();
    let ClientMessage::Submit {
        id, job_id, nonce, ..
    } = session.submit(job.solution(0, 1, 5, value)).unwrap()
    else {
        panic!("a find is submitted");
    };
    assert_eq!(job_id, "ab".repeat(48));
    assert_eq!(nonce, hex::encode(job.nonce(1, 5)));
    assert!(
        session
            .handle(ServerMessage::reply(id, json!(true)))
            .await
            .unwrap()
    );
    let snapshot = stats.measure(Duration::from_secs(5), true);
    assert_eq!(snapshot.connection.height, Some(0));
    assert!(snapshot.connection.connected);
}

#[tokio::test]
async fn a_job_the_server_no_longer_renews_is_set_aside_until_new_work() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session.wait_for_work();
    assert!(session.idle_since.is_none(), "nothing to set aside yet");
    session
        .handle(ServerMessage::Notify(notice()))
        .await
        .unwrap();
    assert!(work.current().is_some() && session.job_at.is_some());

    session.wait_for_work();
    assert!(work.current().is_none(), "the old job is no longer mined");
    assert!(session.job_at.is_none() && session.idle_since.is_some());

    session
        .handle(ServerMessage::Notify(notice()))
        .await
        .unwrap();
    assert!(work.current().is_some(), "new work is mined at once");
    assert!(session.job_at.is_some() && session.idle_since.is_none());
}

#[tokio::test]
async fn a_reconnect_reuses_the_tenq_dataset() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    {
        let mut first = session(&shared, &pool, &mut tenq);
        first.handle(subscribed()).await.unwrap();
        first.handle(ServerMessage::Notify(notice())).await.unwrap();
    }
    let built = Arc::as_ptr(tenq.as_ref().unwrap().dataset().unwrap());
    work.publish(None);
    let mut second = session(&shared, &pool, &mut tenq);
    second.handle(subscribed()).await.unwrap();
    second
        .handle(ServerMessage::Notify(notice()))
        .await
        .unwrap();
    assert!(work.current().is_some());
    assert_eq!(
        Arc::as_ptr(tenq.as_ref().unwrap().dataset().unwrap()),
        built,
        "the same epoch keeps its dataset"
    );
}

#[tokio::test]
async fn another_bridges_extras_do_not_end_the_session() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session
        .handle(ServerMessage::Other("client.show_message".into()))
        .await
        .unwrap();
    session.pending.insert(9, (0, false, 0));
    assert!(
        session
            .handle(ServerMessage::reply(json!("9"), json!(true)))
            .await
            .unwrap(),
        "a numeric id sent as text still settles the share"
    );
    session
        .handle(ServerMessage::reply(
            json!(AUTHORIZE_ID),
            json!({"ok": true}),
        ))
        .await
        .unwrap();
    assert!(
        session
            .handle(ServerMessage::reply(json!(AUTHORIZE_ID), json!(false)))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn an_address_of_another_network_is_refused() {
    let mainnet = tenrai_primitives::Address::parse(ADDRESS)
        .unwrap()
        .address
        .to_text(tenrai_primitives::AddressNetwork::Mainnet);
    let settings = StratumSettings {
        mining_address: mainnet,
        ..settings()
    };
    let (work, stats) = (Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    let error = session.handle(subscribed()).await.unwrap_err();
    assert!(error.to_string().contains("chain"), "{error}");
    assert!(
        session.tenq.is_none(),
        "a foreign mainnet chain never builds an epoch context"
    );
    assert!(work.current().is_none());
}

#[tokio::test]
async fn work_that_pays_someone_else_is_refused() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    let other = "dtrai1qyqnrfcxm4c225kdqsw9hzkp2qap0cl7lf7hw7z8xw00q9g3qz5cyn7v84zscxu0hwmsupkzfn";
    let error = session
        .handle(ServerMessage::Notify(notice_paying(other)))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("another address"), "{error}");
    assert!(work.current().is_none());
}

fn address(marker: u8) -> String {
    let lock = tenrai_primitives::SpendLock::key_mldsa65([marker; 40]).unwrap();
    tenrai_primitives::Address::new(lock).to_text(tenrai_primitives::AddressNetwork::Development)
}

#[tokio::test]
async fn a_v2_server_has_to_answer_in_v2() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let pool = Pool::parse("stratum2+tls://pool.example:28722", Ports::MAINNET).unwrap();
    let (shared, mut tenq) = (shared(&settings, &work, &stats), None);
    let mut session = session(&shared, &pool, &mut tenq);
    assert!(session.handle(subscribed()).await.is_err());
    let answer = json!({"protocol": tenrai_mining::stratum::v2::PROTOCOL, "nonce_prefix": "0007", "pow_algorithm_id": TENQ_ALGORITHM_ID, "spec_revision": TENQ_SPEC_REVISION, "chain_id": "09".repeat(48)});
    session
        .handle(ServerMessage::reply(json!(SUBSCRIBE_ID), answer))
        .await
        .unwrap();
    let snapshot = stats.measure(Duration::from_secs(5), true);
    assert_eq!(snapshot.connection.protocol, Some("v2"));
    assert_eq!(
        snapshot.connection.url.as_deref(),
        Some("stratum2+tls://pool.example:28722")
    );
}

fn pool_subscribed(pool_address: &str) -> ServerMessage {
    ServerMessage::reply(
        json!(SUBSCRIBE_ID),
        json!({"protocol": PROTOCOL, "nonce_prefix": "0007", "pool_address": pool_address, "pow_algorithm_id": TENQ_ALGORITHM_ID, "spec_revision": TENQ_SPEC_REVISION, "chain_id": "09".repeat(48)}),
    )
}

#[tokio::test]
async fn a_pool_is_refused_without_the_pool_option() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    let error = session
        .handle(pool_subscribed(&address(7)))
        .await
        .unwrap_err();
    assert!(error.downcast_ref::<PoolRefused>().is_some(), "{error}");
    let message = error.to_string();
    assert!(
        message.contains("--pool") && message.contains(&address(7)),
        "{message}"
    );
    assert!(message.contains("\"pool\": true"), "{message}");
}

#[test]
fn the_miner_stops_only_when_every_server_is_a_refused_pool() {
    assert!(only_refusing_pools(1, 1));
    assert!(only_refusing_pools(2, 2));
    assert!(
        !only_refusing_pools(1, 2),
        "a bridge in the list may come back"
    );
    assert!(!only_refusing_pools(0, 1));
}

#[tokio::test]
async fn with_the_pool_option_work_for_the_announced_pool_is_mined() {
    let settings = StratumSettings {
        allow_pool: true,
        ..settings()
    };
    let (work, stats) = (Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(pool_subscribed(&address(7))).await.unwrap();
    session
        .handle(ServerMessage::Notify(notice_paying(&address(7))))
        .await
        .unwrap();
    assert!(work.current().is_some());
}

#[tokio::test]
async fn a_pool_cannot_pay_another_address_than_it_announced() {
    let settings = StratumSettings {
        allow_pool: true,
        ..settings()
    };
    let (work, stats) = (Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(pool_subscribed(&address(7))).await.unwrap();
    let error = session
        .handle(ServerMessage::Notify(notice_paying(&address(8))))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("than it announced"), "{error}");
    assert!(work.current().is_none());
}

#[tokio::test]
async fn refusals_bans_and_foreign_protocols_end_the_session() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    let refused = ServerMessage::reject(json!(AUTHORIZE_ID), RejectReason::Unauthorized);
    assert!(session.handle(refused).await.is_err());
    let foreign = json!({"protocol": "other", "nonce_prefix": "", "pow_algorithm_id": TENQ_ALGORITHM_ID, "spec_revision": TENQ_SPEC_REVISION, "chain_id": "09".repeat(48)});
    assert!(
        session
            .handle(ServerMessage::reply(json!(SUBSCRIBE_ID), foreign))
            .await
            .is_err()
    );
    session.pending.insert(9, (0, false, 0));
    let banned = ServerMessage::reject(json!(9), RejectReason::Banned);
    let error = session.handle(banned).await.unwrap_err();
    assert!(error.to_string().contains("banned"), "{error}");
}

#[tokio::test]
async fn stale_and_unknown_replies_are_not_counted_as_accepted() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.pending.insert(9, (0, false, 0));
    let stale = ServerMessage::reject(json!(9), RejectReason::StaleJob);
    assert!(!session.handle(stale).await.unwrap());
    assert!(
        !session
            .handle(ServerMessage::reply(json!(10), json!(true)))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_find_for_an_earlier_job_is_still_submitted() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session
        .handle(ServerMessage::Notify(notice()))
        .await
        .unwrap();
    let job = work.current().unwrap();
    let solution = job.solution(0, 1, 5, job.value(1, 5).unwrap());

    let mut next = notice();
    next.job_id = "cd".repeat(48);
    session.handle(ServerMessage::Notify(next)).await.unwrap();

    let Some(ClientMessage::Submit { job_id, .. }) = session.submit(solution) else {
        panic!("the earlier job is still open on the bridge");
    };
    assert_eq!(job_id, "ab".repeat(48));
}

#[tokio::test]
async fn a_find_is_not_submitted_once_a_pool_reuses_its_job_id() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session
        .handle(ServerMessage::Notify(notice()))
        .await
        .unwrap();
    let job = work.current().unwrap();
    let solution = job.solution(0, 1, 5, job.value(1, 5).unwrap());

    let mut reused = notice();
    reused.share_target = "7f".repeat(32);
    session.handle(ServerMessage::Notify(reused)).await.unwrap();

    assert!(session.submit(solution).is_none());
}

#[test]
fn unanswered_submissions_are_bounded() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.recent.push_back(recent(false));
    for _ in 0..MAX_PENDING + 10 {
        session.sent.clear();
        session.submit(find(false));
    }
    assert_eq!(session.pending.len(), MAX_PENDING);
}

#[test]
fn submissions_stay_under_the_request_limit_of_bridges_and_blocks_go_first() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.recent.push_back(recent(false));
    let shares = (0..100)
        .filter(|_| session.submit(find(false)).is_some())
        .count();
    let blocks = (0..100)
        .filter(|_| session.submit(find(true)).is_some())
        .count();
    assert_eq!(shares, SHARES_PER_SECOND);
    assert_eq!(blocks, SUBMITS_PER_SECOND - SHARES_PER_SECOND);
}

#[test]
fn targets_must_be_32_bytes() {
    assert!(decode32(&"00".repeat(32)).is_ok());
    assert!(decode32("00").is_err());
    assert!(decode32("zz").is_err());
}

#[test]
fn a_single_block_job_keeps_its_later_finds() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.recent.push_back(recent(true));
    assert!(
        session.submit(find(false)).is_some(),
        "a share before the block goes out"
    );
    assert!(session.submit(find(true)).is_some());
    assert!(
        session.submit(find(true)).is_none(),
        "a second block would carry the same transactions"
    );
    assert!(session.submit(find(false)).is_none());

    session.recent.push_back(Recent {
        serial: 1,
        ..recent(false)
    });
    let later = || Solution {
        serial: 1,
        ..find(true)
    };
    assert!(session.submit(later()).is_some());
    assert!(
        session.submit(later()).is_some(),
        "an empty job keeps finding blocks"
    );
}

#[tokio::test]
async fn unsupported_or_missing_work_identity_is_refused_before_epoch_setup() {
    let valid = json!({"protocol": PROTOCOL, "nonce_prefix": "ab", "pow_algorithm_id": TENQ_ALGORITHM_ID,
        "spec_revision": TENQ_SPEC_REVISION, "chain_id": "09".repeat(48)});
    for field in ["pow_algorithm_id", "spec_revision", "chain_id"] {
        let mut bad = valid.clone();
        bad.as_object_mut().unwrap().remove(field);
        let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
        let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
        let mut session = session(&shared, &pool, &mut tenq);
        assert!(
            session
                .handle(ServerMessage::reply(json!(SUBSCRIBE_ID), bad))
                .await
                .is_err()
        );
        assert!(session.prefix.is_none() && session.chain_id.is_none() && session.tenq.is_none());
        assert!(work.current().is_none());
    }
    for (field, value) in [
        ("pow_algorithm_id", json!(TENQ_ALGORITHM_ID + 1)),
        ("spec_revision", json!(TENQ_SPEC_REVISION - 1)),
        ("chain_id", json!("00".repeat(48))),
    ] {
        let mut bad = valid.clone();
        bad[field] = value;
        let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
        let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
        let mut session = session(&shared, &pool, &mut tenq);
        assert!(
            session
                .handle(ServerMessage::reply(json!(SUBSCRIBE_ID), bad))
                .await
                .is_err()
        );
        assert!(session.prefix.is_none() && session.tenq.is_none());
    }
}

#[tokio::test]
async fn negotiated_chain_and_explicit_chain_pin_are_enforced_before_hashing() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    let mut foreign = notice();
    let mut header = hex::decode(&foreign.header).unwrap();
    header[..48].fill(0xee);
    foreign.header = hex::encode(header);
    assert!(
        session
            .handle(ServerMessage::Notify(foreign))
            .await
            .is_err()
    );
    assert!(session.tenq.is_none());
    drop(session);
    let mut pinned = self::settings();
    pinned.chain_id = Some(Hash384([8; 48]));
    let shared = self::shared(&pinned, &work, &stats);
    let mut session = self::session(&shared, &pool, &mut tenq);
    assert!(session.handle(subscribed()).await.is_err());
    assert!(session.tenq.is_none());
}

#[tokio::test]
async fn invalid_targets_are_refused_before_preparing_an_epoch() {
    for field in ["share_target", "target"] {
        let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
        let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
        let mut session = session(&shared, &pool, &mut tenq);
        session.handle(subscribed()).await.unwrap();
        let mut bad = notice();
        bad.registration_height = tenrai_traidag::TENQ_EPOCH_HEIGHTS + 1;
        match field {
            "share_target" => bad.share_target = "ff".into(),
            "target" => bad.target = "ff".into(),
            _ => unreachable!(),
        }
        let error = session
            .handle(ServerMessage::Notify(bad))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("expected 32 bytes"), "{error}");
        assert!(session.tenq.is_none());
        assert!(work.current().is_none());
    }
}
