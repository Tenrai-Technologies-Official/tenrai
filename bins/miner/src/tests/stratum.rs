use super::*;
use crate::benchmark::synthetic_preimage;
use std::io::Write;
use std::sync::Mutex;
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
        authorized: false,
        empty_burst: ExtensionSupport::Disabled,
        burst_offered_for_job: false,
        standby_support: ExtensionSupport::Disabled,
        standby_window: 1,
        standby_batch: false,
        batch: None,
        standby: VecDeque::new(),
        promoted: VecDeque::new(),
        held: VecDeque::new(),
        recent: VecDeque::new(),
        pending: BTreeMap::new(),
        sent: VecDeque::new(),
        next_id: ENABLE_EMPTY_BURST_ID + 1,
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

#[derive(Clone, Default)]
struct CandidateLog(Arc<Mutex<Vec<u8>>>);

impl Write for CandidateLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl CandidateLog {
    fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_env_filter(tracing_subscriber::EnvFilter::new(format!(
                "warn,tenrai_miner=info,tenrai_mining=info,{BLOCK_TRACE_TARGET}=debug"
            )))
            .with_writer(move || writer.clone())
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn candidate_event<'a>(output: &'a str, block_id: Hash384, message: &str) -> &'a str {
    let id = block_id.to_hex();
    let mut lines = output
        .lines()
        .filter(|line| line.contains(&id) && line.contains(message));
    let event = lines.next().expect("candidate event");
    assert!(lines.next().is_none(), "duplicate candidate event: {event}");
    event
}

fn expected_block_id(notice: &JobNotice, nonce: [u8; 32]) -> Hash384 {
    let header = WorkHeader::from_bytes(&hex::decode(&notice.header).unwrap()).unwrap();
    WorkHeader::new(
        header.chain_id(),
        header.work_ref(),
        header.parents_root(),
        header.payload_root(),
        header.payload_length(),
        header.payload_mass(),
        header.reward_lock(),
        nonce,
        header.extranonce(),
    )
    .unwrap()
    .block_id()
}

fn recent(single_block: bool) -> Recent {
    Recent {
        id: "ab".repeat(48),
        serial: 0,
        height: 0,
        received: Instant::now(),
        single_block,
        burst_remaining: None,
        status: JobStatus::Active,
        notice: None,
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

fn single_notice() -> JobNotice {
    JobNotice {
        single_block: true,
        ..notice()
    }
}

fn standby_notice() -> StandbyNotice {
    let mut job = single_notice();
    let replaces = std::mem::replace(&mut job.job_id, "cd".repeat(48));
    let mut header = hex::decode(&job.header).unwrap();
    *header.last_mut().unwrap() = 1;
    job.header = hex::encode(header);
    StandbyNotice {
        replaces,
        job,
        batchable: false,
    }
}

#[tokio::test]
async fn stratum_tcp_socket_enables_keepalive() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let socket = open_socket("127.0.0.1", port).await.unwrap();
    let options = SockRef::from(&socket);
    assert!(options.keepalive().unwrap());
    assert!(socket.nodelay().unwrap());
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        assert_eq!(options.tcp_keepalive_time().unwrap(), TCP_KEEPALIVE_IDLE);
        assert_eq!(
            options.tcp_keepalive_interval().unwrap(),
            TCP_KEEPALIVE_INTERVAL
        );
        assert_eq!(
            options.tcp_keepalive_retries().unwrap(),
            TCP_KEEPALIVE_PROBES
        );
    }
}

#[tokio::test]
async fn stratum_reconnects_after_a_peer_closes_the_socket() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_util::codec::{Framed, LinesCodec};

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let mut settings = settings();
    settings.pools =
        vec![Pool::parse(&format!("stratum+tcp://{address}"), Ports::MAINNET).unwrap()];
    settings.retry_delay = Duration::from_millis(10);
    let (work, stats) = (Work::default(), cpu_stats());
    let shared = shared(&settings, &work, &stats);
    let (_sending, mut finds) = crate::job::solution_queue();

    let server = async {
        for closing in [true, false] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut peer = Framed::new(socket, LinesCodec::new());
            for id in [SUBSCRIBE_ID, AUTHORIZE_ID] {
                let message: Value =
                    serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
                assert_eq!(message["id"], id);
            }
            if !closing {
                let ServerMessage::Response {
                    outcome: Ok(mut result),
                    ..
                } = subscribed()
                else {
                    unreachable!();
                };
                result["pool_address"] = json!(ADDRESS);
                peer.send(ServerMessage::reply(json!(SUBSCRIBE_ID), result).to_line())
                    .await
                    .unwrap();
            }
        }
    };
    let (result, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(run(&shared, &mut finds, false), server)
    })
    .await
    .expect("the miner must reconnect and subscribe again");
    assert!(result.unwrap_err().downcast_ref::<PoolRefused>().is_some());
}

#[tokio::test]
async fn extensions_require_v1_advertisement_and_authorization() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_util::codec::{Framed, LinesCodec};

    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let session = session(&shared, &pool, &mut tenq);
    let (_sending, mut finds) = crate::job::solution_queue();
    let (client, server) = tokio::io::duplex(4096);
    let server = async {
        let mut peer = Framed::new(server, LinesCodec::new());
        let subscribe: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
        let authorize: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
        assert_eq!(subscribe["id"], SUBSCRIBE_ID);
        assert_eq!(authorize["id"], AUTHORIZE_ID);
        let ServerMessage::Response {
            outcome: Ok(mut result),
            ..
        } = subscribed()
        else {
            unreachable!();
        };
        result["standby_v1"] = json!(true);
        result["empty_burst_v1"] = json!(true);
        peer.send(ServerMessage::reply(json!(SUBSCRIBE_ID), result).to_line())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), peer.next())
                .await
                .is_err()
        );
        peer.send(ServerMessage::reply(json!(AUTHORIZE_ID), json!(true)).to_line())
            .await
            .unwrap();
        let enable: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
        assert_eq!(
            enable,
            json!({"id": ENABLE_STANDBY_ID, "method": "mining.enable_standby", "params": []})
        );
        let enable: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
        assert_eq!(
            enable,
            json!({"id": ENABLE_EMPTY_BURST_ID, "method": "mining.enable_empty_burst", "params": []})
        );
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(session.run(client, &mut finds, false), server)
    })
    .await
    .unwrap();
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("closed the connection")
    );
}

#[tokio::test]
async fn a_standby_is_mined_after_the_original_submission_and_revoked_on_rejection() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_util::codec::{Framed, LinesCodec};

    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session
        .handle(ServerMessage::Notify(single_notice()))
        .await
        .unwrap();
    let first = work.current().unwrap();
    assert!(first.single_block);
    session.cache_standby(standby_notice());
    assert!(session.standby.is_empty());
    session.standby_support = ExtensionSupport::Enabled;

    let mut wrong = standby_notice();
    wrong.job.target = "11".repeat(32);
    session.cache_standby(wrong);
    assert!(session.standby.is_empty());
    let mut same_work = standby_notice();
    same_work.job.header = single_notice().header;
    session.cache_standby(same_work);
    assert!(session.standby.is_empty());

    let (client, server) = tokio::io::duplex(4096);
    let mut wire = Wire::new(client, Protocol::V1);
    let mut peer = Framed::new(server, LinesCodec::new());
    let advertised = standby_notice();
    peer.send(
        json!({"id":null,"method":"mining.standby",
        "params":{"replaces":advertised.replaces,"job":advertised.job}})
        .to_string(),
    )
    .await
    .unwrap();
    let Some(Ok(Event::Standby(notice))) = wire.next().await else {
        panic!("the standby arrived on the extension path");
    };
    session.cache_standby(notice);
    assert!(!session.standby.is_empty());
    assert_eq!(work.current().unwrap().serial, first.serial);
    session
        .send_solution(&mut wire, first.solution(0, 0, 0, [0; 32]))
        .await
        .unwrap();
    let submitted: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
    let replacement = work.current().unwrap();
    assert_eq!(submitted["id"], ENABLE_EMPTY_BURST_ID + 1);
    assert_eq!(submitted["params"][1], first.id);
    assert!(first.consumed());
    assert_eq!(replacement.id, "cd".repeat(48));
    assert!(replacement.single_block);
    assert_ne!(replacement.preimage, first.preimage);
    assert!(session.standby.is_empty());

    assert!(
        !session
            .handle(ServerMessage::reject(
                submitted["id"].clone(),
                RejectReason::RateLimited
            ))
            .await
            .unwrap()
    );
    assert!(work.current().is_none());
    assert!(session.promoted.is_empty());
    assert!(
        session
            .submit(replacement.solution(0, 0, 0, [0; 32]))
            .is_none()
    );
}

#[tokio::test]
async fn confirming_a_promoted_job_keeps_its_generation_and_does_not_rearm_it() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session.standby_support = ExtensionSupport::Enabled;
    session
        .handle(ServerMessage::Notify(single_notice()))
        .await
        .unwrap();
    let first = work.current().unwrap();
    let standby = standby_notice();
    let confirmation = ServerMessage::Notify(standby.job.clone());
    session.cache_standby(standby);
    let (client, _peer) = tokio::io::duplex(4096);
    let mut wire = Wire::new(client, Protocol::V1);
    session
        .send_solution(&mut wire, first.solution(0, 0, 0, [0; 32]))
        .await
        .unwrap();
    let promoted = work.current().unwrap();
    let received = session.job_at;

    assert!(
        session
            .handle(ServerMessage::reply(
                json!(ENABLE_EMPTY_BURST_ID + 1),
                json!(true)
            ))
            .await
            .unwrap()
    );
    session.handle(confirmation.clone()).await.unwrap();
    assert!(work.is_current(&promoted));
    assert_eq!(session.job_at, received);

    assert!(
        session
            .submit(promoted.solution(0, 0, 0, [0; 32]))
            .is_some()
    );
    session.handle(confirmation).await.unwrap();
    assert!(work.current().is_none());
    assert!(
        session
            .recent
            .back()
            .is_some_and(|job| matches!(job.status, JobStatus::Submitted(_)))
    );
    assert!(
        session
            .submit(promoted.solution(0, 0, 1, [0; 32]))
            .is_none()
    );
}

#[tokio::test]
async fn a_standby_arriving_after_the_submission_starts_before_the_receipt() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session.standby_support = ExtensionSupport::Enabled;
    session
        .handle(ServerMessage::Notify(single_notice()))
        .await
        .unwrap();
    let first = work.current().unwrap();
    let (client, _peer) = tokio::io::duplex(4096);
    let mut wire = Wire::new(client, Protocol::V1);
    session
        .send_solution(&mut wire, first.solution(0, 0, 0, [0; 32]))
        .await
        .unwrap();
    assert!(work.current().is_none());
    let standby = standby_notice();
    let confirmation = ServerMessage::Notify(standby.job.clone());
    session.cache_standby(standby);
    let next = work.current().unwrap();
    assert_eq!(next.id, "cd".repeat(48));
    assert_ne!(next.serial, first.serial);

    assert!(
        session
            .handle(ServerMessage::reply(
                json!(ENABLE_EMPTY_BURST_ID + 1),
                json!(true)
            ))
            .await
            .unwrap()
    );
    session.handle(confirmation).await.unwrap();
    assert!(work.is_current(&next));
    assert!(session.submit(next.solution(0, 0, 0, [0; 32])).is_some());
}

#[tokio::test]
async fn prepared_jobs_continue_before_receipts_and_ignore_older_confirmations() {
    use futures_util::StreamExt;
    use tokio_util::codec::{Framed, LinesCodec};

    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session.standby_support = ExtensionSupport::Enabled;
    session.standby_window = 2;
    session
        .handle(ServerMessage::Notify(single_notice()))
        .await
        .unwrap();

    let second = standby_notice();
    let mut third = standby_notice();
    third.replaces = second.job.job_id.clone();
    third.job.job_id = "ef".repeat(48);
    let mut bytes = hex::decode(&third.job.header).unwrap();
    *bytes.last_mut().unwrap() = 2;
    third.job.header = hex::encode(bytes);
    let second_job = second.job.clone();
    let third_id = third.job.job_id.clone();
    session.cache_standby(second);
    session.cache_standby(third);
    assert_eq!(session.standby.len(), 2);

    let (client, peer) = tokio::io::duplex(4096);
    let mut wire = Wire::new(client, Protocol::V1);
    let mut peer = Framed::new(peer, LinesCodec::new());
    for _ in 0..2 {
        let active = work.current().unwrap();
        session
            .send_solution(&mut wire, active.solution(0, 0, 0, [0; 32]))
            .await
            .unwrap();
    }
    let latest = work.current().unwrap();
    assert_eq!(latest.id, third_id);
    assert_eq!(session.promoted.len(), 2);
    let submitted: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
    assert_eq!(submitted["params"][1], single_notice().job_id);
    assert!(
        timeout(Duration::from_millis(20), peer.next())
            .await
            .is_err()
    );

    let first_submission = ENABLE_EMPTY_BURST_ID + 1;
    session
        .handle(ServerMessage::reply(json!(first_submission), json!(true)))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(20), peer.next())
            .await
            .is_err()
    );
    session
        .handle(ServerMessage::Notify(second_job))
        .await
        .unwrap();
    session.flush_confirmed(&mut wire, true).await.unwrap();
    let submitted: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
    assert_eq!(submitted["id"], first_submission + 1);
    assert_eq!(submitted["params"][1], "cd".repeat(48));
    assert!(work.is_current(&latest));

    session
        .handle(ServerMessage::reject(
            json!(first_submission + 1),
            RejectReason::RateLimited,
        ))
        .await
        .unwrap();
    assert!(work.current().is_none());
    assert!(session.promoted.is_empty());
    assert!(session.submit(latest.solution(0, 0, 0, [0; 32])).is_none());
}

#[tokio::test]
async fn batch_submits_only_an_ordered_confirmed_head_and_marked_successors() {
    use futures_util::{FutureExt, StreamExt};
    use tokio_util::codec::{Framed, LinesCodec};

    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    let (log, _subscriber) = CandidateLog::capture();
    let ServerMessage::Response {
        id,
        outcome: Ok(mut result),
    } = subscribed()
    else {
        panic!("expected a subscribe reply");
    };
    result["standby_v1"] = json!(true);
    result["standby_window"] = json!(2);
    result["standby_batch_v1"] = json!(true);
    session
        .handle(ServerMessage::reply(id, result))
        .await
        .unwrap();
    assert!(session.standby_batch);
    session.standby_support = ExtensionSupport::Enabled;
    let head = single_notice();
    session
        .handle(ServerMessage::Notify(head.clone()))
        .await
        .unwrap();
    let mut next = standby_notice();
    next.batchable = true;
    let next_notice = next.job.clone();
    session.cache_standby(next);
    let mut third = standby_notice();
    third.replaces = next_notice.job_id.clone();
    third.job.job_id = "ef".repeat(48);
    let mut header = hex::decode(&third.job.header).unwrap();
    *header.last_mut().unwrap() = 2;
    third.job.header = hex::encode(header);
    third.batchable = true;
    let third_notice = third.job.clone();
    session.cache_standby(third);

    let (client, peer) = tokio::io::duplex(8192);
    let mut wire = Wire::new(client, Protocol::V1);
    let mut peer = Framed::new(peer, LinesCodec::new());
    let active = work.current().unwrap();
    let left_local = expected_block_id(&head, active.nonce(0, 42));
    active.trace_block_find(0, 0, 42);
    active.trace_block_find(0, 0, 0);
    session
        .send_solution(&mut wire, active.solution(0, 0, 0, [0; 32]))
        .await
        .unwrap();
    assert!(peer.next().now_or_never().is_none());
    session.batch.as_mut().unwrap().deadline = Instant::now() + Duration::from_secs(1);
    let next = work.current().unwrap();
    assert_eq!(next.id, next_notice.job_id);
    next.trace_block_find(0, 0, 0);
    session
        .send_solution(&mut wire, next.solution(0, 0, 0, [0; 32]))
        .await
        .unwrap();
    let line = timeout(Duration::from_millis(100), peer.next())
        .await
        .expect("the batch is sent when the negotiated window fills")
        .unwrap()
        .unwrap();
    let frame: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(frame["method"], "mining.submit_batch");
    assert_eq!(frame["params"].as_array().unwrap().len(), 2);
    let first = ENABLE_EMPTY_BURST_ID + 1;
    assert_eq!(frame["id"], first);
    assert_eq!(frame["params"][0][0], first);
    assert_eq!(frame["params"][0][1], head.job_id);
    assert_eq!(frame["params"][1][0], first + 1);
    assert_eq!(frame["params"][1][1], next_notice.job_id);
    assert_eq!(session.pending.len(), 2);
    assert!(session.held.is_empty());
    let block_ids = [(&head, 0), (&next_notice, 1)].map(|(notice, index)| {
        let nonce = decode32(frame["params"][index][2].as_str().unwrap()).unwrap();
        expected_block_id(notice, nonce)
    });
    assert_ne!(block_ids[0], block_ids[1]);

    session
        .handle(ServerMessage::reply(json!(first), json!(true)))
        .await
        .unwrap();
    session
        .handle(ServerMessage::Notify(next_notice))
        .await
        .unwrap();
    session
        .handle(ServerMessage::reply(json!(first + 1), json!(true)))
        .await
        .unwrap();
    session
        .handle(ServerMessage::Notify(third_notice))
        .await
        .unwrap();
    assert!(session.pending.is_empty());
    assert!(session.promoted.is_empty());
    let output = log.text();
    let header = hex::decode(&head.header).unwrap();
    let fingerprint = tenrai_primitives::sha384_domain_hash(
        b"TRAI_MINER_TEMPLATE_TRACE_V1",
        &[&header[..header.len() - 64]],
    );
    let template_field = format!("template_fingerprint={fingerprint}");
    assert_ne!(active.serial, next.serial);
    for (block_id, job) in [
        (left_local, &active),
        (block_ids[0], &active),
        (block_ids[1], &next),
    ] {
        let found = candidate_event(&output, block_id, "Block candidate found");
        assert!(found.contains(&format!("job_id={}", job.id)), "{found}");
        assert!(
            found.contains(&format!("job_serial={}", job.serial)),
            "{found}"
        );
        assert!(
            found.contains("single_block=true") && found.contains(&template_field),
            "{found}"
        );
    }
    assert_eq!(output.matches(&left_local.to_hex()).count(), 1);
    assert_eq!(
        output
            .matches("Stratum block candidate acknowledged")
            .count(),
        2
    );
    for (index, block_id) in block_ids.into_iter().enumerate() {
        let request = format!("request_id={}", first + index as u64);
        let sent = candidate_event(&output, block_id, "Stratum block candidate submitted");
        let reply = candidate_event(&output, block_id, "Stratum block candidate acknowledged");
        assert!(sent.contains(&request), "{sent}");
        assert!(
            reply.contains(&request) && reply.contains("result=\"accepted\""),
            "{reply}"
        );
    }
}

#[tokio::test]
async fn a_single_submit_does_not_prevent_batching_confirmed_successors() {
    use futures_util::StreamExt;
    use tokio_util::codec::{Framed, LinesCodec};

    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session.standby_window = 6;
    session.standby_batch = true;
    session.standby_support = ExtensionSupport::Enabled;
    let head = single_notice();
    session
        .handle(ServerMessage::Notify(head.clone()))
        .await
        .unwrap();
    let mut second = standby_notice();
    second.batchable = true;
    let second_notice = second.job.clone();
    let mut third = standby_notice();
    third.batchable = true;
    third.replaces = second_notice.job_id.clone();
    third.job.job_id = "ef".repeat(48);
    let mut header = hex::decode(&third.job.header).unwrap();
    *header.last_mut().unwrap() = 2;
    third.job.header = hex::encode(header);
    let third_id = third.job.job_id.clone();
    session.cache_standby(second);
    session.cache_standby(third);

    let (client, peer) = tokio::io::duplex(4096);
    let mut wire = Wire::new(client, Protocol::V1);
    let mut peer = Framed::new(peer, LinesCodec::new());
    let active = work.current().unwrap();
    session
        .send_solution(&mut wire, active.solution(0, 0, 0, [0; 32]))
        .await
        .unwrap();
    assert!(session.batch.is_some());
    session.flush_batch(&mut wire, true).await.unwrap();
    let frame: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
    assert_eq!(frame["method"], "mining.submit");
    assert_eq!(frame["params"][1], head.job_id);
    assert!(session.batch.is_none());
    assert_eq!(session.promoted.len(), 1);
    for id in [&second_notice.job_id, &third_id] {
        let job = work.current().unwrap();
        assert_eq!(&job.id, id);
        session
            .send_solution(&mut wire, job.solution(0, 0, 0, [0; 32]))
            .await
            .unwrap();
    }

    let first = frame["id"].as_u64().unwrap();
    session
        .handle(ServerMessage::reply(json!(first), json!(true)))
        .await
        .unwrap();
    session.flush_confirmed(&mut wire, true).await.unwrap();
    assert!(session.batch.is_none());
    session
        .handle(ServerMessage::Notify(second_notice.clone()))
        .await
        .unwrap();
    session.flush_confirmed(&mut wire, true).await.unwrap();
    assert!(session.batch.is_some());
    session.flush_batch(&mut wire, true).await.unwrap();
    let frame: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
    assert_eq!(frame["method"], "mining.submit_batch");
    assert_eq!(frame["params"][0][1], second_notice.job_id);
    assert_eq!(frame["params"][1][1], third_id);
}

#[tokio::test]
async fn a_confirmed_block_waits_for_the_submit_limit_instead_of_losing_its_job() {
    use futures_util::StreamExt;
    use tokio_util::codec::{Framed, LinesCodec};

    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session.standby_support = ExtensionSupport::Enabled;
    let initial = single_notice();
    session
        .handle(ServerMessage::Notify(initial.clone()))
        .await
        .unwrap();
    let next = standby_notice();
    let confirmed = next.job.clone();
    session.cache_standby(next);

    let (client, peer) = tokio::io::duplex(4096);
    let mut wire = Wire::new(client, Protocol::V1);
    let mut peer = Framed::new(peer, LinesCodec::new());
    let first = work.current().unwrap();
    session
        .send_solution(&mut wire, first.solution(0, 0, 0, [0; 32]))
        .await
        .unwrap();
    let submitted: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
    assert_eq!(submitted["params"][1], initial.job_id);
    let prepared = work.current().unwrap();
    session
        .send_solution(&mut wire, prepared.solution(0, 0, 1, [0; 32]))
        .await
        .unwrap();
    assert!(prepared.consumed());
    assert!(work.current().is_none());

    session
        .handle(ServerMessage::reply(submitted["id"].clone(), json!(true)))
        .await
        .unwrap();
    session
        .handle(ServerMessage::Notify(confirmed.clone()))
        .await
        .unwrap();
    let now = Instant::now();
    session.sent = VecDeque::from(vec![now; SUBMITS_PER_SECOND]);
    session.flush_confirmed(&mut wire, true).await.unwrap();
    assert_eq!(session.held.len(), 1);
    assert_eq!(
        session.confirmed_block_retry_at(session.next_confirmed_find().unwrap()),
        Some(now + SUBMIT_INTERVAL)
    );

    session.sent = VecDeque::from(vec![now - SUBMIT_INTERVAL; SUBMITS_PER_SECOND]);
    session.flush_confirmed(&mut wire, true).await.unwrap();
    assert!(session.held.is_empty());
    assert_eq!(session.sent.len(), 1);
    let submitted: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
    assert_eq!(submitted["params"][1], confirmed.job_id);
}

#[tokio::test]
async fn an_expired_confirmed_block_is_not_retried_even_if_the_latest_job_is_newer() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.job_at = Some(Instant::now());
    let mut expired = recent(true);
    expired.received -= JOB_MAX_AGE;
    expired.status = JobStatus::QueuedBlock;
    session.recent.push_back(expired);
    session.held.push_back(find(true));

    let (client, _peer) = tokio::io::duplex(4096);
    let mut wire = Wire::new(client, Protocol::V1);
    session.flush_confirmed(&mut wire, true).await.unwrap();
    assert!(session.held.is_empty());
    assert!(session.pending.is_empty());
    assert!(session.sent.is_empty());
}

#[tokio::test]
async fn a_new_job_discards_held_finds_even_after_the_predecessor_was_accepted() {
    use futures_util::StreamExt;
    use tokio_util::codec::{Framed, LinesCodec};

    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session.standby_support = ExtensionSupport::Enabled;
    session
        .handle(ServerMessage::Notify(single_notice()))
        .await
        .unwrap();
    session.cache_standby(standby_notice());

    let (client, peer) = tokio::io::duplex(4096);
    let mut wire = Wire::new(client, Protocol::V1);
    let mut peer = Framed::new(peer, LinesCodec::new());
    let active = work.current().unwrap();
    session
        .send_solution(&mut wire, active.solution(0, 0, 0, [0; 32]))
        .await
        .unwrap();
    let sent: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
    let pending = work.current().unwrap();
    session
        .send_solution(&mut wire, pending.solution(0, 0, 0, [0xff; 32]))
        .await
        .unwrap();
    session
        .handle(ServerMessage::reply(sent["id"].clone(), json!(true)))
        .await
        .unwrap();
    session.flush_confirmed(&mut wire, true).await.unwrap();
    assert_eq!(session.held.len(), 1);

    let mut replacement = standby_notice().job;
    replacement.job_id = "ef".repeat(48);
    session
        .handle(ServerMessage::Notify(replacement.clone()))
        .await
        .unwrap();
    session.flush_confirmed(&mut wire, true).await.unwrap();
    assert!(session.held.is_empty());
    assert_eq!(work.current().unwrap().id, replacement.job_id);
    assert!(
        timeout(Duration::from_millis(20), peer.next())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn standby_window_is_clamped_to_the_local_limit() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    let ServerMessage::Response {
        outcome: Ok(mut result),
        ..
    } = subscribed()
    else {
        unreachable!();
    };
    result["standby_v1"] = json!(true);
    result["standby_window"] = json!(100);
    session
        .handle(ServerMessage::reply(json!(SUBSCRIBE_ID), result))
        .await
        .unwrap();
    assert_eq!(session.standby_window, MAX_STANDBY_WINDOW);
}

#[tokio::test]
async fn a_failed_block_write_does_not_start_standby_work() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    session.standby_support = ExtensionSupport::Enabled;
    session
        .handle(ServerMessage::Notify(single_notice()))
        .await
        .unwrap();
    session.cache_standby(standby_notice());
    assert!(!session.standby.is_empty());

    let first = work.current().unwrap();
    let (client, server) = tokio::io::duplex(4096);
    drop(server);
    let mut wire = Wire::new(client, Protocol::V1);
    assert!(
        session
            .send_solution(&mut wire, first.solution(0, 0, 0, [0; 32]))
            .await
            .is_err()
    );
    assert!(work.current().is_none());
    assert!(session.promoted.is_empty());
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
async fn a_stricter_share_target_is_reported_without_hiding_block_candidates() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();
    let mut notice = notice();
    let share_target = [0x01; 32];
    notice.share_target = hex::encode(share_target);
    session.handle(ServerMessage::Notify(notice)).await.unwrap();

    let job = work.current().unwrap();
    assert_eq!(job.target, job.block_target);
    let candidate = job.solution(0, 0, 1, job.block_target);
    assert!(job.block_target > job.share_target && candidate.block);
    assert!(matches!(
        session.submit(candidate),
        Some(ClientMessage::Submit { .. })
    ));
    let snapshot = stats.measure(Duration::from_secs(5), true);
    assert_eq!(
        snapshot.connection.share_difficulty,
        Some(difficulty_of(&share_target).as_f64())
    );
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
    session.pending.insert(
        9,
        PendingSubmit {
            device: 0,
            block: false,
            height: 0,
            block_id: None,
        },
    );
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
    assert!(session.standby_support == ExtensionSupport::Disabled);
    assert_eq!(
        snapshot.connection.url.as_deref(),
        Some("stratum2+tls://pool.example:28722")
    );
}

#[tokio::test]
async fn v2_uses_an_offered_standby_window() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let pool = Pool::parse("stratum2+tls://pool.example:28722", Ports::MAINNET).unwrap();
    let (shared, mut tenq) = (shared(&settings, &work, &stats), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session
        .handle(ServerMessage::reply(
            json!(SUBSCRIBE_ID),
            json!({
                "protocol": tenrai_mining::stratum::v2::PROTOCOL,
                "nonce_prefix": "0007",
                "pow_algorithm_id": TENQ_ALGORITHM_ID,
                "spec_revision": TENQ_SPEC_REVISION,
                "chain_id": "09".repeat(48),
                "standby_v2": true,
                "standby_window": 6,
                "standby_batch_v2": true,
            }),
        ))
        .await
        .unwrap();

    assert!(session.standby_support == ExtensionSupport::Offered);
    assert_eq!(session.standby_window, 6);
    assert!(session.standby_batch);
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
    session.pending.insert(
        9,
        PendingSubmit {
            device: 0,
            block: false,
            height: 0,
            block_id: None,
        },
    );
    let banned = ServerMessage::reject(json!(9), RejectReason::Banned);
    let error = session.handle(banned).await.unwrap_err();
    assert!(error.to_string().contains("banned"), "{error}");
}

#[tokio::test]
async fn stale_and_unknown_replies_are_not_counted_as_accepted() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.pending.insert(
        9,
        PendingSubmit {
            device: 0,
            block: false,
            height: 0,
            block_id: None,
        },
    );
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
    let (_log, _subscriber) = CandidateLog::capture();
    let mut job = recent(false);
    job.notice = Some(notice());
    session.recent.push_back(job);
    let first = session.next_id;
    for _ in 0..MAX_PENDING + 10 {
        session.sent.clear();
        assert!(session.submit(find(true)).is_some());
    }
    assert_eq!(session.pending.len(), MAX_PENDING);
    assert!(
        session
            .pending
            .values()
            .all(|pending| pending.block_id.is_some())
    );
    assert!(!session.settle(first, Ok(json!(true))));
}

#[tokio::test]
async fn native_block_candidate_responses_are_traced_once_by_request() {
    use futures_util::StreamExt;
    use tokio_util::codec::{Framed, LinesCodec};

    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    let mut job = recent(false);
    let notice = notice();
    job.notice = Some(notice.clone());
    session.recent.push_back(job);
    {
        let _quiet = tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::default());
        let untraced = session.next_id;
        assert!(session.submit(find(true)).is_some());
        assert_eq!(session.pending[&untraced].block_id, None);
        assert!(session.settle(untraced, Ok(json!(true))));
    }
    let (log, _subscriber) = CandidateLog::capture();
    tracing::info!(target: "tenrai_miner", "device report");
    let (client, peer) = tokio::io::duplex(8192);
    let mut wire = Wire::new(client, Protocol::V1);
    let mut peer = Framed::new(peer, LinesCodec::new());

    let mut submitted = Vec::new();
    for (nonce, outcome) in [
        ([11; 32], Ok(json!(true))),
        (
            [12; 32],
            Err((RejectReason::StaleJob.code(), "old job".into())),
        ),
        (
            [13; 32],
            Err((RejectReason::RateLimited.code(), "rate limit".into())),
        ),
    ] {
        session
            .send_confirmed(
                &mut wire,
                Solution {
                    nonce,
                    ..find(true)
                },
            )
            .await
            .unwrap();
        let frame: Value = serde_json::from_str(&peer.next().await.unwrap().unwrap()).unwrap();
        assert_eq!(frame["method"], "mining.submit");
        let id = response_id(&frame["id"]).unwrap();
        let block_id = expected_block_id(&notice, nonce);
        assert_eq!(
            decode32(frame["params"][2].as_str().unwrap()).unwrap(),
            nonce
        );
        assert_eq!(session.pending[&id].block_id, Some(block_id));
        submitted.push((id, block_id, outcome));
    }
    for (index, (id, _, outcome)) in submitted.iter().enumerate().rev() {
        let reply = ServerMessage::Response {
            id: json!(id),
            outcome: outcome.clone(),
        };
        assert_eq!(session.handle(reply).await.unwrap(), index == 0);
        assert!(
            !session
                .handle(ServerMessage::reply(json!(id), json!(true)))
                .await
                .unwrap()
        );
    }
    assert!(session.pending.is_empty());
    let output = log.text();
    assert!(output.contains("device report"));
    assert_eq!(
        output
            .matches("Stratum block candidate acknowledged")
            .count(),
        3
    );
    for ((id, block_id, _), result) in submitted.iter().zip(["accepted", "stale", "rejected"]) {
        let request = format!("request_id={id}");
        let sent = candidate_event(&output, *block_id, "Stratum block candidate submitted");
        let reply = candidate_event(&output, *block_id, "Stratum block candidate acknowledged");
        assert!(sent.contains(&request), "{sent}");
        assert!(
            reply.contains(&request) && reply.contains(&format!("result=\"{result}\"")),
            "{reply}"
        );
    }
}

#[test]
fn pending_shares_do_not_block_submitting_a_block() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.standby_batch = true;
    session.standby_support = ExtensionSupport::Enabled;
    session.recent.push_back(recent(false));
    let first = session.next_id;
    for _ in 0..MAX_PENDING_WITH_SHARES {
        assert!(session.submit(find(false)).is_some());
    }
    assert!(session.submit(find(false)).is_none());
    assert!(session.submit(find(true)).is_some());
    assert!(session.settle(first, Ok(json!(true))));
    assert!(session.settle(first + 1, Ok(json!(true))));
    assert!(session.submit(find(false)).is_some());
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

#[test]
fn empty_burst_permits_two_block_submissions_for_the_current_job() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.recent.push_back(Recent {
        burst_remaining: Some(1),
        ..recent(true)
    });
    let second = Solution {
        nonce: [1; 32],
        ..find(true)
    };
    assert!(session.submit(find(true)).is_some());
    assert!(session.submit(second).is_some());
    assert!(session.submit(find(true)).is_none());
}

#[tokio::test]
async fn empty_burst_is_only_mined_on_an_empty_payload_commitment() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.handle(subscribed()).await.unwrap();

    let mut mixed = single_notice();
    assert!(session.handle_notice(mixed.clone(), true).await.is_ok());
    assert_eq!(session.recent.back().unwrap().burst_remaining, None);
    assert_eq!(work.current().unwrap().block_search_quota(), Some(1));
    let mixed_header = WorkHeader::from_bytes(&hex::decode(mixed.header).unwrap()).unwrap();

    let empty_header = WorkHeader::new(
        mixed_header.chain_id(),
        mixed_header.work_ref(),
        mixed_header.parents_root(),
        collection_root(PAYLOAD_COLLECTION_DOMAIN, &[]).unwrap(),
        mixed_header.payload_length(),
        mixed_header.payload_mass(),
        mixed_header.reward_lock(),
        mixed_header.nonce(),
        mixed_header.extranonce(),
    )
    .unwrap();
    mixed.job_id = "cd".repeat(48);
    mixed.header = hex::encode(empty_header.encode());
    session.handle_notice(mixed, true).await.unwrap();
    let job = work.current().unwrap();
    assert_eq!(session.recent.back().unwrap().burst_remaining, Some(1));
    assert_eq!(job.block_search_quota(), Some(2));
    assert!(session.submit(job.solution(0, 0, 1, [0; 32])).is_some());
    assert_eq!(job.block_search_quota(), Some(1));
    assert!(!job.consumed());
    assert!(session.submit(job.solution(0, 0, 2, [0; 32])).is_some());
    assert!(job.consumed());
}

#[test]
fn replacement_revokes_unused_empty_burst_capacity() {
    let (settings, work, stats) = (settings(), Work::default(), cpu_stats());
    let (shared, pool, mut tenq) = (shared(&settings, &work, &stats), pool(), None);
    let mut session = session(&shared, &pool, &mut tenq);
    session.recent.push_back(Recent {
        burst_remaining: Some(1),
        ..recent(true)
    });
    assert!(session.submit(find(true)).is_some());
    work.publish(None);
    assert!(session.submit(find(true)).is_none());
}

#[test]
fn a_v1_burst_notice_requires_a_single_block_job_and_quota_two() {
    use super::super::wire::parse_v1;

    let mut line: Value =
        serde_json::from_str(&ServerMessage::Notify(single_notice()).to_line()).unwrap();
    for quota in [json!(2), json!(1), json!(3), json!("2"), Value::Null] {
        line["params"]["block_quota"] = quota.clone();
        let event = parse_v1(&line.to_string()).unwrap();
        assert_eq!(matches!(event, Event::EmptyBurst(_)), quota == json!(2));
    }
    line["params"]["single_block"] = json!(false);
    line["params"]["block_quota"] = json!(2);
    assert!(matches!(
        parse_v1(&line.to_string()).unwrap(),
        Event::Standard(ClientEvent::Message(ServerMessage::Notify(_)))
    ));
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
