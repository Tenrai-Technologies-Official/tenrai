use super::*;
use tenrai_mining::TenQMode;
use tenrai_primitives::Hash384;
use tenrai_traidag::Network;

pub(crate) fn job(preimage_marker: u8, target: [u8; 32]) -> Job {
    job_on(Network::Development, preimage_marker, target)
}

pub(crate) fn job_on(network: Network, preimage_marker: u8, target: [u8; 32]) -> Job {
    job_in(network, TenQMode::Full, preimage_marker, target)
}

pub(crate) fn job_in(
    network: Network,
    mode: TenQMode,
    preimage_marker: u8,
    target: [u8; 32],
) -> Job {
    let chain = Hash384([9; 48]);
    let threads = std::thread::available_parallelism().map_or(1, |count| count.get());
    let mut tenq = TenQContext::new(network, chain, mode)
        .unwrap()
        .with_build_threads(threads);
    tenq.prepare_height(1).unwrap();
    let payout = tenrai_traidag::RewardLock::key_mldsa65([4; 40]).unwrap();
    let preimage = crate::benchmark::synthetic_preimage(chain, preimage_marker, payout).unwrap();
    Job::new("job".into(), preimage, None, target, vec![0xab, 0xcd], tenq)
}

#[test]
fn the_search_target_is_the_easier_of_share_and_block() {
    let base = job(0, [0x10; 32]);
    let easier = Job::new(
        "j".into(),
        base.preimage,
        Some([0x20; 32]),
        [0x10; 32],
        Vec::new(),
        base.tenq.clone(),
    );
    assert_eq!(easier.target, [0x20; 32]);
    let harder = Job::new(
        "j".into(),
        base.preimage,
        Some([0x01; 32]),
        [0x10; 32],
        Vec::new(),
        base.tenq,
    );
    assert_eq!(harder.target, [0x10; 32]);
    assert_eq!(harder.share_target, [0x01; 32]);
    assert!(harder.is_block(&[0x10; 32]) && !harder.is_block(&[0x11; 32]));
}

#[tokio::test]
async fn a_full_share_queue_does_not_delay_block_candidates() {
    let (sender, mut receiver) = solution_queue();
    let solution = |block| Solution {
        device: 0,
        serial: 1,
        job_id: "job".into(),
        block,
        nonce: [0; 32],
    };
    for _ in 0..SOLUTION_QUEUE {
        assert!(sender.try_send(solution(false)).is_ok());
    }
    assert!(sender.try_send(solution(false)).is_err());
    assert!(sender.try_send(solution(true)).is_ok());
    assert!(receiver.recv().await.unwrap().block);
    assert!(!receiver.recv().await.unwrap().block);
}

#[test]
fn preimages_carry_the_prefix_unit_and_counter() {
    let job = job(0, [0xff; 32]);
    let preimage = job.preimage_for(gpu_unit(1), 7);
    assert_eq!(
        preimage[NONCE_OFFSET..NONCE_OFFSET + 8],
        7_u64.to_le_bytes()
    );
    assert_eq!(preimage[NONCE_OFFSET + 30..NONCE_OFFSET + 32], [0xab, 0xcd]);
    assert_ne!(job.preimage_for(0, 7), preimage);
}

#[test]
fn the_cursor_keeps_its_place_when_only_the_target_changes() {
    let work = Work::default();
    let mut cursor = Cursor::default();
    assert!(cursor.job(&work).is_none());
    work.publish(Some(job(1, [0xff; 32])));
    cursor.job(&work).unwrap();
    assert_eq!(cursor.take(10), 0);

    work.publish(Some(job(1, [0x0f; 32])));
    assert_eq!(cursor.job(&work).unwrap().target, [0x0f; 32]);
    assert_eq!(cursor.take(10), 10);

    work.publish(None);
    assert!(cursor.job(&work).is_none());
    work.publish(Some(job(1, [0x0f; 32])));
    cursor.job(&work).unwrap();
    assert_eq!(
        cursor.take(1),
        20,
        "the same work after a reconnect must not repeat nonces"
    );

    work.publish(Some(job(2, [0x0f; 32])));
    cursor.job(&work).unwrap();
    assert_eq!(cursor.take(1), 0);
}

#[test]
fn stopping_is_visible_to_every_device() {
    let work = Work::default();
    assert!(!work.stopped());
    work.stop();
    assert!(work.stopped());
}

#[test]
fn consuming_a_job_only_stops_finds_for_that_published_instance() {
    let work = Work::default();
    let first = work.publish(Some(job(1, [0xff; 32])));
    let previous = work.current().unwrap();
    let second = work.publish(Some(job(2, [0xff; 32])));
    let current = work.current().unwrap();
    assert!(!previous.consumed());

    work.consume_current(first);
    assert!(work.is_current(&current));
    assert!(!current.consumed());

    work.consume_current(second);
    assert!(current.consumed());
    assert!(work.current().is_none());
    assert!(!previous.consumed());
}

#[test]
fn epoch_retirement_releases_cursor_work_but_not_the_share_metadata() {
    let work = Work::default();
    let mut cursor = Cursor::default();
    work.publish(Some(job(1, [0xff; 32])));
    let active = cursor.job(&work).unwrap();
    let solution = active.solution(0, 0, 9, [0; 32]);

    let retired = work.retire().unwrap();
    drop(active);
    assert_eq!(retired.strong_count(), 1, "the cursor still owns the job");

    assert!(cursor.job(&work).is_none());
    assert_eq!(retired.strong_count(), 0, "shares do not retain TenQ data");
    assert_eq!(solution.job_id, "job");
}

#[test]
fn an_idle_device_starts_as_soon_as_work_is_published() {
    let work = Arc::new(Work::default());
    let idle = {
        let work = Arc::clone(&work);
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            work.wait_for_job(std::time::Duration::from_secs(30));
            started.elapsed()
        })
    };
    std::thread::sleep(std::time::Duration::from_millis(50));
    work.publish(Some(job(1, [0xff; 32])));
    let waited = idle.join().unwrap();
    assert!(waited < std::time::Duration::from_secs(10), "{waited:?}");

    let started = std::time::Instant::now();
    work.wait_for_job(std::time::Duration::from_secs(30));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "a published job never makes a device wait"
    );
}
