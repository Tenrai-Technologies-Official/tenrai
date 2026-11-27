use super::compact_work::LiveWork;
use super::host::{Acceptance, LiveWorkAdmission, NodeHost};
use super::metrics::MessageClass;
use super::saturated::{Corpus, QUORUM, SPENDERS, prepare_cached};
use super::saturated_run::nodes;
use crate::chain::follow::RawWorkPayload;
use std::time::{Duration, Instant};
use tenrai_traidag::Network;

const TRANSACTIONS_PER_WORK: usize = 10;
const MAX_DEFERRED_RETRIES: usize = 64;

#[derive(Clone, Copy)]
struct Profile {
    label: &'static str,
    network: Network,
    cuts: usize,
    blocks_per_cut: usize,
    cut_millis: u64,
}

const PROFILES: [Profile; 2] = [
    Profile {
        label: "release profile",
        network: Network::Testnet,
        cuts: 24,
        blocks_per_cut: 125,
        cut_millis: 2_500,
    },
    Profile {
        label: "testnet100",
        network: Network::Testnet100,
        cuts: 40,
        blocks_per_cut: 150,
        cut_millis: 1_500,
    },
];

#[derive(Default)]
struct AdmissionReport {
    accepted: usize,
    known: usize,
    deferred: usize,
    rejected: usize,
    exhausted: usize,
    peak_pool: usize,
    peak_queue: usize,
    missed_cadence: usize,
    admission_micros: Vec<u128>,
    cut_micros: Vec<u128>,
}

impl Profile {
    fn shape(self) -> Corpus {
        Corpus {
            network: self.network,
            spenders: SPENDERS,
            cuts: self.cuts,
            blocks_per_cut: self.blocks_per_cut,
            per_body: TRANSACTIONS_PER_WORK,
        }
    }

    fn work_per_second(self) -> u64 {
        u64::try_from(self.blocks_per_cut)
            .expect("work count fits u64")
            .saturating_mul(1_000)
            / self.cut_millis
    }

    fn transactions_per_second(self) -> u64 {
        self.work_per_second()
            .saturating_mul(TRANSACTIONS_PER_WORK as u64)
    }

    fn cut_duration(self) -> Duration {
        Duration::from_millis(self.cut_millis)
    }
}

fn record_backlog(node: &NodeHost, report: &mut AdmissionReport) {
    let engine = node.shared_engine();
    let engine = engine
        .read()
        .expect("measurement node lock remains available");
    report.peak_pool = report.peak_pool.max(engine.pool().len());
    report.peak_queue = report.peak_queue.max(engine.queue().entries().len());
}

fn verify_batch(
    node: &NodeHost,
    profile: Profile,
    prepared: &super::saturated::Prepared,
) -> Vec<u128> {
    let batch = prepared
        .batches
        .first()
        .expect("prepared corpus has a batch");
    assert_eq!(batch.work.len(), profile.blocks_per_cut);

    let engine = node.shared_engine();
    let mut engine = engine
        .write()
        .expect("measurement node lock remains available");
    batch
        .work
        .iter()
        .map(|(header, body)| {
            let started = Instant::now();
            engine
                .pool_mut()
                .verify_raw_at(batch.registration_height, header.clone(), body.clone())
                .expect("prepared work verifies through the real pool");
            started.elapsed().as_micros()
        })
        .collect()
}

async fn admit_one(node: &NodeHost, raw: RawWorkPayload, report: &mut AdmissionReport) -> bool {
    let started = Instant::now();
    let mut pending = LiveWork::from(raw);
    for attempt in 0..=MAX_DEFERRED_RETRIES {
        match node.try_submit_live_work(pending) {
            LiveWorkAdmission::Accepted(Acceptance::Accepted) => {
                report.accepted += 1;
                report.admission_micros.push(started.elapsed().as_micros());
                record_backlog(node, report);
                return true;
            }
            LiveWorkAdmission::Accepted(Acceptance::Known) => {
                report.known += 1;
                report.admission_micros.push(started.elapsed().as_micros());
                record_backlog(node, report);
                return true;
            }
            LiveWorkAdmission::Busy(work) | LiveWorkAdmission::Early(work) => {
                report.deferred += 1;
                if attempt == MAX_DEFERRED_RETRIES {
                    report.exhausted += 1;
                    return false;
                }
                pending = work;
                tokio::task::yield_now().await;
            }
            LiveWorkAdmission::Incomplete(_) => unreachable!("a full block lacks no transaction"),
            LiveWorkAdmission::Rejected(_) => {
                report.rejected += 1;
                report.admission_micros.push(started.elapsed().as_micros());
                record_backlog(node, report);
                return false;
            }
        }
    }
    unreachable!("the bounded retry loop always returns");
}

async fn drive(
    node: &NodeHost,
    profile: Profile,
    prepared: &super::saturated::Prepared,
) -> AdmissionReport {
    let mut report = AdmissionReport::default();
    let started = Instant::now();

    for (cut_index, batch) in prepared.batches.iter().enumerate() {
        assert_eq!(batch.work.len(), profile.blocks_per_cut);
        let cut_started = Instant::now();
        let spacing = profile
            .cut_duration()
            .checked_div(u32::try_from(batch.work.len()).expect("batch length fits u32"))
            .expect("work block interval is non-zero");

        for (index, (header, body)) in batch.work.iter().enumerate() {
            assert!(
                admit_one(
                    node,
                    RawWorkPayload {
                        header: header.clone(),
                        body: body.clone(),
                    },
                    &mut report,
                )
                .await,
                "prepared work must enter the live pool"
            );
            let due = cut_started + spacing * (u32::try_from(index + 1).expect("index fits u32"));
            if let Some(wait) = due.checked_duration_since(Instant::now()) {
                tokio::time::sleep(wait).await;
            }
        }

        let cut_started = Instant::now();
        node.produce().expect("prepared batch produces a cut");
        report.cut_micros.push(cut_started.elapsed().as_micros());
        record_backlog(node, &mut report);

        let due = started
            + profile.cut_duration() * (u32::try_from(cut_index + 1).expect("index fits u32"));
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            tokio::time::sleep(wait).await;
        } else {
            report.missed_cadence += 1;
        }
    }

    report
}

fn percentile(sorted: &[u128], hundredths: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    let index = (sorted.len() * hundredths / 100).min(sorted.len() - 1);
    sorted[index]
}

fn print_latency(label: &str, values: &[u128]) {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    println!(
        "  {label:<24} p50 {:>8} us  p95 {:>8} us  p99 {:>8} us  n {}",
        percentile(&sorted, 50),
        percentile(&sorted, 95),
        percentile(&sorted, 99),
        sorted.len(),
    );
}

fn print_report(
    profile: Profile,
    verification: &[u128],
    report: &AdmissionReport,
    node: &NodeHost,
) {
    let metrics = node.metrics();
    let work = metrics.work();
    let elapsed_blocks = report.accepted.saturating_add(report.known);
    println!(
        "\n{}: {} BPS / {} TPS / {} ms cut",
        profile.label,
        profile.work_per_second(),
        profile.transactions_per_second(),
        profile.cut_millis,
    );
    print_latency("raw verification", verification);
    print_latency("live admission", &report.admission_micros);
    print_latency("cut production", &report.cut_micros);
    println!(
        "  admitted {}/{}  known {}  deferred {}  rejected {}  exhausted {}",
        elapsed_blocks,
        profile.cuts * profile.blocks_per_cut,
        report.known,
        report.deferred,
        report.rejected,
        report.exhausted,
    );
    println!(
        "  pool peak {}  queue peak {}  missed cuts {}",
        report.peak_pool, report.peak_queue, report.missed_cadence,
    );
    println!(
        "  host work unique {} duplicate {}  swarm deferrals {} busy {}",
        work.unique,
        work.duplicate,
        metrics.deferred(MessageClass::WorkBody),
        metrics.rejected_busy(MessageClass::WorkBody),
    );
}

fn run_profile(profile: Profile) {
    let prepared = prepare_cached(profile.shape());
    let nodes = nodes(&prepared, 1, QUORUM);
    let node = nodes.first().expect("measurement node exists");
    let verification = verify_batch(&node.host, profile, &prepared);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("measurement runtime starts");
    let report = runtime.block_on(drive(&node.host, profile, &prepared));
    runtime.shutdown_timeout(Duration::from_secs(5));

    print_report(profile, &verification, &report, &node.host);
    assert_eq!(report.rejected, 0, "valid corpus work was rejected");
    assert_eq!(report.exhausted, 0, "live admission stayed busy");
    assert_eq!(report.known, 0, "the corpus repeats a work block");
    assert_eq!(report.accepted, profile.cuts * profile.blocks_per_cut);
    assert_eq!(
        node.host.head().expect("measurement head exists").height(),
        prepared
            .batches
            .last()
            .expect("prepared corpus has a batch")
            .registration_height,
        "every paced batch finalized once"
    );

    let paths: Vec<_> = nodes.iter().map(|entry| entry.path.clone()).collect();
    drop(nodes);
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
    let _ = std::fs::remove_dir_all(&prepared.image);
}

#[test]
fn observation_profiles_cover_one_minute_at_their_exact_rates() {
    for profile in PROFILES {
        assert_eq!(
            u64::try_from(profile.blocks_per_cut).expect("work count fits u64") * 1_000,
            profile.work_per_second() * profile.cut_millis,
        );
        assert_eq!(profile.cuts as u64 * profile.cut_millis, 60_000);
        assert_eq!(
            profile.transactions_per_second(),
            profile.work_per_second() * TRANSACTIONS_PER_WORK as u64,
        );
    }
}

#[test]
#[ignore = "measurement; run with --release --ignored --nocapture --test-threads=1"]
fn daa_observation_paths() {
    for profile in PROFILES {
        run_profile(profile);
    }
}
