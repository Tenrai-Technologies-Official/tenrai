use super::*;
use crate::job::tests::job_in;
use tenrai_mining::TenQMode;
use tenrai_traidag::Network;

#[test]
fn gpu_timing_windows_distinguish_job_wait_and_backend_search() {
    let started = Instant::now();
    let mut timings = GpuTimings::new(started);
    timings.sample.job_wait += Duration::from_millis(410);
    timings.record_search(Duration::from_millis(15), 512, true);
    timings.record_search(Duration::from_millis(30), 512, true);
    timings.record_search(Duration::from_millis(10), 512, false);

    assert!(
        timings
            .completed_window(started + Duration::from_millis(999))
            .is_none()
    );
    let (elapsed, sample) = timings
        .completed_window(started + Duration::from_secs(1))
        .unwrap();
    assert_eq!(elapsed, Duration::from_secs(1));
    assert_eq!(sample.job_wait, Duration::from_millis(410));
    assert_eq!(sample.search, Duration::from_millis(55));
    assert_eq!(sample.max_search, Duration::from_millis(30));
    assert_eq!(sample.hashes, 1024);
    assert_eq!(sample.searches, 3);
    assert_eq!(sample.failed_searches, 1);

    timings.sample.job_wait += Duration::from_secs(1);
    let (_, sample) = timings
        .completed_window(started + Duration::from_secs(2))
        .unwrap();
    assert_eq!(sample.job_wait, Duration::from_secs(1));
    assert_eq!(sample.search, Duration::ZERO);
    assert_eq!(sample.hashes, 0);
    assert_eq!(sample.searches, 0);
    assert_eq!(sample.failed_searches, 0);
}

#[test]
fn gpu_duty_cycle_sets_the_period_between_batches() {
    let batch = Duration::from_millis(200);
    assert_eq!(batch_period(batch, 100), batch);
    assert_eq!(batch_period(batch, 10), Duration::from_secs(2));
    assert_eq!(batch_period(batch, 1), Duration::from_secs(20));
}

#[test]
fn automatic_batches_are_limited_by_block_target_and_buffer_budget() {
    use tenrai_mining::stratum::{ShareDifficulty, target_for};

    let card = auto_batch_max(11 << 30);
    let target = target_for(&ShareDifficulty::from_u64(62));
    assert!((1487..=1488).contains(&target_batch_max(&target, card, false)));
    assert_eq!(target_batch_max(&[0; 32], card, false), card);
    assert_eq!(
        target_batch_max(&[u8::MAX; 32], card, false),
        AUTO_MIN_BATCH
    );
    assert!(u64::from(card) * ATTEMPT_BYTES <= AUTO_BUFFER_BUDGET);
    assert!(auto_batch_max(2 << 30) < card);
}

#[test]
fn share_heavy_jobs_use_shorter_launches_without_limiting_the_block_batch() {
    use tenrai_mining::stratum::{ShareDifficulty, target_for};

    let share = target_for(&ShareDifficulty::from_u64(16));
    let block = target_for(&ShareDifficulty::from_u64(65_536));
    let batch = target_batch_max(&block, 8192, false);
    assert!(batch > target_batch_max(&share, 8192, false));
    assert_eq!(batch_time(&share, batch), SHARE_BATCH_TIME);
    assert_eq!(batch_time(&share, 512), TARGET_BATCH_TIME);
    assert_eq!(batch_time(&block, batch), TARGET_BATCH_TIME);
}

#[test]
fn single_block_jobs_use_smaller_batches_at_the_same_network_difficulty() {
    use tenrai_mining::stratum::{ShareDifficulty, target_for};
    let block = target_for(&ShareDifficulty::from_u64(1000));
    let share = target_for(&ShareDifficulty::from_u64(16));
    let memory_max = 32_768;
    let single = target_batch_max(&block, memory_max, true);
    let reusable = target_batch_max(&block, memory_max, false);
    assert!((1999..=2000).contains(&single));
    assert!((23_999..=24_000).contains(&reusable));
    assert_eq!(batch_time(&share, single), SHARE_BATCH_TIME);
    assert_eq!(batch_time(&block, single), TARGET_BATCH_TIME);
    assert_eq!(target_batch_max(&block, 1024, true), 1024);
}

#[test]
fn block_candidates_reach_verification_when_a_batch_has_many_shares() {
    let mut found: Vec<_> = (0..MAX_FINDS as u64)
        .map(|counter| (counter, [0xff; 32]))
        .collect();
    let block = (MAX_FINDS as u64, [0; 32]);
    found.push(block);

    let mut selected = block_first(&found, &[0; 32]).take(MAX_FINDS);
    assert_eq!(selected.next(), Some(block));
    assert_eq!(selected.count(), MAX_FINDS - 1);
}

#[test]
fn allocation_backoff_distinguishes_driver_failures_from_other_errors() {
    let opencl = anyhow::Error::new(ClError(CL_MEM_OBJECT_ALLOCATION_FAILURE))
        .context("cannot allocate a batch");
    let cuda = anyhow::Error::new(DriverError(CUDA_ERROR_OUT_OF_MEMORY))
        .context("cannot allocate a batch");
    assert!(memory_pressure(&opencl));
    assert!(memory_pressure(&cuda));
    assert!(!memory_pressure(&anyhow::anyhow!(
        "kernel verification failed"
    )));
}

fn matches_the_cpu(backend: Box<dyn Backend>, network: Network) {
    matches_the_cpu_in(backend, network, TenQMode::Full);
}

fn matches_the_cpu_in(mut backend: Box<dyn Backend>, network: Network, mode: TenQMode) {
    let job = job_in(network, mode, 3, [u8::MAX; 32]);
    let unit = gpu_unit(0);
    let base = job.preimage_for(unit, 0);
    backend.load_epoch(&job.tenq).unwrap();
    for start in [0, 1, 12_345, u64::MAX - 1] {
        let found = backend.search(&base, &[u8::MAX; 32], start, 1).unwrap();
        assert_eq!(found, vec![(start, job.value(unit, start).unwrap())]);
    }
    let mut target = [u8::MAX; 32];
    target[0] = 0x0f;
    let expected: Vec<_> = (1_000..5_096)
        .filter_map(|counter| {
            let value = job.value(unit, counter).unwrap();
            (value <= target).then_some((counter, value))
        })
        .collect();
    assert!(expected.len() > 1);
    assert_eq!(
        backend.search(&base, &target, 1_000, 4_096).unwrap(),
        expected
    );
    assert!(backend.search(&base, &[0; 32], 0, 256).unwrap().is_empty());
}

fn opencl_backend() -> Option<Box<dyn Backend>> {
    let position = opencl::list().first()?.position;
    Some(boxed(
        opencl::OpenCl::new(position, Api::OpenCl12, false).unwrap(),
    ))
}

fn cuda_backend() -> Option<Box<dyn Backend>> {
    let ordinal = cuda::list().first()?.position;
    Some(boxed(cuda::Cuda::new(ordinal, false).unwrap()))
}

#[test]
fn opencl_light_matches_the_cpu() {
    let Some(found) = opencl::list().into_iter().next() else {
        return eprintln!("no OpenCL GPU on this machine");
    };
    let backend = opencl::OpenCl::new(found.position, Api::OpenCl12, true).unwrap();
    matches_the_cpu_in(boxed(backend), Network::Development, TenQMode::Light);
}

#[test]
fn the_opencl_3_0_light_kernel_matches_the_cpu_with_emulated_sub_groups() {
    let Some(found) = opencl::list().into_iter().next() else {
        return eprintln!("no OpenCL GPU on this machine");
    };
    let device = opencl::device(found.position).unwrap();
    let backend = opencl::OpenCl::build(
        &device,
        "-cl-std=CL3.0 -DTENQ_SUBGROUPS=1 -DTENQ_EMULATE_SUBGROUPS=1",
        true,
    )
    .unwrap();
    matches_the_cpu_in(boxed(backend), Network::Development, TenQMode::Light);
}

#[test]
fn cuda_light_matches_the_cpu() {
    let Some(found) = cuda::list().into_iter().next() else {
        return eprintln!("no CUDA GPU on this machine");
    };
    let backend = cuda::Cuda::new(found.position, true).unwrap();
    matches_the_cpu_in(boxed(backend), Network::Development, TenQMode::Light);
}

#[test]
fn opencl_matches_the_cpu() {
    match opencl_backend() {
        Some(backend) => matches_the_cpu(backend, Network::Development),
        None => eprintln!("no OpenCL GPU on this machine"),
    }
}

fn opencl_in_four_parts(network: Network) -> Option<Box<dyn Backend>> {
    let position = opencl::list().first()?.position;
    let profile = tenrai_traidag::consensus_profile::canonical::tenq(network).id();
    let bytes = tenq::tenq::dataset_words(profile).unwrap() as u64 * 4;
    let mut backend = opencl::OpenCl::new(position, Api::OpenCl12, false).unwrap();
    backend.max_alloc = bytes / 4;
    Some(boxed(backend))
}

#[test]
fn opencl_matches_the_cpu_with_the_dataset_in_four_parts() {
    match opencl_in_four_parts(Network::Development) {
        Some(backend) => matches_the_cpu(backend, Network::Development),
        None => eprintln!("no OpenCL GPU on this machine"),
    }
}

#[test]
fn the_dataset_is_split_until_each_part_fits() {
    let dataset: u64 = 2 << 30;
    assert_eq!(opencl::dataset_parts(dataset, 11 << 28).unwrap(), 1);
    assert_eq!(opencl::dataset_parts(dataset, dataset).unwrap(), 1);
    assert_eq!(opencl::dataset_parts(dataset, dataset - 1).unwrap(), 2);
    assert_eq!(opencl::dataset_parts(dataset, 3 << 28).unwrap(), 4);
    assert!(opencl::dataset_parts(dataset, 1 << 28).is_err());
}

#[test]
fn the_opencl_3_0_kernel_matches_the_cpu_with_emulated_sub_groups() {
    let Some(found) = opencl::list().into_iter().next() else {
        return eprintln!("no OpenCL GPU on this machine");
    };
    let device = opencl::device(found.position).unwrap();
    let backend = opencl::OpenCl::build(
        &device,
        "-cl-std=CL3.0 -DTENQ_SUBGROUPS=1 -DTENQ_EMULATE_SUBGROUPS=1",
        false,
    )
    .unwrap();
    matches_the_cpu(boxed(backend), Network::Development);
}

#[test]
fn opencl_3_0_runs_where_the_driver_allows_it_and_is_refused_elsewhere() {
    let Some(found) = opencl::list().into_iter().next() else {
        return eprintln!("no OpenCL GPU on this machine");
    };
    match opencl::OpenCl::new(found.position, Api::OpenCl3, false) {
        Ok(backend) => matches_the_cpu(boxed(backend), Network::Development),
        Err(error) => {
            assert_eq!(found.api, Api::OpenCl12);
            assert!(
                error.to_string().starts_with("this device has no "),
                "{error:#}"
            );
        }
    }
}

#[test]
fn cuda_matches_the_cpu() {
    match cuda_backend() {
        Some(backend) => matches_the_cpu(backend, Network::Development),
        None => eprintln!("no CUDA GPU on this machine"),
    }
}

/// An epoch without dataset, as when memory had no room for it, then one with it.
fn follows_the_dataset(mut backend: Box<dyn Backend>) {
    for mode in [TenQMode::Light, TenQMode::Full] {
        let job = job_in(Network::Development, mode, 3, [u8::MAX; 32]);
        let unit = gpu_unit(0);
        backend.load_epoch(&job.tenq).unwrap();
        for start in [0, 12_345] {
            let found = backend
                .search(&job.preimage_for(unit, 0), &[u8::MAX; 32], start, 1)
                .unwrap();
            assert_eq!(found, vec![(start, job.value(unit, start).unwrap())]);
        }
    }
}

#[test]
fn a_full_opencl_backend_hashes_from_the_cache_while_an_epoch_has_no_dataset() {
    match opencl_backend() {
        Some(backend) => follows_the_dataset(backend),
        None => eprintln!("no OpenCL GPU on this machine"),
    }
}

#[test]
fn a_full_cuda_backend_hashes_from_the_cache_while_an_epoch_has_no_dataset() {
    match cuda_backend() {
        Some(backend) => follows_the_dataset(backend),
        None => eprintln!("no CUDA GPU on this machine"),
    }
}

#[test]
#[ignore = "builds the 2 GiB production dataset; run with --release --ignored"]
fn opencl_matches_the_cpu_on_the_production_profile() {
    matches_the_cpu(opencl_backend().expect("an OpenCL GPU"), Network::Mainnet);
}

#[test]
#[ignore = "builds the 2 GiB production dataset; run with --release --ignored"]
fn opencl_matches_the_cpu_on_the_production_profile_in_four_parts() {
    let backend = opencl_in_four_parts(Network::Mainnet).expect("an OpenCL GPU");
    matches_the_cpu(backend, Network::Mainnet);
}

#[test]
#[ignore = "builds the 2 GiB production dataset; run with --release --ignored"]
fn cuda_matches_the_cpu_on_the_production_profile() {
    matches_the_cpu(cuda_backend().expect("a CUDA GPU"), Network::Mainnet);
}

#[test]
fn kernels_are_self_contained() {
    let epoch = tenq::tenq::epoch_seed(tenq::tenq::PROFILE_TEST, &[7; 48], 3).unwrap();
    for source in [
        tenq::kernels::cuda_source(&epoch),
        tenq::kernels::opencl_source(&epoch),
    ] {
        assert!(!source.contains("#include \"tenq_templates.h\""));
        assert!(source.contains("#define TENQ_TEMPLATES"));
        assert!(source.contains("TENQ_TEMPLATES(r, salt, tpl)"));
        assert!(source.contains("#define HPB 4"));
        assert!(source.contains("#define FINAL_GROUP 128"));
    }
}

#[test]
fn final_words_are_decoded_in_the_consensus_byte_order() {
    let words = [
        0x0302_0100,
        0x0706_0504,
        0x0b0a_0908,
        0x0f0e_0d0c,
        0x1312_1110,
        0x1716_1514,
        0x1b1a_1918,
        0x1f1e_1d1c,
    ];
    assert_eq!(
        finds_words(&words, &[u8::MAX; 32], 9),
        vec![(
            9,
            [
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                23, 24, 25, 26, 27, 28, 29, 30, 31,
            ],
        )]
    );
}

#[test]
fn gpu_arguments_carry_the_engine_midstates() {
    let preimage = [0x5a; POW_PREIMAGE_BYTES];
    let (mid, tail) = tenq::tenq::attempt_midstate(&preimage);
    let job = attempt_job(&preimage);
    assert_eq!(&job[..25], &mid);
    assert_eq!(&job[25..], &tail);

    let [lane, final_state] = tenq::tenq::cshake_prefix_states();
    let prefixes = prefix_states();
    assert_eq!(&prefixes[..25], &lane);
    assert_eq!(&prefixes[25..], &final_state);
    assert_eq!(ATTEMPT_SEED_WORDS, 16);
    assert_eq!(ATTEMPT_WORDS, 16 + 32 * 16 + 32 * 8);
    assert_eq!(HASHES_PER_SEARCH_GROUP, 4);
    assert_eq!(FINAL_GROUP_SIZE, 128);
}

#[test]
fn every_value_at_or_under_the_target_is_a_find() {
    let mut words = vec![u32::MAX; 4 * 8];
    words[8] = 0xffff_ff10;
    words[24..].fill(0x2020_2020);
    let target = [0x20; 32];
    let mut second = [0xff; 32];
    second[0] = 0x10;
    assert_eq!(
        finds_words(&words, &target, u64::MAX - 1),
        vec![(u64::MAX, second), (1, [0x20; 32])]
    );
}
