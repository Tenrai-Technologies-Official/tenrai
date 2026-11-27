use crate::{
    job::{Job, Solution, Work},
    source::{build_threads, prepare},
    stats::Stats,
};
use anyhow::Result;
use tenrai_mining::{POW_PREIMAGE_BYTES, TenQContext, TenQMode};
use tenrai_primitives::Hash384;
use tenrai_traidag::{Network, RewardLock, WorkHeader};
use tokio::sync::mpsc;

const BENCHMARK_CHAIN: Hash384 = Hash384([0x42; 48]);

pub(crate) async fn run(
    network: Network,
    tenq_mode: TenQMode,
    work: &Work,
    found: &mut mpsc::Receiver<Solution>,
    stats: &Stats,
) -> Result<()> {
    stats.link(|link| {
        link.mode = "benchmark";
        link.network = Some(format!("{network:?}").to_lowercase());
    });
    let tenq =
        TenQContext::new(network, BENCHMARK_CHAIN, tenq_mode)?.with_build_threads(build_threads());
    let tenq = prepare(tenq, 1).await?;
    let job = Job::new(
        "benchmark".into(),
        synthetic_preimage(BENCHMARK_CHAIN, 1, RewardLock::key_mldsa65([4; 40])?)?,
        None,
        [0; 32],
        Vec::new(),
        tenq,
    );
    work.publish(Some(job));
    tracing::info!("benchmarking the {network:?} TenQ profile, stop with Ctrl+C");
    while found.recv().await.is_some() {}
    Ok(())
}

pub(crate) fn synthetic_preimage(
    chain_id: Hash384,
    marker: u8,
    payout: RewardLock,
) -> Result<[u8; POW_PREIMAGE_BYTES]> {
    let header = WorkHeader::new(
        chain_id,
        Hash384([marker; 48]),
        Hash384([2; 48]),
        Hash384([3; 48]),
        0,
        0,
        payout,
        [0; 32],
        [5; 32],
    )?;
    Ok(header.pow_preimage())
}
