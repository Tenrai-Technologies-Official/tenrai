use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use circuit_common::{
    N_RESERVED,
    finalize::pad_context,
    preprocessed::{PersistentPreprocessedCircuit, PreprocessedCircuit},
};
use circuit_prover::{
    persistent_preprocessed_tree::PersistentPreprocessedPcsTreeFor,
    prover::{
        PersistentPreprocessedTraceSource, prove_circuit_assignment_with_local_preprocessed_root,
        prove_circuit_with_precompute, prove_circuit_with_precompute_and_paged_preprocessed_lde,
    },
};
use circuits::{
    context::{Context, FinalizedContext},
    eval,
    ops::guess,
};
use stwo::{
    core::fri::FriConfig,
    core::utils::MaybeOwned,
    prover::{
        backend::{Column, simd::column::BaseColumn},
        vcs_lifted::prover::MerkleProverLifted,
    },
    tracing::SpanAccumulator,
};
use tracing_subscriber::layer::SubscriberExt;

use super::*;

mod metrics;
mod pcs;
mod persistent;

fn temporary_persistent_tree_root() -> PathBuf {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("the circuits crate is under crates/tsp2");
    workspace_root
        .join("target")
        .join("tsp2-test-tmp")
        .join(format!(
            "tsp2-shake256-384-persistent-pcs-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ))
}

fn small_persistent_pcs_topology() -> FinalizedContext<NoValue> {
    let mut context = Context::<NoValue>::new(N_RESERVED);
    let left = guess(&mut context, NoValue);
    let right = guess(&mut context, NoValue);
    let sum = eval!(&mut context, (left) + (right));
    context.set_outputs(&[sum; N_RESERVED]);
    context.finalize(false)
}

fn small_persistent_pcs_config(trace_log_size: u32) -> PcsConfig {
    // This structural parity regression uses a bounded test configuration. It exercises the SHAKE
    // Merkle/transcript and persistent PCS code but says nothing about the TSP-2 parameters.
    PcsConfig::from_fri_and_trace_size(FriConfig::new(0, 0, 1, 1, 1), trace_log_size)
}

#[derive(Clone, Debug, Default)]
struct IncompatibleShake256384PersistentMerkleCodec;

impl PersistentMerkleHashCodec for IncompatibleShake256384PersistentMerkleCodec {
    type MerkleHasher = Shake256384MerkleHasher;

    const IDENTIFIER: &'static [u8] = b"TSP2/SHAKE256-384-LiftedM31/Incompatible-Test";
    const HASH_BYTES: usize = SHAKE256_384_DIGEST_BYTES;

    fn encode_hash(hash: &Shake256384Hash) -> Vec<u8> {
        <Shake256384PersistentMerkleCodec as PersistentMerkleHashCodec>::encode_hash(hash)
    }

    fn decode_hash(bytes: &[u8]) -> Result<Shake256384Hash, PersistentMerkleTreeError> {
        <Shake256384PersistentMerkleCodec as PersistentMerkleHashCodec>::decode_hash(bytes)
    }
}

fn preprocessed_tree(
    preprocessed: &PreprocessedCircuit,
    config: PcsConfig,
    twiddles: &stwo::prover::poly::twiddles::TwiddleTree<SimdBackend>,
    pool: &BaseColumnPool<SimdBackend>,
) -> CommitmentTreeProver<SimdBackend, Shake256384MerkleChannel> {
    let trace = preprocessed.preprocessed_trace.get_trace::<SimdBackend>();
    let polynomials = SimdBackend::interpolate_columns(trace, twiddles);
    CommitmentTreeProver::<SimdBackend, Shake256384MerkleChannel>::new(
        polynomials,
        config.fri_config.log_blowup_factor,
        twiddles,
        true,
        config.preprocessed_lifting_log_size,
        pool,
    )
}

fn collect_prover_phase_metrics<T>(operation: impl FnOnce() -> T) -> (T, String) {
    let accumulator = SpanAccumulator::default();
    let subscriber = tracing_subscriber::Registry::default().with(accumulator.clone());
    let dispatch = tracing::Dispatch::new(subscriber);
    let result = tracing::dispatcher::with_default(&dispatch, operation);
    (result, accumulator.export_csv())
}

fn measure_phase<T>(name: &str, operation: impl FnOnce() -> T) -> T {
    eprintln!("TSP2_PHASE_BEGIN name={name}");
    let started = Instant::now();
    let result = operation();
    eprintln!(
        "TSP2_PHASE_END name={name} elapsed_ms={}",
        started.elapsed().as_millis()
    );
    result
}
