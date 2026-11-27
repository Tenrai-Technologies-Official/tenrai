//! Native TSP-2 prover. Turn a local TRANSFER, ENTER or EXIT input into a Q1
//! proof for the corresponding verifier key.

pub use tenrai_tsp2_circuits::prover::{
    ENTER_INPUT_FORMAT, EXIT_INPUT_FORMAT, PROVER_INPUT_FORMAT,
};

/// Stack of the proving thread; building the circuit recurses deeply.
const PROVER_STACK_BYTES: usize = 64 << 20;

fn on_prover_thread(
    prove: impl FnOnce() -> Result<Vec<u8>, String> + Send,
) -> Result<Vec<u8>, String> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("tsp2-prover".into())
            .stack_size(PROVER_STACK_BYTES)
            .spawn_scoped(scope, prove)
            .map_err(|error| format!("the proving thread does not start: {error}"))?
            .join()
            .map_err(|_| "the prover stopped unexpectedly".to_owned())?
    })
}

/// Proves one transfer. Refuses an input whose notes do not open with its keys, whose values do not
/// balance, or whose statement differs from the one it builds.
pub fn prove_transfer(input: &[u8]) -> Result<Vec<u8>, String> {
    on_prover_thread(|| tenrai_tsp2_circuits::prover::prove_transfer(input))
}

/// Proves whichever statement `input` describes, by its format, with the same refusals before any
/// proof work.
pub fn prove(input: &[u8]) -> Result<Vec<u8>, String> {
    on_prover_thread(|| tenrai_tsp2_circuits::prover::prove(input))
}
