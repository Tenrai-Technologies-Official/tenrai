//! Verifier of the TSP-2 private proofs under the Q1 protocol of `crates/tsp2/circuits`.
//!
//! It holds no prover code and builds with the node's stable toolchain. Its only entry point is
//! [`Tsp2Verifier`]: one protocol, one pinned key per circuit ([`Tsp2Circuit`]), no profile
//! parameter, so that the unhardened profile, whose proofs reveal a function of the witness, cannot
//! be accepted through it. The AIR definitions are copies from `crates/tsp2/circuits`
//! (`tools/build_verifier_crate.py` there); `tests/compatibility.rs` checks proofs made there,
//! `tests/resources.rs` the heap one verification needs.

mod hash;
mod native;

pub use native::gates::release::{
    LARGEST_MEASURED_PROOF_BYTES, MAX_PROOF_BYTES, STATEMENT_DIGEST_BYTES, Tsp2Circuit,
    Tsp2Verifier, Tsp2VerifyError, VERIFIER_SCRATCH_BYTES, VERIFIER_WORK_UNITS,
};
