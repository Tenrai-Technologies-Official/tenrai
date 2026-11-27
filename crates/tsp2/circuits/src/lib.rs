//! Circuits and proving protocol of TSP-2 private transfers.
//!
//! The crate stays outside the node, wallet and wire dependency graphs: the node verifies through
//! `tsp2-verifier`, the wallets prove through `tsp2-prover`.

#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "Unit tests exercise reference gadgets outside the prover paths."
    )
)]
// The tests walk several tables by one row index.
#![cfg_attr(test, allow(clippy::needless_range_loop))]

mod balance;
mod capsule;
mod cost_trace;
mod hash;
mod mlkem768;
mod native;
pub mod proof_profile;
pub mod prover;
mod relation;
#[cfg(test)]
mod tests;

#[cfg(test)]
#[global_allocator]
static TEST_ALLOCATOR: tests::memory_profile::TrackingAllocator =
    tests::memory_profile::TrackingAllocator::new();
