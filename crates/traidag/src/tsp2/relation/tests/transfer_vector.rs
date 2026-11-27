//! The node builds it here from its own chain state: two source notes in its note tree, two
//! recipient records in its registry, a Q1-sized resource schedule, and two outputs sealed with
//! fixed randomness, to a receiver and back to the sender. All key material is public test data.

use super::*;
use crate::tsp2::capsule::TSP2_CAPSULE_BYTES;
use crate::tsp2::prover_input::{
    Tsp2ProverOutput, Tsp2ProverRecipient, Tsp2ProverSource, tsp2_prover_input,
};
use tenrai_primitives::SpendLock;

mod class_cut;
mod class_vectors;
mod cut_transition;

mod vector;
use vector::*;
mod wallet;
use wallet::*;

/// Fixed randomness, by request: `(length, marker)` fills one request.
struct MarkerRng {
    steps: &'static [(usize, u8)],
    call: usize,
}

impl MarkerRng {
    const fn new(steps: &'static [(usize, u8)]) -> Self {
        Self { steps, call: 0 }
    }
}

impl RngCore for MarkerRng {
    fn next_u32(&mut self) -> u32 {
        panic!("the transfer vector uses fixed-width randomness only")
    }

    fn next_u64(&mut self) -> u64 {
        panic!("the transfer vector uses fixed-width randomness only")
    }

    fn fill_bytes(&mut self, output: &mut [u8]) {
        let (length, marker) = self.steps[self.call];
        assert_eq!(output.len(), length, "randomness request {}", self.call);
        output.fill(marker);
        self.call += 1;
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(output);
        Ok(())
    }
}

impl CryptoRng for MarkerRng {}

impl TransferFixture {
    fn capsules(&self) -> [Tsp2Capsule; 2] {
        [
            self.outputs[0].capsule.clone(),
            self.outputs[1].capsule.clone(),
        ]
    }
}
