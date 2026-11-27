//! Uniform samples and the echelon basis that measures what they span.

use rayon::prelude::*;
use stwo::{
    core::fields::{
        FieldExpOps,
        m31::{BaseField, P},
        qm31::SecureField,
    },
    prover::{backend::simd::SimdBackend, poly::circle::CircleCoefficients},
};

use super::zero;

/// Uniform base field elements for the samples, from SplitMix64: 31 bits a draw, `P` refused.
pub(super) struct Uniform(u64);

impl Uniform {
    pub(super) fn new(stream: u64, index: usize) -> Self {
        Self(stream ^ (index as u64).wrapping_mul(0xd6e8_feb8_6659_fd93))
    }

    fn element(&mut self) -> BaseField {
        loop {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let value = ((z ^ (z >> 31)) >> 33) as u32;
            if value != P {
                return BaseField::from_u32_unchecked(value);
            }
        }
    }

    pub(super) fn polynomials(&mut self, log_size: u32) -> [CircleCoefficients<SimdBackend>; 4] {
        std::array::from_fn(|_| {
            CircleCoefficients::new((0..1_usize << log_size).map(|_| self.element()).collect())
        })
    }
}

/// Rows in echelon form over QM31: each starts with a one at its pivot, keeps only its entries from
/// there on, and is zero at the pivots of the rows before it.
#[derive(Default)]
pub(super) struct Echelon {
    rows: Vec<(usize, Vec<SecureField>)>,
}

impl Echelon {
    pub(super) fn rank(&self) -> usize {
        self.rows.len()
    }

    fn reduce(&self, from: usize, vector: &mut [SecureField]) {
        for (pivot, row) in &self.rows[from..] {
            let factor = vector[*pivot];
            if factor != zero() {
                for (value, entry) in vector[*pivot..].iter_mut().zip(row) {
                    *value -= factor * *entry;
                }
            }
        }
    }

    /// Adds the vectors of `batch` that are independent of the rows, and returns how many.
    pub(super) fn extend(
        &mut self,
        mut batch: Vec<Vec<SecureField>>,
        pool: &rayon::ThreadPool,
    ) -> usize {
        let known = self.rows.len();
        let basis = &*self;
        pool.install(|| {
            batch
                .par_iter_mut()
                .for_each(|vector| basis.reduce(0, vector))
        });
        let mut added = 0;
        for mut vector in batch {
            self.reduce(known, &mut vector);
            let Some(pivot) = vector.iter().position(|value| *value != zero()) else {
                continue;
            };
            let scale = vector[pivot].inverse();
            let row = vector[pivot..].iter().map(|value| *value * scale).collect();
            self.rows.push((pivot, row));
            added += 1;
        }
        added
    }
}
