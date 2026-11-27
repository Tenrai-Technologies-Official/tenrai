use stwo::core::fields::m31::M31;
use stwo_constraint_framework::{EvalAtRow, FrameworkEval};

use crate::{
    native::lookups::{Lookups, add_fractions},
    native::sha512::column_id,
};

pub(crate) const SINK_PREPROCESSED: [&str; 3] = [
    "native_sink_relation",
    "native_sink_addr",
    "native_sink_sign",
];
pub(crate) const SINK_BASE_COLUMNS: usize = 5;
pub(crate) const SINK_INTERACTION_COLUMNS: usize = 4;

/// Cancels the fractions of the converted pairs of all other components.
pub(crate) struct SinkEval {
    pub(crate) log_size: u32,
    pub(crate) lookups: Lookups,
}

impl FrameworkEval for SinkEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 2
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let [relation, address, sign] =
            SINK_PREPROCESSED.map(|name| eval.get_preprocessed_column(column_id(name)));
        let [value, c0, c1, c2, c3] = std::array::from_fn(|_| eval.next_trace_mask());
        let none = || E::F::from(M31::from(0_u32));
        let numerator = E::combine_ef([c0, c1, c2, c3]) * sign;
        let fractions = [(
            numerator,
            [relation, address, value, none(), none(), none()],
        )];
        add_fractions(&mut eval, &self.lookups, &fractions, 1);
        eval
    }
}
