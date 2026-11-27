use circuit_verifier::relations::CommonLookupElements;
use stwo::{
    core::fields::{
        m31::{BaseField, M31, P},
        qm31::SecureField,
    },
    prover::{
        backend::simd::{
            SimdBackend,
            m31::{LOG_N_LANES, PackedM31},
            qm31::PackedSecureField,
        },
        poly::{BitReversedOrder, circle::CircleEvaluation},
    },
};
use stwo_constraint_framework::{
    EvalAtRow, FrameworkEval, LogupTraceGenerator, Relation, RelationEntry,
    preprocessed_columns::PreProcessedColumnId,
};

use super::{GATE_RELATION_ID, column_id, trace::storage_index};

type Evaluation = CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>;

pub(crate) const PROVIDER_ADDRESS: &str = "native_sha512_provider_address";
pub(crate) const PROVIDER_NUMERATOR: &str = "native_sha512_provider_numerator";

/// Test stand-in for circuit's Gate relation: one scalar variable per row.
pub(crate) struct GateProviderEval {
    pub(crate) log_size: u32,
    pub(crate) lookup_elements: CommonLookupElements,
}

impl FrameworkEval for GateProviderEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 2
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let address = eval.get_preprocessed_column(column_id(PROVIDER_ADDRESS));
        let numerator = eval.get_preprocessed_column(column_id(PROVIDER_NUMERATOR));
        let value = eval.next_trace_mask();
        let entry = [
            E::F::from(M31::from(GATE_RELATION_ID)),
            address,
            value,
            E::F::from(M31::from(0_u32)),
            E::F::from(M31::from(0_u32)),
            E::F::from(M31::from(0_u32)),
        ];
        eval.add_to_relation(RelationEntry::new(
            &self.lookup_elements,
            E::EF::from(numerator),
            &entry,
        ));
        eval.finalize_logup();
        eval
    }
}

/// One provided variable: its address, scalar value and signed multiplicity.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProvidedVar {
    pub(crate) address: u32,
    pub(crate) value: u32,
    pub(crate) yields: u32,
}

pub(crate) fn provider_log_size(vars: &[ProvidedVar]) -> u32 {
    vars.len().next_power_of_two().ilog2().max(LOG_N_LANES)
}

pub(crate) fn provider_preprocessed(
    vars: &[ProvidedVar],
    log_size: u32,
) -> Vec<(PreProcessedColumnId, Evaluation)> {
    let rows = 1 << log_size;
    let mut address = vec![0_u32; rows];
    let mut numerator = vec![0_u32; rows];
    for (row, var) in vars.iter().enumerate() {
        let index = storage_index(row, log_size);
        address[index] = var.address;
        numerator[index] = if var.yields == 0 { 0 } else { P - var.yields };
    }
    let columns = super::trace::to_evaluations(log_size, &[address, numerator]);
    vec![column_id(PROVIDER_ADDRESS), column_id(PROVIDER_NUMERATOR)]
        .into_iter()
        .zip(columns)
        .collect()
}

pub(crate) fn provider_base(vars: &[ProvidedVar], log_size: u32) -> Vec<u32> {
    let mut values = vec![0_u32; 1 << log_size];
    for (row, var) in vars.iter().enumerate() {
        values[storage_index(row, log_size)] = var.value;
    }
    values
}

pub(crate) fn provider_interaction(
    values: &[u32],
    preprocessed: &[(PreProcessedColumnId, Evaluation)],
    log_size: u32,
    lookup_elements: &CommonLookupElements,
) -> (Vec<Evaluation>, SecureField) {
    let gate = PackedM31::broadcast(M31::from(GATE_RELATION_ID));
    let mut generator = LogupTraceGenerator::new(log_size);
    let mut column = generator.new_col();
    for vec_row in 0..1 << (log_size - LOG_N_LANES) {
        let value = PackedM31::from_array(std::array::from_fn(|lane| {
            M31::from_u32_unchecked(values[vec_row * 16 + lane])
        }));
        let entry = [
            gate,
            preprocessed[0].1.values.data[vec_row],
            value,
            PackedM31::broadcast(M31::from(0_u32)),
            PackedM31::broadcast(M31::from(0_u32)),
            PackedM31::broadcast(M31::from(0_u32)),
        ];
        let denom: PackedSecureField =
            Relation::<PackedM31, PackedSecureField>::combine(lookup_elements, &entry);
        column.write_frac(
            vec_row,
            preprocessed[1].1.values.data[vec_row].into(),
            denom,
        );
    }
    column.finalize_col();
    generator.finalize_last()
}
