use std::ops::{Index, IndexMut, Range};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use circuits::circuit::{
    Add, AddGates, BlakeGGate, ChunkedGates, Circuit, EqGates, Gate, GateSpillCodec, M31ToU32, Mul,
    MulGates, Output, Permutation, PointwiseMul, Sub, SubGates, TripleXor,
};
use circuits::context::FinalizedContext;
use circuits::ivalue::IValue;
use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use itertools::{chain, zip_eq};
#[cfg(feature = "prover")]
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::m31::P;
#[cfg(feature = "prover")]
use stwo::core::poly::circle::CanonicCoset;
#[cfg(feature = "prover")]
use stwo::core::vcs::blake2_hash::Blake2sHash;
#[cfg(feature = "prover")]
use stwo::core::vcs_lifted::blake2_merkle::Blake2sM31MerkleChannel;
#[cfg(feature = "prover")]
use stwo::prover::CommitmentTreeProver;
#[cfg(feature = "prover")]
use stwo::prover::backend::simd::SimdBackend;
#[cfg(feature = "prover")]
use stwo::prover::backend::simd::m31::PackedM31;
#[cfg(feature = "prover")]
use stwo::prover::backend::{Backend, Col, Column};
#[cfg(feature = "prover")]
use stwo::prover::mempool::BaseColumnPool;
#[cfg(feature = "prover")]
use stwo::prover::poly::BitReversedOrder;
#[cfg(feature = "prover")]
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
pub use stwo_cairo_common::preprocessed_columns::blake::BLAKE_SIGMA;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

#[cfg(feature = "prover")]
use crate::N_LANES;
use crate::Qm31OpsTraceGenerator;
use crate::finalize::{ComponentSizes, compute_padded_sizes, pad_context, raw_component_sizes};

#[path = "preprocessed/persistent_cache.rs"]
mod persistent_cache;

pub use persistent_cache::{
    PersistentPreprocessedCacheError, PersistentPreprocessedCacheMetadata,
    PersistentPreprocessedCircuit, PersistentPreprocessedColumnMetadata,
    PersistentPreprocessedGroupVisitError,
};
use persistent_cache::{PersistentPreprocessedCacheWriter, SegmentedM31ColumnGroupWriter};

#[cfg(feature = "prover")]
#[cfg(test)]
#[path = "preprocessed_test.rs"]
pub mod test;

const N_OP_CODES: usize = 4;

fn persistent_preprocessing_phase(class: &'static str) -> tracing::span::EnteredSpan {
    tracing::span!(tracing::Level::INFO, "persistent circuit preprocessing", class).entered()
}

/// Variable and permutation addresses enter an M31 lookup. Distinct integer
/// addresses must not become equal after reduction modulo the field modulus.
fn assert_m31_address_capacity(n_vars: usize, permutation_count: usize) {
    let end = n_vars
        .checked_add(permutation_count)
        .expect("circuit lookup address count overflows usize");
    assert!(
        end <= usize::try_from(P).expect("M31 modulus must fit usize"),
        "circuit lookup address count exceeds M31 modulus"
    );
}

/// Multiplicities are encoded into M31 lookup columns. Refuse counts which
/// would wrap in the field rather than silently changing their meaning.
fn assert_m31_multiplicities_from(multiplicities: &[u32], offset: usize) {
    if let Some((variable, count)) =
        multiplicities.iter().copied().enumerate().find(|(_, count)| *count >= P)
    {
        panic!(
            "Circuit lookup multiplicity for variable {} exceeds the M31 limit: {count}",
            offset + variable
        );
    }
}

#[cfg(all(test, feature = "prover"))]
fn assert_m31_multiplicities(multiplicities: &[u32]) {
    assert_m31_multiplicities_from(multiplicities, 0);
}

fn add_zero_multiplicity<M: IndexMut<usize, Output = u32> + ?Sized>(
    multiplicities: &mut M,
    additional: u32,
) {
    let updated = multiplicities[0]
        .checked_add(additional)
        .expect("constant-zero multiplicity exceeds u32::MAX");
    assert!(updated < P, "constant-zero multiplicity exceeds the M31 limit");
    multiplicities[0] = updated;
}

/// Use counts for circuit wires. Padding creates many yielded wires that are
/// never used, so allocating one counter for every wire wastes substantial
/// memory. A missing page is exactly equivalent to a page of zero counters.
const MULTIPLICITY_PAGE_LEN: usize = 1 << 14;

struct UseMultiplicities {
    n_vars: usize,
    pages: Vec<Option<Box<[u32]>>>,
}

impl UseMultiplicities {
    fn new(n_vars: usize) -> Self {
        let n_pages = n_vars.div_ceil(MULTIPLICITY_PAGE_LEN);
        let pages = std::iter::repeat_with(|| None).take(n_pages).collect();
        Self { n_vars, pages }
    }

    fn increment(&mut self, variable: usize) {
        let count = &mut self[variable];
        *count = count.checked_add(1).unwrap_or_else(|| {
            panic!("Circuit use multiplicity for variable {variable} exceeds u32::MAX")
        });
    }

    fn assert_m31(&self) {
        for (page_index, page) in self.pages.iter().enumerate() {
            if let Some(page) = page {
                assert_m31_multiplicities_from(page, page_index * MULTIPLICITY_PAGE_LEN);
            }
        }
    }
}

impl Index<usize> for UseMultiplicities {
    type Output = u32;

    fn index(&self, variable: usize) -> &Self::Output {
        assert!(variable < self.n_vars, "circuit wire address out of bounds");
        match &self.pages[variable / MULTIPLICITY_PAGE_LEN] {
            Some(page) => &page[variable % MULTIPLICITY_PAGE_LEN],
            None => &0,
        }
    }
}

impl IndexMut<usize> for UseMultiplicities {
    fn index_mut(&mut self, variable: usize) -> &mut Self::Output {
        assert!(variable < self.n_vars, "circuit wire address out of bounds");
        let page = self.pages[variable / MULTIPLICITY_PAGE_LEN]
            .get_or_insert_with(|| vec![0; MULTIPLICITY_PAGE_LEN].into_boxed_slice());
        &mut page[variable % MULTIPLICITY_PAGE_LEN]
    }
}

/// Declares one padded AIR component's preprocessed columns, in commitment order: one column per
/// field, under the field's name as the column id.
///
/// The ids and the fields holding the values they label are one list, so no edit can pair a
/// column with the wrong id.
macro_rules! define_preprocessed_columns {
    ($struct_name:ident, [$($field:ident),+ $(,)?]) => {
        /// Defaults to every column empty, to be filled by the component's gates.
        #[derive(Default)]
        struct $struct_name {
            $($field: Vec<u32>),+
        }

        impl $struct_name {
            /// The component's column ids, in commitment order.
            const IDS: &'static [&'static str] = &[$(stringify!($field)),+];

            /// Pushes every column under its id, in commitment order.
            fn push_to(self, pp_trace: &mut PreProcessedTrace) {
                for (id, column) in zip_eq(Self::IDS.iter().copied(), [$(self.$field),+]) {
                    pp_trace.push_column(PreProcessedColumnId { id: id.to_owned() }, column);
                }
            }
        }
    };
}

define_preprocessed_columns!(EqColumns, [eq_in0_address, eq_in1_address]);
/// A deterministic 0/1 column, stored as ordered non-overlapping one-ranges.
/// The dense form is cached only if a caller explicitly asks for `get_column`.
#[derive(Clone, Debug, Default)]
struct FlagColumn {
    len: usize,
    ones: Vec<Range<usize>>,
    dense: OnceLock<Vec<u32>>,
}

impl FlagColumn {
    fn len(&self) -> usize {
        self.len
    }

    fn append(&mut self, value: bool, n_rows: usize) {
        if n_rows == 0 {
            return;
        }
        assert!(self.dense.get().is_none(), "cannot append to a materialized flag column");
        let start = self.len;
        let end = start.checked_add(n_rows).expect("flag column length overflow");
        if value {
            if let Some(last) = self.ones.last_mut().filter(|last| last.end == start) {
                last.end = end;
            } else {
                self.ones.push(start..end);
            }
        }
        self.len = end;
    }

    fn values(&self) -> FlagValues<'_> {
        FlagValues { flag: self, position: 0, range: 0 }
    }

    fn dense(&self) -> &Vec<u32> {
        self.dense.get_or_init(|| self.values().collect())
    }
}

struct FlagValues<'a> {
    flag: &'a FlagColumn,
    position: usize,
    range: usize,
}

impl Iterator for FlagValues<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        if self.position == self.flag.len {
            return None;
        }
        while self.flag.ones.get(self.range).is_some_and(|range| range.end <= self.position) {
            self.range += 1;
        }
        let one = self.flag.ones.get(self.range).is_some_and(|range| range.start <= self.position);
        self.position += 1;
        Some(u32::from(one))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.flag.len - self.position;
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for FlagValues<'_> {}

#[cfg(test)]
impl PartialEq<Vec<u32>> for FlagColumn {
    fn eq(&self, other: &Vec<u32>) -> bool {
        self.len == other.len() && self.values().eq(other.iter().copied())
    }
}

#[derive(Default)]
struct Qm31OpsColumns {
    qm31_ops_add_flag: FlagColumn,
    qm31_ops_sub_flag: FlagColumn,
    qm31_ops_mul_flag: FlagColumn,
    qm31_ops_pointwise_mul_flag: FlagColumn,
    qm31_ops_in0_address: Vec<u32>,
    qm31_ops_in1_address: Vec<u32>,
    qm31_ops_out_address: Vec<u32>,
    qm31_ops_mults: Vec<u32>,
}

impl Qm31OpsColumns {
    const IDS: &'static [&'static str] = &[
        "qm31_ops_add_flag",
        "qm31_ops_sub_flag",
        "qm31_ops_mul_flag",
        "qm31_ops_pointwise_mul_flag",
        "qm31_ops_in0_address",
        "qm31_ops_in1_address",
        "qm31_ops_out_address",
        "qm31_ops_mults",
    ];

    fn push_to(self, pp_trace: &mut PreProcessedTrace) {
        let flags = [
            self.qm31_ops_add_flag,
            self.qm31_ops_sub_flag,
            self.qm31_ops_mul_flag,
            self.qm31_ops_pointwise_mul_flag,
        ];
        let columns = [
            self.qm31_ops_in0_address,
            self.qm31_ops_in1_address,
            self.qm31_ops_out_address,
            self.qm31_ops_mults,
        ];
        for (id, flag) in zip_eq(Self::IDS[..4].iter().copied(), flags) {
            pp_trace.push_flag_column(PreProcessedColumnId { id: id.to_owned() }, flag);
        }
        for (id, column) in zip_eq(Self::IDS[4..].iter().copied(), columns) {
            pp_trace.push_column(PreProcessedColumnId { id: id.to_owned() }, column);
        }
    }
}
define_preprocessed_columns!(
    TripleXorColumns,
    [
        triple_xor_input_addr_0,
        triple_xor_input_addr_1,
        triple_xor_input_addr_2,
        triple_xor_output_addr,
        triple_xor_multiplicity
    ]
);
define_preprocessed_columns!(
    M31ToU32Columns,
    [m31_to_u32_input_addr, m31_to_u32_output_addr, m31_to_u32_multiplicity]
);
define_preprocessed_columns!(
    BlakeGGateColumns,
    [
        blake_g_gate_input_addr_a,
        blake_g_gate_input_addr_b,
        blake_g_gate_input_addr_c,
        blake_g_gate_input_addr_d,
        blake_g_gate_input_addr_f0,
        blake_g_gate_input_addr_f1,
        blake_g_gate_output_addr_a,
        blake_g_gate_output_addr_b,
        blake_g_gate_output_addr_c,
        blake_g_gate_output_addr_d,
        blake_g_gate_multiplicity
    ]
);

/// Bit widths of the bitwise-XOR lookup tables (three columns each; a table of `n` bits has
/// `2^(2n)` rows).
const XOR_TABLE_N_BITS: [u32; 5] = [4, 7, 8, 9, 10];
/// Log size of the sequence column (`0..2^n`, used by `range_check_16`).
const SEQ_LOG_SIZE: u32 = 16;
/// Columns per bitwise-XOR table: `rhs`, `lhs`, and their XOR.
const N_XOR_TABLE_COLUMNS: usize = 3;

/// The ids and log sizes of the fixed lookup-table columns, in commitment order: the sequence
/// column, then the three columns of the bitwise-XOR table of each bit width. The sole source of
/// those ids.
fn fixed_column_layout() -> impl Iterator<Item = (String, u32)> {
    chain!(
        [(format!("seq_{SEQ_LOG_SIZE}"), SEQ_LOG_SIZE)],
        XOR_TABLE_N_BITS.into_iter().flat_map(|n_bits| {
            (0..N_XOR_TABLE_COLUMNS).map(move |i| (format!("bitwise_xor_{n_bits}_{i}"), 2 * n_bits))
        }),
    )
}

/// The values of the fixed lookup-table columns, in the same order as [`fixed_column_layout`].
fn fixed_column_values() -> impl Iterator<Item = Vec<u32>> {
    chain!(
        [(0..1_u32 << SEQ_LOG_SIZE).collect()],
        XOR_TABLE_N_BITS.into_iter().flat_map(xor_table_columns),
    )
}

/// The three columns of the `bitwise_xor_{n_bits}` table, over its `2^(2 * n_bits)` rows: row `i`
/// holds `rhs = i >> n_bits`, `lhs = i & (2^n_bits - 1)`, and their XOR — every ordered pair of
/// `n_bits`-bit values.
fn xor_table_columns(n_bits: u32) -> [Vec<u32>; N_XOR_TABLE_COLUMNS] {
    let size = 1_usize << (2 * n_bits);
    let mask = (1_usize << n_bits) - 1;
    let mut columns: [Vec<u32>; N_XOR_TABLE_COLUMNS] =
        std::array::from_fn(|_| Vec::with_capacity(size));
    for row in 0..size {
        let (rhs, lhs) = (row >> n_bits, row & mask);
        columns[0].push(checked_m31_column_value(rhs));
        columns[1].push(checked_m31_column_value(lhs));
        columns[2].push(checked_m31_column_value(rhs ^ lhs));
    }
    columns
}

/// The preprocessed-trace layout of a circuit whose components are padded to `sizes` (powers of
/// two), without building it: each column's log size, in commitment order. Matches what
/// [`PreprocessedCircuit::preprocess_circuit`] produces for such a circuit — both take the ids and
/// their order from the same generated lists, and each component's columns are as long as the
/// component.
pub fn layout_from_component_sizes(
    sizes: &ComponentSizes,
) -> OrderedHashMap<PreProcessedColumnId, u32> {
    let mut entries: Vec<(String, u32)> = vec![];
    let mut push = |ids: &[&str], size: usize| {
        assert!(size.is_power_of_two());
        entries.extend(ids.iter().map(|id| (id.to_string(), size.ilog2())));
    };
    // Order of components here must match `PreprocessedCircuit::from_finalized_circuit`.
    push(EqColumns::IDS, sizes.eq);
    push(Qm31OpsColumns::IDS, sizes.qm31_ops);
    push(TripleXorColumns::IDS, sizes.triple_xor);
    push(M31ToU32Columns::IDS, sizes.m31_to_u32);
    push(BlakeGGateColumns::IDS, sizes.blake_g_gate);
    entries.extend(fixed_column_layout());
    // The same order as `PreProcessedTrace::sort_by_size` (stable, so ties keep insertion order).
    entries.sort_by_key(|(_, log_size)| *log_size);
    entries.into_iter().map(|(id, log_size)| (PreProcessedColumnId { id }, log_size)).collect()
}

#[derive(Copy, Clone, PartialEq)]
enum OpCode {
    Add,
    Sub,
    Mul,
    PointwiseMul,
}

impl OpCode {
    const ALL: [OpCode; N_OP_CODES] = [OpCode::Add, OpCode::Sub, OpCode::Mul, OpCode::PointwiseMul];
}

/// Encode an address or table value without truncation or reduction modulo M31.
#[inline]
fn checked_m31_column_value(value: usize) -> u32 {
    let value = u32::try_from(value).expect("preprocessed column value exceeds u32");
    assert!(value < P, "preprocessed column value exceeds the M31 limit");
    value
}

fn push_multiplicity(column: &mut Vec<u32>, multiplicity: u32) {
    assert!(multiplicity < P, "preprocessed multiplicity exceeds the M31 limit");
    column.push(multiplicity);
}

impl Qm31OpsColumns {
    /// The one-hot flag column of `op_code`.
    fn flag_column(&mut self, op_code: OpCode) -> &mut FlagColumn {
        match op_code {
            OpCode::Add => &mut self.qm31_ops_add_flag,
            OpCode::Sub => &mut self.qm31_ops_sub_flag,
            OpCode::Mul => &mut self.qm31_ops_mul_flag,
            OpCode::PointwiseMul => &mut self.qm31_ops_pointwise_mul_flag,
        }
    }

    /// Appends `n_rows` rows of the one-hot op-code flags, set for `op_code` and clear elsewhere.
    fn push_op_code_flags(&mut self, op_code: OpCode, n_rows: usize) {
        for op in OpCode::ALL {
            self.flag_column(op).append(op == op_code, n_rows);
        }
    }
}

/// Adds the binary operation gates to the qm31 ops preprocessed trace.
fn fill_binary_op_columns<'a, G: Gate + 'a>(
    gates: impl IntoIterator<Item = &'a G>,
    op_code: OpCode,
    multiplicities: &(impl Index<usize, Output = u32> + ?Sized),
    columns: &mut Qm31OpsColumns,
) {
    let first_row = columns.qm31_ops_in0_address.len();
    for gate in gates {
        push_binary_op_gate(gate, multiplicities, columns);
    }
    columns.push_op_code_flags(op_code, columns.qm31_ops_in0_address.len() - first_row);
}

/// Owned multiplication-gate chunks are released as soon as each is consumed.
fn fill_binary_op_columns_owned<G: Gate>(
    gates: impl IntoIterator<Item = G>,
    op_code: OpCode,
    multiplicities: &(impl Index<usize, Output = u32> + ?Sized),
    columns: &mut Qm31OpsColumns,
) {
    let first_row = columns.qm31_ops_in0_address.len();
    for gate in gates {
        push_binary_op_gate(&gate, multiplicities, columns);
    }
    columns.push_op_code_flags(op_code, columns.qm31_ops_in0_address.len() - first_row);
}

fn fill_spilled_binary_op_columns_owned<G: Gate + GateSpillCodec>(
    gates: &mut ChunkedGates<G>,
    op_code: OpCode,
    multiplicities: &(impl Index<usize, Output = u32> + ?Sized),
    columns: &mut Qm31OpsColumns,
) {
    let first_row = columns.qm31_ops_in0_address.len();
    gates.drain(|gate| push_binary_op_gate(&gate, multiplicities, columns));
    columns.push_op_code_flags(op_code, columns.qm31_ops_in0_address.len() - first_row);
}

fn push_binary_op_gate<G: Gate>(
    gate: &G,
    multiplicities: &(impl Index<usize, Output = u32> + ?Sized),
    columns: &mut Qm31OpsColumns,
) {
    let [in0, in1] = gate.uses()[..] else { panic!("Expected 2 uses for gate") };
    let [out] = gate.yields()[..] else { panic!("Expected 1 yield for gate") };
    columns.qm31_ops_in0_address.push(checked_m31_column_value(in0));
    columns.qm31_ops_in1_address.push(checked_m31_column_value(in1));
    columns.qm31_ops_out_address.push(checked_m31_column_value(out));
    // TODO(Gali): Consider negating the multiplicities.
    push_multiplicity(&mut columns.qm31_ops_mults, multiplicities[out]);
}

/// Implements a permutation gate with n inputs and n outputs using 2n Add gates.
///
/// For each input/output pair, write two consecutive gates:
/// 1. `permutation_wire = Add(0, input_i)`
/// 2. `output_i = Add(0, permutation_wire)`
///
/// Using the same wire address for all the inputs with multiplicity 1 ensures that the outputs
/// are a permutation of the inputs.
fn fill_permutation_columns(
    gates: &[Permutation],
    multiplicities: &(impl Index<usize, Output = u32> + ?Sized),
    columns: &mut Qm31OpsColumns,
    first_unused_address: usize,
) {
    let mut permutation_address = first_unused_address;
    for gate in gates.iter() {
        let inputs = gate.uses();
        let outputs = gate.yields();

        columns.push_op_code_flags(OpCode::Add, inputs.len() + outputs.len());

        // TODO(alonf): Parallelize, and insert the above loop inside.
        for (input, output) in zip_eq(inputs, outputs) {
            // Input row.
            columns.qm31_ops_in0_address.push(0);
            columns.qm31_ops_in1_address.push(checked_m31_column_value(input));
            columns.qm31_ops_out_address.push(checked_m31_column_value(permutation_address));
            columns.qm31_ops_mults.push(1);

            // Output row.
            columns.qm31_ops_in0_address.push(0);
            columns.qm31_ops_in1_address.push(checked_m31_column_value(permutation_address));
            columns.qm31_ops_out_address.push(checked_m31_column_value(output));
            push_multiplicity(&mut columns.qm31_ops_mults, multiplicities[output]);
        }

        permutation_address += 1;
    }
}

/// The circuit gates that map onto the qm31_ops component.
struct Qm31OpsGates<'a> {
    add: &'a AddGates,
    sub: &'a SubGates,
    mul: &'a MulGates,
    pointwise_mul: &'a [PointwiseMul],
    permutation: &'a [Permutation],
}

/// Adds the preprocessed columns of qm31_ops component to the preprocessed trace. If the component
/// is empty, no columns are added. Preprocessed columns are in the following format:
/// | add_flag | sub_flag | mul_flag | pointwise_mul_flag | in0_address | in1_address | out_address | mults |
///
/// `n_vars` is the total number of circuit variables, used as the first unused wire address for the
/// permutation columns.
fn add_qm31_ops_to_preprocessed_trace(
    gates: Qm31OpsGates<'_>,
    n_vars: usize,
    multiplicities: &(impl Index<usize, Output = u32> + ?Sized),
    pp_trace: &mut PreProcessedTrace,
) -> Qm31OpsTraceGenerator {
    let Qm31OpsGates { add, sub, mul, pointwise_mul, permutation } = gates;
    let mut columns = Qm31OpsColumns::default();
    fill_binary_op_columns(add, OpCode::Add, multiplicities, &mut columns);
    fill_binary_op_columns(sub, OpCode::Sub, multiplicities, &mut columns);
    fill_binary_op_columns(mul, OpCode::Mul, multiplicities, &mut columns);
    fill_binary_op_columns(pointwise_mul, OpCode::PointwiseMul, multiplicities, &mut columns);
    // Every column is as long as the binary-op rows written so far; the flags are one such column.
    let qm31_ops_trace_generator =
        Qm31OpsTraceGenerator { first_permutation_row: columns.qm31_ops_add_flag.len() };

    fill_permutation_columns(permutation, multiplicities, &mut columns, n_vars);

    columns.push_to(pp_trace);
    qm31_ops_trace_generator
}

/// Adds the preprocessed columns of eq component to the preprocessed trace. If the component
/// is empty, no columns are added. Preprocessed columns are in the following format:
/// | in0_address | in1_address |
fn add_eq_to_preprocessed_trace(eq: &EqGates, pp_trace: &mut PreProcessedTrace) {
    let mut columns = EqColumns::default();
    for gate in eq {
        let [in0, in1] = gate.addresses();
        columns.eq_in0_address.push(checked_m31_column_value(in0));
        columns.eq_in1_address.push(checked_m31_column_value(in1));
    }

    columns.push_to(pp_trace);
}

fn add_eq_to_preprocessed_trace_owned(eq: &mut EqGates, pp_trace: &mut PreProcessedTrace) {
    let mut columns = EqColumns::default();
    eq.drain(|gate| {
        let [in0, in1] = gate.addresses();
        columns.eq_in0_address.push(checked_m31_column_value(in0));
        columns.eq_in1_address.push(checked_m31_column_value(in1));
    });

    columns.push_to(pp_trace);
}

trait Qm31BinaryAddresses {
    fn qm31_addresses(&self) -> [usize; 3];
}

impl Qm31BinaryAddresses for Add {
    fn qm31_addresses(&self) -> [usize; 3] {
        self.addresses()
    }
}

impl Qm31BinaryAddresses for Sub {
    fn qm31_addresses(&self) -> [usize; 3] {
        self.addresses()
    }
}

impl Qm31BinaryAddresses for Mul {
    fn qm31_addresses(&self) -> [usize; 3] {
        self.addresses()
    }
}

impl Qm31BinaryAddresses for PointwiseMul {
    fn qm31_addresses(&self) -> [usize; 3] {
        [self.in0, self.in1, self.out]
    }
}

fn write_dense_slice_column<T>(
    writer: &mut PersistentPreprocessedCacheWriter,
    id: &str,
    gates: &[T],
    value: impl Fn(&T) -> u32,
) -> Result<(), PersistentPreprocessedCacheError> {
    writer.write_dense_column_with(
        PreProcessedColumnId { id: id.to_owned() },
        gates.len(),
        |emit| {
            for gate in gates {
                emit(value(gate))?;
            }
            Ok(())
        },
    )
}

/// Streams the Blake G gate columns as one lockstep group.  The columns share
/// a row domain, so the persistent reader can later replay them without
/// materializing eleven separate address vectors.
fn stream_blake_g_columns(
    writer: &mut PersistentPreprocessedCacheWriter,
    gates: &[BlakeGGate],
    multiplicities: &UseMultiplicities,
) -> Result<(), PersistentPreprocessedCacheError> {
    let len = gates.len();
    let columns = [
        (PreProcessedColumnId { id: "blake_g_gate_input_addr_a".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_input_addr_b".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_input_addr_c".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_input_addr_d".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_input_addr_f0".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_input_addr_f1".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_output_addr_a".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_output_addr_b".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_output_addr_c".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_output_addr_d".to_owned() }, len),
        (PreProcessedColumnId { id: "blake_g_gate_multiplicity".to_owned() }, len),
    ];
    writer.write_segmented_m31_column_group(&columns, |columns| {
        columns.begin_raw_segment(len)?;
        for gate in gates {
            let multiplicity = multiplicities[gate.out_a];
            assert_eq!(multiplicities[gate.out_b], multiplicity);
            assert_eq!(multiplicities[gate.out_c], multiplicity);
            assert_eq!(multiplicities[gate.out_d], multiplicity);
            columns.push_row(&[
                checked_m31_column_value(gate.input_a),
                checked_m31_column_value(gate.input_b),
                checked_m31_column_value(gate.input_c),
                checked_m31_column_value(gate.input_d),
                checked_m31_column_value(gate.input_f0),
                checked_m31_column_value(gate.input_f1),
                checked_m31_column_value(gate.out_a),
                checked_m31_column_value(gate.out_b),
                checked_m31_column_value(gate.out_c),
                checked_m31_column_value(gate.out_d),
                multiplicity,
            ])?;
        }
        columns.finish_raw_segment()
    })
}

/// Streams M31-to-u32's address and multiplicity columns in lockstep so a
/// bounded reader can replay one canonical row without materializing three
/// independent static vectors.
fn stream_m31_to_u32_columns(
    writer: &mut PersistentPreprocessedCacheWriter,
    gates: &[M31ToU32],
    multiplicities: &UseMultiplicities,
) -> Result<(), PersistentPreprocessedCacheError> {
    let len = gates.len();
    let columns = [
        (PreProcessedColumnId { id: "m31_to_u32_input_addr".to_owned() }, len),
        (PreProcessedColumnId { id: "m31_to_u32_output_addr".to_owned() }, len),
        (PreProcessedColumnId { id: "m31_to_u32_multiplicity".to_owned() }, len),
    ];
    writer.write_segmented_m31_column_group(&columns, |columns| {
        columns.begin_raw_segment(len)?;
        for gate in gates {
            columns.push_row(&[
                checked_m31_column_value(gate.input),
                checked_m31_column_value(gate.out),
                multiplicities[gate.out],
            ])?;
        }
        columns.finish_raw_segment()
    })
}

fn stream_eq_columns_and_count_uses(
    writer: &mut PersistentPreprocessedCacheWriter,
    eq: &mut EqGates,
    raw_rows: usize,
    multiplicities: &mut UseMultiplicities,
) -> Result<(), PersistentPreprocessedCacheError> {
    let len = eq.len();
    if raw_rows > len {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "segmented Eq cache source has fewer rows than its raw prefix",
        ));
    }
    let padding_rows = len - raw_rows;
    let columns = [
        (PreProcessedColumnId { id: "eq_in0_address".to_owned() }, len),
        (PreProcessedColumnId { id: "eq_in1_address".to_owned() }, len),
    ];
    writer.write_segmented_m31_column_group(&columns, |columns| {
        if raw_rows != 0 {
            columns.begin_raw_segment(raw_rows)?;
        }
        let mut row = 0_usize;
        let mut result = Ok(());
        eq.drain(|gate| {
            let [in0, in1] = gate.addresses();
            multiplicities.increment(in0);
            multiplicities.increment(in1);
            if row < raw_rows && result.is_ok() {
                result = columns
                    .push_row(&[checked_m31_column_value(in0), checked_m31_column_value(in1)]);
            }
            row += 1;
        });
        result?;
        if row != len {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented Eq cache source row count changed while streaming",
            ));
        }
        if raw_rows != 0 {
            columns.finish_raw_segment()?;
        }
        if padding_rows != 0 {
            columns.write_affine_segment(&[0, 0], &[0, 0], padding_rows)?;
        }
        Ok(())
    })
}

fn stream_qm31_flags(
    writer: &mut PersistentPreprocessedCacheWriter,
    add_rows: usize,
    sub_rows: usize,
    mul_rows: usize,
    pointwise_mul_rows: usize,
    permutation_rows: usize,
) -> Result<(), PersistentPreprocessedCacheError> {
    let mut columns = Qm31OpsColumns::default();
    columns.push_op_code_flags(OpCode::Add, add_rows);
    columns.push_op_code_flags(OpCode::Sub, sub_rows);
    columns.push_op_code_flags(OpCode::Mul, mul_rows);
    columns.push_op_code_flags(OpCode::PointwiseMul, pointwise_mul_rows);
    columns.push_op_code_flags(OpCode::Add, permutation_rows);
    for (id, flag) in zip_eq(
        Qm31OpsColumns::IDS[..4].iter().copied(),
        [
            columns.qm31_ops_add_flag,
            columns.qm31_ops_sub_flag,
            columns.qm31_ops_mul_flag,
            columns.qm31_ops_pointwise_mul_flag,
        ],
    ) {
        writer.write_flag_column(
            PreProcessedColumnId { id: id.to_owned() },
            flag.len,
            flag.ones,
        )?;
    }
    Ok(())
}

fn increment_qm31_binary_gate_uses<G: Qm31BinaryAddresses>(
    gate: &G,
    multiplicities: &mut UseMultiplicities,
) {
    let [in0, in1, _] = gate.qm31_addresses();
    multiplicities.increment(in0);
    multiplicities.increment(in1);
}

fn push_qm31_binary_address_row<G: Qm31BinaryAddresses>(
    gate: &G,
    columns: &mut SegmentedM31ColumnGroupWriter,
) -> Result<(), PersistentPreprocessedCacheError> {
    let [in0, in1, out] = gate.qm31_addresses();
    columns.push_row(&[
        checked_m31_column_value(in0),
        checked_m31_column_value(in1),
        checked_m31_column_value(out),
    ])
}

fn drain_qm31_addresses_and_count_uses<G: GateSpillCodec + Qm31BinaryAddresses>(
    gates: &mut ChunkedGates<G>,
    multiplicities: &mut UseMultiplicities,
    columns: &mut SegmentedM31ColumnGroupWriter,
) -> Result<usize, PersistentPreprocessedCacheError> {
    let total = gates.len();
    let mut row = 0_usize;
    let mut result = Ok(());
    gates.drain(|gate| {
        increment_qm31_binary_gate_uses(&gate, multiplicities);
        if result.is_ok() {
            result = push_qm31_binary_address_row(&gate, columns);
        }
        row += 1;
    });
    result?;
    if row != total {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "segmented QM31 cache source row count changed while streaming",
        ));
    }
    Ok(row)
}

#[allow(clippy::too_many_arguments)]
fn stream_qm31_address_columns_and_count_uses(
    writer: &mut PersistentPreprocessedCacheWriter,
    add: &mut AddGates,
    sub: &mut SubGates,
    mul: &mut MulGates,
    pointwise_mul: &[PointwiseMul],
    permutation: &[Permutation],
    n_vars: usize,
    raw_add_rows: usize,
    padding_rows: usize,
    padding_output_start: usize,
    multiplicities: &mut UseMultiplicities,
) -> Result<(), PersistentPreprocessedCacheError> {
    let add_rows = add.len();
    let sub_rows = sub.len();
    let mul_rows = mul.len();
    let len = add_rows
        + sub_rows
        + mul_rows
        + pointwise_mul.len()
        + permutation.iter().map(|gate| gate.inputs.len() + gate.outputs.len()).sum::<usize>();
    let columns = [
        (PreProcessedColumnId { id: "qm31_ops_in0_address".to_owned() }, len),
        (PreProcessedColumnId { id: "qm31_ops_in1_address".to_owned() }, len),
        (PreProcessedColumnId { id: "qm31_ops_out_address".to_owned() }, len),
    ];
    if raw_add_rows.checked_add(padding_rows) != Some(add_rows) {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "QM31 cache padding descriptor does not match the finalized add component",
        ));
    }
    let raw_tail_rows = sub_rows
        .checked_add(mul_rows)
        .and_then(|rows| rows.checked_add(pointwise_mul.len()))
        .and_then(|rows| {
            rows.checked_add(
                permutation
                    .iter()
                    .map(|gate| gate.inputs.len() + gate.outputs.len())
                    .sum::<usize>(),
            )
        })
        .ok_or(PersistentPreprocessedCacheError::InvalidFormat("QM31 cache row count overflows"))?;
    writer.write_segmented_m31_column_group(&columns, |columns| {
        if raw_add_rows != 0 {
            columns.begin_raw_segment(raw_add_rows)?;
        }
        let mut streamed_add_rows = 0_usize;
        let mut result = Ok(());
        add.drain(|gate| {
            increment_qm31_binary_gate_uses(&gate, multiplicities);
            if streamed_add_rows < raw_add_rows && result.is_ok() {
                result = push_qm31_binary_address_row(&gate, columns);
            }
            streamed_add_rows += 1;
        });
        result?;
        if streamed_add_rows != add_rows {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "QM31 cache add component changed while streaming",
            ));
        }
        if raw_add_rows != 0 {
            columns.finish_raw_segment()?;
        }
        if padding_rows != 0 {
            columns.write_affine_segment(
                &[1, 1, checked_m31_column_value(padding_output_start)],
                &[0, 0, 1],
                padding_rows,
            )?;
        }
        if raw_tail_rows != 0 {
            columns.begin_raw_segment(raw_tail_rows)?;
        }
        let streamed_sub_rows = drain_qm31_addresses_and_count_uses(sub, multiplicities, columns)?;
        if streamed_sub_rows != sub_rows {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "QM31 cache sub component changed while streaming",
            ));
        }
        let streamed_mul_rows = drain_qm31_addresses_and_count_uses(mul, multiplicities, columns)?;
        if streamed_mul_rows != mul_rows {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "QM31 cache mul component changed while streaming",
            ));
        }
        for gate in pointwise_mul {
            increment_qm31_binary_gate_uses(gate, multiplicities);
            push_qm31_binary_address_row(gate, columns)?;
        }
        let mut permutation_address = n_vars;
        for gate in permutation {
            for (input, output) in zip_eq(&gate.inputs, &gate.outputs) {
                multiplicities.increment(*input);
                let virtual_address = checked_m31_column_value(permutation_address);
                columns.push_row(&[0, checked_m31_column_value(*input), virtual_address])?;
                columns.push_row(&[0, virtual_address, checked_m31_column_value(*output)])?;
            }
            permutation_address += 1;
        }
        if raw_tail_rows != 0 {
            columns.finish_raw_segment()?;
        }
        Ok(())
    })
}

fn finish_multiplicity_count(
    multiplicities: &mut UseMultiplicities,
    triple_xor: &[TripleXor],
    m31_to_u32: &[M31ToU32],
    blake_g_gate: &[BlakeGGate],
    permutation: &[Permutation],
    output: &[Output],
) {
    for gate in triple_xor {
        for address in [gate.input_a, gate.input_b, gate.input_c] {
            multiplicities.increment(address);
        }
    }
    for gate in m31_to_u32 {
        multiplicities.increment(gate.input);
    }
    for gate in blake_g_gate {
        for address in
            [gate.input_a, gate.input_b, gate.input_c, gate.input_d, gate.input_f0, gate.input_f1]
        {
            multiplicities.increment(address);
        }
    }
    for gate in output {
        multiplicities.increment(gate.in0);
    }
    let additional_zero_multiplicity = permutation.iter().fold(0_u32, |total, gate| {
        let gate_multiplicity = gate
            .inputs
            .len()
            .checked_add(gate.outputs.len())
            .and_then(|value| u32::try_from(value).ok())
            .expect("permutation gate multiplicity exceeds u32::MAX");
        total.checked_add(gate_multiplicity).expect("constant-zero multiplicity exceeds u32::MAX")
    });
    add_zero_multiplicity(multiplicities, additional_zero_multiplicity);
    multiplicities.assert_m31();
}

#[allow(clippy::too_many_arguments)]
fn stream_qm31_multiplicity_column(
    writer: &mut PersistentPreprocessedCacheWriter,
    n_vars: usize,
    permutation_count: usize,
    len: usize,
    raw_add_rows: usize,
    padding_rows: usize,
    multiplicities: &UseMultiplicities,
) -> Result<(), PersistentPreprocessedCacheError> {
    let output_id = PreProcessedColumnId { id: "qm31_ops_out_address".to_owned() };
    let output_reader = writer.pending_column_reader(&output_id)?;
    let raw_add_end = raw_add_rows;
    let padding_end = raw_add_end.checked_add(padding_rows).ok_or(
        PersistentPreprocessedCacheError::InvalidFormat("QM31 cache padding range overflows"),
    )?;
    if padding_end > len {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "QM31 cache padding range exceeds the source column",
        ));
    }
    let raw_tail_rows = len - padding_end;
    writer.write_segmented_m31_column_group(
        &[(PreProcessedColumnId { id: "qm31_ops_mults".to_owned() }, len)],
        |columns| {
            if raw_add_rows != 0 {
                columns.begin_raw_segment(raw_add_rows)?;
            } else {
                if padding_rows != 0 {
                    columns.write_affine_segment(&[0], &[0], padding_rows)?;
                }
                if raw_tail_rows != 0 {
                    columns.begin_raw_segment(raw_tail_rows)?;
                }
            }

            let mut expected_offset = 0_usize;
            let mut result = Ok(());
            output_reader.visit_chunks(|offset, values| {
                if result.is_err() {
                    return;
                }
                if offset != expected_offset {
                    result = Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "QM31 output-address cache has a gap or overlap",
                    ));
                    return;
                }
                let mut index = 0_usize;
                while index < values.len() && result.is_ok() {
                    let row = offset + index;
                    let end = if row < raw_add_end {
                        raw_add_end
                    } else if row < padding_end {
                        padding_end
                    } else {
                        len
                    };
                    let count = (end - row).min(values.len() - index);
                    if row < raw_add_end || row >= padding_end {
                        for &address in &values[index..index + count] {
                            let address = usize::try_from(address)
                                .expect("M31 output address does not fit usize");
                            let multiplicity = if address < n_vars {
                                multiplicities[address]
                            } else {
                                let last_virtual_address = n_vars.checked_add(permutation_count).ok_or(
                                    PersistentPreprocessedCacheError::InvalidFormat(
                                        "QM31 permutation address range overflows",
                                    ),
                                );
                                match last_virtual_address {
                                    Ok(last_virtual_address) if address < last_virtual_address => 1,
                                    _ => {
                                        result = Err(PersistentPreprocessedCacheError::InvalidFormat(
                                            "QM31 output address is outside the circuit wire and permutation ranges",
                                        ));
                                        break;
                                    }
                                }
                            };
                            if result.is_ok() {
                                result = columns.push_row(&[multiplicity]);
                            }
                        }
                    }
                    index += count;
                    if row < raw_add_end && row + count == raw_add_end && result.is_ok() {
                        result = columns.finish_raw_segment();
                        if result.is_ok() && padding_rows != 0 {
                            result = columns.write_affine_segment(&[0], &[0], padding_rows);
                        }
                        if result.is_ok() && raw_tail_rows != 0 {
                            result = columns.begin_raw_segment(raw_tail_rows);
                        }
                    }
                }
                expected_offset += values.len();
            })?;
            result?;
            if expected_offset != len {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "QM31 output-address cache has the wrong logical length",
                ));
            }
            if raw_tail_rows != 0 {
                columns.finish_raw_segment()?;
            }
            Ok(())
        },
    )
}

/// Adds TripleXor gates to the preprocessed trace. Preprocessed columns are in the format:
/// | input_addr_0 | input_addr_1 | input_addr_2 | output_addr | multiplicity |
fn add_triple_xor_to_preprocessed_trace(
    triple_xor: &[TripleXor],
    multiplicities: &(impl Index<usize, Output = u32> + ?Sized),
    pp_trace: &mut PreProcessedTrace,
) {
    let mut columns = TripleXorColumns::default();
    for TripleXor { input_a, input_b, input_c, out } in triple_xor.iter() {
        columns.triple_xor_input_addr_0.push(checked_m31_column_value(*input_a));
        columns.triple_xor_input_addr_1.push(checked_m31_column_value(*input_b));
        columns.triple_xor_input_addr_2.push(checked_m31_column_value(*input_c));
        columns.triple_xor_output_addr.push(checked_m31_column_value(*out));
        push_multiplicity(&mut columns.triple_xor_multiplicity, multiplicities[*out]);
    }

    columns.push_to(pp_trace);
}

/// Adds M31ToU32 gates to the preprocessed trace. Preprocessed columns are in the format:
/// | input_address | output_address | multiplicity |
fn add_m31_to_u32_to_preprocessed_trace(
    m31_to_u32: &[M31ToU32],
    multiplicities: &(impl Index<usize, Output = u32> + ?Sized),
    pp_trace: &mut PreProcessedTrace,
) {
    let mut columns = M31ToU32Columns::default();
    for M31ToU32 { input, out } in m31_to_u32.iter() {
        columns.m31_to_u32_input_addr.push(checked_m31_column_value(*input));
        columns.m31_to_u32_output_addr.push(checked_m31_column_value(*out));
        push_multiplicity(&mut columns.m31_to_u32_multiplicity, multiplicities[*out]);
    }

    columns.push_to(pp_trace);
}

/// Adds BlakeGGate gates to the preprocessed trace. Preprocessed columns are in the format:
/// | input_addr_a | input_addr_b | input_addr_c | input_addr_d | input_addr_f0 | input_addr_f1 |
/// | output_addr_a | output_addr_b | output_addr_c | output_addr_d | multiplicity |
fn add_blake_g_gate_to_preprocessed_trace(
    blake_g_gate: &[BlakeGGate],
    multiplicities: &(impl Index<usize, Output = u32> + ?Sized),
    pp_trace: &mut PreProcessedTrace,
) {
    let mut columns = BlakeGGateColumns::default();
    for BlakeGGate {
        input_a,
        input_b,
        input_c,
        input_d,
        input_f0,
        input_f1,
        out_a,
        out_b,
        out_c,
        out_d,
    } in blake_g_gate.iter()
    {
        columns.blake_g_gate_input_addr_a.push(checked_m31_column_value(*input_a));
        columns.blake_g_gate_input_addr_b.push(checked_m31_column_value(*input_b));
        columns.blake_g_gate_input_addr_c.push(checked_m31_column_value(*input_c));
        columns.blake_g_gate_input_addr_d.push(checked_m31_column_value(*input_d));
        columns.blake_g_gate_input_addr_f0.push(checked_m31_column_value(*input_f0));
        columns.blake_g_gate_input_addr_f1.push(checked_m31_column_value(*input_f1));
        columns.blake_g_gate_output_addr_a.push(checked_m31_column_value(*out_a));
        columns.blake_g_gate_output_addr_b.push(checked_m31_column_value(*out_b));
        columns.blake_g_gate_output_addr_c.push(checked_m31_column_value(*out_c));
        columns.blake_g_gate_output_addr_d.push(checked_m31_column_value(*out_d));

        // All four outputs of a Blake G gate share one multiplicity column. In the Blake
        // construction, each G output is consumed exactly once (by another G step or by the
        // triple-XOR).
        let mult = multiplicities[*out_a];
        for y in [out_b, out_c, out_d] {
            assert_eq!(
                multiplicities[*y], mult,
                "BlakeGGate output multiplicities must be identical"
            );
        }
        push_multiplicity(&mut columns.blake_g_gate_multiplicity, mult);
    }

    columns.push_to(pp_trace);
}

#[derive(Clone, Debug)]
enum PreprocessedColumn {
    Dense(Vec<u32>),
    Flag(FlagColumn),
}

impl PreprocessedColumn {
    fn len(&self) -> usize {
        match self {
            Self::Dense(column) => column.len(),
            Self::Flag(column) => column.len(),
        }
    }

    fn dense(&self) -> &Vec<u32> {
        match self {
            Self::Dense(column) => column,
            Self::Flag(column) => column.dense(),
        }
    }
}

impl PartialEq for PreprocessedColumn {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Dense(left), Self::Dense(right)) => left == right,
            (Self::Flag(left), Self::Flag(right)) => {
                left.len == right.len && left.ones == right.ones
            }
            (Self::Dense(dense), Self::Flag(flag)) | (Self::Flag(flag), Self::Dense(dense)) => {
                dense.len() == flag.len && dense.iter().copied().eq(flag.values())
            }
        }
    }
}

impl std::cmp::Eq for PreprocessedColumn {}

/// A collection of preprocessed columns, whose values are publicly acknowledged, and independent of
/// the proof.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PreProcessedTrace {
    columns: OrderedHashMap<PreProcessedColumnId, PreprocessedColumn>,
}

impl PreProcessedTrace {
    fn push_column(&mut self, id: PreProcessedColumnId, column: Vec<u32>) {
        self.insert_column(id, PreprocessedColumn::Dense(column));
    }

    fn push_flag_column(&mut self, id: PreProcessedColumnId, flag: FlagColumn) {
        self.insert_column(id, PreprocessedColumn::Flag(flag));
    }

    fn insert_column(&mut self, id: PreProcessedColumnId, column: PreprocessedColumn) {
        assert!(
            self.columns.insert(id.clone(), column).is_none(),
            "Duplicate preprocessed column id: {id:?}"
        );
    }

    /// Sorts preprocessed columns by size (ascending), preserving original order for ties.
    fn sort_by_size(&mut self) {
        // `IndexMap::sort_by` is a stable sort, so ties keep insertion order.
        self.columns.sort_by(|_, c1, _, c2| c1.len().cmp(&c2.len()));
    }
    /// Adds preprocessed columns that are fixed lookup tables, independent of the circuit's gates.
    ///
    /// Unlike the per-component helpers (e.g. `add_eq_to_preprocessed_trace`), these columns do not
    /// depend on the circuit gates or their multiplicities. They provide constant lookup
    /// infrastructure referenced by certain components:
    /// - `seq_16`: the sequence `0..2^16`, used by `range_check_16`.
    /// - `bitwise_xor_{n}_{0,1,2}`: three columns per bit width n, where `_0` and `_1` run over
    ///   every ordered pair of n-bit values (`rhs`, `lhs`) and `_2` holds their XOR, used by the
    ///   `VerifyBitwiseXor` components.
    fn add_fixed_preprocessed_columns(pp_trace: &mut PreProcessedTrace) {
        for ((id, _log_size), column) in zip_eq(fixed_column_layout(), fixed_column_values()) {
            pp_trace.push_column(PreProcessedColumnId { id }, column);
        }
    }

    pub fn log_sizes(&self) -> OrderedHashMap<PreProcessedColumnId, u32> {
        self.columns.iter().map(|(id, column)| (id.clone(), column.len().ilog2())).collect()
    }

    /// Log2 of the trace size: the largest column's log size.
    pub fn trace_log_size(&self) -> u32 {
        self.columns
            .values()
            .map(|column| column.len().ilog2())
            .max()
            .expect("the preprocessed trace is non-empty")
    }

    pub fn ids(&self) -> Vec<PreProcessedColumnId> {
        self.columns.keys().cloned().collect()
    }

    pub fn n_columns(&self) -> usize {
        self.columns.len()
    }

    #[cfg(feature = "prover")]
    pub fn get_trace<B: Backend>(&self) -> Vec<CircleEvaluation<B, BaseField, BitReversedOrder>> {
        let to_evaluation = |column: &PreprocessedColumn| {
            let col = match column {
                PreprocessedColumn::Dense(values) => {
                    Col::<B, BaseField>::from_iter(values.iter().copied().map(BaseField::from))
                }
                PreprocessedColumn::Flag(flag) => {
                    Col::<B, BaseField>::from_iter(flag.values().map(BaseField::from))
                }
            };
            CircleEvaluation::new(CanonicCoset::new(col.len().ilog2()).circle_domain(), col)
        };

        self.columns.values().map(|c| to_evaluation(c)).collect()
    }

    pub fn get_column(&self, id: &PreProcessedColumnId) -> &Vec<u32> {
        self.columns.get(id).unwrap_or_else(|| panic!("Missing preprocessed column {id:?}")).dense()
    }

    /// Returns a column's length without materializing compact flags.
    pub fn column_len(&self, id: &PreProcessedColumnId) -> usize {
        self.columns.get(id).unwrap_or_else(|| panic!("Missing preprocessed column {id:?}")).len()
    }

    #[cfg(feature = "prover")]
    pub fn get_packed_column(&self, id: &PreProcessedColumnId) -> Vec<PackedM31> {
        let column = self.get_column(id);
        column
            .chunks_exact(N_LANES)
            .map(|c| PackedM31::from_array(std::array::from_fn(|i| BaseField::from(c[i]))))
            .collect::<Vec<_>>()
    }
}

/// A finalized circuit ready for proving: its fixed preprocessed trace together with the
/// parameters derived from the circuit's structure.
#[derive(Debug, PartialEq)]
pub struct PreprocessedCircuit {
    /// The fixed preprocessed trace columns, shared (via `Arc`) between the prover and the
    /// components that read them during witness generation.
    pub preprocessed_trace: Arc<PreProcessedTrace>,
    /// Total number of witness wires in the finalized static circuit. This
    /// participates in persistent-cache identity checks so an assignment for
    /// a same-shaped trace cannot silently use a different wire space.
    pub n_vars: usize,
    /// Index of the first permutation row in the qm31_ops component, i.e. the number of
    /// (non-permutation) binary-op rows that precede the permutation rows.
    pub first_permutation_row: usize,
    /// Number of public output values of the circuit (excluding the output gate of the `u` wire).
    pub n_outputs: usize,
}

/// The counters must be computed while every padded gate is still present.
fn preprocessed_multiplicities(circuit: &Circuit) -> UseMultiplicities {
    circuit.assert_topology_retained();
    assert_m31_address_capacity(circuit.n_vars, circuit.permutation.len());
    let mut multiplicities = UseMultiplicities::new(circuit.n_vars);
    circuit.visit_all_uses(|variable| {
        multiplicities.increment(variable);
    });
    let additional_zero_multiplicity = circuit.permutation.iter().fold(0_u32, |total, gate| {
        let gate_multiplicity = gate
            .inputs
            .len()
            .checked_add(gate.outputs.len())
            .and_then(|value| u32::try_from(value).ok())
            .expect("permutation gate multiplicity exceeds u32::MAX");
        total.checked_add(gate_multiplicity).expect("constant-zero multiplicity exceeds u32::MAX")
    });
    add_zero_multiplicity(&mut multiplicities, additional_zero_multiplicity);
    multiplicities.assert_m31();
    multiplicities
}

impl PreprocessedCircuit {
    /// Finalizes the context, then builds the preprocessed circuit.
    pub fn preprocess_circuit(context: &mut FinalizedContext<impl IValue>) -> Self {
        context.circuit().assert_topology_retained();
        assert_m31_address_capacity(context.circuit().n_vars, context.circuit().permutation.len());
        pad_context(context);
        // Padding may add variables, so from_finalized_circuit checks again.
        Self::from_finalized_circuit(context.circuit())
    }

    /// Pads and consumes the topology, releasing its gates while producing the same columns.
    /// Any witness values held by `context` are discarded; use a separate proving context.
    pub fn preprocess_circuit_owned(mut context: FinalizedContext<impl IValue>) -> Self {
        context.circuit().assert_topology_retained();
        assert_m31_address_capacity(context.circuit().n_vars, context.circuit().permutation.len());
        pad_context(&mut context);
        let circuit = std::mem::take(&mut context.context.circuit);
        drop(context);
        Self::from_owned_finalized_circuit(circuit)
    }

    /// Pads and consumes a finalized topology, streaming only public static
    /// preprocessing columns into an atomically published cache directory.
    ///
    /// This discards the context's values before any cache write.  It never
    /// stores assignment values, witness data, or ZK blinding material.
    /// Unlike [`Self::preprocess_circuit_owned`], the large Eq and QM31
    /// columns are not first assembled as `Vec<u32>` values in RAM.
    pub fn preprocess_circuit_owned_to_persistent(
        mut context: FinalizedContext<impl IValue>,
        destination: impl AsRef<Path>,
        binding: &[u8],
    ) -> Result<PersistentPreprocessedCircuit, PersistentPreprocessedCacheError> {
        if context.circuit().topology_is_discarded() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "cannot preprocess a values-only assignment with discarded topology",
            ));
        }
        assert_m31_address_capacity(context.circuit().n_vars, context.circuit().permutation.len());
        let (raw_sizes, raw_add_rows, padding_output_start, qm31_padding_rows) = {
            let _span = persistent_preprocessing_phase("PersistentPreprocessPrepareAndPad");
            // Capture the exact pre-padding boundary before `pad_context` appends
            // the deterministic Eq(0, 0) and 1 + 1 rows.  The persistent cache
            // may encode only those known rows as recipes; every original row is
            // still streamed as its literal M31 values.
            let raw_sizes = raw_component_sizes(&context);
            let padded_sizes = compute_padded_sizes(&context);
            let raw_add_rows = context.circuit().add.len();
            let padding_output_start = context.circuit().n_vars;
            let qm31_padding_rows = padded_sizes
                .qm31_ops
                .checked_sub(raw_sizes.qm31_ops)
                .expect("QM31 padded size must cover the raw component");
            pad_context(&mut context);
            assert_eq!(context.circuit().eq.len(), padded_sizes.eq);
            assert_eq!(
                context.circuit().add.len(),
                raw_add_rows
                    .checked_add(qm31_padding_rows)
                    .expect("QM31 padded row count must fit usize"),
                "the persistent cache recipe must describe exactly the padding generated by \
                 pad_context"
            );
            (raw_sizes, raw_add_rows, padding_output_start, qm31_padding_rows)
        };
        let circuit = {
            let _span = persistent_preprocessing_phase("PersistentPreprocessReleaseTopology");
            let circuit = std::mem::take(&mut context.context.circuit);
            drop(context);
            circuit
        };
        let Circuit {
            n_vars,
            mut add,
            mut sub,
            mut mul,
            pointwise_mul,
            mut eq,
            triple_xor,
            m31_to_u32,
            blake_g_gate,
            permutation,
            output,
            native,
            topology_discarded: _,
        } = circuit;
        if !native.is_empty() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "the persistent preprocessing cache does not count native uses",
            ));
        }
        let add_rows = add.len();
        let sub_rows = sub.len();
        let mul_rows = mul.len();
        let pointwise_mul_rows = pointwise_mul.len();
        let permutation_rows =
            permutation.iter().map(|gate| gate.inputs.len() + gate.outputs.len()).sum::<usize>();
        assert_m31_address_capacity(n_vars, permutation.len());
        let first_permutation_row = add_rows + sub_rows + mul_rows + pointwise_mul_rows;
        let qm31_rows = first_permutation_row
            .checked_add(permutation_rows)
            .expect("QM31 row count overflows usize");
        let mut multiplicities = UseMultiplicities::new(n_vars);
        let mut writer = {
            let _span = persistent_preprocessing_phase("PersistentPreprocessWriterBegin");
            PersistentPreprocessedCacheWriter::begin(destination, binding)?
        };

        // Keep this source order equal to `from_owned_finalized_circuit`.
        {
            let _span =
                persistent_preprocessing_phase("PersistentPreprocessEqColumnsAndMultiplicity");
            stream_eq_columns_and_count_uses(
                &mut writer,
                &mut eq,
                raw_sizes.eq,
                &mut multiplicities,
            )?;
        }
        {
            let _span = persistent_preprocessing_phase("PersistentPreprocessQm31Flags");
            stream_qm31_flags(
                &mut writer,
                add_rows,
                sub_rows,
                mul_rows,
                pointwise_mul_rows,
                permutation_rows,
            )?;
        }
        {
            let _span =
                persistent_preprocessing_phase("PersistentPreprocessQm31AddressesAndMultiplicity");
            stream_qm31_address_columns_and_count_uses(
                &mut writer,
                &mut add,
                &mut sub,
                &mut mul,
                &pointwise_mul,
                &permutation,
                n_vars,
                raw_add_rows,
                qm31_padding_rows,
                padding_output_start,
                &mut multiplicities,
            )?;
        }
        {
            let _span = persistent_preprocessing_phase("PersistentPreprocessRemainingMultiplicity");
            finish_multiplicity_count(
                &mut multiplicities,
                &triple_xor,
                &m31_to_u32,
                &blake_g_gate,
                &permutation,
                &output,
            );
        }
        {
            let _span =
                persistent_preprocessing_phase("PersistentPreprocessQm31MultiplicityColumn");
            stream_qm31_multiplicity_column(
                &mut writer,
                n_vars,
                permutation.len(),
                qm31_rows,
                raw_add_rows,
                qm31_padding_rows,
                &multiplicities,
            )?;
        }

        {
            let _span = persistent_preprocessing_phase("PersistentPreprocessTripleXorColumns");
            write_dense_slice_column(
                &mut writer,
                "triple_xor_input_addr_0",
                &triple_xor,
                |gate| checked_m31_column_value(gate.input_a),
            )?;
            write_dense_slice_column(
                &mut writer,
                "triple_xor_input_addr_1",
                &triple_xor,
                |gate| checked_m31_column_value(gate.input_b),
            )?;
            write_dense_slice_column(
                &mut writer,
                "triple_xor_input_addr_2",
                &triple_xor,
                |gate| checked_m31_column_value(gate.input_c),
            )?;
            write_dense_slice_column(&mut writer, "triple_xor_output_addr", &triple_xor, |gate| {
                checked_m31_column_value(gate.out)
            })?;
            write_dense_slice_column(
                &mut writer,
                "triple_xor_multiplicity",
                &triple_xor,
                |gate| multiplicities[gate.out],
            )?;
        }

        {
            let _span = persistent_preprocessing_phase("PersistentPreprocessM31ToU32Columns");
            stream_m31_to_u32_columns(&mut writer, &m31_to_u32, &multiplicities)?;
        }

        {
            let _span = persistent_preprocessing_phase("PersistentPreprocessBlakeGColumns");
            stream_blake_g_columns(&mut writer, &blake_g_gate, &multiplicities)?;
        }

        {
            let _span = persistent_preprocessing_phase("PersistentPreprocessFixedColumns");
            for ((id, _log_size), column) in zip_eq(fixed_column_layout(), fixed_column_values()) {
                writer.write_dense_column(PreProcessedColumnId { id }, column.len(), column)?;
            }
        }
        {
            let _span = persistent_preprocessing_phase("PersistentPreprocessWriterFinish");
            writer.finish(n_vars, first_permutation_row, output.len() - 1)
        }
    }

    /// Log2 of the circuit's base trace size: the largest preprocessed column's log size.
    pub fn trace_log_size(&self) -> u32 {
        self.preprocessed_trace.trace_log_size()
    }

    /// The Merkle root of this circuit's preprocessed trace, committed exactly as
    /// [`stwo::prover::CommitmentTreeProver`] does inside the circuit prover, so the result equals
    /// tree 0's commitment in a proof of this circuit.
    ///
    /// `log_blowup_factor` is the circuit prover's blowup (the one in the proof's `PcsConfig`),
    /// which also fixes the lifting log size at `trace_log_size + log_blowup_factor`.
    #[cfg(feature = "prover")]
    pub fn preprocessed_root(&self, log_blowup_factor: u32) -> Blake2sHash {
        let lifting_log_size = self.trace_log_size() + log_blowup_factor;
        let twiddles = SimdBackend::precompute_twiddles(
            CanonicCoset::new(lifting_log_size).circle_domain().half_coset,
        );
        let preprocessed_trace = self.preprocessed_trace.get_trace::<SimdBackend>();
        let preprocessed_trace_polys =
            SimdBackend::interpolate_columns(preprocessed_trace, &twiddles);
        let preprocessed_tree = CommitmentTreeProver::<SimdBackend, Blake2sM31MerkleChannel>::new(
            preprocessed_trace_polys,
            log_blowup_factor,
            &twiddles,
            true,
            lifting_log_size,
            &BaseColumnPool::<SimdBackend>::new(),
        );
        preprocessed_tree.commitment_root()
    }

    /// Builds the preprocessed circuit data (trace + params) from a finalized circuit.
    pub fn from_finalized_circuit(circuit: &Circuit) -> Self {
        circuit.assert_topology_retained();
        let mut pp_trace = PreProcessedTrace::default();

        // Adjust multiplicities to account for the use of the constant 0 in the permutation gate
        // implementation. See `fill_permutation_columns` for details.
        let multiplicities = preprocessed_multiplicities(circuit);

        let Circuit {
            n_vars,
            add,
            sub,
            mul,
            pointwise_mul,
            permutation,
            eq,
            triple_xor,
            m31_to_u32,
            blake_g_gate,
            output,
            native: _,
            topology_discarded: _,
        } = circuit;

        // Add Eq columns.
        add_eq_to_preprocessed_trace(eq, &mut pp_trace);
        // Add QM31 operations columns.
        let qm31_ops_trace_generator = add_qm31_ops_to_preprocessed_trace(
            Qm31OpsGates { add, sub, mul, pointwise_mul, permutation },
            *n_vars,
            &multiplicities,
            &mut pp_trace,
        );
        // Add TripleXor columns.
        add_triple_xor_to_preprocessed_trace(triple_xor, &multiplicities, &mut pp_trace);
        // Add M31ToU32 columns.
        add_m31_to_u32_to_preprocessed_trace(m31_to_u32, &multiplicities, &mut pp_trace);
        // Add BlakeGGate columns.
        add_blake_g_gate_to_preprocessed_trace(blake_g_gate, &multiplicities, &mut pp_trace);

        PreProcessedTrace::add_fixed_preprocessed_columns(&mut pp_trace);
        pp_trace.sort_by_size();

        Self {
            preprocessed_trace: Arc::new(pp_trace),
            n_vars: *n_vars,
            first_permutation_row: qm31_ops_trace_generator.first_permutation_row,
            // Discard the output gate of the `u` wire.
            n_outputs: output.len() - 1,
        }
    }

    /// Builds the same preprocessed circuit while consuming and releasing its gate storage.
    pub fn from_owned_finalized_circuit(circuit: Circuit) -> Self {
        circuit.assert_topology_retained();
        let multiplicities = preprocessed_multiplicities(&circuit);
        let Circuit {
            n_vars,
            mut add,
            mut sub,
            mut mul,
            pointwise_mul,
            permutation,
            mut eq,
            triple_xor,
            m31_to_u32,
            blake_g_gate,
            output,
            native: _,
            topology_discarded: _,
        } = circuit;
        let mut pp_trace = PreProcessedTrace::default();
        add_eq_to_preprocessed_trace_owned(&mut eq, &mut pp_trace);

        let mut columns = Qm31OpsColumns::default();
        fill_spilled_binary_op_columns_owned(&mut add, OpCode::Add, &multiplicities, &mut columns);
        fill_spilled_binary_op_columns_owned(&mut sub, OpCode::Sub, &multiplicities, &mut columns);
        fill_spilled_binary_op_columns_owned(&mut mul, OpCode::Mul, &multiplicities, &mut columns);
        fill_binary_op_columns_owned(
            pointwise_mul,
            OpCode::PointwiseMul,
            &multiplicities,
            &mut columns,
        );
        let first_permutation_row = columns.qm31_ops_add_flag.len();
        fill_permutation_columns(&permutation, &multiplicities, &mut columns, n_vars);
        drop(permutation);
        columns.push_to(&mut pp_trace);

        add_triple_xor_to_preprocessed_trace(&triple_xor, &multiplicities, &mut pp_trace);
        drop(triple_xor);
        add_m31_to_u32_to_preprocessed_trace(&m31_to_u32, &multiplicities, &mut pp_trace);
        drop(m31_to_u32);
        add_blake_g_gate_to_preprocessed_trace(&blake_g_gate, &multiplicities, &mut pp_trace);
        drop(blake_g_gate);
        drop(multiplicities);

        PreProcessedTrace::add_fixed_preprocessed_columns(&mut pp_trace);
        pp_trace.sort_by_size();
        Self {
            preprocessed_trace: Arc::new(pp_trace),
            n_vars,
            first_permutation_row,
            n_outputs: output.len() - 1,
        }
    }
}
