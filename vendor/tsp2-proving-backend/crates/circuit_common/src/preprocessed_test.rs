use circuits::circuit::{
    ADD_GATES_PER_CHUNK, Add, AddGates, BlakeGGate, Circuit, EQ_GATES_PER_CHUNK, Eq, EqGates,
    M31ToU32, MUL_GATES_PER_CHUNK, Mul, MulGates, Output, Permutation, PointwiseMul,
    SUB_GATES_PER_CHUNK, Sub, SubGates, TripleXor,
};
use circuits::context::{Context, FinalizedContext};
use circuits::ivalue::NoValue;
use circuits::ops;
use expect_test::expect;
use itertools::{Itertools, zip_eq};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::QM31;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use crate::finalize::{ComponentSizes, qm31_ops_n_rows};
use crate::preprocessed::{
    FlagColumn, MULTIPLICITY_PAGE_LEN, OpCode, PersistentPreprocessedCacheError, PreProcessedTrace,
    PreprocessedCircuit, PreprocessedColumn, Qm31OpsColumns, UseMultiplicities,
    add_zero_multiplicity, assert_m31_address_capacity, assert_m31_multiplicities,
    checked_m31_column_value, fill_binary_op_columns, fixed_column_layout, fixed_column_values,
    layout_from_component_sizes, preprocessed_multiplicities,
};

/// A small circuit with power-of-two row counts in every component: 2 eq, 8 qm31_ops (binary
/// only), and 16 each of triple_xor, m31_to_u32 and blake_g_gate.
fn sample_circuit() -> Circuit {
    let mut circuit = Circuit::default();
    circuit.add.push(Add { in0: 0, in1: 1, out: 2 });
    circuit.add.push(Add { in0: 3, in1: 4, out: 5 });
    circuit.sub.push(Sub { in0: 6, in1: 7, out: 8 });
    circuit.sub.push(Sub { in0: 9, in1: 10, out: 11 });
    circuit.mul.push(Mul { in0: 12, in1: 13, out: 14 });
    circuit.mul.push(Mul { in0: 15, in1: 16, out: 17 });
    circuit.pointwise_mul.push(PointwiseMul { in0: 18, in1: 19, out: 20 });
    circuit.pointwise_mul.push(PointwiseMul { in0: 21, in1: 22, out: 23 });
    circuit.eq.push(Eq::new(0, 1));
    circuit.eq.push(Eq::new(0, 2));
    for i in 0..16 {
        circuit.triple_xor.push(TripleXor { input_a: 0, input_b: 1, input_c: 2, out: 56 + i });
    }
    for i in 0..16 {
        let o = 88 + 4 * i;
        circuit.blake_g_gate.push(BlakeGGate {
            input_a: 0,
            input_b: 1,
            input_c: 2,
            input_d: 3,
            input_f0: 4,
            input_f1: 5,
            out_a: o,
            out_b: o + 1,
            out_c: o + 2,
            out_d: o + 3,
        });
    }
    for i in 0..16 {
        circuit.m31_to_u32.push(M31ToU32 { input: 0, out: 72 + i });
    }
    circuit.n_vars = 152;
    // A circuit must always have at least one output.
    circuit.output.push(Output { in0: 0 });
    circuit
}

#[test]
fn test_preprocess_circuit() {
    let preprocessed_trace = PreprocessedCircuit::from_finalized_circuit(&sample_circuit())
        .preprocessed_trace
        .get_trace::<SimdBackend>();

    assert_eq!(preprocessed_trace.len(), 45);
    let lengths = preprocessed_trace.iter().map(|column| column.values.len()).collect_vec();
    expect![[r#"
        [
            2,
            2,
            8,
            8,
            8,
            8,
            8,
            8,
            8,
            8,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            16,
            256,
            256,
            256,
            16384,
            16384,
            16384,
            65536,
            65536,
            65536,
            65536,
            262144,
            262144,
            262144,
            1048576,
            1048576,
            1048576,
        ]
    "#]]
    .assert_debug_eq(&lengths);
}

#[test]
fn discarded_topology_is_rejected_by_preprocessing() {
    let discarded = Circuit::discarded_topology();
    assert!(
        std::panic::catch_unwind(|| PreprocessedCircuit::from_finalized_circuit(&discarded))
            .is_err()
    );
    assert!(
        std::panic::catch_unwind(|| PreprocessedCircuit::from_owned_finalized_circuit(discarded))
            .is_err()
    );
}

/// [`layout_from_component_sizes`] must reproduce a real preprocessed trace's layout — ids, log
/// sizes and commitment order (`OrderedHashMap` equality is order-sensitive) — for a circuit
/// whose components have exactly those sizes.
#[test]
fn test_layout_from_component_sizes_matches_preprocessed_trace() {
    let circuit = sample_circuit();
    let sizes = ComponentSizes {
        eq: circuit.eq.len(),
        qm31_ops: qm31_ops_n_rows(&circuit),
        m31_to_u32: circuit.m31_to_u32.len(),
        triple_xor: circuit.triple_xor.len(),
        blake_g_gate: circuit.blake_g_gate.len(),
    };
    let real = PreprocessedCircuit::from_finalized_circuit(&circuit).preprocessed_trace;
    assert_eq!(real.log_sizes(), layout_from_component_sizes(&sizes));
}

/// The two halves of the fixed-column definition must agree: one column of values per layout
/// entry, each as long as the log size the layout declares — the layout is what
/// [`layout_from_component_sizes`] promises about columns it never builds.
#[test]
fn test_fixed_column_values_match_layout() {
    let layout = fixed_column_layout().collect_vec();
    let values = fixed_column_values().collect_vec();
    assert_eq!(layout.len(), values.len(), "one column of values per layout entry");
    for ((id, log_size), column) in zip_eq(layout, values) {
        assert_eq!(column.len(), 1 << log_size, "length of column {id}");
    }
}

/// The compact columns preserve the public ids, commitment order and values observed by the
/// prover/verifier components.
#[test]
fn compact_multiplicities_preserve_preprocessed_ids_and_values() {
    let mut circuit = Circuit { n_vars: 14, ..Circuit::default() };
    circuit.add.push(Add { in0: 0, in1: 1, out: 2 });
    circuit.sub.push(Sub { in0: 2, in1: 3, out: 4 });
    circuit.mul.push(Mul { in0: 2, in1: 4, out: 5 });
    circuit.pointwise_mul.push(PointwiseMul { in0: 5, in1: 2, out: 6 });
    circuit.triple_xor.push(TripleXor { input_a: 2, input_b: 4, input_c: 6, out: 7 });
    circuit.m31_to_u32.push(M31ToU32 { input: 7, out: 8 });
    circuit.blake_g_gate.push(BlakeGGate {
        input_a: 0,
        input_b: 1,
        input_c: 2,
        input_d: 3,
        input_f0: 4,
        input_f1: 5,
        out_a: 9,
        out_b: 10,
        out_c: 11,
        out_d: 12,
    });
    circuit.permutation.push(Permutation { inputs: vec![2], outputs: vec![13] });
    circuit.output.push(Output { in0: 6 });

    assert_eq!(
        circuit.compute_use_multiplicities(),
        vec![2_u32, 2, 6, 2, 3, 2, 2, 1, 0, 0, 0, 0, 0, 0]
    );

    let trace = PreprocessedCircuit::from_finalized_circuit(&circuit).preprocessed_trace;
    let multiplicity_ids = trace
        .ids()
        .into_iter()
        .filter(|id| id.id == "qm31_ops_mults" || id.id.ends_with("_multiplicity"))
        .map(|id| id.id)
        .collect_vec();
    assert_eq!(
        multiplicity_ids,
        vec![
            "triple_xor_multiplicity",
            "m31_to_u32_multiplicity",
            "blake_g_gate_multiplicity",
            "qm31_ops_mults",
        ]
    );

    let column = |id: &str| trace.get_column(&PreProcessedColumnId { id: id.to_owned() });
    assert_eq!(column("qm31_ops_mults"), &[6, 3, 2, 2, 1, 0]);
    assert_eq!(column("triple_xor_multiplicity"), &[1]);
    assert_eq!(column("m31_to_u32_multiplicity"), &[0]);
    assert_eq!(column("blake_g_gate_multiplicity"), &[0]);
}

#[test]
fn lookup_address_bound_prevents_m31_aliases_without_large_allocations() {
    let modulus = usize::try_from(P).unwrap();
    assert_eq!(BaseField::from(0_usize), BaseField::from(modulus));

    // The address ranges are [0, n_vars) and [n_vars, n_vars + permutations).
    assert_m31_address_capacity(modulus, 0);
    assert_m31_address_capacity(modulus - 1, 1);
    assert!(std::panic::catch_unwind(|| assert_m31_address_capacity(modulus, 1)).is_err());
    assert!(std::panic::catch_unwind(|| assert_m31_address_capacity(usize::MAX, 1)).is_err());

    // The public entry point must reject the count before allocating n_vars counters.
    let circuit = Circuit { n_vars: modulus + 1, ..Circuit::default() };
    assert!(
        std::panic::catch_unwind(|| PreprocessedCircuit::from_finalized_circuit(&circuit)).is_err()
    );
}

#[test]
fn lookup_multiplicity_bound_covers_zero_adjustments() {
    assert_m31_multiplicities(&[0, 1, P - 1]);
    assert!(std::panic::catch_unwind(|| assert_m31_multiplicities(&[0, P])).is_err());
    assert!(std::panic::catch_unwind(|| assert_m31_multiplicities(&[P + 1])).is_err());

    let mut valid = [P - 2];
    add_zero_multiplicity(&mut valid, 1);
    assert_eq!(valid, [P - 1]);

    let mut invalid = [P - 1];
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            add_zero_multiplicity(&mut invalid, 1);
        }))
        .is_err()
    );
    assert_eq!(invalid, [P - 1]);
}

#[test]
fn compact_column_values_enforce_m31_bounds() {
    let modulus = usize::try_from(P).unwrap();
    assert_eq!(checked_m31_column_value(0), 0);
    assert_eq!(checked_m31_column_value(modulus - 1), P - 1);
    assert!(std::panic::catch_unwind(|| checked_m31_column_value(modulus)).is_err());
    assert!(std::panic::catch_unwind(|| checked_m31_column_value(usize::MAX)).is_err());
    for value in [0, 1, P - 1] {
        assert_eq!(BaseField::from(value), BaseField::from(usize::try_from(value).unwrap()));
    }
}

#[test]
fn compact_columns_preserve_order_and_legacy_field_encoding() {
    let modulus = usize::try_from(P).unwrap();
    let legacy = [
        vec![0, 1, modulus - 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        vec![15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    let mut trace = PreProcessedTrace::default();
    for (id, column) in ["first", "second"].into_iter().zip(&legacy) {
        trace.push_column(
            PreProcessedColumnId { id: id.to_owned() },
            column.iter().copied().map(checked_m31_column_value).collect(),
        );
    }
    trace.sort_by_size();
    let ids = trace.ids();
    assert_eq!(ids.iter().map(|id| id.id.as_str()).collect_vec(), ["first", "second"]);
    for (evaluation, expected) in trace.get_trace::<SimdBackend>().iter().zip(&legacy) {
        assert_eq!(evaluation.values.len(), expected.len());
        for (i, value) in expected.iter().copied().enumerate() {
            assert_eq!(evaluation.values.at(i), BaseField::from(value));
        }
    }
}

#[test]
fn compact_binary_columns_preserve_gate_order_and_values() {
    let trace = PreprocessedCircuit::from_finalized_circuit(&sample_circuit()).preprocessed_trace;
    let column = |id: &str| trace.get_column(&PreProcessedColumnId { id: id.to_owned() });
    assert_eq!(column("qm31_ops_in0_address"), &[0, 3, 6, 9, 12, 15, 18, 21]);
    assert_eq!(column("qm31_ops_in1_address"), &[1, 4, 7, 10, 13, 16, 19, 22]);
    assert_eq!(column("qm31_ops_out_address"), &[2, 5, 8, 11, 14, 17, 20, 23]);
    assert_eq!(column("qm31_ops_add_flag"), &[1, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(column("qm31_ops_sub_flag"), &[0, 0, 1, 1, 0, 0, 0, 0]);
    assert_eq!(column("qm31_ops_mul_flag"), &[0, 0, 0, 0, 1, 1, 0, 0]);
    assert_eq!(column("qm31_ops_pointwise_mul_flag"), &[0, 0, 0, 0, 0, 0, 1, 1]);
}

#[test]
fn compact_permutation_columns_preserve_order_and_virtual_addresses() {
    let mut circuit = Circuit { n_vars: 10, ..Circuit::default() };
    circuit.permutation.push(Permutation { inputs: vec![1, 2, 3], outputs: vec![4, 5, 6] });
    circuit.output.push(Output { in0: 0 });
    let trace = PreprocessedCircuit::from_finalized_circuit(&circuit).preprocessed_trace;
    let column = |id: &str| trace.get_column(&PreProcessedColumnId { id: id.to_owned() });
    assert_eq!(column("qm31_ops_add_flag"), &[1, 1, 1, 1, 1, 1]);
    assert_eq!(column("qm31_ops_in0_address"), &[0, 0, 0, 0, 0, 0]);
    assert_eq!(column("qm31_ops_in1_address"), &[1, 10, 2, 10, 3, 10]);
    assert_eq!(column("qm31_ops_out_address"), &[10, 4, 10, 5, 10, 6]);
    assert_eq!(column("qm31_ops_mults"), &[1, 0, 1, 0, 1, 0]);
}

#[test]
fn compact_flag_ranges_preserve_empty_and_padding_boundaries() {
    for run in [0, 1, 15, 16, 17, MULTIPLICITY_PAGE_LEN - 1, MULTIPLICITY_PAGE_LEN] {
        let mut flag = FlagColumn::default();
        flag.append(false, 0);
        flag.append(true, run);
        flag.append(true, 0);
        flag.append(false, 1);
        flag.append(false, 0);
        flag.append(true, run);
        let expected = std::iter::repeat_n(1, run)
            .chain(std::iter::once(0))
            .chain(std::iter::repeat_n(1, run))
            .collect_vec();
        assert_eq!(flag.len(), 2 * run + 1);
        assert_eq!(flag.values().collect_vec(), expected);
        assert!(flag.dense.get().is_none());
        assert_eq!(flag.dense(), &expected);
    }
    let mut overflow = FlagColumn { len: usize::MAX, ..FlagColumn::default() };
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            overflow.append(false, 1);
        }))
        .is_err()
    );
}

/// Independently construct the old dense opcode columns from gate counts.
fn dense_opcode_flags(circuit: &Circuit) -> [Vec<u32>; 4] {
    let counts =
        [circuit.add.len(), circuit.sub.len(), circuit.mul.len(), circuit.pointwise_mul.len()];
    let mut flags: [Vec<u32>; 4] = std::array::from_fn(|_| Vec::new());
    for (op, count) in counts.into_iter().enumerate() {
        for (index, flag) in flags.iter_mut().enumerate() {
            flag.extend(std::iter::repeat_n(u32::from(op == index), count));
        }
    }
    let permutation_rows = circuit
        .permutation
        .iter()
        .map(|gate| gate.inputs.len() + gate.outputs.len())
        .sum::<usize>();
    for (index, flag) in flags.iter_mut().enumerate() {
        flag.extend(std::iter::repeat_n(u32::from(index == 0), permutation_rows));
    }
    flags
}

#[test]
fn compact_flags_match_dense_columns_trace_and_commitment_without_caching() {
    let mut context = Context::<QM31>::new(0);
    let one = context.one();
    let two = ops::add(&mut context, one, one);
    let four = ops::mul(&mut context, two, two);
    let difference = ops::sub(&mut context, four, one);
    let pointwise = ops::pointwise_mul(&mut context, two, difference);
    let permuted =
        ops::permute(&mut context, &[two, difference, pointwise], |v| vec![v[2], v[0], v[1]]);
    ops::output(&mut context, permuted[0]);
    let mut context = context.finalize(false);
    crate::finalize::pad_context(&mut context);
    assert!(context.is_circuit_valid());

    let circuit = context.circuit();
    let names = [
        "qm31_ops_add_flag",
        "qm31_ops_sub_flag",
        "qm31_ops_mul_flag",
        "qm31_ops_pointwise_mul_flag",
    ];
    let expected = dense_opcode_flags(circuit);
    let compact = PreprocessedCircuit::from_finalized_circuit(circuit);
    let assert_uncached = || {
        for name in names {
            let id = PreProcessedColumnId { id: name.to_owned() };
            match compact.preprocessed_trace.columns.get(&id).unwrap() {
                PreprocessedColumn::Flag(flag) => assert!(flag.dense.get().is_none(), "{name}"),
                PreprocessedColumn::Dense(_) => panic!("{name} is not compact"),
            }
        }
    };
    assert_uncached();
    for (name, values) in names.into_iter().zip(&expected) {
        let id = PreProcessedColumnId { id: name.to_owned() };
        assert_eq!(compact.preprocessed_trace.column_len(&id), values.len());
    }
    assert_uncached();

    // Direct backend trace generation must produce the dense values without
    // filling the compatibility cache, including both Add ranges.
    let evaluations = compact.preprocessed_trace.get_trace::<SimdBackend>();
    for (id, evaluation) in zip_eq(compact.preprocessed_trace.ids(), &evaluations) {
        if let Some(index) = names.iter().position(|name| *name == id.id) {
            for (row, value) in expected[index].iter().copied().enumerate() {
                assert_eq!(
                    evaluation.values.at(row),
                    BaseField::from(value),
                    "{} row {row}",
                    id.id
                );
            }
        }
    }
    drop(evaluations);
    assert_uncached();

    // Replace the compact flags in the old dense-counter reference with the
    // independently reconstructed dense values, preserving IDs and ordering.
    let mut dense = dense_counter_preprocessed_reference(circuit);
    let dense_trace = std::sync::Arc::get_mut(&mut dense.preprocessed_trace).unwrap();
    for (name, values) in names.into_iter().zip(&expected) {
        let id = PreProcessedColumnId { id: name.to_owned() };
        *dense_trace.columns.get_mut(&id).unwrap() = PreprocessedColumn::Dense(values.clone());
    }
    assert_eq!(compact.preprocessed_trace.ids(), dense.preprocessed_trace.ids());
    assert_eq!(compact.preprocessed_trace, dense.preprocessed_trace);
    assert_eq!(compact.preprocessed_root(1), dense.preprocessed_root(1));
    assert_uncached();

    // Legacy callers asking for a complete Vec still see identical values.
    for (name, values) in names.into_iter().zip(&expected) {
        let id = PreProcessedColumnId { id: name.to_owned() };
        assert_eq!(compact.preprocessed_trace.get_column(&id), values);
    }
}

#[test]
fn compact_addition_preprocessing_preserves_addresses_flags_and_order() {
    let reference = [[0_usize, 1, 2], [2, 1, 3], [3, 0, 4], [4, 1, 5]];
    let gates = reference.map(|[in0, in1, out]| Add::new(in0, in1, out));
    let multiplicities = [2_u32, 3, 1, 1, 1, 0];
    let mut columns = Qm31OpsColumns::default();
    fill_binary_op_columns(&gates, OpCode::Add, &multiplicities, &mut columns);

    assert_eq!(columns.qm31_ops_in0_address, vec![0, 2, 3, 4]);
    assert_eq!(columns.qm31_ops_in1_address, vec![1, 1, 0, 1]);
    assert_eq!(columns.qm31_ops_out_address, vec![2, 3, 4, 5]);
    assert_eq!(columns.qm31_ops_mults, vec![1, 1, 1, 0]);
    assert_eq!(columns.qm31_ops_add_flag, vec![1; reference.len()]);
    assert_eq!(columns.qm31_ops_mul_flag, vec![0; reference.len()]);
    assert_eq!(columns.qm31_ops_sub_flag, vec![0; reference.len()]);
    assert_eq!(columns.qm31_ops_pointwise_mul_flag, vec![0; reference.len()]);
}

#[test]
fn chunked_addition_preprocessing_matches_contiguous_gate_order() {
    let n = 2 * ADD_GATES_PER_CHUNK + 3;
    let mut gates = AddGates::default();
    let mut reference = Vec::new();
    for i in 0..n {
        gates.push(Add::new(i, i + 1, i + 2));
        reference.push([i, i + 1, i + 2]);
    }
    let multiplicities = (0..n + 2).map(|i| (i % 7) as u32).collect_vec();
    let mut columns = Qm31OpsColumns::default();
    fill_binary_op_columns(&gates, OpCode::Add, &multiplicities, &mut columns);
    assert_eq!(
        columns.qm31_ops_in0_address,
        reference.iter().map(|g| u32::try_from(g[0]).unwrap()).collect_vec()
    );
    assert_eq!(
        columns.qm31_ops_in1_address,
        reference.iter().map(|g| u32::try_from(g[1]).unwrap()).collect_vec()
    );
    assert_eq!(
        columns.qm31_ops_out_address,
        reference.iter().map(|g| u32::try_from(g[2]).unwrap()).collect_vec()
    );
    assert_eq!(
        columns.qm31_ops_mults,
        reference.iter().map(|g| multiplicities[g[2]]).collect_vec()
    );
    assert_eq!(columns.qm31_ops_add_flag, vec![1; n]);
    assert_eq!(columns.qm31_ops_mul_flag, vec![0; n]);
    assert_eq!(columns.qm31_ops_sub_flag, vec![0; n]);
    assert_eq!(columns.qm31_ops_pointwise_mul_flag, vec![0; n]);
}

#[test]
fn chunked_equality_preprocessing_matches_contiguous_gate_order() {
    let n = 2 * EQ_GATES_PER_CHUNK + 3;
    let mut gates = EqGates::default();
    let mut reference = Vec::new();
    for i in 0..n {
        gates.push(Eq::new(i, i + 1));
        reference.push([i, i + 1]);
    }
    let mut trace = PreProcessedTrace::default();
    super::add_eq_to_preprocessed_trace(&gates, &mut trace);
    let column = |id: &str| trace.get_column(&PreProcessedColumnId { id: id.to_owned() });
    let expected_in0 = reference.iter().map(|gate| u32::try_from(gate[0]).unwrap()).collect_vec();
    let expected_in1 = reference.iter().map(|gate| u32::try_from(gate[1]).unwrap()).collect_vec();
    assert_eq!(column("eq_in0_address"), &expected_in0);
    assert_eq!(column("eq_in1_address"), &expected_in1);
}

#[test]
fn chunked_subtraction_preprocessing_preserves_addresses_flags_and_order() {
    let n = 2 * SUB_GATES_PER_CHUNK + 3;
    let mut gates = SubGates::default();
    let mut reference = Vec::new();
    for i in 0..n {
        gates.push(Sub::new(i + 1, i, i + 2));
        reference.push([i + 1, i, i + 2]);
    }
    let multiplicities = (0..n + 2).map(|i| (i % 7) as u32).collect_vec();
    let mut columns = Qm31OpsColumns::default();
    fill_binary_op_columns(&gates, OpCode::Sub, &multiplicities, &mut columns);
    assert_eq!(
        columns.qm31_ops_in0_address,
        reference.iter().map(|g| u32::try_from(g[0]).unwrap()).collect_vec()
    );
    assert_eq!(
        columns.qm31_ops_in1_address,
        reference.iter().map(|g| u32::try_from(g[1]).unwrap()).collect_vec()
    );
    assert_eq!(
        columns.qm31_ops_out_address,
        reference.iter().map(|g| u32::try_from(g[2]).unwrap()).collect_vec()
    );
    assert_eq!(
        columns.qm31_ops_mults,
        reference.iter().map(|g| multiplicities[g[2]]).collect_vec()
    );
    assert_eq!(columns.qm31_ops_sub_flag, vec![1; n]);
    assert_eq!(columns.qm31_ops_add_flag, vec![0; n]);
    assert_eq!(columns.qm31_ops_mul_flag, vec![0; n]);
    assert_eq!(columns.qm31_ops_pointwise_mul_flag, vec![0; n]);
}

#[test]
fn chunked_multiplication_preprocessing_matches_contiguous_gate_order() {
    let n = 2 * MUL_GATES_PER_CHUNK + 3;
    let mut gates = MulGates::default();
    let mut contiguous = Vec::new();
    for i in 0..n {
        gates.push(Mul::new(i, i + 1, i + 2));
        contiguous.push([i, i + 1, i + 2]);
    }
    let multiplicities = (0..n + 2).map(|i| (i % 7) as u32).collect_vec();
    let mut columns = Qm31OpsColumns::default();
    fill_binary_op_columns(&gates, OpCode::Mul, &multiplicities, &mut columns);

    assert_eq!(
        columns.qm31_ops_in0_address,
        contiguous.iter().map(|g| u32::try_from(g[0]).unwrap()).collect_vec()
    );
    assert_eq!(
        columns.qm31_ops_in1_address,
        contiguous.iter().map(|g| u32::try_from(g[1]).unwrap()).collect_vec()
    );
    assert_eq!(
        columns.qm31_ops_out_address,
        contiguous.iter().map(|g| u32::try_from(g[2]).unwrap()).collect_vec()
    );
    assert_eq!(
        columns.qm31_ops_mults,
        contiguous.iter().map(|g| multiplicities[g[2]]).collect_vec()
    );
    assert_eq!(columns.qm31_ops_mul_flag, vec![1; n]);
    assert_eq!(columns.qm31_ops_add_flag, vec![0; n]);
    assert_eq!(columns.qm31_ops_sub_flag, vec![0; n]);
    assert_eq!(columns.qm31_ops_pointwise_mul_flag, vec![0; n]);
}

fn assert_preprocessed_equal(a: &PreprocessedCircuit, b: &PreprocessedCircuit) {
    let ids = a.preprocessed_trace.ids();
    assert_eq!(ids, b.preprocessed_trace.ids());
    for id in ids {
        assert!(
            a.preprocessed_trace.get_column(&id) == b.preprocessed_trace.get_column(&id),
            "different preprocessed column {id:?}"
        );
    }
    assert_eq!(a.first_permutation_row, b.first_permutation_row);
    assert_eq!(a.n_vars, b.n_vars);
    assert_eq!(a.n_outputs, b.n_outputs);
}

#[test]
fn persistent_preprocessing_cache_reloads_without_a_circuit_builder() {
    let expected = PreprocessedCircuit::from_finalized_circuit(&sample_circuit());
    let directory = tempfile::tempdir().unwrap();
    let cache_path = directory.path().join("static-preprocessing");
    let binding = b"test/static-preprocessing-cache/v1";

    let written = expected.persist_static_preprocessing(&cache_path, binding).unwrap();
    assert_eq!(written.metadata().format_version, 3);
    assert_eq!(written.metadata().columns.len(), expected.preprocessed_trace.n_columns());
    assert_ne!(written.metadata().content_digest, [0; 48]);
    assert!(cache_path.join("manifest.bin").is_file());

    // The warm path opens immutable column data directly; it receives no
    // Circuit or Context and therefore cannot rebuild the topology.
    let warm = super::PersistentPreprocessedCircuit::open_verified(
        &cache_path,
        binding,
        &written.metadata().content_digest,
    )
    .unwrap();
    let loaded = warm.load_in_memory().unwrap();
    assert_preprocessed_equal(&loaded, &expected);
    assert_eq!(loaded.preprocessed_root(1), expected.preprocessed_root(1));
}

#[test]
fn persistent_preprocessing_cache_rejects_mismatched_binding_and_tampered_column() {
    let expected = PreprocessedCircuit::from_finalized_circuit(&sample_circuit());
    let directory = tempfile::tempdir().unwrap();
    let cache_path = directory.path().join("static-preprocessing");
    let binding = b"test/static-preprocessing-cache/v1";
    let written = expected.persist_static_preprocessing(&cache_path, binding).unwrap();

    assert!(matches!(
        super::PersistentPreprocessedCircuit::open_verified(
            &cache_path,
            b"other-binding",
            &written.metadata().content_digest,
        ),
        Err(PersistentPreprocessedCacheError::BindingMismatch)
    ));

    let payload = cache_path.join("column-000000.bin");
    let mut bytes = std::fs::read(&payload).unwrap();
    bytes[0] ^= 1;
    std::fs::write(payload, bytes).unwrap();
    assert!(matches!(
        super::PersistentPreprocessedCircuit::open_verified(
            &cache_path,
            binding,
            &written.metadata().content_digest,
        ),
        Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
    ));

    let mut different_circuit = sample_circuit();
    // Keep the QM31 component power-of-two sized while making a distinct
    // public topology and therefore a distinct preprocessing commitment.
    for index in 0..8 {
        different_circuit.add.push(Add::new(index, index + 1, index + 2));
    }
    let different = PreprocessedCircuit::from_finalized_circuit(&different_circuit);
    let different_path = directory.path().join("different-static-preprocessing");
    let different_cache = different.persist_static_preprocessing(&different_path, binding).unwrap();
    assert_ne!(different_cache.metadata().content_digest, written.metadata().content_digest);
    assert!(matches!(
        super::PersistentPreprocessedCircuit::open_verified(
            &different_path,
            binding,
            &written.metadata().content_digest,
        ),
        Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
    ));
}

#[test]
fn sparse_use_counts_match_dense_counts_without_allocating_unused_pages() {
    let mut circuit = sample_circuit();
    circuit.n_vars = 4 * MULTIPLICITY_PAGE_LEN + 2;
    // The high outputs model padding: they are yielded but never used.
    circuit.add.push(Add::new(1, 2, 4 * MULTIPLICITY_PAGE_LEN + 1));
    circuit.sub.push(Sub::new(MULTIPLICITY_PAGE_LEN + 1, 1, 3 * MULTIPLICITY_PAGE_LEN));
    circuit.permutation.push(Permutation { inputs: vec![0, 1, 2], outputs: vec![3, 4, 5] });

    let sparse = preprocessed_multiplicities(&circuit);
    let mut dense = circuit.compute_use_multiplicities();
    dense[0] = dense[0].checked_add(6).unwrap();
    assert!(dense[0] < P);
    for (address, count) in dense.into_iter().enumerate() {
        assert_eq!(sparse[address], count, "different use count at wire {address}");
    }
    assert_eq!(sparse.pages.iter().filter(|page| page.is_some()).count(), 2);
    assert_eq!(sparse[4 * MULTIPLICITY_PAGE_LEN + 1], 0);
}

#[test]
fn sparse_use_counts_enforce_address_and_m31_bounds() {
    let mut counts = UseMultiplicities::new(MULTIPLICITY_PAGE_LEN + 1);
    counts.increment(MULTIPLICITY_PAGE_LEN);
    assert_eq!(counts[MULTIPLICITY_PAGE_LEN], 1);
    assert!(std::panic::catch_unwind(|| counts[MULTIPLICITY_PAGE_LEN + 1]).is_err());
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            counts.increment(MULTIPLICITY_PAGE_LEN + 1);
        }))
        .is_err()
    );
    counts[MULTIPLICITY_PAGE_LEN] = P - 1;
    counts.assert_m31();
    counts[MULTIPLICITY_PAGE_LEN] = P;
    assert!(std::panic::catch_unwind(|| counts.assert_m31()).is_err());

    let mut circuit = sample_circuit();
    circuit.add.push(Add::new(circuit.n_vars, 0, 1));
    assert!(std::panic::catch_unwind(|| preprocessed_multiplicities(&circuit)).is_err());

    let mut circuit = sample_circuit();
    circuit.add.push(Add::new(0, 1, circuit.n_vars));
    assert!(
        std::panic::catch_unwind(|| PreprocessedCircuit::from_finalized_circuit(&circuit)).is_err()
    );
}

/// The original dense-counter construction, kept as an independent reference
/// for all columns and the committed preprocessed trace.
fn dense_counter_preprocessed_reference(circuit: &Circuit) -> PreprocessedCircuit {
    let mut multiplicities = circuit.compute_use_multiplicities();
    let zero_uses = circuit
        .permutation
        .iter()
        .map(|gate| gate.inputs.len() + gate.outputs.len())
        .sum::<usize>();
    multiplicities[0] = multiplicities[0].checked_add(u32::try_from(zero_uses).unwrap()).unwrap();
    assert!(multiplicities[0] < P);
    assert_m31_multiplicities(&multiplicities);

    let mut trace = PreProcessedTrace::default();
    super::add_eq_to_preprocessed_trace(&circuit.eq, &mut trace);
    let qm31 = super::add_qm31_ops_to_preprocessed_trace(
        super::Qm31OpsGates {
            add: &circuit.add,
            sub: &circuit.sub,
            mul: &circuit.mul,
            pointwise_mul: &circuit.pointwise_mul,
            permutation: &circuit.permutation,
        },
        circuit.n_vars,
        &multiplicities,
        &mut trace,
    );
    super::add_triple_xor_to_preprocessed_trace(&circuit.triple_xor, &multiplicities, &mut trace);
    super::add_m31_to_u32_to_preprocessed_trace(&circuit.m31_to_u32, &multiplicities, &mut trace);
    super::add_blake_g_gate_to_preprocessed_trace(
        &circuit.blake_g_gate,
        &multiplicities,
        &mut trace,
    );
    PreProcessedTrace::add_fixed_preprocessed_columns(&mut trace);
    trace.sort_by_size();
    PreprocessedCircuit {
        preprocessed_trace: std::sync::Arc::new(trace),
        n_vars: circuit.n_vars,
        first_permutation_row: qm31.first_permutation_row,
        n_outputs: circuit.output.len() - 1,
    }
}

#[test]
fn sparse_counters_preserve_columns_and_commitment_for_valid_and_invalid_circuits() {
    for invalid in [false, true] {
        let mut context = Context::<QM31>::new(0);
        let one = context.one();
        let two = ops::add(&mut context, one, one);
        let squared = ops::mul(&mut context, two, two);
        let difference = ops::sub(&mut context, squared, two);
        let permuted = ops::permute(&mut context, &[two, difference], |v| vec![v[1], v[0]]);
        ops::eq(&mut context, permuted[0], if invalid { one } else { two });
        ops::output(&mut context, squared);
        let mut context = context.finalize(false);
        crate::finalize::pad_context(&mut context);
        assert_eq!(context.is_circuit_valid(), !invalid);

        let dense = dense_counter_preprocessed_reference(context.circuit());
        let sparse = PreprocessedCircuit::from_finalized_circuit(context.circuit());
        assert_preprocessed_equal(&dense, &sparse);
        assert_eq!(dense.preprocessed_root(1), sparse.preprocessed_root(1));
    }
}

#[test]
fn owned_preprocessing_matches_borrowed_columns_across_chunks_and_components() {
    fn circuit() -> Circuit {
        let mut circuit = sample_circuit();
        // Preserve a power-of-two component size while Add, Sub and Mul cross
        // several chunk boundaries in borrowed and consuming preprocessing.
        let extra_adds = 2 * ADD_GATES_PER_CHUNK + 3;
        let extra_subs = 2 * SUB_GATES_PER_CHUNK + 3;
        let extra_eqs = 2 * EQ_GATES_PER_CHUNK + 2;
        for i in 0..extra_adds {
            circuit.add.push(Add::new(i % 6, 6 + i % 6, 12 + i % 6));
        }
        for i in 0..extra_subs {
            circuit.sub.push(Sub::new(i % 6, 6 + i % 6, 12 + i % 6));
        }
        for _ in 0..extra_eqs {
            circuit.eq.push(Eq::new(0, 0));
        }
        for i in 0..8 * MUL_GATES_PER_CHUNK - 14 - extra_adds - extra_subs {
            circuit.mul.push(Mul::new(i % 6, 6 + i % 6, 12 + i % 6));
        }
        circuit.permutation.push(Permutation { inputs: vec![0, 1, 2], outputs: vec![3, 4, 5] });
        circuit.output.push(Output { in0: 6 });
        circuit
    }

    let borrowed = PreprocessedCircuit::from_finalized_circuit(&circuit());
    let owned = PreprocessedCircuit::from_owned_finalized_circuit(circuit());
    // Includes all ordered IDs, column values, multiplicities and circuit parameters.
    assert_preprocessed_equal(&owned, &borrowed);
}

#[test]
fn spilled_gate_chunks_preprocess_identically_to_memory() {
    fn extend(circuit: &mut Circuit) {
        for i in 0..(ADD_GATES_PER_CHUNK + 5) {
            circuit.add.push(Add::new(i % 6, 6 + i % 6, 12 + i % 6));
        }
        for i in 0..(SUB_GATES_PER_CHUNK + 5) {
            circuit.sub.push(Sub::new(i % 6, 6 + i % 6, 12 + i % 6));
        }
        for i in 0..(MUL_GATES_PER_CHUNK + 5) {
            circuit.mul.push(Mul::new(i % 6, 6 + i % 6, 12 + i % 6));
        }
        for _ in 0..(EQ_GATES_PER_CHUNK + 5) {
            circuit.eq.push(Eq::new(0, 0));
        }
    }

    let mut in_memory = sample_circuit();
    extend(&mut in_memory);

    let directory = tempfile::tempdir().unwrap();
    let mut spilled = sample_circuit();
    spilled.enable_gate_spill(directory.path()).unwrap();
    extend(&mut spilled);
    assert!(spilled.add.is_spilled());
    assert!(spilled.sub.is_spilled());
    assert!(spilled.mul.is_spilled());
    assert!(spilled.eq.is_spilled());

    let expected = PreprocessedCircuit::from_owned_finalized_circuit(in_memory);
    let actual = PreprocessedCircuit::from_owned_finalized_circuit(spilled);
    assert_preprocessed_equal(&actual, &expected);
    for name in ["add.gates", "sub.gates", "mul.gates", "eq.gates"] {
        assert!(!directory.path().join(name).exists(), "{name} was not removed after consume");
    }
}

#[test]
fn owned_and_borrowed_subtraction_preprocessing_commit_same_root_across_chunks() {
    fn circuit() -> Circuit {
        let mut circuit = sample_circuit();
        // sample_circuit has 8 QM31 rows; keep a power-of-two total.
        for i in 0..2 * SUB_GATES_PER_CHUNK - 8 {
            circuit.sub.push(Sub::new(i % 6, 6 + i % 6, 12 + i % 6));
        }
        circuit
    }

    let borrowed = PreprocessedCircuit::from_finalized_circuit(&circuit());
    let owned = PreprocessedCircuit::from_owned_finalized_circuit(circuit());
    assert_preprocessed_equal(&owned, &borrowed);
    assert_eq!(owned.preprocessed_root(1), borrowed.preprocessed_root(1));
}

#[test]
fn owned_preprocessing_matches_borrowed_padding_and_permutation() {
    fn context() -> FinalizedContext<NoValue> {
        let mut context = Context::<NoValue>::new(0);
        let one = context.one();
        let a = ops::add(&mut context, one, one);
        let b = ops::mul(&mut context, a, a);
        let c = ops::sub(&mut context, b, a);
        let d = ops::pointwise_mul(&mut context, a, c);
        let permuted =
            ops::permute(&mut context, &[a, c, d], |values| vec![values[2], values[0], values[1]]);
        ops::eq(&mut context, permuted[1], a);
        ops::output(&mut context, permuted[0]);
        context.finalize(false)
    }

    let mut borrowed_context = context();
    let borrowed = PreprocessedCircuit::preprocess_circuit(&mut borrowed_context);
    let owned = PreprocessedCircuit::preprocess_circuit_owned(context());
    assert_preprocessed_equal(&owned, &borrowed);
    // Commit both complete traces through the same backend, independently of column equality.
    assert_eq!(owned.preprocessed_root(1), borrowed.preprocessed_root(1));
}

#[test]
fn streamed_persistent_preprocessing_matches_in_memory_with_spilled_gates() {
    fn populate(context: &mut Context<NoValue>) {
        let one = context.one();
        for _ in 0..(ADD_GATES_PER_CHUNK + 3) {
            let _ = ops::add(context, one, one);
        }
        for _ in 0..(EQ_GATES_PER_CHUNK + 3) {
            ops::eq(context, one, one);
        }
        ops::output(context, one);
    }

    let mut in_memory_context = Context::<NoValue>::new(0);
    populate(&mut in_memory_context);
    let mut in_memory_context = in_memory_context.finalize(false);
    let expected = PreprocessedCircuit::preprocess_circuit(&mut in_memory_context);

    let directory = tempfile::tempdir().unwrap();
    let spill_directory = directory.path().join("spills");
    let mut streamed_context =
        Context::<NoValue>::new_with_gate_spill(0, &spill_directory).unwrap();
    populate(&mut streamed_context);
    let cache_path = directory.path().join("static-preprocessing");
    let cache = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
        streamed_context.finalize(false),
        &cache_path,
        b"test/streamed-static-preprocessing/v1",
    )
    .unwrap();
    let blake_ids = [
        "blake_g_gate_input_addr_a",
        "blake_g_gate_input_addr_b",
        "blake_g_gate_input_addr_c",
        "blake_g_gate_input_addr_d",
        "blake_g_gate_input_addr_f0",
        "blake_g_gate_input_addr_f1",
        "blake_g_gate_output_addr_a",
        "blake_g_gate_output_addr_b",
        "blake_g_gate_output_addr_c",
        "blake_g_gate_output_addr_d",
        "blake_g_gate_multiplicity",
    ]
    .map(|id| PreProcessedColumnId { id: id.to_owned() });
    let mut streamed_blake_columns: [Vec<u32>; 11] = std::array::from_fn(|_| Vec::new());
    cache
        .try_visit_verified_segmented_m31_group(blake_ids.each_ref(), |offset, columns| {
            assert_eq!(offset, streamed_blake_columns[0].len());
            for (target, source) in streamed_blake_columns.iter_mut().zip(columns) {
                target.extend_from_slice(source);
            }
            Ok::<_, PersistentPreprocessedCacheError>(())
        })
        .unwrap();
    for (id, values) in blake_ids.iter().zip(streamed_blake_columns.iter()) {
        assert_eq!(values, expected.preprocessed_trace.get_column(id));
    }
    let m31_to_u32_ids =
        ["m31_to_u32_input_addr", "m31_to_u32_output_addr", "m31_to_u32_multiplicity"]
            .map(|id| PreProcessedColumnId { id: id.to_owned() });
    let mut streamed_m31_to_u32_columns: [Vec<u32>; 3] = std::array::from_fn(|_| Vec::new());
    cache
        .try_visit_verified_segmented_m31_group(m31_to_u32_ids.each_ref(), |offset, columns| {
            assert_eq!(offset, streamed_m31_to_u32_columns[0].len());
            for (target, source) in streamed_m31_to_u32_columns.iter_mut().zip(columns) {
                target.extend_from_slice(source);
            }
            Ok::<_, PersistentPreprocessedCacheError>(())
        })
        .unwrap();
    for (id, values) in m31_to_u32_ids.iter().zip(streamed_m31_to_u32_columns.iter()) {
        assert_eq!(values, expected.preprocessed_trace.get_column(id));
    }
    for id in ["eq_in0_address", "eq_in1_address", "qm31_ops_in0_address", "qm31_ops_mults"] {
        let metadata = cache
            .metadata()
            .columns
            .iter()
            .find(|column| column.id.id == id)
            .unwrap_or_else(|| panic!("missing compact cache column {id}"));
        assert!(
            metadata.payload_bytes < u64::try_from(metadata.len).unwrap() * 4,
            "expected deterministic padding in {id} to use less than its dense M31 payload"
        );
    }
    let loaded = super::PersistentPreprocessedCircuit::open_verified(
        &cache_path,
        b"test/streamed-static-preprocessing/v1",
        &cache.metadata().content_digest,
    )
    .unwrap()
    .load_in_memory()
    .unwrap();

    assert_preprocessed_equal(&loaded, &expected);
    assert_eq!(loaded.preprocessed_root(1), expected.preprocessed_root(1));
    for name in ["add.gates", "sub.gates", "mul.gates", "eq.gates"] {
        assert!(!spill_directory.join(name).exists(), "{name} was not removed after stream");
    }
}

#[test]
fn streamed_persistent_preprocessing_counts_uses_while_replaying_all_gate_families() {
    fn populate(context: &mut Context<NoValue>) {
        let one = context.one();
        let two = ops::add(context, one, one);
        let factor = ops::add(context, two, one);

        let mut add = factor;
        for _ in 0..(ADD_GATES_PER_CHUNK + 3) {
            add = ops::add(context, add, factor);
        }
        let mut sub = add;
        for _ in 0..(SUB_GATES_PER_CHUNK + 5) {
            sub = ops::sub(context, sub, factor);
        }
        let mut mul = sub;
        for _ in 0..(MUL_GATES_PER_CHUNK + 7) {
            mul = ops::mul(context, mul, factor);
        }
        let pointwise = ops::pointwise_mul(context, mul, factor);
        let permutation =
            ops::permute(context, &[mul, pointwise], |values| vec![values[1], values[0]]);
        for _ in 0..(EQ_GATES_PER_CHUNK + 9) {
            ops::eq(context, permutation[0], permutation[1]);
        }
        ops::output(context, permutation[0]);
    }

    let mut in_memory_context = Context::<NoValue>::new(0);
    populate(&mut in_memory_context);
    let mut in_memory_context = in_memory_context.finalize(false);
    let expected = PreprocessedCircuit::preprocess_circuit(&mut in_memory_context);

    let directory = tempfile::tempdir().unwrap();
    let spill_directory = directory.path().join("spills");
    let mut streamed_context =
        Context::<NoValue>::new_with_gate_spill(0, &spill_directory).unwrap();
    populate(&mut streamed_context);
    let cache_path = directory.path().join("static-preprocessing");
    let cache = PreprocessedCircuit::preprocess_circuit_owned_to_persistent(
        streamed_context.finalize(false),
        &cache_path,
        b"test/streamed-static-preprocessing-all-gates/v1",
    )
    .unwrap();
    let loaded = super::PersistentPreprocessedCircuit::open_verified(
        &cache_path,
        b"test/streamed-static-preprocessing-all-gates/v1",
        &cache.metadata().content_digest,
    )
    .unwrap()
    .load_in_memory()
    .unwrap();

    assert_preprocessed_equal(&loaded, &expected);
    assert_eq!(loaded.preprocessed_root(1), expected.preprocessed_root(1));
    for name in ["add.gates", "sub.gates", "mul.gates", "eq.gates"] {
        assert!(!spill_directory.join(name).exists(), "{name} was not removed after stream");
    }
}
