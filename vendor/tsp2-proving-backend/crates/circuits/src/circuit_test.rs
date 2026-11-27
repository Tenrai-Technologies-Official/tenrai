use std::io::{self, BufWriter, Write};
use std::path::Path;

use blake2::{Blake2s256, Digest};
use stwo::core::fields::qm31::QM31;

use crate::blake::blake2s_g;
use crate::circuit::{
    ADD_GATES_PER_CHUNK, Add, AddGates, BlakeGGate, Circuit, EQ_GATES_PER_CHUNK, Eq, EqGates, Gate,
    GateSpillCodec, M31ToU32, MUL_GATES_PER_CHUNK, Mul, MulGates, Output, Permutation,
    PointwiseMul, SUB_GATES_PER_CHUNK, Sub, SubGates, TripleXor, increment_multiplicity,
};
use crate::context::{ChunkedValues, VALUES_PER_CHUNK, ValuesView};
use crate::ivalue::qm31_from_u32s;

use super::GATE_SPILL_WRITE_BUFFER_BYTES;

const LEGACY_GATE_SPILL_WRITE_BUFFER_BYTES: usize = 8 * 1024;

#[derive(Default)]
struct CountingWriter {
    bytes: Vec<u8>,
    write_calls: usize,
}

impl Write for CountingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.write_calls += 1;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_to_counting_buffer(
    buffer_bytes: usize,
    write: impl FnOnce(&mut BufWriter<&mut CountingWriter>) -> io::Result<()>,
) -> CountingWriter {
    let mut counting = CountingWriter::default();
    {
        let mut buffered = BufWriter::with_capacity(buffer_bytes, &mut counting);
        write(&mut buffered).unwrap();
        buffered.flush().unwrap();
    }
    counting
}

#[test]
fn circuit_add() {
    let mut c = Circuit { n_vars: 3, ..Circuit::default() };
    c.add.push(Add { in0: 0, in1: 1, out: 2 });
    c.check(&[QM31::from(1), 2.into(), 3.into()]).unwrap();
    assert_eq!(
        c.check(&[QM31::from(1), 2.into(), 4.into()]).unwrap_err(),
        "(3 + 0i) + (0 + 0i)u != (4 + 0i) + (0 + 0i)u"
    );
    assert_eq!(c.compute_multiplicities(), (vec![1, 1, 0], vec![0, 0, 1]));
}

#[test]
fn circuit_sub() {
    let mut c = Circuit::default();
    c.sub.push(Sub { in0: 0, in1: 1, out: 3 });
    c.check(&[QM31::from(10), 7.into(), 0.into(), 3.into()]).unwrap();
    assert_eq!(
        c.check(&[QM31::from(10), 7.into(), 0.into(), 4.into()]).unwrap_err(),
        "(3 + 0i) + (0 + 0i)u != (4 + 0i) + (0 + 0i)u"
    );
}

#[test]
fn circuit_mul() {
    let mut c = Circuit::default();
    c.mul.push(Mul { in0: 1, in1: 1, out: 2 });
    c.check(&[QM31::from(1), 4.into(), 16.into()]).unwrap();
    assert_eq!(
        c.check(&[QM31::from(1), 5.into(), 16.into()]).unwrap_err(),
        "(25 + 0i) + (0 + 0i)u != (16 + 0i) + (0 + 0i)u"
    );
}

#[test]
fn circuit_eq() {
    let mut c = Circuit { n_vars: 3, ..Circuit::default() };
    c.eq.push(Eq::new(1, 2));
    c.check(&[QM31::from(1), 2.into(), 2.into()]).unwrap();
    assert_eq!(
        c.check(&[QM31::from(1), 1.into(), 2.into()]).unwrap_err(),
        "(1 + 0i) + (0 + 0i)u != (2 + 0i) + (0 + 0i)u"
    );
    assert_eq!(c.compute_multiplicities(), (vec![0, 1, 1], vec![0, 0, 0]));
}

#[test]
fn compact_equality_addresses_are_lossless_and_use_eight_bytes() {
    assert_eq!(std::mem::size_of::<Eq>(), 8);
    let max = usize::try_from(u32::MAX).unwrap();
    let gate = Eq::new(0, max);
    assert_eq!(gate.addresses(), [0, max]);
    assert_eq!(gate.uses(), vec![0, max]);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn compact_equality_rejects_overflow_for_every_address() {
    let too_large = usize::try_from(u32::MAX).unwrap() + 1;
    for [in0, in1] in [[too_large, 0], [0, too_large]] {
        assert!(std::panic::catch_unwind(|| Eq::new(in0, in1)).is_err());
    }
}

#[test]
fn equality_gate_chunks_preserve_order_for_borrowed_and_owned_iterators() {
    let n = 2 * EQ_GATES_PER_CHUNK + 3;
    let mut borrowed = EqGates::default();
    let mut owned = EqGates::default();
    let mut reference = Vec::new();
    assert!(borrowed.is_empty());
    for i in 0..n {
        borrowed.push(Eq::new(i, i + 1));
        owned.push(Eq::new(i, i + 1));
        reference.push([i, i + 1]);
    }
    assert_eq!(borrowed.len(), n);
    assert!(!borrowed.is_empty());
    assert_eq!(borrowed, owned);
    assert!((&borrowed).into_iter().map(Eq::addresses).eq(reference.iter().copied()));
    assert!(owned.into_iter().map(|gate| gate.addresses()).eq(reference));
}

#[test]
fn gate_spill_write_buffer_coalesces_typed_gates_and_segment_blocks() {
    let gates: Vec<_> = (0..(6 * ADD_GATES_PER_CHUNK + 13))
        .map(|index| Add::new(index, index + 1, index + 2))
        .collect();
    let legacy_typed = write_to_counting_buffer(LEGACY_GATE_SPILL_WRITE_BUFFER_BYTES, |writer| {
        for gate in &gates {
            gate.write_spill(writer)?;
        }
        Ok(())
    });
    let current_typed = write_to_counting_buffer(GATE_SPILL_WRITE_BUFFER_BYTES, |writer| {
        for gate in &gates {
            gate.write_spill(writer)?;
        }
        Ok(())
    });
    assert_eq!(current_typed.bytes, legacy_typed.bytes);
    assert_eq!(Blake2s256::digest(&current_typed.bytes), Blake2s256::digest(&legacy_typed.bytes));
    assert_eq!(legacy_typed.write_calls, 145);
    assert_eq!(current_typed.write_calls, 2);
    assert!(
        current_typed.write_calls < legacy_typed.write_calls,
        "new={} legacy={}",
        current_typed.write_calls,
        legacy_typed.write_calls
    );

    let segment: Vec<u8> = (0..(64 * 1024)).map(|index| (index as u8).wrapping_mul(17)).collect();
    let legacy_segments =
        write_to_counting_buffer(LEGACY_GATE_SPILL_WRITE_BUFFER_BYTES, |writer| {
            for _ in 0..18 {
                writer.write_all(&segment)?;
            }
            Ok(())
        });
    let current_segments = write_to_counting_buffer(GATE_SPILL_WRITE_BUFFER_BYTES, |writer| {
        for _ in 0..18 {
            writer.write_all(&segment)?;
        }
        Ok(())
    });
    assert_eq!(current_segments.bytes, legacy_segments.bytes);
    assert_eq!(
        Blake2s256::digest(&current_segments.bytes),
        Blake2s256::digest(&legacy_segments.bytes)
    );
    assert_eq!(legacy_segments.write_calls, 18);
    assert_eq!(current_segments.write_calls, 2);
    assert!(
        current_segments.write_calls < legacy_segments.write_calls,
        "new={} legacy={}",
        current_segments.write_calls,
        legacy_segments.write_calls
    );
}

#[test]
fn equality_gates_after_a_chunk_boundary_are_checked() {
    let mut circuit = Circuit::default();
    for _ in 0..EQ_GATES_PER_CHUNK {
        circuit.eq.push(Eq::new(0, 1));
    }
    circuit.eq.push(Eq::new(0, 2));
    assert!(circuit.check(&[QM31::from(1), 1.into(), 2.into()]).is_err());
    assert!(circuit.check(&[QM31::from(1), 1.into(), 1.into()]).is_ok());
}

#[test]
fn circuit_permutation() {
    let mut c = Circuit { n_vars: 6, ..Circuit::default() };
    c.permutation.push(Permutation { inputs: vec![0, 1, 2], outputs: vec![3, 4, 5] });
    c.check(&[QM31::from(1), 2.into(), 2.into(), 2.into(), 1.into(), 2.into()]).unwrap();
    assert_eq!(
        c.check(&[QM31::from(1), 2.into(), 2.into(), 2.into(), 2.into(), 2.into()]).unwrap_err(),
        "Permutation is not valid"
    );
}

#[test]
fn circuit_output() {
    let mut c = Circuit { n_vars: 3, ..Circuit::default() };
    c.output.push(Output { in0: 1 });
    c.check(&[QM31::from(1), 2.into(), 2.into()]).unwrap();
    assert_eq!(c.compute_multiplicities(), (vec![0, 1, 0], vec![0, 0, 0]));
}

#[test]
fn use_multiplicities_match_the_full_counter_without_yields() {
    let mut c = Circuit { n_vars: 4, ..Circuit::default() };
    c.add.push(Add { in0: 0, in1: 1, out: 2 });
    c.sub.push(Sub { in0: 2, in1: 0, out: 3 });
    c.output.push(Output { in0: 3 });

    assert_eq!(c.compute_use_multiplicities(), vec![2_u32, 1, 1, 1]);
    assert_eq!(c.compute_use_multiplicities(), c.compute_multiplicities().0);
}

#[test]
fn direct_use_iteration_matches_legacy_gate_uses_across_spilled_gate_classes() {
    struct SpillDirectory(std::path::PathBuf);

    impl SpillDirectory {
        fn create() -> Self {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock before Unix epoch")
                .as_nanos();
            let root =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("circuit-spill-tests");
            std::fs::create_dir_all(&root).expect("create circuit spill test root");
            let path = root.join(format!("tenrai-circuit-use-{}-{nonce}", std::process::id()));
            std::fs::create_dir(&path).expect("create direct-use spill directory");
            Self(path)
        }
    }

    impl Drop for SpillDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let spill = SpillDirectory::create();
    let mut circuit = Circuit { n_vars: 32, ..Circuit::default() };
    circuit.enable_gate_spill(&spill.0).expect("enable gate spill");
    for _ in 0..ADD_GATES_PER_CHUNK {
        circuit.add.push(Add::new(0, 1, 2));
    }
    for _ in 0..SUB_GATES_PER_CHUNK {
        circuit.sub.push(Sub::new(3, 4, 5));
    }
    for _ in 0..MUL_GATES_PER_CHUNK {
        circuit.mul.push(Mul::new(6, 7, 8));
    }
    for _ in 0..EQ_GATES_PER_CHUNK {
        circuit.eq.push(Eq::new(9, 10));
    }
    circuit.pointwise_mul.push(PointwiseMul { in0: 11, in1: 12, out: 13 });
    circuit.blake_g_gate.push(BlakeGGate {
        input_a: 14,
        input_b: 15,
        input_c: 16,
        input_d: 17,
        input_f0: 18,
        input_f1: 19,
        out_a: 20,
        out_b: 21,
        out_c: 22,
        out_d: 23,
    });
    circuit.triple_xor.push(TripleXor { input_a: 24, input_b: 25, input_c: 26, out: 27 });
    circuit.m31_to_u32.push(M31ToU32 { input: 28, out: 29 });
    circuit.permutation.push(Permutation { inputs: vec![30, 31], outputs: vec![31, 30] });
    circuit.output.push(Output { in0: 0 });

    let mut legacy = Vec::new();
    circuit.visit_all_gates(|gate| legacy.extend(gate.uses()));
    let mut direct = Vec::new();
    circuit.visit_all_uses(|address| direct.push(address));
    assert_eq!(direct, legacy);

    let mut expected = vec![0_u32; circuit.n_vars];
    for address in legacy {
        expected[address] += 1;
    }
    assert_eq!(circuit.compute_use_multiplicities(), expected);
}

#[test]
#[should_panic(expected = "Circuit use multiplicity for variable 0 exceeds u32::MAX")]
fn multiplicity_overflow_is_rejected() {
    let mut multiplicities = [u32::MAX];
    increment_multiplicity(&mut multiplicities, 0, "use");
}

#[test]
fn multiplication_gate_chunks_preserve_order_and_equality() {
    let mut gates = MulGates::default();
    let mut other = MulGates::default();
    let mut contiguous = Vec::new();
    assert!(gates.is_empty());

    let n = 2 * MUL_GATES_PER_CHUNK + 3;
    for i in 0..n {
        gates.push(Mul::new(i, i + 1, i + 2));
        other.push(Mul::new(i, i + 1, i + 2));
        contiguous.push([i, i + 1, i + 2]);
    }

    assert_eq!(gates.len(), n);
    assert!(!gates.is_empty());
    assert!(gates.iter().map(Mul::addresses).eq(contiguous.iter().copied()));
    // This is also the iterator used by the Cairo verifier's circuit analysis.
    assert!((&gates).into_iter().map(Mul::addresses).eq(contiguous.iter().copied()));
    assert_eq!(gates, other);
    other.push(Mul::new(n, n + 1, n + 2));
    assert_ne!(gates, other);
}

#[test]
fn compact_multiplication_addresses_are_lossless_and_use_twelve_bytes() {
    assert_eq!(std::mem::size_of::<Mul>(), 12);
    let max = usize::try_from(u32::MAX).unwrap();
    let gate = Mul::new(0, max, 42);
    assert_eq!(gate.addresses(), [0, max, 42]);
    assert_eq!(gate.uses(), vec![0, max]);
    assert_eq!(gate.yields(), vec![42]);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn compact_multiplication_rejects_overflow_for_every_address() {
    let too_large = usize::try_from(u32::MAX).unwrap() + 1;
    for [in0, in1, out] in [[too_large, 0, 0], [0, too_large, 0], [0, 0, too_large]] {
        assert!(std::panic::catch_unwind(|| Mul::new(in0, in1, out)).is_err());
    }
}

#[test]
fn compact_addition_addresses_are_lossless_and_use_twelve_bytes() {
    assert_eq!(std::mem::size_of::<Add>(), 12);
    let max = usize::try_from(u32::MAX).unwrap();
    let gate = Add::new(0, max, 42);
    assert_eq!(gate.addresses(), [0, max, 42]);
    assert_eq!(gate.uses(), vec![0, max]);
    assert_eq!(gate.yields(), vec![42]);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn compact_addition_rejects_overflow_for_every_address() {
    let too_large = usize::try_from(u32::MAX).unwrap() + 1;
    for [in0, in1, out] in [[too_large, 0, 0], [0, too_large, 0], [0, 0, too_large]] {
        assert!(std::panic::catch_unwind(|| Add::new(in0, in1, out)).is_err());
    }
}

#[test]
fn compact_addition_gate_keeps_order_and_checks_values() {
    let mut circuit = Circuit { n_vars: 6, ..Circuit::default() };
    let reference = [[0, 1, 2], [2, 1, 3], [3, 0, 4], [4, 1, 5]];
    for [in0, in1, out] in reference {
        circuit.add.push(Add::new(in0, in1, out));
    }
    assert!(circuit.add.iter().map(Add::addresses).eq(reference));
    let values = [QM31::from(1), 2.into(), 3.into(), 5.into(), 6.into(), 8.into()];
    assert!(circuit.check(&values).is_ok());
    let mut invalid = values;
    invalid[4] = 7.into();
    assert!(circuit.check(&invalid).is_err());
    assert_eq!(circuit.compute_multiplicities(), (vec![2, 3, 1, 1, 1, 0], vec![0, 0, 1, 1, 1, 1]));
}

#[test]
fn addition_gate_chunks_preserve_order_for_borrowed_and_owned_iterators() {
    let n = 2 * ADD_GATES_PER_CHUNK + 3;
    let mut borrowed = AddGates::default();
    let mut owned = AddGates::default();
    let mut reference = Vec::new();
    assert!(borrowed.is_empty());
    for i in 0..n {
        borrowed.push(Add::new(i, i + 1, i + 2));
        owned.push(Add::new(i, i + 1, i + 2));
        reference.push([i, i + 1, i + 2]);
    }
    assert_eq!(borrowed.len(), n);
    assert!(!borrowed.is_empty());
    assert_eq!(borrowed, owned);
    assert!((&borrowed).into_iter().map(Add::addresses).eq(reference.iter().copied()));
    assert!(owned.into_iter().map(|gate| gate.addresses()).eq(reference));
}

#[test]
fn addition_gates_after_a_chunk_boundary_are_checked() {
    let mut circuit = Circuit::default();
    for _ in 0..ADD_GATES_PER_CHUNK {
        circuit.add.push(Add::new(0, 1, 2));
    }
    circuit.add.push(Add::new(0, 1, 3));
    assert!(circuit.check(&[QM31::from(1), 2.into(), 3.into(), 4.into()]).is_err());
    assert!(circuit.check(&[QM31::from(1), 2.into(), 3.into(), 3.into()]).is_ok());
}

#[test]
fn compact_subtraction_addresses_are_lossless_and_use_twelve_bytes() {
    assert_eq!(std::mem::size_of::<Sub>(), 12);
    let max = usize::try_from(u32::MAX).unwrap();
    let gate = Sub::new(0, max, 42);
    assert_eq!(gate.addresses(), [0, max, 42]);
    assert_eq!(gate.uses(), vec![0, max]);
    assert_eq!(gate.yields(), vec![42]);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn compact_subtraction_rejects_overflow_for_every_address() {
    let too_large = usize::try_from(u32::MAX).unwrap() + 1;
    for [in0, in1, out] in [[too_large, 0, 0], [0, too_large, 0], [0, 0, too_large]] {
        assert!(std::panic::catch_unwind(|| Sub::new(in0, in1, out)).is_err());
    }
}

#[test]
fn compact_subtraction_preserves_operand_order_and_checks_values() {
    let mut circuit = Circuit { n_vars: 6, ..Circuit::default() };
    let reference = [[0, 1, 2], [2, 1, 3], [0, 3, 4], [4, 1, 5]];
    for [in0, in1, out] in reference {
        circuit.sub.push(Sub::new(in0, in1, out));
    }
    assert!(circuit.sub.iter().map(Sub::addresses).eq(reference));
    let values = [QM31::from(10), 3.into(), 7.into(), 4.into(), 6.into(), 3.into()];
    assert!(circuit.check(&values).is_ok());
    let mut invalid = values;
    invalid[4] = 7.into();
    assert!(circuit.check(&invalid).is_err());
    assert_eq!(circuit.compute_multiplicities(), (vec![2, 3, 1, 1, 1, 0], vec![0, 0, 1, 1, 1, 1]));
}

#[test]
fn subtraction_gate_chunks_preserve_order_for_borrowed_and_owned_iterators() {
    let n = 2 * SUB_GATES_PER_CHUNK + 3;
    let mut borrowed = SubGates::default();
    let mut owned = SubGates::default();
    let mut reference = Vec::new();
    assert!(borrowed.is_empty());
    for i in 0..n {
        borrowed.push(Sub::new(i, i + 1, i + 2));
        owned.push(Sub::new(i, i + 1, i + 2));
        reference.push([i, i + 1, i + 2]);
    }
    assert_eq!(borrowed.len(), n);
    assert!(!borrowed.is_empty());
    assert_eq!(borrowed, owned);
    assert!((&borrowed).into_iter().map(Sub::addresses).eq(reference.iter().copied()));
    assert!(owned.into_iter().map(|gate| gate.addresses()).eq(reference));
}

#[test]
fn subtraction_gates_after_a_chunk_boundary_are_checked() {
    let mut circuit = Circuit::default();
    for _ in 0..SUB_GATES_PER_CHUNK {
        circuit.sub.push(Sub::new(0, 1, 2));
    }
    circuit.sub.push(Sub::new(0, 1, 3));
    assert!(circuit.check(&[QM31::from(3), 2.into(), 1.into(), 4.into()]).is_err());
    assert!(circuit.check(&[QM31::from(3), 2.into(), 1.into(), 1.into()]).is_ok());
}

#[test]
fn multiplication_gates_after_a_chunk_boundary_are_checked() {
    let mut c = Circuit::default();
    for _ in 0..MUL_GATES_PER_CHUNK {
        c.mul.push(Mul { in0: 1, in1: 1, out: 2 });
    }
    c.mul.push(Mul { in0: 1, in1: 1, out: 3 });

    // All gates in the first chunk hold, but the first gate in the next one does not.
    assert!(c.check(&[QM31::from(0), 2.into(), 4.into(), 5.into()]).is_err());
    assert!(c.check(&[QM31::from(0), 2.into(), 4.into(), 4.into()]).is_ok());
}

#[test]
fn every_gate_checks_slice_and_chunked_values_equally() {
    fn push(values: &mut Vec<QM31>, value: QM31) -> usize {
        let index = values.len();
        values.push(value);
        index
    }
    fn packed(value: u32) -> QM31 {
        qm31_from_u32s(value & 0xffff, value >> 16, 0, 0)
    }

    // The first operands straddle a chunk boundary.
    let mut values = vec![QM31::from(0); VALUES_PER_CHUNK - 1];
    let a = push(&mut values, 10.into());
    let b = push(&mut values, 3.into());
    let add_out = push(&mut values, 13.into());
    let sub_out = push(&mut values, 7.into());
    let mul_out = push(&mut values, 30.into());
    let equal = push(&mut values, 10.into());
    let xor_out = push(&mut values, 14.into());
    let wide = push(&mut values, QM31::from(70_000));
    let limbs = push(&mut values, packed(70_000));

    let (ga, gb, gc, gd) = blake2s_g(10, 3, 7, 13, 10, 3);
    let ga = push(&mut values, packed(ga));
    let gb = push(&mut values, packed(gb));
    let gc = push(&mut values, packed(gc));
    let gd = push(&mut values, packed(gd));

    let gates: Vec<(Box<dyn Gate>, Option<usize>)> = vec![
        (Box::new(Add::new(a, b, add_out)), Some(add_out)),
        (Box::new(Sub::new(a, b, sub_out)), Some(sub_out)),
        (Box::new(Mul::new(a, b, mul_out)), Some(mul_out)),
        (Box::new(PointwiseMul { in0: a, in1: b, out: mul_out }), Some(mul_out)),
        (Box::new(Eq::new(a, equal)), Some(equal)),
        (
            Box::new(TripleXor { input_a: a, input_b: b, input_c: sub_out, out: xor_out }),
            Some(xor_out),
        ),
        (Box::new(M31ToU32 { input: wide, out: limbs }), Some(limbs)),
        (Box::new(Permutation { inputs: vec![a, b], outputs: vec![b, equal] }), Some(equal)),
        (Box::new(Output { in0: a }), None),
        (
            Box::new(BlakeGGate {
                input_a: a,
                input_b: b,
                input_c: sub_out,
                input_d: add_out,
                input_f0: a,
                input_f1: b,
                out_a: ga,
                out_b: gb,
                out_c: gc,
                out_d: gd,
            }),
            Some(ga),
        ),
    ];

    for (gate, invalid_index) in gates {
        let mut chunks = ChunkedValues::default();
        for value in values.iter().copied() {
            chunks.push(value);
        }
        let slice_result = gate.check(ValuesView::from(values.as_slice()));
        assert!(slice_result.is_ok(), "{gate:?}: {slice_result:?}");
        assert_eq!(gate.check(ValuesView::from(&chunks)), slice_result, "{gate:?}");
        if let Some(index) = invalid_index {
            let mut invalid = values.clone();
            invalid[index] += QM31::from(1);
            chunks[index] += QM31::from(1);
            let slice_result = gate.check(ValuesView::from(invalid.as_slice()));
            assert!(slice_result.is_err(), "{gate:?}");
            assert_eq!(gate.check(ValuesView::from(&chunks)), slice_result, "{gate:?}");
        }
    }
}

#[test]
fn circuit_check_accepts_borrowed_slice_vec_array_and_chunked_values() {
    let mut circuit = Circuit::default();
    circuit.add.push(Add { in0: 0, in1: 1, out: 2 });
    let values = [QM31::from(2), QM31::from(3), QM31::from(5)];
    let vec = values.to_vec();
    let mut chunks = ChunkedValues::default();
    for value in values {
        chunks.push(value);
    }
    assert!(circuit.check(&values).is_ok());
    assert!(circuit.check(&values[..]).is_ok());
    assert!(circuit.check(&vec).is_ok());
    assert!(circuit.check(&chunks).is_ok());
    chunks[2] = QM31::from(6);
    assert!(circuit.check(&chunks).is_err());
}
