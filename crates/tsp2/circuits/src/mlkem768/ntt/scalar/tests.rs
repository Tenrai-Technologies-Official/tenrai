use super::*;
use circuits::ivalue::qm31_from_u32s;

#[test]
fn only_a_canonical_coefficient_passes_its_range_check() {
    for value in [0, 1, Q - 1, Q, 4095, 65535, 65536] {
        let mut context = Context::<QM31>::new(0);
        let _ = witness_coefficient(&mut context, value);
        assert_eq!(context.finalize(false).is_circuit_valid(), value < Q);
    }
    let mut context = Context::<QM31>::new(0);
    let value = *U16Wrapper::new_unsafe(qm31_from_u32s(1, 1, 0, 0))
        .guess(&mut context)
        .raw();
    upper_bound(&mut context, value);
    assert!(!context.finalize(false).is_circuit_valid());
}
