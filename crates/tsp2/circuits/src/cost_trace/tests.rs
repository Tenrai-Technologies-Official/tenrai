use circuits::{
    context::ValuesOnlyContext,
    ivalue::qm31_from_u32s,
    ops::{add, eq},
};
use stwo::core::fields::qm31::QM31;

use super::*;

fn emit_fixture(context: &mut Context<QM31>) {
    let left = context.new_var(qm31_from_u32s(7, 0, 0, 0));
    let right = context.new_var(qm31_from_u32s(11, 0, 0, 0));
    let sum = add(context, left, right);
    eq(context, sum, sum);
}

#[test]
fn gate_counts_match_for_retained_and_values_only_contexts() {
    let mut retained = Context::<QM31>::new(0);
    let initial_counts = GateCounts::capture(&retained);
    emit_fixture(&mut retained);
    let retained_counts = GateCounts::capture(&retained);

    let mut values_only = ValuesOnlyContext::new(0);
    let values_only_counts = values_only.build(|context| {
        emit_fixture(context);
        GateCounts::capture(context)
    });

    assert_eq!(values_only_counts, retained_counts);
    assert_eq!(values_only_counts.add, 1);
    assert_eq!(values_only_counts.eq, 1);
    assert_eq!(values_only_counts.gate_total - initial_counts.gate_total, 2);
}
