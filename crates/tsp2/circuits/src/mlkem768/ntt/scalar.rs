use super::{C, Q};
use circuits::{
    context::{Context, Var},
    eval,
    ivalue::IValue,
    ops::{Guess, eq},
    wrappers::U16Wrapper,
};
use stwo::core::fields::qm31::QM31;

const U16_MAX: u32 = u16::MAX as u32;
const CANONICAL_OFFSET: u32 = U16_MAX - (Q - 1);
const _: () = assert!(U16_MAX + CANONICAL_OFFSET < stwo::core::fields::m31::P);

/// Scalar M31 coefficient constrained to the canonical integer range 0..3329.
#[derive(Clone, Copy)]
pub(crate) struct Coefficient {
    value: Var,
}

fn constant<V: IValue>(context: &mut Context<V>, value: u32) -> Var {
    context.constant(QM31::from(value))
}

fn pack<V: IValue>(context: &mut Context<V>, bits: C) -> Var {
    let two = constant(context, 2);
    let mut value = bits[11];
    for bit in bits[..11].iter().rev() {
        let shifted = eval!(context, (value) * (two));
        value = eval!(context, (shifted) + (*bit));
    }
    value
}

fn upper_bound<V: IValue>(context: &mut Context<V>, value: Var) {
    // `value` is already a scalar u16, so this sum cannot wrap in M31.
    // U16(value + 62207) then forces value <= 3328 exactly.
    let offset = constant(context, CANONICAL_OFFSET);
    let shifted = eval!(context, (value) + (offset));
    // Keep the Add output's single yield: the fresh U16 witness has its own
    // range-check yield and is equated to the original expression.
    let ranged = *U16Wrapper::new_unsafe(context.get(shifted))
        .guess(context)
        .raw();
    eq(context, shifted, ranged);
}

fn witness_coefficient<V: IValue>(context: &mut Context<V>, value: u32) -> Coefficient {
    let value = *U16Wrapper::new_unsafe(V::from_qm31(QM31::from(value)))
        .guess(context)
        .raw();
    upper_bound(context, value);
    Coefficient { value }
}

impl Coefficient {
    /// A private canonical coefficient.
    pub(crate) fn witness<V: IValue>(context: &mut Context<V>, value: u32) -> Self {
        witness_coefficient(context, value)
    }

    pub(crate) fn value(self) -> Var {
        self.value
    }

    pub(crate) fn constant<V: IValue>(context: &mut Context<V>, value: u16) -> Self {
        assert!(u32::from(value) < Q);
        Self {
            value: constant(context, u32::from(value)),
        }
    }

    pub(crate) fn from_checked_bits<V: IValue>(context: &mut Context<V>, bits: C) -> Self {
        for bit in bits {
            context.require_boolean_once(bit);
        }
        let value = pack(context, bits);
        // Twelve proved scalar bits already imply a scalar u16 value.
        upper_bound(context, value);
        Self { value }
    }
}

#[cfg(test)]
mod tests;
