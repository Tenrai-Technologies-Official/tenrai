use circuits::{
    circuit::NativeUse,
    context::{Context, Var},
    ivalue::IValue,
    ops::{add_into, guess},
};
use stwo::core::fields::qm31::QM31;

use super::{LANES, VARS_PER_CALL, keccak_rounds};
use crate::{hash::sha384::word_ops::Word64, native::sha512::limb_u16};

pub(crate) const NATIVE_KECCAK_KIND: u32 = 0x4b45_4343;

fn word_value<Value: IValue>(context: &Context<Value>, word: &Word64) -> u64 {
    word.limbs.iter().fold(0, |acc, &limb| {
        (acc << 16) | u64::from(context.get(limb).m31_to_u32().unpack_u32() & 0xffff)
    })
}

/// One Keccak-f[1600] permutation proven by the native component, on lanes
/// `x + 5y`. The component reads 100 consecutive input copies and 100
/// consecutive output limbs through the Gate relation.
pub(crate) fn native_keccak_f1600<Value: IValue>(
    context: &mut Context<Value>,
    lanes: [Word64; LANES],
) -> [Word64; LANES] {
    let input = lanes.map(|word| word_value(context, &word));
    let output = keccak_rounds(input).a[super::ROUNDS];
    let limbs: Vec<Var> = lanes.iter().flat_map(|word| word.limbs).collect();
    let copies: Vec<Var> = limbs
        .iter()
        .map(|&limb| context.new_var(context.get(limb)))
        .collect();
    let zero = context.zero();
    for (&limb, &copy) in limbs.iter().zip(&copies) {
        add_into(context, limb, zero, copy);
    }
    let outputs: [Word64; LANES] = std::array::from_fn(|lane| {
        Word64::from_limbs(std::array::from_fn(|limb| {
            guess(
                context,
                Value::from_qm31(QM31::from(limb_u16(output[lane], limb))),
            )
        }))
    });
    let vars = copies
        .iter()
        .map(|var| var.idx)
        .chain(
            outputs
                .iter()
                .flat_map(|word| word.limbs.map(|limb| limb.idx)),
        )
        .collect();
    context.record_native_use(NativeUse {
        kind: NATIVE_KECCAK_KIND,
        vars,
        check: check_call,
    });
    outputs
}

fn check_call(values: &[QM31]) -> Result<(), String> {
    if values.len() != VARS_PER_CALL {
        return Err(format!(
            "expected {VARS_PER_CALL} variables, got {}",
            values.len()
        ));
    }
    let mut limbs = [0_u64; VARS_PER_CALL];
    for (index, value) in values.iter().enumerate() {
        let [low, b, c, d] = value.to_m31_array().map(|coordinate| coordinate.0);
        if low > 0xffff || b != 0 || c != 0 || d != 0 {
            return Err(format!("variable {index} is not a u16 limb"));
        }
        limbs[index] = u64::from(low);
    }
    let word = |first: usize| (first..first + 4).fold(0, |acc, index| (acc << 16) | limbs[index]);
    let input: [u64; LANES] = std::array::from_fn(|lane| word(4 * lane));
    let output = keccak_rounds(input).a[super::ROUNDS];
    for (lane, &expected) in output.iter().enumerate() {
        if word(4 * LANES + 4 * lane) != expected {
            return Err(format!(
                "output lane {lane} is not the permutation of the input"
            ));
        }
    }
    Ok(())
}
