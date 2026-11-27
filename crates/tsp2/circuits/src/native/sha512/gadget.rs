use circuits::{circuit::NativeUse, context::Context, ivalue::IValue, ops::guess};
use stwo::core::fields::qm31::QM31;

use super::{Sha512CallValues, limb_u16, sha512_rounds};
use crate::hash::sha384::word_ops::Word64;

pub(crate) const NATIVE_SHA512_KIND: u32 = 0x5348_4135;
pub(crate) const VARS_PER_CALL: usize = 4 * (8 + 16 + 8);

fn word_value<Value: IValue>(context: &Context<Value>, word: &Word64) -> u64 {
    word.limbs.iter().fold(0, |acc, &limb| {
        (acc << 16) | u64::from(context.get(limb).m31_to_u32().unpack_u32() & 0xffff)
    })
}

/// One SHA-512 compression proven by the native component. The output limbs are
/// fresh guesses; the component reads inputs and outputs through the Gate relation.
pub(crate) fn native_compress<Value: IValue>(
    context: &mut Context<Value>,
    state: [Word64; 8],
    block: [Word64; 16],
) -> [Word64; 8] {
    let values = Sha512CallValues {
        state_in: state.map(|word| word_value(context, &word)),
        block: block.map(|word| word_value(context, &word)),
    };
    let out = sha512_rounds(&values).state_out;
    let outputs: [Word64; 8] = std::array::from_fn(|word| {
        Word64::from_limbs(std::array::from_fn(|limb| {
            guess(
                context,
                Value::from_qm31(QM31::from(limb_u16(out[word], limb))),
            )
        }))
    });
    let vars = state
        .iter()
        .chain(block.iter())
        .chain(outputs.iter())
        .flat_map(|word| word.limbs.map(|limb| limb.idx))
        .collect();
    context.record_native_use(NativeUse {
        kind: NATIVE_SHA512_KIND,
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
    let call = Sha512CallValues {
        state_in: std::array::from_fn(|w| word(4 * w)),
        block: std::array::from_fn(|w| word(32 + 4 * w)),
    };
    let out = sha512_rounds(&call).state_out;
    for (w, &expected) in out.iter().enumerate() {
        if word(96 + 4 * w) != expected {
            return Err(format!(
                "output word {w} is not the compression of its inputs"
            ));
        }
    }
    Ok(())
}
