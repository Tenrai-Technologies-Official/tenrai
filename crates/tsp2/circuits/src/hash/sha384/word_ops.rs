use circuits::{
    blake::triple_xor,
    context::{Context, Var},
    eval,
    ivalue::{IValue, qm31_from_u32s},
    ops::{Guess, eq},
    simd::get_coord,
    wrappers::{M31Wrapper, U16Wrapper, U32Wrapper},
};
use stwo::core::fields::{m31::M31, qm31::QM31};

const LIMB_BITS: u32 = 16;
const LIMB_MASK: u32 = (1 << LIMB_BITS) - 1;
const RADIX: u32 = 1 << LIMB_BITS;
const _: () = assert!(7 * LIMB_MASK + 6 < stwo::core::fields::m31::P);
const _: () = assert!(LIMB_MASK * (1 << (LIMB_BITS - 1)) < stwo::core::fields::m31::P);

/// Big-endian scalar M31 limbs, each already constrained to an unsigned u16.
#[derive(Clone, Copy)]
pub(crate) struct Word64 {
    pub limbs: [Var; 4],
}

impl Word64 {
    pub(crate) fn constant<Value: IValue>(context: &mut Context<Value>, value: u64) -> Self {
        Self {
            limbs: std::array::from_fn(|limb| {
                scalar_constant(
                    context,
                    ((value >> ((3 - limb) as u32 * LIMB_BITS)) & LIMB_MASK as u64) as u32,
                )
            }),
        }
    }

    /// The caller has already proved both scalar-M31 form and the u16 range.
    pub(crate) fn from_limbs(limbs: [Var; 4]) -> Self {
        Self { limbs }
    }
}

fn scalar_constant<Value: IValue>(context: &mut Context<Value>, value: u32) -> Var {
    context.constant(QM31::from(value))
}

pub(crate) fn private_limb<Value: IValue>(context: &mut Context<Value>, value: Value) -> Var {
    *U16Wrapper::new_unsafe(value).guess(context).raw()
}

pub(crate) fn require_u16<Value: IValue>(context: &mut Context<Value>, value: Var) {
    // A native range gate yields its output address. Reusing an Add/Mul
    // output there would yield that address twice and invalidate LogUp.
    let ranged = private_limb(context, context.get(value));
    eq(context, value, ranged);
}

fn packed_u32<Value: IValue>(context: &mut Context<Value>, high: Var, low: Var) -> U32Wrapper<Var> {
    let imaginary = context.constant(qm31_from_u32s(0, 1, 0, 0));
    // Both operands are proved scalar u16s; this is a coordinate pack.
    U32Wrapper::new_unsafe(eval!(context, (low) + ((high) * (imaginary))))
}

/// The XOR of two pairs of 16-bit limbs, proven by the xor component, high limb first.
pub(crate) fn xor_pair<Value: IValue>(
    context: &mut Context<Value>,
    left: [Var; 2],
    right: [Var; 2],
) -> [Var; 2] {
    let left = packed_u32(context, left[0], left[1]);
    let right = packed_u32(context, right[0], right[1]);
    let none = U32Wrapper::new_unsafe(context.zero());
    let output = triple_xor(context, left, right, none);
    [
        *get_coord(context, output.raw(), 1).raw(),
        *get_coord(context, output.raw(), 0).raw(),
    ]
}

pub(crate) fn xor3<Value: IValue>(context: &mut Context<Value>, words: [Word64; 3]) -> Word64 {
    let mut limbs = [context.zero(); 4];
    for high in [0, 2] {
        let inputs = words.map(|word| packed_u32(context, word.limbs[high], word.limbs[high + 1]));
        let output = triple_xor(context, inputs[0], inputs[1], inputs[2]);
        // TripleXor already proves both coordinates are u16. Coordinate
        // extraction binds their scalar form without another range bridge.
        limbs[high] = *get_coord(context, output.raw(), 1).raw();
        limbs[high + 1] = *get_coord(context, output.raw(), 0).raw();
    }
    Word64::from_limbs(limbs)
}

pub(super) fn choose<Value: IValue>(
    context: &mut Context<Value>,
    x: Word64,
    y: Word64,
    z: Word64,
) -> Word64 {
    let zero = Word64::constant(context, 0);
    let x_xor_z = xor3(context, [x, z, zero]);
    let x_xor_y = xor3(context, [x, y, zero]);
    let half = scalar_constant(context, 1 << 30);
    Word64::from_limbs(std::array::from_fn(|limb| {
        // Y + z + (x XOR z) - (x XOR y) == 2*Ch(x,y,z). The sum is below 3*65535 < P; the even
        // difference is 0..131070.
        let sum = eval!(context, (y.limbs[limb]) + (z.limbs[limb]));
        let sum = eval!(context, (sum) + (x_xor_z.limbs[limb]));
        let doubled = eval!(context, (sum) - (x_xor_y.limbs[limb]));
        eval!(context, (doubled) * (half))
    }))
}

pub(super) fn majority<Value: IValue>(
    context: &mut Context<Value>,
    a: Word64,
    b: Word64,
    c: Word64,
) -> Word64 {
    let parity = xor3(context, [a, b, c]);
    let half = scalar_constant(context, 1 << 30);
    Word64::from_limbs(std::array::from_fn(|limb| {
        // A + b + c - (a XOR b XOR c) == 2*Maj(a,b,c). These are bounded integers, so division
        // gives a scalar u16.
        let sum = eval!(context, (a.limbs[limb]) + (b.limbs[limb]));
        let sum = eval!(context, (sum) + (c.limbs[limb]));
        let doubled = eval!(context, (sum) - (parity.limbs[limb]));
        eval!(context, (doubled) * (half))
    }))
}

fn constrain_split<Value: IValue>(
    context: &mut Context<Value>,
    input: Var,
    low: Var,
    high: Var,
    low_bits: u32,
) -> Var {
    assert!((1..LIMB_BITS).contains(&low_bits));
    // The guessed low/high values are themselves u16s. Scaling either by at
    // most 2^15 stays strictly below M31::P before its u16 range check.
    let low_scale = scalar_constant(context, 1 << (LIMB_BITS - low_bits));
    let high_scale = scalar_constant(context, 1 << low_bits);
    let scaled_low = eval!(context, (low) * (low_scale));
    let scaled_high = eval!(context, (high) * (high_scale));
    require_u16(context, scaled_low);
    // For n <= 14, the u16 high limb keeps high * 2^n + low below P.
    // Its equality to a u16 input then constrains the high range.
    // At n = 15 the sum can equal P, so keep the explicit check.
    if low_bits == 15 {
        require_u16(context, scaled_high);
    }
    // This integer cannot wrap modulo P. Equality to the input u16 also
    // enforces the narrower high range when its explicit check was omitted.
    let reconstructed = eval!(context, (low) + (scaled_high));
    eq(context, input, reconstructed);
    scaled_low
}

/// Returns `(low << (16 - low_bits), high)` with both split ranges proved.
fn split_limb<Value: IValue>(
    context: &mut Context<Value>,
    input: Var,
    low_bits: u32,
) -> (Var, Var) {
    assert!((1..LIMB_BITS).contains(&low_bits));
    let value = context.get(input).unpack_u32();
    let low = private_limb(
        context,
        Value::from_qm31(QM31::from(value & ((1 << low_bits) - 1))),
    );
    let high = private_limb(context, Value::from_qm31(QM31::from(value >> low_bits)));
    let shifted_low = constrain_split(context, input, low, high, low_bits);
    (shifted_low, high)
}

pub(crate) fn rotate_right<Value: IValue>(
    context: &mut Context<Value>,
    word: Word64,
    n: u32,
) -> Word64 {
    let n = n % 64;
    let whole = (n / LIMB_BITS) as usize;
    let remainder = n % LIMB_BITS;
    let rotated = std::array::from_fn::<_, 4, _>(|limb| word.limbs[(limb + 4 - whole) % 4]);
    if remainder == 0 {
        return Word64::from_limbs(rotated);
    }
    let parts = rotated.map(|limb| split_limb(context, limb, remainder));
    Word64::from_limbs(std::array::from_fn(|limb| {
        // The narrowed high and shifted-low ranges occupy disjoint bits.
        let shifted = parts[(limb + 3) % 4].0;
        eval!(context, (parts[limb].1) + (shifted))
    }))
}

pub(super) fn shift_right<Value: IValue>(
    context: &mut Context<Value>,
    word: Word64,
    n: u32,
) -> Word64 {
    if n >= 64 {
        return Word64::constant(context, 0);
    }
    let whole = (n / LIMB_BITS) as usize;
    let remainder = n % LIMB_BITS;
    if remainder == 0 {
        return Word64::from_limbs(std::array::from_fn(|limb| {
            if limb < whole {
                context.zero()
            } else {
                word.limbs[limb - whole]
            }
        }));
    }
    let parts = (0..4 - whole)
        .map(|limb| split_limb(context, word.limbs[limb], remainder))
        .collect::<Vec<_>>();
    Word64::from_limbs(std::array::from_fn(|limb| {
        if limb < whole {
            return context.zero();
        }
        let source = limb - whole;
        if source == 0 {
            return parts[source].1;
        }
        // As in rotation, the two terms occupy disjoint, proved bit ranges.
        let shifted = parts[source - 1].0;
        eval!(context, (parts[source].1) + (shifted))
    }))
}

struct SumWitness {
    output: Word64,
    carries: [Var; 4],
}

fn private_carry<Value: IValue>(context: &mut Context<Value>, value: u32, maximum: u32) -> Var {
    assert!((1..=6).contains(&maximum));
    if maximum > 1 {
        let carry = private_limb(context, Value::from_qm31(QM31::from(value)));
        // Carry is a u16; adding the public offset stays below 2^17<P. Requiring that sum to remain
        // a u16 is exactly carry<=maximum.
        let offset = scalar_constant(context, LIMB_MASK - maximum);
        let shifted = eval!(context, (carry) + (offset));
        require_u16(context, shifted);
        return carry;
    }
    private_carry_polynomial(context, value, maximum)
}

fn private_carry_polynomial<Value: IValue>(
    context: &mut Context<Value>,
    value: u32,
    maximum: u32,
) -> Var {
    let carry = *M31Wrapper::<Value>::from_m31(M31::from(value))
        .guess(context)
        .raw();
    let mut vanishing = carry;
    for root in 1..=maximum {
        let constant = scalar_constant(context, root);
        let factor = eval!(context, (carry) - (constant));
        vanishing = eval!(context, (vanishing) * (factor));
    }
    eq(context, vanishing, context.zero());
    carry
}

fn sum_witness<Value: IValue>(context: &mut Context<Value>, words: &[Word64]) -> SumWitness {
    assert!((2..=7).contains(&words.len()));
    let mut limbs = [context.zero(); 4];
    let mut carries = [context.zero(); 4];
    let mut incoming = 0u32;
    for limb in (0..4).rev() {
        let total = words.iter().fold(incoming, |total, word| {
            total + context.get(word.limbs[limb]).unpack_u32()
        });
        limbs[limb] = private_limb(context, Value::from_qm31(QM31::from(total & LIMB_MASK)));
        incoming = total >> LIMB_BITS;
        carries[limb] = private_carry(context, incoming, (words.len() - 1) as u32);
    }
    SumWitness {
        output: Word64::from_limbs(limbs),
        carries,
    }
}

fn constrain_sum<Value: IValue>(
    context: &mut Context<Value>,
    words: &[Word64],
    witness: &SumWitness,
) {
    let radix = scalar_constant(context, RADIX);
    for limb in 0..4 {
        let incoming = if limb == 3 {
            context.zero()
        } else {
            witness.carries[limb + 1]
        };
        let total = words.iter().fold(incoming, |sum, word| {
            eval!(context, (sum) + (word.limbs[limb]))
        });
        let overflow = eval!(context, (witness.carries[limb]) * (radix));
        let result = eval!(context, (witness.output.limbs[limb]) + (overflow));
        eq(context, total, result);
    }
}

pub(super) fn sum<Value: IValue>(context: &mut Context<Value>, words: &[Word64]) -> Word64 {
    let witness = sum_witness(context, words);
    constrain_sum(context, words, &witness);
    witness.output
}

#[cfg(test)]
mod tests;
