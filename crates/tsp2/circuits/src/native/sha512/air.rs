use stwo::core::fields::m31::M31;
use stwo_constraint_framework::{EvalAtRow, FrameworkEval, ORIGINAL_TRACE_IDX};

use crate::native::lookups::{Lookups, add_fractions};

use super::{
    A_CARRY_BITS, CARRY_LIMBS, FEED_FORWARD_OFFSET, GATE_RELATION_ID, LOGUP_BATCH, N_SLOTS,
    PREPROCESSED_K, PREPROCESSED_SELECTORS, W_CARRY_BITS, column_id, slot_address_id,
    slot_numerator_id,
};

const N_RANDOM_NUMERATORS: usize = N_SLOTS / LOGUP_BATCH;

const A_OFFSETS: [isize; 6] = [0, -1, -2, -3, -4, FEED_FORWARD_OFFSET];
const W_OFFSETS: [isize; 5] = [0, -2, -7, -15, -16];

/// One SHA-512 compression per 88 rows: four rows hold the input state, 80 rows
/// hold one round each and four rows hold the feed-forward output.
pub(crate) struct Sha512CompressEval {
    pub(crate) log_size: u32,
    pub(crate) lookups: Lookups,
}

impl FrameworkEval for Sha512CompressEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 2
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let [is_round, is_sched, is_post, is_active, blind_sign] =
            PREPROCESSED_SELECTORS.map(|name| eval.get_preprocessed_column(column_id(name)));
        let k = PREPROCESSED_K.map(|name| eval.get_preprocessed_column(column_id(name)));
        let mut addresses = Vec::with_capacity(N_SLOTS);
        for slot in 0..N_SLOTS {
            addresses.push(eval.get_preprocessed_column(column_id(&slot_address_id(slot))));
        }
        let mut numerators = Vec::with_capacity(N_SLOTS);
        for slot in 0..N_SLOTS {
            numerators.push(eval.get_preprocessed_column(column_id(&slot_numerator_id(slot))));
        }

        let a = next_bits(&mut eval, A_OFFSETS);
        let e = next_bits(&mut eval, A_OFFSETS);
        let w = next_bits(&mut eval, W_OFFSETS);
        let ca = next_columns::<E, 9>(&mut eval);
        let ce = next_columns::<E, 9>(&mut eval);
        let cw = next_columns::<E, 6>(&mut eval);

        let bits = a
            .iter()
            .map(|bit| &bit[0])
            .chain(e.iter().map(|bit| &bit[0]));
        let bits = bits.chain(w.iter().map(|bit| &bit[0])).chain(ca.iter());
        for bit in bits.chain(ce.iter()).chain(cw.iter()) {
            eval.add_constraint(is_active.clone() * bit.clone() * (bit.clone() - one::<E::F>()));
        }

        let sigma0 = rotated_xor(&a, 1, [28, 34, 39]);
        let sigma1 = rotated_xor(&e, 1, [14, 18, 41]);
        let small0 = shifted_xor(&w, 3, [1, 8], 7);
        let small1 = shifted_xor(&w, 1, [19, 61], 6);
        let choose: Vec<E::F> = (0..64)
            .map(|i| {
                let (x, y, z) = (&e[i][1], &e[i][2], &e[i][3]);
                x.clone() * y.clone() + z.clone() - x.clone() * z.clone()
            })
            .collect();
        let majority: Vec<E::F> = (0..64)
            .map(|i| {
                let (x, y, z) = (&a[i][1], &a[i][2], &a[i][3]);
                let xy = x.clone() * y.clone();
                xy.clone() + x.clone() * z.clone() + y.clone() * z.clone()
                    - xy * z.clone() * M31::from(2)
            })
            .collect();

        let mut carry_a_in = zero::<E::F>();
        let mut carry_e_in = zero::<E::F>();
        let mut carry_w_in = zero::<E::F>();
        for (limb, &(start, width)) in CARRY_LIMBS.iter().enumerate() {
            let radix = M31::from(1_u32 << width);
            let pack = |terms: &dyn Fn(usize) -> E::F| -> E::F {
                (start..start + width).fold(zero::<E::F>(), |acc, i| {
                    acc + terms(i) * M31::from(1_u32 << (i - start))
                })
            };
            let t1 = pack(&|i| {
                e[i][4].clone() + sigma1[i].clone() + choose[i].clone() + w[i][0].clone()
            }) + k[limb].clone();
            let t2 = pack(&|i| sigma0[i].clone() + majority[i].clone());
            let d = pack(&|i| a[i][4].clone());
            let a_new = pack(&|i| a[i][0].clone());
            let e_new = pack(&|i| e[i][0].clone());
            let a_feed = pack(&|i| a[i][4].clone() + a[i][5].clone());
            let e_feed = pack(&|i| e[i][4].clone() + e[i][5].clone());
            let schedule = pack(&|i| {
                small1[i].clone() + w[i][2].clone() + small0[i].clone() + w[i][4].clone()
            });
            let w_new = pack(&|i| w[i][0].clone());

            let carry_a = carry_value(&ca[A_CARRY_BITS * limb..A_CARRY_BITS * (limb + 1)]);
            let carry_e = carry_value(&ce[A_CARRY_BITS * limb..A_CARRY_BITS * (limb + 1)]);
            let carry_w = carry_value(&cw[W_CARRY_BITS * limb..W_CARRY_BITS * (limb + 1)]);

            let a_lhs = a_new + carry_a.clone() * radix - carry_a_in.clone();
            let e_lhs = e_new + carry_e.clone() * radix - carry_e_in.clone();
            eval.add_constraint(
                is_round.clone() * (a_lhs.clone() - t1.clone() - t2)
                    + is_post.clone() * (a_lhs - a_feed),
            );
            eval.add_constraint(
                is_round.clone() * (e_lhs.clone() - d - t1) + is_post.clone() * (e_lhs - e_feed),
            );
            eval.add_constraint(
                is_sched.clone()
                    * (w_new + carry_w.clone() * radix - carry_w_in.clone() - schedule),
            );
            carry_a_in = carry_a;
            carry_e_in = carry_e;
            carry_w_in = carry_w;
        }

        let sources: Vec<E::F> = ca.iter().chain(ce.iter()).cloned().collect();
        let random_numerators: [E::EF; N_RANDOM_NUMERATORS] = std::array::from_fn(|batch| {
            E::combine_ef(std::array::from_fn(|i| sources[4 * batch + i].clone()))
        });
        let gate = E::F::from(M31::from(GATE_RELATION_ID));
        let mut fractions = Vec::with_capacity(N_SLOTS);
        for slot in 0..N_SLOTS {
            let base = 16 * (3 - slot % 4);
            let current = |bit: usize| match slot / 4 {
                0 => a[bit][0].clone(),
                1 => e[bit][0].clone(),
                _ => w[bit][0].clone(),
            };
            let limb = (0..16).fold(zero::<E::F>(), |acc, bit| {
                acc + current(base + bit) * M31::from(1_u32 << bit)
            });
            let entry = [
                gate.clone(),
                addresses[slot].clone(),
                limb,
                zero(),
                zero(),
                zero(),
            ];
            let mut numerator = E::EF::from(numerators[slot].clone());
            if slot % LOGUP_BATCH == 0 {
                numerator += random_numerators[slot / LOGUP_BATCH].clone() * blind_sign.clone();
            }
            fractions.push((numerator, entry));
        }
        add_fractions(&mut eval, &self.lookups, &fractions, LOGUP_BATCH);
        eval
    }
}

fn next_bits<E: EvalAtRow, const N: usize>(eval: &mut E, offsets: [isize; N]) -> Vec<[E::F; N]> {
    (0..64)
        .map(|_| eval.next_interaction_mask(ORIGINAL_TRACE_IDX, offsets))
        .collect()
}

fn next_columns<E: EvalAtRow, const N: usize>(eval: &mut E) -> [E::F; N] {
    std::array::from_fn(|_| eval.next_trace_mask())
}

fn zero<F: From<M31>>() -> F {
    F::from(M31::from(0_u32))
}

fn one<F: From<M31>>() -> F {
    F::from(M31::from(1_u32))
}

fn carry_value<F>(bits: &[F]) -> F
where
    F: Clone + From<M31> + std::ops::Add<Output = F> + std::ops::Mul<M31, Output = F>,
{
    bits.iter().enumerate().fold(zero::<F>(), |acc, (i, bit)| {
        acc + bit.clone() * M31::from(1_u32 << i)
    })
}

fn xor2<F>(x: &F, y: &F) -> F
where
    F: Clone
        + std::ops::Add<Output = F>
        + std::ops::Sub<Output = F>
        + std::ops::Mul<Output = F>
        + std::ops::Mul<M31, Output = F>,
{
    x.clone() + y.clone() - x.clone() * y.clone() * M31::from(2)
}

fn xor3<F>(x: &F, y: &F, z: &F) -> F
where
    F: Clone
        + std::ops::Add<Output = F>
        + std::ops::Sub<Output = F>
        + std::ops::Mul<Output = F>
        + std::ops::Mul<M31, Output = F>,
{
    let xy = xor2(x, y);
    xy.clone() + z.clone() - xy * z.clone() * M31::from(2)
}

fn rotated_xor<F, const N: usize>(bits: &[[F; N]], offset: usize, rotations: [usize; 3]) -> Vec<F>
where
    F: Clone
        + std::ops::Add<Output = F>
        + std::ops::Sub<Output = F>
        + std::ops::Mul<Output = F>
        + std::ops::Mul<M31, Output = F>,
{
    (0..64)
        .map(|i| {
            let [r0, r1, r2] = rotations.map(|r| &bits[(i + r) % 64][offset]);
            xor3(r0, r1, r2)
        })
        .collect()
}

fn shifted_xor<F, const N: usize>(
    bits: &[[F; N]],
    offset: usize,
    rotations: [usize; 2],
    shift: usize,
) -> Vec<F>
where
    F: Clone
        + std::ops::Add<Output = F>
        + std::ops::Sub<Output = F>
        + std::ops::Mul<Output = F>
        + std::ops::Mul<M31, Output = F>,
{
    (0..64)
        .map(|i| {
            let [r0, r1] = rotations.map(|r| &bits[(i + r) % 64][offset]);
            if i + shift < 64 {
                xor3(r0, r1, &bits[i + shift][offset])
            } else {
                xor2(r0, r1)
            }
        })
        .collect()
}
