use stwo::core::fields::m31::M31;
use stwo_constraint_framework::{EvalAtRow, FrameworkEval, ORIGINAL_TRACE_IDX};

use crate::native::lookups::{Lookups, add_fractions};

use super::{
    LANES, LOGUP_BATCH, N_BATCHES, N_SLOTS, PREPROCESSED_FIXED, RHO, column_id, destination,
    rotated_lanes, wrap_id,
};
use crate::native::sha512::GATE_RELATION_ID;

const fn d_offsets<const N: usize>(x: usize) -> [isize; N] {
    let mut offsets = [0_isize; N];
    let mut index = 1;
    let mut y = 0;
    while y < 5 {
        let r = RHO[x][y] as isize;
        if r != 0 {
            offsets[index] = -r;
            offsets[index + 1] = 64 - r;
            index += 2;
        }
        y += 1;
    }
    offsets
}

const D0: [isize; 9] = d_offsets::<9>(0);
const D1: [isize; 11] = d_offsets::<11>(1);
const D2: [isize; 11] = d_offsets::<11>(2);
const D3: [isize; 11] = d_offsets::<11>(3);
const D4: [isize; 11] = d_offsets::<11>(4);

fn d_offset_index(x: usize, offset: isize) -> usize {
    let offsets: &[isize] = match x {
        0 => &D0,
        1 => &D1,
        2 => &D2,
        3 => &D3,
        _ => &D4,
    };
    offsets
        .iter()
        .position(|&o| o == offset)
        .expect("theta offset of a rotated lane")
}

/// Keccak-f[1600] with one row per bit position: 64 rows per round, 25 blocks
/// per permutation (24 rounds and the output state).
pub(crate) struct KeccakEval {
    pub(crate) log_size: u32,
    pub(crate) lookups: Lookups,
}

impl FrameworkEval for KeccakEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 2
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let [
            is_round,
            is_next,
            is_active,
            first_slice,
            round_constant,
            power,
            keep,
            io,
            limb_slot,
            base_address,
            blind_sign,
        ] = PREPROCESSED_FIXED.map(|name| eval.get_preprocessed_column(column_id(name)));
        let mut wrap: Vec<Option<E::F>> = vec![None; LANES];
        for lane in rotated_lanes() {
            wrap[lane] = Some(eval.get_preprocessed_column(column_id(&wrap_id(lane))));
        }

        let mut a: Vec<[E::F; 3]> = Vec::with_capacity(LANES);
        for lane in 0..LANES {
            let r = RHO[lane % 5][lane / 5] as isize;
            if r == 0 {
                let [value] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0]);
                a.push([value.clone(), value.clone(), value]);
            } else {
                a.push(eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -r, 64 - r]));
            }
        }
        let c: Vec<[E::F; 3]> = (0..5)
            .map(|_| eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -1, 63]))
            .collect();
        let k: Vec<E::F> = (0..10).map(|_| eval.next_trace_mask()).collect();
        let d: Vec<Vec<E::F>> = vec![
            eval.next_interaction_mask(ORIGINAL_TRACE_IDX, D0).to_vec(),
            eval.next_interaction_mask(ORIGINAL_TRACE_IDX, D1).to_vec(),
            eval.next_interaction_mask(ORIGINAL_TRACE_IDX, D2).to_vec(),
            eval.next_interaction_mask(ORIGINAL_TRACE_IDX, D3).to_vec(),
            eval.next_interaction_mask(ORIGINAL_TRACE_IDX, D4).to_vec(),
        ];
        let b: Vec<[E::F; 2]> = (0..LANES)
            .map(|_| eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -64]))
            .collect();
        let [chi00, chi00_previous] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -64]);
        let acc: Vec<[E::F; 2]> = (0..LANES)
            .map(|_| eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, -1]))
            .collect();

        let bits = a
            .iter()
            .map(|lane| &lane[0])
            .chain(c.iter().map(|column| &column[0]));
        let bits = bits
            .chain(k.iter())
            .chain(d.iter().map(|column| &column[0]));
        for bit in bits
            .chain(b.iter().map(|lane| &lane[0]))
            .chain(std::iter::once(&chi00))
        {
            eval.add_constraint(is_active.clone() * bit.clone() * (bit.clone() - one::<E::F>()));
        }

        for x in 0..5 {
            let column_sum = (0..5).fold(zero::<E::F>(), |sum, y| sum + a[x + 5 * y][0].clone());
            let carry = k[2 * x].clone() * M31::from(2) + k[2 * x + 1].clone() * M31::from(4);
            eval.add_constraint(is_round.clone() * (column_sum - c[x][0].clone() - carry));

            let previous = c[(x + 1) % 5][1].clone() * (one::<E::F>() - first_slice.clone())
                + c[(x + 1) % 5][2].clone() * first_slice.clone();
            let expected = xor(&c[(x + 4) % 5][0], &previous);
            eval.add_constraint(is_round.clone() * (d[x][0].clone() - expected));
        }

        for y in 0..5 {
            for x in 0..5 {
                let lane = x + 5 * y;
                let r = RHO[x][y] as isize;
                let rotated = match &wrap[lane] {
                    None => xor(&a[lane][0], &d[x][0]),
                    Some(wrap) => {
                        let early = xor(&a[lane][2], &d[x][d_offset_index(x, 64 - r)]);
                        let late = xor(&a[lane][1], &d[x][d_offset_index(x, -r)]);
                        early * wrap.clone() + late * (one::<E::F>() - wrap.clone())
                    }
                };
                eval.add_constraint(is_round.clone() * (b[destination(x, y)][0].clone() - rotated));
            }
        }
        eval.add_constraint(is_round.clone() * (chi00.clone() - chi(&b[0][0], &b[1][0], &b[2][0])));

        for y in 0..5 {
            for x in 0..5 {
                let lane = x + 5 * y;
                let expected = if lane == 0 {
                    xor(&chi00_previous, &round_constant)
                } else {
                    chi(
                        &b[lane][1],
                        &b[(x + 1) % 5 + 5 * y][1],
                        &b[(x + 2) % 5 + 5 * y][1],
                    )
                };
                eval.add_constraint(is_next.clone() * (a[lane][0].clone() - expected));
            }
        }

        for lane in 0..LANES {
            let accumulated =
                keep.clone() * acc[lane][1].clone() + power.clone() * a[lane][0].clone();
            eval.add_constraint(is_active.clone() * (acc[lane][0].clone() - accumulated));
        }

        let sources: Vec<E::F> = a
            .iter()
            .map(|lane| lane[0].clone())
            .chain(c.iter().map(|column| column[0].clone()))
            .chain(k.iter().cloned())
            .collect();
        let random_numerators: [E::EF; N_BATCHES] = std::array::from_fn(|batch| {
            E::combine_ef(std::array::from_fn(|i| sources[4 * batch + i].clone()))
        });
        let gate = E::F::from(M31::from(GATE_RELATION_ID));
        let mut fractions = Vec::with_capacity(N_SLOTS);
        for slot in 0..N_SLOTS {
            let address =
                base_address.clone() + limb_slot.clone() + E::F::from(M31::from(4 * slot as u32));
            let entry = [
                gate.clone(),
                address,
                acc[slot][0].clone(),
                zero(),
                zero(),
                zero(),
            ];
            let mut numerator = E::EF::from(io.clone());
            if slot % LOGUP_BATCH == 0 {
                numerator += random_numerators[slot / LOGUP_BATCH].clone() * blind_sign.clone();
            }
            fractions.push((numerator, entry));
        }
        add_fractions(&mut eval, &self.lookups, &fractions, LOGUP_BATCH);
        eval
    }
}

fn zero<F: From<M31>>() -> F {
    F::from(M31::from(0_u32))
}

fn one<F: From<M31>>() -> F {
    F::from(M31::from(1_u32))
}

fn xor<F>(x: &F, y: &F) -> F
where
    F: Clone
        + std::ops::Add<Output = F>
        + std::ops::Sub<Output = F>
        + std::ops::Mul<Output = F>
        + std::ops::Mul<M31, Output = F>,
{
    x.clone() + y.clone() - x.clone() * y.clone() * M31::from(2)
}

/// `a ^ (!b & c)` on bits.
fn chi<F>(a: &F, b: &F, c: &F) -> F
where
    F: Clone
        + std::ops::Add<Output = F>
        + std::ops::Sub<Output = F>
        + std::ops::Mul<Output = F>
        + std::ops::Mul<M31, Output = F>
        + From<M31>,
{
    let masked = (one::<F>() - b.clone()) * c.clone();
    xor(a, &masked)
}
