use stwo::core::fields::m31::M31;
use stwo_constraint_framework::{EvalAtRow, FrameworkEval};

use crate::{
    native::lookups::{Lookups, add_fractions},
    native::sha512::{GATE_RELATION_ID, column_id},
};

pub(crate) const TABLE_RELATION_ID: u32 = 1_142_857_141;

pub(crate) const GATE_PREPROCESSED: [&str; 12] = [
    "native_gate_m",
    "native_gate_l",
    "native_gate_r",
    "native_gate_o",
    "native_gate_k",
    "native_gate_addr_a",
    "native_gate_addr_b",
    "native_gate_addr_c",
    "native_gate_num_a",
    "native_gate_num_b",
    "native_gate_num_c",
    "native_gate_sign",
];
pub(crate) const RANGE_PREPROCESSED: [&str; 3] = [
    "native_range_addr",
    "native_range_active",
    "native_range_sign",
];
pub(crate) const XOR_PREPROCESSED: [&str; 5] = [
    "native_xor_addr_a",
    "native_xor_addr_b",
    "native_xor_addr_c",
    "native_xor_active",
    "native_xor_sign",
];
/// Only with `Blinding::xor_running_pairs`: the sign of the random fraction of the last batch.
pub(crate) const XOR_RUNNING_SIGN: &str = "native_xor_running_sign";
pub(crate) const XOR_RUNNING_SIGN_COLUMN: usize = XOR_PREPROCESSED.len();
pub(crate) const TABLE_PREPROCESSED: [&str; 4] = [
    "native_table_relation",
    "native_table_x",
    "native_table_y",
    "native_table_z",
];

pub(crate) const GATE_BASE_COLUMNS: usize = 3;
pub(crate) const RANGE_BASE_COLUMNS: usize = 3;
pub(crate) const XOR_BASE_COLUMNS: usize = 6;
pub(crate) const TABLE_BASE_COLUMNS: usize = 1;
pub(crate) const GATE_INTERACTION_COLUMNS: usize = 4;
pub(crate) const RANGE_INTERACTION_COLUMNS: usize = 4;
pub(crate) const XOR_INTERACTION_COLUMNS: usize = 8;
pub(crate) const TABLE_INTERACTION_COLUMNS: usize = 4;

const LOG_DEGREE: u32 = 2;
const BYTE: u32 = 1 << 8;

fn constant<F: From<M31>>(value: u32) -> F {
    F::from(M31::from(value))
}

/// `m*a*b + l*a + r*b + o*c + k = 0` on one row, with three wire occurrences.
pub(crate) struct GateEval {
    pub(crate) log_size: u32,
    pub(crate) lookups: Lookups,
}

impl FrameworkEval for GateEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + LOG_DEGREE
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let [
            m,
            l,
            r,
            o,
            k,
            addr_a,
            addr_b,
            addr_c,
            num_a,
            num_b,
            num_c,
            sign,
        ] = GATE_PREPROCESSED.map(|name| eval.get_preprocessed_column(column_id(name)));
        let [a, b, c] = std::array::from_fn(|_| eval.next_trace_mask());
        eval.add_constraint(
            m * a.clone() * b.clone() + l * a.clone() + r * b.clone() + o * c.clone() + k,
        );
        let gate = constant::<E::F>(GATE_RELATION_ID);
        let none = || constant::<E::F>(0);
        let random = E::combine_ef([b.clone(), c.clone(), none(), none()]);
        let numerator = E::EF::from(num_a) + random * sign;
        let fractions = [
            (numerator, [gate.clone(), addr_a, a, none(), none(), none()]),
            (
                E::EF::from(num_b),
                [gate.clone(), addr_b, b, none(), none(), none()],
            ),
            (
                E::EF::from(num_c),
                [gate, addr_c, c, none(), none(), none()],
            ),
        ];
        add_fractions(&mut eval, &self.lookups, &fractions, 3);
        eval
    }
}

/// A wire is `lo + 256 * hi`, with both bytes found in the table.
pub(crate) struct RangeEval {
    pub(crate) log_size: u32,
    pub(crate) lookups: Lookups,
}

impl FrameworkEval for RangeEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + LOG_DEGREE
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let [addr, active, sign] =
            RANGE_PREPROCESSED.map(|name| eval.get_preprocessed_column(column_id(name)));
        let [lo, hi, random] = std::array::from_fn(|_| eval.next_trace_mask());
        let none = || constant::<E::F>(0);
        let value = lo.clone() + hi.clone() * M31::from(BYTE);
        let numerator = E::EF::from(active.clone() + sign * random);
        let mut fractions = vec![(
            numerator,
            [
                constant(GATE_RELATION_ID),
                addr,
                value,
                none(),
                none(),
                none(),
            ],
        )];
        for byte in [lo, hi] {
            let entry = [
                constant(TABLE_RELATION_ID),
                byte.clone(),
                none(),
                byte,
                none(),
                none(),
            ];
            fractions.push((E::EF::from(active.clone()), entry));
        }
        add_fractions(&mut eval, &self.lookups, &fractions, 3);
        eval
    }
}

/// `a ^ b = c` on 16-bit wires, byte by byte through the table.
pub(crate) struct XorEval {
    pub(crate) log_size: u32,
    pub(crate) lookups: Lookups,
    /// A random fraction in the last batch, for `Blinding::xor_running_pairs`.
    pub(crate) masks_running_sum: bool,
}

impl FrameworkEval for XorEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + LOG_DEGREE
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let [addr_a, addr_b, addr_c, active, sign] =
            XOR_PREPROCESSED.map(|name| eval.get_preprocessed_column(column_id(name)));
        let [a0, a1, b0, b1, c0, c1] = std::array::from_fn(|_| eval.next_trace_mask());
        let none = || constant::<E::F>(0);
        let word = |low: &E::F, high: &E::F| low.clone() + high.clone() * M31::from(BYTE);
        let random = E::combine_ef([b0.clone(), b1.clone(), c0.clone(), c1.clone()]);
        let first = E::EF::from(active.clone()) + random.clone() * sign;
        let running = self.masks_running_sum.then(|| {
            let sign = eval.get_preprocessed_column(column_id(XOR_RUNNING_SIGN));
            (random * sign, addr_a.clone(), word(&a0, &a1))
        });
        let words = [
            (addr_a, word(&a0, &a1), first),
            (addr_b, word(&b0, &b1), E::EF::from(active.clone())),
            (addr_c, word(&c0, &c1), E::EF::from(active.clone())),
        ];
        let mut fractions = Vec::new();
        for (address, value, numerator) in words {
            fractions.push((
                numerator,
                [
                    constant(GATE_RELATION_ID),
                    address,
                    value,
                    none(),
                    none(),
                    none(),
                ],
            ));
        }
        for (x, y, z) in [(a0, b0, c0), (a1, b1, c1)] {
            let entry = [constant(TABLE_RELATION_ID), x, y, z, none(), none()];
            fractions.push((E::EF::from(active.clone()), entry));
        }
        if let Some((numerator, address, value)) = running {
            fractions.push((
                numerator,
                [
                    constant(GATE_RELATION_ID),
                    address,
                    value,
                    none(),
                    none(),
                    none(),
                ],
            ));
        }
        add_fractions(&mut eval, &self.lookups, &fractions, 3);
        eval
    }
}

/// All byte pairs `(x, y, x ^ y)`, each with the number of lookups that use it. The three bytes are
/// separate tuple coordinates: a packed entry would not bind cells that nothing else bounds to a
/// byte. The relation of each row is a preprocessed column: the byte rows carry the table's
/// relation, every other row the relation of the blinding entries, which no range or xor row can
/// look up.
pub(crate) struct TableEval {
    pub(crate) log_size: u32,
    pub(crate) lookups: Lookups,
}

impl FrameworkEval for TableEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + LOG_DEGREE
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let [relation, x, y, z] =
            TABLE_PREPROCESSED.map(|name| eval.get_preprocessed_column(column_id(name)));
        let multiplicity = eval.next_trace_mask();
        let none = || constant::<E::F>(0);
        let numerator = E::EF::from(constant::<E::F>(0) - multiplicity);
        let fractions = [(numerator, [relation, x, y, z, none(), none()])];
        add_fractions(&mut eval, &self.lookups, &fractions, 1);
        eval
    }
}
