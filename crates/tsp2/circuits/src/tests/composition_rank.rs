use stwo::core::{
    circle::CirclePoint,
    fields::{m31::M31, qm31::SecureField},
};

use crate::native::rank::{Openings, PRODUCTION, Q1, rank_mod_p, revealed_points};

const COORDINATES: usize = 4;
/// Must match the randomizer length of the prover.
const MASK_COEFFICIENTS: usize = 256;
const PARTS: usize = 8;

/// The FFT basis element `index` of circle polynomials of `log_size` at `point`:
/// bit 0 selects `y`, bit `t` selects `pi^{t-1}(x)`.
fn basis(point: CirclePoint<SecureField>, log_size: u32, index: usize) -> SecureField {
    let mut value = SecureField::from(M31::from(1_u32));
    if index & 1 == 1 {
        value *= point.y;
    }
    let mut x = point.x;
    for bit in 1..log_size {
        if (index >> bit) & 1 == 1 {
            value *= x;
        }
        x = CirclePoint::double_x(x);
    }
    value
}

/// Which part, coefficient and factor each randomizer coefficient touches.
fn footprints(half: usize) -> Vec<Vec<(usize, usize, i64)>> {
    let mut unknowns = Vec::new();
    for group in (0..PARTS).step_by(2) {
        for j in 0..MASK_COEFFICIENTS {
            unknowns.push(vec![(group, half + j, -1), (group + 1, j, 1)]);
        }
    }
    for group in (0..PARTS).step_by(4) {
        for j in 0..MASK_COEFFICIENTS {
            unknowns.push(vec![
                (group, j, 1),
                (group + 1, half + j, -2),
                (group + 2, j, 1),
            ]);
        }
    }
    for j in 0..MASK_COEFFICIENTS {
        unknowns.push(vec![(0, j, 1), (2, j, 2), (3, half + j, -4), (4, j, 1)]);
    }
    unknowns
}

fn field(value: i64) -> SecureField {
    let magnitude = SecureField::from(M31::from(value.unsigned_abs() as u32));
    if value < 0 {
        SecureField::from(M31::from(0_u32)) - magnitude
    } else {
        magnitude
    }
}

/// Rank of the opened values of one coordinate of the eight parts (at the OODS
/// points and the query points) over the randomizer coefficients.
fn masked_rank(log_size: u32, seed: u64, openings: Openings) -> (usize, usize) {
    let (oods, queries) = revealed_points(log_size, &[0], seed, openings);
    let half = 1_usize << (log_size - 1);
    let unknowns = footprints(half);
    let mut matrix: Vec<Vec<u64>> = Vec::new();
    for point in oods.iter().chain(&queries) {
        let lower: Vec<SecureField> = (0..MASK_COEFFICIENTS)
            .map(|j| basis(*point, log_size, j))
            .collect();
        let upper_factor = basis(*point, log_size, half);
        let rows = if oods.contains(point) { COORDINATES } else { 1 };
        for part in 0..PARTS {
            let values: Vec<SecureField> = unknowns
                .iter()
                .map(|footprint| {
                    footprint.iter().filter(|(p, _, _)| *p == part).fold(
                        SecureField::from(M31::from(0_u32)),
                        |acc, &(_, position, factor)| {
                            let element = if position >= half {
                                upper_factor * lower[position - half]
                            } else {
                                lower[position]
                            };
                            acc + element * field(factor)
                        },
                    )
                })
                .collect();
            for coordinate in 0..rows {
                matrix.push(
                    values
                        .iter()
                        .map(|value| u64::from(value.to_m31_array()[coordinate].0))
                        .collect(),
                );
            }
        }
    }
    let functionals = matrix.len();
    (rank_mod_p(matrix), functionals)
}

/// The reconstruction of each coordinate of `Q` holds at every point, which removes
/// `4 + q` dimensions; the randomizers must fill all others (condition R3).
fn assert_onto_solution_space(log_size: u32, openings: Openings) {
    let (rank, functionals) = masked_rank(log_size, 41, openings);
    let points = functionals / PARTS;
    assert_eq!(functionals % PARTS, 0);
    assert_eq!(rank, functionals - points, "log size {log_size}");
    println!(
        "log size {log_size}: rank {rank} of {functionals} part functionals, {points} reconstruction equations"
    );
}

#[test]
fn composition_randomizers_fill_the_solution_space_on_a_small_trace() {
    assert_onto_solution_space(12, PRODUCTION);
}

#[test]
fn composition_randomizers_fill_the_solution_space_of_the_hardened_profile_on_a_small_trace() {
    assert_onto_solution_space(12, Q1);
}

#[test]
#[ignore = "release check at the production composition size"]
fn composition_randomizers_fill_the_solution_space_at_production_size() {
    assert_onto_solution_space(19, PRODUCTION);
}

#[test]
#[ignore = "release check at the composition size of the hardened profile"]
fn composition_randomizers_fill_the_solution_space_of_the_hardened_profile() {
    assert_onto_solution_space(19, Q1);
}

#[test]
fn every_randomizer_is_in_the_kernel_of_the_reconstruction() {
    let log_size = 10;
    let half = 1_usize << (log_size - 1);
    let point = CirclePoint::<SecureField>::get_point(0x0123_4567_89ab_cdef);
    let f1 = basis(point, log_size, half);
    let factors: Vec<SecureField> = {
        let f2 = CirclePoint::double_x(f1);
        let f3 = CirclePoint::double_x(f2);
        (0..PARTS)
            .map(|part| {
                let mut factor = SecureField::from(M31::from(1_u32));
                for (bit, level) in [f1, f2, f3].into_iter().enumerate() {
                    if (part >> bit) & 1 == 1 {
                        factor *= level;
                    }
                }
                factor
            })
            .collect()
    };
    for footprint in footprints(half).iter().step_by(97) {
        let total = footprint.iter().fold(
            SecureField::from(M31::from(0_u32)),
            |acc, &(part, position, factor)| {
                acc + factors[part] * basis(point, log_size, position) * field(factor)
            },
        );
        assert_eq!(total, SecureField::from(M31::from(0_u32)));
    }
}
