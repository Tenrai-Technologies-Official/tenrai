use circuit_verifier::relations::CommonLookupElements;
use rayon::prelude::*;
use stwo::core::{
    channel::Channel,
    circle::{CirclePoint, CirclePointIndex, Coset},
    constraints::{coset_vanishing, coset_vanishing_derivative, point_vanishing},
    fields::{
        FieldExpOps,
        m31::{M31, P},
        qm31::SecureField,
    },
    poly::circle::CanonicCoset,
    utils::bit_reverse_index,
};
use stwo_constraint_framework::Relation;

use crate::hash::shake256::Shake256384Channel;

/// Query layouts used by the rank tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueryPattern {
    Random,
    /// Consecutive points of the evaluation domain, so that many shifted points coincide.
    Consecutive,
    /// Points of few small cosets, the most structured set a query sampler can draw.
    Clustered,
}

/// Column openings and the LogUp instances sharing their blinding cells.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Openings {
    pub(crate) oods_points: usize,
    pub(crate) queries: usize,
    pub(crate) instances: usize,
    pub(crate) pattern: QueryPattern,
}

pub(crate) const PRODUCTION: Openings = Openings {
    oods_points: 1,
    queries: 51,
    instances: 1,
    pattern: QueryPattern::Random,
};
pub(crate) const Q1: Openings = Openings {
    oods_points: 2,
    queries: 151,
    instances: 2,
    pattern: QueryPattern::Random,
};

/// Barycentric weight of one stored trace row at `point`, as in stwo's CPU backend.
pub(crate) fn weight(
    log_size: u32,
    storage_index: usize,
    point: CirclePoint<SecureField>,
) -> SecureField {
    let domain = CanonicCoset::new(log_size).circle_domain();
    let row = domain
        .at(bit_reverse_index(storage_index, log_size))
        .into_ef::<SecureField>();
    let derivative = row.y
        * SecureField::from(-2)
        * coset_vanishing_derivative(Coset::new(CirclePointIndex::generator(), log_size), row);
    coset_vanishing(CanonicCoset::new(log_size).coset, point)
        / (derivative * point_vanishing(row, point))
}

/// The OODS points shifted by each mask offset, and distinct query points with the same shifts.
/// A shifted query point is never opened, but the composition parts opened there depend on its
/// value.
pub(crate) fn revealed_points(
    log_size: u32,
    offsets: &[isize],
    seed: u64,
    openings: Openings,
) -> (Vec<CirclePoint<SecureField>>, Vec<CirclePoint<SecureField>>) {
    let step = CanonicCoset::new(log_size).step();
    let shifted = (0..openings.oods_points)
        .flat_map(|index| {
            let oods = CirclePoint::get_point(
                0x1234_5678_9abc_def1 ^ u128::from(seed) ^ ((index as u128) << 64),
            );
            offsets
                .iter()
                .map(move |&offset| oods + step.mul_signed(offset).into_ef())
        })
        .collect();
    let domain = CanonicCoset::new(log_size + 2).circle_domain();
    let mut state = seed | 1;
    let mut used = std::collections::BTreeSet::new();
    let mut queries = Vec::new();
    for draw in 0_u64.. {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let index = match openings.pattern {
            QueryPattern::Random => (state % domain.size() as u64) as usize,
            QueryPattern::Consecutive => (seed + draw) as usize % domain.size(),
            QueryPattern::Clustered => {
                let cluster = domain.size() / 16 * (draw as usize % 16);
                (cluster + (seed + draw / 16) as usize) % domain.size()
            }
        };
        if used.insert(index) {
            let point = domain.at(index);
            queries.extend(
                offsets
                    .iter()
                    .map(|&offset| (point + step.mul_signed(offset)).into_ef()),
            );
        }
        if used.len() == openings.queries {
            break;
        }
    }
    (shifted, queries)
}

/// One unknown is a sum of rows with signs: `value = sum(sign * weight(row))`.
pub(crate) type Unknown = Vec<(usize, i8)>;

fn coefficient(log_size: u32, point: CirclePoint<SecureField>, unknown: &Unknown) -> SecureField {
    unknown
        .iter()
        .fold(SecureField::from(0_u32), |acc, &(index, sign)| {
            let w = weight(log_size, index, point);
            if sign > 0 { acc + w } else { acc - w }
        })
}

/// Rank of the functionals (4 M31 rows per OODS point, one per shifted query point) over the unknowns.
pub(crate) fn revealed_rank(
    log_size: u32,
    offsets: &[isize],
    seed: u64,
    unknowns: &[Unknown],
    openings: Openings,
) -> (usize, usize) {
    let (oods, queries) = revealed_points(log_size, offsets, seed, openings);
    let mut rows: Vec<Vec<u64>> = oods
        .par_iter()
        .flat_map_iter(|point| {
            let coefficients: Vec<[u32; 4]> = unknowns
                .iter()
                .map(|unknown| {
                    coefficient(log_size, *point, unknown)
                        .to_m31_array()
                        .map(|c| c.0)
                })
                .collect();
            (0..4)
                .map(|coordinate| {
                    coefficients
                        .iter()
                        .map(|c| u64::from(c[coordinate]))
                        .collect()
                })
                .collect::<Vec<Vec<u64>>>()
        })
        .collect();
    rows.par_extend(queries.par_iter().map(|point| {
        unknowns
            .iter()
            .map(|unknown| {
                let [value, rest @ ..] = coefficient(log_size, *point, unknown).to_m31_array();
                assert!(
                    rest.iter().all(|c| c.0 == 0),
                    "query weights stay in the base field"
                );
                u64::from(value.0)
            })
            .collect()
    }));
    distinct_rank(rows)
}

/// The rank of the distinct rows, and how many there are.
pub(crate) fn distinct_rank(mut rows: Vec<Vec<u64>>) -> (usize, usize) {
    rows.par_sort_unstable();
    rows.dedup();
    let functionals = rows.len();
    (rank_mod_p(rows), functionals)
}

fn unit(coordinate: usize) -> SecureField {
    let mut values = [M31::from(0_u32); 4];
    values[coordinate] = M31::from(1_u32);
    SecureField::from_m31_array(values)
}

/// The QM31 basis, which spans the numerator of a pair with four private cells.
pub(crate) fn units(count: usize) -> Vec<SecureField> {
    (0..count).map(unit).collect()
}

/// The first three coordinates of the lookup tuple of one fraction of a blinding pair.
pub(crate) type PairEntry = [u32; 3];

/// The lookup challenges a verifier could draw for one instance.
fn challenges(instance: usize, seed: u64) -> CommonLookupElements {
    let channel = &mut Shake256384Channel::default();
    channel.mix_u64(seed);
    channel.mix_u64(instance as u64);
    CommonLookupElements::draw(channel)
}

/// A fraction of a pair adds `cell * direction` to the four coordinates of a LogUp column, where
/// `direction` is the inverse of the fraction's public denominator in this instance.
pub(crate) fn directions(entries: &[PairEntry], instance: usize, seed: u64) -> Vec<SecureField> {
    let lookup = challenges(instance, seed);
    entries
        .iter()
        .map(|&[relation, address, value]| {
            let none = M31::from(0_u32);
            let entry = [
                M31::from(relation),
                M31::from(address),
                M31::from(value),
                none,
                none,
                none,
            ];
            let denominator: SecureField = Relation::<M31, SecureField>::combine(&lookup, &entry);
            denominator.inverse()
        })
        .collect()
}

/// The functionals of one LogUp column of four coordinates over the private cells of its pairs.
/// `totals` gives, per pair, the sum of the weights of the column's rows at a point in which that
/// pair's fraction is present.
pub(crate) fn lookup_rows(
    points: &(Vec<CirclePoint<SecureField>>, Vec<CirclePoint<SecureField>>),
    totals: impl Fn(CirclePoint<SecureField>) -> Vec<SecureField> + Sync,
    cells: &[SecureField],
    directions: &[SecureField],
) -> Vec<Vec<u64>> {
    let (oods, queries) = points;
    let rows_at = |point: &CirclePoint<SecureField>, parts: usize| {
        let totals = totals(*point);
        let mut rows = Vec::with_capacity(4 * parts);
        for coordinate in 0..4 {
            let entries: Vec<[u32; 4]> = totals
                .iter()
                .zip(directions)
                .flat_map(|(total, direction)| {
                    cells.iter().map(move |cell| {
                        let value = (*cell * *direction).to_m31_array()[coordinate];
                        (*total * value).to_m31_array().map(|part| part.0)
                    })
                })
                .collect();
            for part in 0..parts {
                rows.push(
                    entries
                        .iter()
                        .map(|entry| u64::from(entry[part]))
                        .collect::<Vec<u64>>(),
                );
            }
        }
        rows
    };
    let mut rows: Vec<Vec<u64>> = oods
        .par_iter()
        .flat_map_iter(|point| rows_at(point, 4))
        .collect();
    rows.par_extend(queries.par_iter().flat_map_iter(|point| rows_at(point, 1)));
    rows
}

/// The rank of a matrix over M31, by parallel forward elimination.
pub(crate) fn rank_mod_p(mut rows: Vec<Vec<u64>>) -> usize {
    let p = u64::from(P);
    let reduce = |value: u64| {
        let value = (value & p) + (value >> 31);
        let value = (value & p) + (value >> 31);
        if value >= p { value - p } else { value }
    };
    let inverse = |mut value: u64| -> u64 {
        let (mut result, mut exponent) = (1_u64, p - 2);
        while exponent > 0 {
            if exponent & 1 == 1 {
                result = reduce(result * value);
            }
            value = reduce(value * value);
            exponent >>= 1;
        }
        result
    };
    let columns = rows.first().map_or(0, Vec::len);
    let mut rank = 0;
    for column in 0..columns {
        if rank == rows.len() {
            break;
        }
        let Some(pivot) = (rank..rows.len()).find(|&row| rows[row][column] != 0) else {
            continue;
        };
        rows.swap(rank, pivot);
        let scale = inverse(rows[rank][column]);
        let (done, rest) = rows.split_at_mut(rank + 1);
        let pivot_row: Vec<u64> = done[rank][column..]
            .iter()
            .map(|&value| reduce(value * scale))
            .collect();
        rest.par_iter_mut().for_each(|row| {
            let factor = row[column];
            if factor != 0 {
                for (value, &entry) in row[column..].iter_mut().zip(&pivot_row) {
                    *value = reduce(*value + p - reduce(factor * entry));
                }
            }
        });
        rank += 1;
    }
    rank
}

#[test]
fn sparse_weights_match_stwo_barycentric_weights() {
    use stwo::prover::{backend::cpu::CpuBackend, poly::circle::PolyOps};
    let log_size = 9;
    let point = CirclePoint::get_point(987_654_321);
    let full = CpuBackend::barycentric_weights(CanonicCoset::new(log_size), point);
    for index in [0, 1, 7, 100, 255, 511] {
        assert_eq!(weight(log_size, index, point), full.at(index));
    }
}

#[test]
fn the_rank_of_known_matrices_is_exact() {
    let p = u64::from(P);
    assert_eq!(rank_mod_p(vec![vec![1, 2], vec![2, 4]]), 1);
    assert_eq!(rank_mod_p(vec![vec![0, 0], vec![0, 0]]), 0);
    assert_eq!(
        rank_mod_p(vec![vec![1, 0, 0], vec![0, 1, 0], vec![1, 1, 0]]),
        2
    );
    assert_eq!(rank_mod_p(vec![vec![p - 1, 1], vec![1, p - 1]]), 1);
    assert_eq!(rank_mod_p(vec![vec![p - 1, 1], vec![1, 1]]), 2);
}
