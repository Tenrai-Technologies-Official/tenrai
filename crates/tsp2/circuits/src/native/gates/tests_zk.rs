use std::ops::Range;

use stwo::core::{
    circle::CirclePoint,
    fields::{FieldExpOps, m31::M31, qm31::SecureField},
};

use circuit_verifier::relations::CommonLookupElements;
use stwo::core::channel::Channel;
use stwo_constraint_framework::Relation;

use super::proving::parameters_span_blocks;
use super::{
    claims::{SINK_PAIR_ADDRESS, claim_entries, sink_log_size},
    layout::{
        GATE_BLINDING_ADDRESS, RANGE_BLINDING_ADDRESS, TABLE_BLINDING_RELATION_ID, TABLE_ENTRIES,
        TABLE_RESERVED_ENTRY, XOR_BLINDING_ADDRESS,
    },
};
use crate::{
    hash::shake256::Shake256384Channel,
    native::blinding::{Blinding, ComponentBlinding},
    native::rank::{
        Openings, PRODUCTION, PairEntry, Q1, QueryPattern, Unknown, directions, distinct_rank,
        lookup_rows, rank_mod_p, revealed_points, revealed_rank, units, weight,
    },
    native::sha512::{GATE_RELATION_ID, trace_storage_index as storage_index},
};

const COORDINATES: usize = 4;

/// The sums of the weights over each range of rows, in linear time per point.
fn range_totals(
    log_size: u32,
    ranges: &[Range<usize>],
    point: CirclePoint<SecureField>,
) -> Vec<SecureField> {
    let first = ranges
        .iter()
        .map(|rows| rows.start)
        .min()
        .expect("there are pairs");
    let last = ranges
        .iter()
        .map(|rows| rows.end)
        .max()
        .expect("there are pairs");
    let mut sums = vec![SecureField::from(0_u32)];
    for row in first..last {
        let weight = weight(log_size, storage_index(row, log_size), point);
        sums.push(*sums.last().expect("the list starts with zero") + weight);
    }
    ranges
        .iter()
        .map(|rows| sums[rows.end - first] - sums[rows.start - first])
        .collect()
}

/// The tuples of the pairs of a component on the gate relation.
fn gate_entries(address: u32, sizes: ComponentBlinding, pairs: usize) -> Vec<PairEntry> {
    (0..pairs)
        .map(|pair| {
            [
                GATE_RELATION_ID,
                address + sizes.pair_address(pair) as u32,
                0,
            ]
        })
        .collect()
}

/// The running sum of every instance, read at two offsets, over the private cells of its pairs.
fn running_sum_rows(
    log_size: u32,
    pairs: &[Range<usize>],
    entries: &[PairEntry],
    cells: &[SecureField],
    seed: u64,
    openings: Openings,
) -> Vec<Vec<u64>> {
    let points = revealed_points(log_size, &[0, -1], seed, openings);
    (0..openings.instances)
        .flat_map(|instance| {
            let directions = directions(entries, instance, seed);
            lookup_rows(
                &points,
                |point| range_totals(log_size, pairs, point),
                cells,
                &directions,
            )
        })
        .collect()
}

fn running_sum_rank(
    log_size: u32,
    pairs: &[Range<usize>],
    entries: &[PairEntry],
    cells: &[SecureField],
    seed: u64,
    openings: Openings,
) -> (usize, usize) {
    distinct_rank(running_sum_rows(
        log_size, pairs, entries, cells, seed, openings,
    ))
}

fn base_cells(first: usize, rows: usize, log_size: u32) -> Vec<Unknown> {
    (0..rows)
        .map(|row| vec![(storage_index(first + row, log_size), 1)])
        .collect()
}

/// The rows of the LogUp column in which each blinding pair is present.
fn pair_rows(log_size: u32, sizes: ComponentBlinding) -> Vec<Range<usize>> {
    (0..sizes.pairs)
        .map(|pair| {
            let (added, removed) = sizes.pair_rows(log_size, pair);
            added..removed
        })
        .collect()
}

fn assert_full(name: &str, (rank, functionals): (usize, usize)) {
    assert_eq!(rank, functionals, "{name}");
    println!("{name}: {functionals} functionals, full rank");
}

fn check_gate(log_size: u32, blinding: &Blinding, openings: Openings) {
    let sizes = blinding.gate;
    let first = (1 << log_size) - sizes.rows();
    let cells = base_cells(first, sizes.base_rows, log_size);
    assert_full(
        "gate cells",
        revealed_rank(log_size, &[0], 31, &cells, openings),
    );
    let rows = pair_rows(log_size, sizes);
    let kept = &rows[..sizes.pairs - sizes.claims];
    let entries = gate_entries(GATE_BLINDING_ADDRESS, sizes, kept.len());
    assert_full(
        "gate running sum",
        running_sum_rank(log_size, kept, &entries, &units(2), 32, openings),
    );
}

fn check_range(log_size: u32, blinding: &Blinding, openings: Openings) {
    let sizes = blinding.range;
    let first = (1 << log_size) - sizes.rows();
    let cells = base_cells(first, sizes.base_rows, log_size);
    assert_full(
        "range cells",
        revealed_rank(log_size, &[0], 33, &cells, openings),
    );
    let rows = pair_rows(log_size, sizes);
    let kept = &rows[..sizes.pairs - sizes.claims];
    let entries = gate_entries(RANGE_BLINDING_ADDRESS, sizes, kept.len());
    assert_full(
        "range running sum",
        running_sum_rank(log_size, kept, &entries, &units(1), 34, openings),
    );
}

/// The first batch column and the running sum of every instance over the kept xor pairs. The
/// pairs below `running_pairs` carry their fraction in the last batch only, so that the first
/// batch column does not see them.
fn xor_joint_rows(
    log_size: u32,
    blinding: &Blinding,
    running_pairs: usize,
    seed: u64,
    openings: Openings,
) -> Vec<Vec<u64>> {
    let sizes = blinding.xor;
    let rows = pair_rows(log_size, sizes);
    let kept = &rows[..sizes.pairs - sizes.claims];
    let entries = gate_entries(XOR_BLINDING_ADDRESS, sizes, kept.len());
    let cells = units(4);
    let batch_points = revealed_points(log_size, &[0], seed, openings);
    let running_points = revealed_points(log_size, &[0, -1], seed, openings);
    let batch_totals = |point: CirclePoint<SecureField>| -> Vec<SecureField> {
        kept.iter()
            .enumerate()
            .map(|(pair, rows)| {
                if pair < running_pairs {
                    return SecureField::from(0_u32);
                }
                let at = |row: usize| weight(log_size, storage_index(row, log_size), point);
                at(rows.start) - at(rows.end)
            })
            .collect()
    };
    (0..openings.instances)
        .flat_map(|instance| {
            let directions = directions(&entries, instance, seed);
            let mut rows = lookup_rows(&batch_points, batch_totals, &cells, &directions);
            let running = |point: CirclePoint<SecureField>| range_totals(log_size, kept, point);
            rows.extend(lookup_rows(&running_points, running, &cells, &directions));
            rows
        })
        .collect()
}

fn check_xor(log_size: u32, blinding: &Blinding, openings: Openings) {
    let sizes = blinding.xor;
    let first = (1 << log_size) - sizes.rows();
    let cells = base_cells(first, sizes.base_rows, log_size);
    assert_full(
        "xor cells",
        revealed_rank(log_size, &[0], 35, &cells, openings),
    );
    let joint = xor_joint_rows(log_size, blinding, blinding.xor_running_pairs, 36, openings);
    assert_full("xor batch column and running sum", distinct_rank(joint));
}

fn check_table(log_size: u32, blinding: &Blinding, openings: Openings) {
    let sizes = blinding.table;
    let at = |row: usize| storage_index(row, log_size);
    let kept = sizes.pairs - sizes.claims;
    let cells: Vec<Unknown> = (0..kept)
        .map(|pair| {
            vec![
                (at(TABLE_ENTRIES + 2 * pair), 1),
                (at(TABLE_ENTRIES + 2 * pair + 1), -1),
            ]
        })
        .collect();
    assert_full(
        "table multiplicities",
        revealed_rank(log_size, &[0], 37, &cells, openings),
    );
    let rows: Vec<Range<usize>> = (0..kept)
        .map(|pair| TABLE_ENTRIES + 2 * pair..TABLE_ENTRIES + 2 * pair + 1)
        .collect();
    assert_full(
        "table running sum",
        running_sum_rank(
            log_size,
            &rows,
            &table_entries(sizes, kept),
            &units(1),
            38,
            openings,
        ),
    );
}

fn table_entries(sizes: ComponentBlinding, pairs: usize) -> Vec<PairEntry> {
    (0..pairs)
        .map(|pair| {
            [
                TABLE_BLINDING_RELATION_ID,
                TABLE_RESERVED_ENTRY + sizes.pair_address(pair) as u32,
                0,
            ]
        })
        .collect()
}

fn check_sink(blinding: &Blinding, openings: Openings) {
    let log_size = sink_log_size(blinding);
    let first = 2 * claim_entries(blinding).len();
    let cells = base_cells(first, blinding.sink.base_rows, log_size);
    assert_full(
        "sink cells",
        revealed_rank(log_size, &[0], 39, &cells, openings),
    );
    let rows = pair_rows(log_size, blinding.sink);
    let entries = gate_entries(SINK_PAIR_ADDRESS, blinding.sink, rows.len());
    assert_full(
        "sink running sum",
        running_sum_rank(log_size, &rows, &entries, &units(4), 40, openings),
    );
}

/// The claimed sum of each component in each instance is its witness part plus
/// `sum R (1/d - 1/d')` over its converted pairs. That map from the pairs' cells onto all claimed
/// sums of the component must be onto.
fn claim_rank(
    blinding: &Blinding,
    lookups: &[CommonLookupElements],
    seed: u32,
) -> Vec<(&'static str, usize)> {
    let entries = claim_entries(blinding);
    let denominator =
        |lookup: &CommonLookupElements, relation: u32, address: u32, value: M31| -> SecureField {
            let entry = [
                M31::from(relation),
                M31::from(address),
                value,
                M31::from(0_u32),
                M31::from(0_u32),
                M31::from(0_u32),
            ];
            Relation::<M31, SecureField>::combine(lookup, &entry)
        };
    let groups: [(&'static str, usize, usize); 6] = [
        ("gate", blinding.gate.claims, 2),
        ("range", blinding.range.claims, 1),
        ("xor", blinding.xor.claims, 4),
        ("table", blinding.table.claims, 1),
        ("sha", 4, 4),
        ("keccak", 9, 4),
    ];
    let mut next = 0;
    let mut ranks = Vec::new();
    for (name, fractions, cells) in groups {
        let mut columns: Vec<Vec<u32>> = Vec::new();
        for fraction in next..next + fractions {
            let (relation, added, removed) = entries[fraction];
            let value = if (name == "sha" || name == "keccak") && blinding.sha.address_groups == 0 {
                M31::from(
                    seed.wrapping_mul(2_654_435_761)
                        .wrapping_add(fraction as u32)
                        >> 1,
                )
            } else {
                M31::from(0_u32)
            };
            for unit in units(cells) {
                let coordinates = lookups.iter().flat_map(|lookup| {
                    let factor = denominator(lookup, relation, added, value).inverse()
                        - denominator(lookup, relation, removed, value).inverse();
                    (unit * factor).to_m31_array().map(|part| part.0)
                });
                columns.push(coordinates.collect());
            }
        }
        next += fractions;
        let matrix: Vec<Vec<u64>> = (0..COORDINATES * lookups.len())
            .map(|coordinate| {
                columns
                    .iter()
                    .map(|column| u64::from(column[coordinate]))
                    .collect()
            })
            .collect();
        ranks.push((name, rank_mod_p(matrix)));
    }
    assert_eq!(next, entries.len());
    ranks
}

/// The table has no separate base blinding: the multiplicities of its kept pairs must hide the
/// base column and the running sums together.
fn table_joint_rank(
    log_size: u32,
    blinding: &Blinding,
    seed: u64,
    openings: Openings,
) -> (usize, usize) {
    let kept = blinding.table.pairs - blinding.table.claims;
    let at = |row: usize| storage_index(row, log_size);
    let (plain_oods, plain_queries) = revealed_points(log_size, &[0], seed, openings);
    let mut matrix: Vec<Vec<u64>> = Vec::new();
    for point in plain_oods.iter().chain(&plain_queries) {
        let values: Vec<[u32; COORDINATES]> = (0..kept)
            .map(|pair| {
                let row = TABLE_ENTRIES + 2 * pair;
                let value =
                    weight(log_size, at(row), *point) - weight(log_size, at(row + 1), *point);
                value.to_m31_array().map(|part| part.0)
            })
            .collect();
        for part in 0..if plain_oods.contains(point) {
            COORDINATES
        } else {
            1
        } {
            matrix.push(values.iter().map(|value| u64::from(value[part])).collect());
        }
    }
    let rows: Vec<Range<usize>> = (0..kept)
        .map(|pair| TABLE_ENTRIES + 2 * pair..TABLE_ENTRIES + 2 * pair + 1)
        .collect();
    matrix.extend(running_sum_rows(
        log_size,
        &rows,
        &table_entries(blinding.table, kept),
        &units(1),
        seed,
        openings,
    ));
    distinct_rank(matrix)
}

#[test]
fn every_blinding_fits_its_address_ranges() {
    use super::claims::{
        GATE_CLAIM_ADDRESS, RANGE_CLAIM_ADDRESS, SHA_CLAIM_ADDRESS, TABLE_CLAIM_ENTRY,
        XOR_CLAIM_ADDRESS,
    };
    use super::layout::{
        GATE_BLINDING_ADDRESS, RANGE_BLINDING_ADDRESS, TABLE_RESERVED_ENTRY, XOR_BLINDING_ADDRESS,
    };
    for blinding in [Blinding::PRODUCTION, Blinding::Q1] {
        assert!(GATE_BLINDING_ADDRESS + blinding.gate.pairs as u32 <= RANGE_BLINDING_ADDRESS);
        assert!(RANGE_BLINDING_ADDRESS + blinding.range.pairs as u32 <= XOR_BLINDING_ADDRESS);
        assert!(TABLE_RESERVED_ENTRY + blinding.table.pairs as u32 <= TABLE_CLAIM_ENTRY);
        assert!(GATE_CLAIM_ADDRESS + blinding.gate.claims as u32 <= RANGE_CLAIM_ADDRESS);
        assert!(RANGE_CLAIM_ADDRESS + blinding.range.claims as u32 <= XOR_CLAIM_ADDRESS);
        assert!(XOR_CLAIM_ADDRESS + blinding.xor.claims as u32 <= SHA_CLAIM_ADDRESS);
    }
}

#[test]
#[ignore = "release check at the production table size"]
fn table_multiplicities_hide_base_and_running_sum_together() {
    assert_full(
        "table base and running sum",
        table_joint_rank(17, &Blinding::PRODUCTION, 42, PRODUCTION),
    );
}

#[test]
#[ignore = "release check at the table size of the hardened profile"]
fn hardened_table_multiplicities_hide_base_and_running_sums_together() {
    assert_full(
        "table base and running sums",
        table_joint_rank(17, &Blinding::Q1, 42, Q1),
    );
}

#[test]
fn every_claimed_sum_carries_a_uniform_offset() {
    for seed in 0..4_u32 {
        let channel = &mut Shake256384Channel::default();
        channel.mix_u32s(&[0x5a33_0000 + seed]);
        let lookup = CommonLookupElements::draw(channel);
        for (name, rank) in claim_rank(&Blinding::PRODUCTION, std::slice::from_ref(&lookup), seed) {
            assert_eq!(rank, COORDINATES, "{name} with challenge {seed}");
        }
    }
}

#[test]
fn every_claimed_sum_of_both_instances_carries_a_uniform_offset() {
    for seed in 0..4_u32 {
        let channel = &mut Shake256384Channel::default();
        channel.mix_u32s(&[0x5a34_0000 + seed]);
        let lookups = [
            CommonLookupElements::draw(channel),
            CommonLookupElements::draw(channel),
        ];
        for (name, rank) in claim_rank(&Blinding::Q1, &lookups, seed) {
            assert_eq!(rank, 2 * COORDINATES, "{name} with challenge {seed}");
        }
    }
}

#[test]
fn the_production_xor_masks_only_one_of_its_two_batches() {
    let blinding = Blinding::PRODUCTION;
    let (rank, functionals) = distinct_rank(xor_joint_rows(13, &blinding, 0, 36, PRODUCTION));
    println!("production xor: rank {rank} of {functionals} functionals");
    // The first batch column equals the difference of the running sum at its two offsets on the
    // blinding rows, so that one random cell cannot hide the witness part of the last batch.
    assert!(rank < functionals);
}

#[test]
fn scalar_blinding_covers_every_functional_on_a_small_trace() {
    let blinding = Blinding::PRODUCTION;
    check_gate(12, &blinding, PRODUCTION);
    check_range(12, &blinding, PRODUCTION);
    check_sink(&blinding, PRODUCTION);
}

#[test]
#[ignore = "release check of the hardened profile on small traces"]
fn hardened_scalar_blinding_covers_every_functional_on_a_small_trace() {
    let blinding = Blinding::Q1;
    check_gate(13, &blinding, Q1);
    check_range(13, &blinding, Q1);
    check_xor(13, &blinding, Q1);
    check_sink(&blinding, Q1);
}

/// Rank of every running sum for other points and challenges, also for structured query sets.
#[test]
#[ignore = "release check of the hardened profile over points, challenges and query patterns"]
fn hardened_running_sums_keep_full_rank_for_other_points_and_query_sets() {
    let blinding = Blinding::Q1;
    let log_size = 13;
    let patterns = [
        QueryPattern::Random,
        QueryPattern::Consecutive,
        QueryPattern::Clustered,
    ];
    for pattern in patterns {
        let openings = Openings { pattern, ..Q1 };
        for seed in 100..104 {
            let sizes = blinding.gate;
            let rows = pair_rows(log_size, sizes);
            let kept = &rows[..sizes.pairs - sizes.claims];
            let entries = gate_entries(GATE_BLINDING_ADDRESS, sizes, kept.len());
            assert_full(
                "gate",
                running_sum_rank(log_size, kept, &entries, &units(2), seed, openings),
            );
            let joint = xor_joint_rows(
                log_size,
                &blinding,
                blinding.xor_running_pairs,
                seed,
                openings,
            );
            assert_full("xor", distinct_rank(joint));
            let rows = pair_rows(sink_log_size(&blinding), blinding.sink);
            let entries = gate_entries(SINK_PAIR_ADDRESS, blinding.sink, rows.len());
            let log_size = sink_log_size(&blinding);
            assert_full(
                "sink",
                running_sum_rank(log_size, &rows, &entries, &units(4), seed, openings),
            );
        }
    }
}

#[test]
#[ignore = "release check at the production table size"]
fn table_blinding_covers_every_functional() {
    check_table(17, &Blinding::PRODUCTION, PRODUCTION);
}

#[test]
#[ignore = "release check at the production trace sizes"]
fn scalar_blinding_covers_every_functional_at_production_sizes() {
    let blinding = Blinding::PRODUCTION;
    check_gate(19, &blinding, PRODUCTION);
    check_range(18, &blinding, PRODUCTION);
}

#[test]
#[ignore = "release check at the trace sizes of the hardened profile"]
fn hardened_scalar_blinding_covers_every_functional_at_full_sizes() {
    let blinding = Blinding::Q1;
    check_gate(19, &blinding, Q1);
    check_range(18, &blinding, Q1);
    check_xor(14, &blinding, Q1);
    check_table(17, &blinding, Q1);
}

/// The directions a pair of address `a` adds to a column, with `y` the parameter of an instance.
fn direction(y: SecureField, address: u32) -> SecureField {
    (y + SecureField::from(M31::from(address))).inverse()
}

/// The M31 matrix from `cells` per group onto all coordinates of both instances, with one more
/// row for the sum of the groups if `with_total`.
fn block_rank(parameters: [SecureField; 2], groups: u32, cells: usize, with_total: bool) -> usize {
    let mut columns: Vec<Vec<u64>> = Vec::new();
    for group in 0..groups {
        for cell in units(cells) {
            let mut column: Vec<u64> = parameters
                .iter()
                .flat_map(|&y| {
                    (cell * direction(y, 1_000 + group))
                        .to_m31_array()
                        .map(|part| u64::from(part.0))
                })
                .collect();
            if with_total {
                column.push(1);
            }
            columns.push(column);
        }
    }
    let rows = columns[0].len();
    rank_mod_p(
        (0..rows)
            .map(|row| columns.iter().map(|column| column[row]).collect())
            .collect(),
    )
}

fn quartic(seed: u32) -> SecureField {
    let part = |shift: u32| {
        M31::from(
            seed.wrapping_mul(2_654_435_761)
                .wrapping_add(shift)
                .rotate_left(shift)
                >> 1,
        )
    };
    SecureField::from_m31(part(1), part(5), part(11), part(23))
}

#[test]
fn both_instances_span_every_block_of_the_pairs() {
    for seed in 1..64 {
        let parameters = [quartic(seed), quartic(seed + 1000)];
        assert!(parameters_span_blocks(parameters));
        assert_eq!(block_rank(parameters, 8, 1, false), 8, "M31 cells");
        assert_eq!(block_rank(parameters, 4, 2, false), 8, "CM31 cells");
        assert_eq!(block_rank(parameters, 2, 4, false), 8, "QM31 cells");
        assert_eq!(
            block_rank(parameters, 9, 1, true),
            9,
            "the table, with the sum of its groups"
        );
    }
}

/// The condition of the rank theorem, and that the prover recognizes what breaks it.
#[test]
fn the_degenerate_parameters_lose_rank_and_are_recognized() {
    let quartic_one = quartic(7);
    let [a, b, _, _] = quartic_one.to_m31_array();
    let in_subfield = SecureField::from_m31(a, b, M31::from(0_u32), M31::from(0_u32));
    let conjugate = quartic_one.pow(u128::from(stwo::core::fields::m31::P));
    let other = quartic(8);
    for parameters in [
        [in_subfield, other],
        [other, in_subfield],
        [quartic_one, quartic_one],
        [quartic_one, conjugate],
    ] {
        assert!(!parameters_span_blocks(parameters));
        assert!(block_rank(parameters, 8, 1, false) < 8, "M31 cells");
    }
    assert_eq!(block_rank([quartic_one, other], 8, 1, false), 8);
    // QM31 cells only need two different parameters.
    assert_eq!(block_rank([quartic_one, conjugate], 2, 4, false), 8);
    assert!(block_rank([quartic_one, quartic_one], 2, 4, false) < 8);
}
