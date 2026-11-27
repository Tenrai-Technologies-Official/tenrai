use super::{BLINDING, FEED_FORWARD_OFFSET, trace::storage_index};
use super::{BLINDING_ADDRESS_BASE, GATE_RELATION_ID, N_SLOTS};
use crate::{
    native::blinding::{Blinding, ComponentBlinding},
    native::rank::{
        Openings, PRODUCTION, PairEntry, Q1, Unknown, directions, distinct_rank, lookup_rows,
        revealed_points, revealed_rank, units, weight,
    },
};

/// The base cells of a trace with this blinding, each its own unknown.
pub(crate) fn base_unknowns(log_size: u32, blinding: ComponentBlinding) -> Vec<Unknown> {
    let (base, _, _) = blinding.rows_at_end(log_size);
    (0..blinding.base_rows)
        .map(|j| vec![(storage_index(base + j, log_size), 1)])
        .collect()
}

/// Tuples of one batch of the pairs: the address of the batch and the limb value. The limb of a
/// grouped pair is zero; otherwise it is a private value, which the other cells of the pair fix
/// before the batch's own four cells count.
pub(crate) fn batch_entries(
    first_address: u32,
    stride: u32,
    blinding: ComponentBlinding,
    pairs: usize,
    seed: u64,
) -> Vec<PairEntry> {
    let mut state = seed | 1;
    (0..pairs)
        .map(|pair| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let value = if blinding.address_groups == 0 {
                (state >> 40) as u32 & 0xffff
            } else {
                0
            };
            [
                GATE_RELATION_ID,
                first_address + blinding.pair_address(pair) as u32 * stride,
                value,
            ]
        })
        .collect()
}

/// The functionals of the batch columns (one offset) and of the running sum (two offsets) of
/// every LogUp instance. Every batch has its own four cells per kept pair, so that a batch column
/// and the running sum over the last batch are independent; each is checked over one batch.
pub(crate) fn assert_batches_full_rank(
    log_size: u32,
    blinding: ComponentBlinding,
    entries: &[PairEntry],
    seed: u64,
    openings: Openings,
) {
    let kept = blinding.pairs - blinding.claims;
    let rows: Vec<(usize, usize)> = (0..kept).map(|j| blinding.pair_rows(log_size, j)).collect();
    let at = |row: usize| storage_index(row, log_size);
    let cells = units(4);
    let batch_points = revealed_points(log_size, &[0], seed, openings);
    let batch_totals = |point| -> Vec<_> {
        rows.iter()
            .map(|&(added, removed)| {
                weight(log_size, at(added), point) - weight(log_size, at(removed), point)
            })
            .collect()
    };
    let batch = (0..openings.instances).flat_map(|instance| {
        lookup_rows(
            &batch_points,
            batch_totals,
            &cells,
            &directions(entries, instance, seed),
        )
    });
    let (rank, functionals) = distinct_rank(batch.collect());
    assert_eq!(
        rank, functionals,
        "LogUp batch columns at log size {log_size}"
    );
    let running_points = revealed_points(log_size, &[0, -1], seed + 1, openings);
    let running_totals = |point| -> Vec<_> {
        let first = rows[0].0;
        let last = rows.iter().map(|row| row.1).max().expect("there are pairs");
        let mut sums = vec![stwo::core::fields::qm31::SecureField::from(0_u32)];
        for row in first..last {
            let next =
                *sums.last().expect("the list starts with zero") + weight(log_size, at(row), point);
            sums.push(next);
        }
        rows.iter()
            .map(|&(added, removed)| sums[removed - first] - sums[added - first])
            .collect()
    };
    let running = (0..openings.instances).flat_map(|instance| {
        lookup_rows(
            &running_points,
            running_totals,
            &cells,
            &directions(entries, instance, seed + 1),
        )
    });
    let (rank, functionals) = distinct_rank(running.collect());
    assert_eq!(
        rank, functionals,
        "LogUp running sum at log size {log_size}"
    );
    println!("log size {log_size}: LogUp running sum, {functionals} functionals, full rank");
}

fn assert_full_rank(log_size: u32, blinding: ComponentBlinding, openings: Openings) {
    let base = base_unknowns(log_size, blinding);
    let cases: [(&str, Vec<isize>); 3] = [
        ("A and E bits", vec![0, -1, -2, -3, -4, FEED_FORWARD_OFFSET]),
        ("W bits", vec![0, -2, -7, -15, -16]),
        ("carries", vec![0]),
    ];
    for (seed, (name, offsets)) in cases.into_iter().enumerate() {
        let (rank, functionals) =
            revealed_rank(log_size, &offsets, 7 + seed as u64, &base, openings);
        assert_eq!(rank, functionals, "{name} at log size {log_size}");
        println!("log size {log_size}: {name}, {functionals} functionals, full rank");
    }
    let kept = blinding.pairs - blinding.claims;
    let entries = batch_entries(BLINDING_ADDRESS_BASE, N_SLOTS as u32, blinding, kept, 21);
    assert_batches_full_rank(log_size, blinding, &entries, 21, openings);
}

#[test]
fn blinding_rows_cover_every_direct_opening() {
    assert_full_rank(10, BLINDING, PRODUCTION);
}

#[test]
#[ignore = "release check at the production SHA trace size"]
fn blinding_rows_cover_every_direct_opening_at_production_size() {
    assert_full_rank(17, BLINDING, PRODUCTION);
}

#[test]
#[ignore = "release check of the hardened profile"]
fn hardened_blinding_rows_cover_every_direct_opening() {
    assert_full_rank(12, Blinding::Q1.sha, Q1);
    assert_full_rank(17, Blinding::Q1.sha, Q1);
}
