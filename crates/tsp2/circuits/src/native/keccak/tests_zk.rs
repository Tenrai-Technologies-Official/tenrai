use super::{BLINDING, BLINDING_ADDRESS_BASE, N_SLOTS, RHO};
use crate::{
    native::blinding::{Blinding, ComponentBlinding},
    native::rank::{Openings, PRODUCTION, Q1, revealed_rank},
    native::sha512::tests_zk::{assert_batches_full_rank, base_unknowns, batch_entries},
};

fn theta_offsets(x: usize) -> Vec<isize> {
    let mut offsets = vec![0];
    for y in 0..5 {
        let r = RHO[x][y] as isize;
        if r != 0 {
            offsets.extend([-r, 64 - r]);
        }
    }
    offsets
}

fn assert_full_rank(log_size: u32, blinding: ComponentBlinding, openings: Openings) {
    let base = base_unknowns(log_size, blinding);
    let mut cases: Vec<(String, Vec<isize>)> = vec![
        ("parity bits".into(), vec![0, -1, 63]),
        ("rho-pi, chi and accumulator columns".into(), vec![0, -64]),
        ("parity carries".into(), vec![0]),
    ];
    for lane in [1, 2, 6, 24] {
        let r = RHO[lane % 5][lane / 5] as isize;
        cases.push((format!("state lane {lane}"), vec![0, -r, 64 - r]));
    }
    for x in 0..5 {
        cases.push((format!("theta column {x}"), theta_offsets(x)));
    }
    for (seed, (name, offsets)) in cases.into_iter().enumerate() {
        let (rank, functionals) =
            revealed_rank(log_size, &offsets, 11 + seed as u64, &base, openings);
        assert_eq!(rank, functionals, "{name} at log size {log_size}");
        println!("log size {log_size}: {name}, {functionals} functionals, full rank");
    }
    let kept = blinding.pairs - blinding.claims;
    let entries = batch_entries(
        BLINDING_ADDRESS_BASE,
        4 * N_SLOTS as u32,
        blinding,
        kept,
        31,
    );
    assert_batches_full_rank(log_size, blinding, &entries, 31, openings);
}

#[test]
fn blinding_rows_cover_every_direct_opening() {
    assert_full_rank(12, BLINDING, PRODUCTION);
}

#[test]
#[ignore = "release check at the production Keccak trace size"]
fn blinding_rows_cover_every_direct_opening_at_production_size() {
    assert_full_rank(18, BLINDING, PRODUCTION);
}

#[test]
#[ignore = "release check of the hardened profile"]
fn hardened_blinding_rows_cover_every_direct_opening() {
    assert_full_rank(13, Blinding::Q1.keccak, Q1);
    assert_full_rank(18, Blinding::Q1.keccak, Q1);
}
