use stwo::{
    core::{fields::m31::BaseField, vcs_lifted::merkle_hasher::MerkleHasherLifted},
    prover::{
        backend::simd::{SimdBackend, column::BaseColumn},
        vcs_lifted::prover::MerkleProverLifted,
    },
};

use crate::hash::shake256::{Shake256384Hash, Shake256384MerkleHasher};

type Prover = MerkleProverLifted<SimdBackend, Shake256384MerkleHasher>;

fn column(log_size: u32, salt: u32) -> BaseColumn {
    BaseColumn::from_iter(
        (0..1_u32 << log_size)
            .map(|row| BaseField::from(row.wrapping_mul(2_654_435_761).wrapping_add(salt) >> 1)),
    )
}

fn columns() -> Vec<BaseColumn> {
    let mut columns: Vec<BaseColumn> = [3, 5, 5, 7, 9, 9, 9]
        .iter()
        .map(|&log| column(log, log))
        .collect();
    columns.extend((0..18).map(|index| column(8, 100 + index)));
    columns
}

fn query_positions(height: u32) -> Vec<usize> {
    let mut positions: Vec<usize> = (0..23_usize)
        .map(|index| (index * 2_654_435_761) >> 3 & ((1 << height) - 1))
        .collect();
    positions.push(0);
    positions.push((1 << height) - 1);
    positions.sort_unstable();
    positions.dedup();
    positions
}

fn parity(lifting_log_size: u32) {
    let columns = columns();
    let references: Vec<&BaseColumn> = columns.iter().collect();
    let full = Prover::commit(references.clone(), lifting_log_size, 0);
    let positions = query_positions(lifting_log_size);
    let (values, opened) = full.decommit(&positions, references.clone());
    for omitted in 1..=lifting_log_size + 1 {
        let capped = Prover::commit_capped(references.clone(), lifting_log_size, omitted);
        assert_eq!(
            capped.root(),
            full.root(),
            "root with {omitted} omitted levels"
        );
        assert_eq!(capped.height(), lifting_log_size);
        let (capped_values, capped_opened) = capped.decommit(&positions, references.clone());
        assert_eq!(capped_values, values);
        assert_eq!(
            capped_opened.decommitment.hash_witness,
            opened.decommitment.hash_witness
        );
    }
}

#[test]
fn capped_trees_commit_and_open_exactly_like_full_trees() {
    parity(9);
}

#[test]
fn capped_trees_match_full_trees_when_lifted_above_the_tallest_column() {
    parity(11);
}

#[test]
fn a_capped_tree_keeps_only_its_upper_layers() {
    let columns = columns();
    let references: Vec<&BaseColumn> = columns.iter().collect();
    let capped = Prover::commit_capped(references, 11, 4);
    let stored: usize = capped.layers.iter().map(Vec::len).sum();
    assert_eq!(stored, (1 << 8) - 1);
    let _: Shake256384Hash = Shake256384MerkleHasher::hash_children((capped.root(), capped.root()));
}

fn salted(omitted: u32) -> (Prover, Vec<BaseColumn>) {
    let columns = columns();
    let salts = crate::hash::shake_leaf_salt::ShakeTreeSalts::new(&[5; 32]);
    let salt = stwo::prover::pcs::TreeSalts::for_tree(&salts, 1).expect("tree one is salted");
    let source = stwo::prover::vcs_lifted::prover::SaltSource(salt);
    let prover = Prover::commit_salted(columns.iter().collect(), 11, omitted, Some(source));
    (prover, columns)
}

#[test]
fn salted_trees_open_and_verify_with_their_salts() {
    use stwo::core::vcs_lifted::verifier::{MerkleVerificationError, MerkleVerifierLifted};

    let (full, columns) = salted(0);
    let (capped, _) = salted(5);
    assert_eq!(
        full.root(),
        capped.root(),
        "capping does not change a salted root"
    );
    let references: Vec<&BaseColumn> = columns.iter().collect();
    let positions = query_positions(11);
    let (values, opened) = capped.decommit(&positions, references.clone());
    let (full_values, full_opened) = full.decommit(&positions, references.clone());
    assert_eq!(values, full_values);
    assert_eq!(
        opened.decommitment.hash_witness,
        full_opened.decommitment.hash_witness
    );
    assert_eq!(
        opened.decommitment.leaf_salts,
        full_opened.decommitment.leaf_salts
    );
    let log_sizes: Vec<u32> = columns.iter().map(|column| column.length.ilog2()).collect();
    let mut verifier =
        MerkleVerifierLifted::<Shake256384MerkleHasher>::new(capped.root(), log_sizes, 11);
    verifier.salted = true;
    verifier
        .verify(&positions, values.clone(), opened.decommitment.clone())
        .expect("verifies");

    let mut changed = opened.decommitment.clone();
    changed.leaf_salts[4] += BaseField::from(1_u32);
    assert_eq!(
        verifier.verify(&positions, values.clone(), changed),
        Err(MerkleVerificationError::RootMismatch)
    );
    let mut missing = opened.decommitment.clone();
    missing.leaf_salts.pop();
    assert_eq!(
        verifier.verify(&positions, values.clone(), missing),
        Err(MerkleVerificationError::InvalidLeafSalts)
    );
    verifier.salted = false;
    assert!(
        verifier
            .verify(&positions, values, opened.decommitment)
            .is_err(),
        "unsalted view accepted"
    );

    let unsalted = Prover::commit(references, 11, 0);
    assert_ne!(unsalted.root(), full.root(), "a salt changes every leaf");
}
