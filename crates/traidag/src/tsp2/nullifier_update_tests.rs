use super::super::{
    Tsp2NullifierSet, Tsp2NullifierSetOverlayLimits, nullifier_set::Tsp2NullifierSetMemoryNodeStore,
};
use super::*;
use tenrai_primitives::sha384_domain_hash;

fn nullifier(seed: u64) -> Tsp2NoteNullifier {
    Tsp2NoteNullifier::from_hash384(sha384_domain_hash(
        b"test nullifier",
        &[&seed.to_be_bytes()],
    ))
    .unwrap()
}

fn nullifiers(range: std::ops::Range<u64>) -> Vec<Tsp2NoteNullifier> {
    range.map(nullifier).collect()
}

impl Tsp2NullifierUpdateProof {
    fn verify(&self, earlier: Hash384, later: Hash384) -> Result<(), Tsp2NullifierUpdateError> {
        if self.apply(earlier)? == later {
            Ok(())
        } else {
            Err(Tsp2NullifierUpdateError::RootMismatch)
        }
    }
}

/// A set grown as a chain grows it, by batches through the consensus overlay.
struct Set {
    set: Tsp2NullifierSet,
    store: Tsp2NullifierSetMemoryNodeStore,
}

impl Set {
    fn new() -> Self {
        Self {
            set: Tsp2NullifierSet::empty(),
            store: Tsp2NullifierSetMemoryNodeStore::default(),
        }
    }

    fn add(&mut self, rows: &[Tsp2NoteNullifier]) {
        let mut overlay = self
            .set
            .overlay(&self.store, Tsp2NullifierSetOverlayLimits::default())
            .unwrap();
        for row in rows {
            overlay.insert(*row).unwrap();
        }
        let update = overlay.finish().unwrap();
        self.set = self
            .set
            .apply_to_memory_store(&mut self.store, &update)
            .unwrap();
    }
}

#[test]
fn the_rows_lead_from_the_earlier_root_to_the_later_one() {
    for (before, added) in [
        (0, 1),
        (0, 40),
        (1, 1),
        (2, 3),
        (500, 1),
        (500, 300),
        (3_000, 64),
    ] {
        let mut set = Set::new();
        set.add(&nullifiers(0..before));
        let earlier = set.set.root();
        let rows = nullifiers(before..before + added);
        set.add(&rows);
        let later = set.set.root();

        let (proof, built) =
            Tsp2NullifierUpdateProof::build_back(&set.store, later, rows.clone()).unwrap();
        assert_eq!(built, earlier, "{before} + {added}");
        proof.verify(earlier, later).unwrap();
        assert_eq!(proof.nullifiers(), rows.as_slice());

        let (forward, reached) =
            Tsp2NullifierUpdateProof::build_forward(&set.store, earlier, rows.clone()).unwrap();
        assert_eq!(reached, later);
        assert_eq!(forward, proof, "both ways give the same proof");

        let decoded = Tsp2NullifierUpdateProof::decode(&proof.encode()).unwrap();
        assert_eq!(decoded, proof);
        decoded.verify(earlier, later).unwrap();
    }
}

#[test]
fn an_empty_update_proves_only_an_unchanged_root() {
    let mut set = Set::new();
    set.add(&nullifiers(0..20));
    let root = set.set.root();
    let (proof, built) =
        Tsp2NullifierUpdateProof::build_back(&set.store, root, Vec::new()).unwrap();
    assert_eq!(built, root);
    proof.verify(root, root).unwrap();
    assert!(
        proof
            .verify(root, Tsp2NullifierSet::empty().root())
            .is_err()
    );
}

#[test]
fn a_hidden_or_invented_spend_never_reaches_the_later_root() {
    let mut set = Set::new();
    set.add(&nullifiers(0..200));
    let earlier = set.set.root();
    let rows = nullifiers(200..240);
    set.add(&rows);
    let later = set.set.root();
    let (proof, _) = Tsp2NullifierUpdateProof::build_back(&set.store, later, rows.clone()).unwrap();

    // One row left out, with all the nodes still there.
    let mut hidden = proof.clone();
    hidden.nullifiers.remove(7);
    assert!(hidden.verify(earlier, later).is_err());

    // A row that never happened.
    let mut invented = proof.clone();
    invented.nullifiers.push(nullifier(9_999));
    assert!(invented.verify(earlier, later).is_err());

    // One row twice.
    let mut twice = proof.clone();
    twice.nullifiers.push(rows[0]);
    assert!(twice.verify(earlier, later).is_err());

    // A proof that starts from another set.
    assert!(proof.verify(later, later).is_err());
    assert!(
        proof
            .verify(Tsp2NullifierSet::empty().root(), later)
            .is_err()
    );

    // A list that claims the later set holds a nullifier it does not hold.
    let mut with_foreign = rows;
    with_foreign.push(nullifier(9_999));
    assert_eq!(
        Tsp2NullifierUpdateProof::build_back(&set.store, later, with_foreign),
        Err(Tsp2NullifierUpdateError::NotInLaterSet)
    );
}

#[test]
fn a_changed_or_missing_node_ends_the_check() {
    let mut set = Set::new();
    set.add(&nullifiers(0..100));
    let earlier = set.set.root();
    let rows = nullifiers(100..110);
    set.add(&rows);
    let later = set.set.root();
    let (proof, _) = Tsp2NullifierUpdateProof::build_back(&set.store, later, rows).unwrap();
    assert!(!proof.nodes.is_empty());

    for id in proof.nodes.keys().copied().collect::<Vec<_>>() {
        let mut missing = proof.clone();
        missing.nodes.remove(&id);
        assert!(
            missing.verify(earlier, later).is_err(),
            "without a node the check ends"
        );

        let mut changed = proof.clone();
        let node = changed.nodes.get_mut(&id).unwrap();
        let last = node.len() - 1;
        node[last] ^= 1;
        assert!(
            changed.verify(earlier, later).is_err(),
            "a changed node fails its hash"
        );
    }
}

#[test]
fn the_encoding_refuses_anything_else() {
    let mut set = Set::new();
    set.add(&nullifiers(0..30));
    let root = set.set.root();
    let (proof, _) =
        Tsp2NullifierUpdateProof::build_back(&set.store, root, nullifiers(20..30)).unwrap();
    let bytes = proof.encode();

    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(
        Tsp2NullifierUpdateProof::decode(&longer),
        Err(Tsp2NullifierUpdateError::Malformed)
    );
    assert!(Tsp2NullifierUpdateProof::decode(&bytes[..bytes.len() - 1]).is_err());
    assert_eq!(
        Tsp2NullifierUpdateProof::decode(&(u32::MAX).to_be_bytes()),
        Err(Tsp2NullifierUpdateError::TooManyRows)
    );

    let too_many = nullifiers(0..TSP2_NULLIFIER_UPDATE_MAX_ROWS as u64 + 1);
    assert_eq!(
        Tsp2NullifierUpdateProof::build_back(&set.store, root, too_many.clone()),
        Err(Tsp2NullifierUpdateError::TooManyRows)
    );
    assert_eq!(
        Tsp2NullifierUpdateProof::build_forward(&set.store, root, too_many),
        Err(Tsp2NullifierUpdateError::TooManyRows)
    );
}

#[test]
fn pages_from_a_node_that_keeps_old_roots_reach_the_same_root() {
    let mut set = Set::new();
    let rows = nullifiers(0..700);
    let mut roots = vec![set.set.root()];
    for batch in rows.chunks(100) {
        set.add(batch);
        roots.push(set.set.root());
    }
    let mut root = roots[0];
    for (index, batch) in rows.chunks(100).enumerate() {
        let (page, reached) =
            Tsp2NullifierUpdateProof::build_forward(&set.store, root, batch.to_vec()).unwrap();
        assert_eq!(reached, roots[index + 1]);
        let decoded = Tsp2NullifierUpdateProof::decode(&page.encode()).unwrap();
        root = decoded.apply(root).unwrap();
        assert_eq!(root, roots[index + 1]);
    }
}

#[test]
fn the_bounded_rebuilt_root_is_the_root_of_the_consensus_set() {
    use crate::tsp2::Tsp2NullifierKeyRootCheck;
    for count in [0_u64, 1, 2, 3, 4, 5, 8, 17, 64, 255, 256, 257, 1_000, 2_500] {
        let rows = nullifiers(0..count);
        let mut set = Set::new();
        for batch in rows.chunks(97) {
            set.add(batch);
        }
        let mut keys: Vec<_> = rows
            .iter()
            .map(|n| Tsp2NullifierKeyRootCheck::key_of(*n))
            .collect();
        keys.sort_unstable();
        let mut check = Tsp2NullifierKeyRootCheck::default();
        for batch in keys.chunks(13) {
            check.insert_keys(batch).unwrap();
        }
        assert_eq!(check.root().unwrap(), set.set.root(), "{count} rows");
        assert_eq!(check.count(), count);
    }
}

#[test]
fn bounded_replay_rejects_repetition_and_exposes_omission() {
    use crate::tsp2::Tsp2NullifierKeyRootCheck;
    let rows = nullifiers(0..100);
    let mut set = Set::new();
    set.add(&rows);
    let mut keys: Vec<_> = rows
        .iter()
        .map(|n| Tsp2NullifierKeyRootCheck::key_of(*n))
        .collect();
    keys.sort_unstable();
    let mut hidden = Tsp2NullifierKeyRootCheck::default();
    hidden.insert_keys(&keys[1..]).unwrap();
    assert_ne!(hidden.root().unwrap(), set.set.root());
    let mut repeated = Tsp2NullifierKeyRootCheck::default();
    repeated.insert_keys(&keys).unwrap();
    assert!(repeated.insert_keys(&keys[..1]).is_err());
}

#[test]
fn a_large_update_stays_within_a_few_megabytes() {
    let mut set = Set::new();
    for batch in nullifiers(0..8_000).chunks(1_024) {
        set.add(batch);
    }
    let rows = nullifiers(8_000..8_000 + TSP2_NULLIFIER_UPDATE_MAX_ROWS as u64);
    let earlier = set.set.root();
    set.add(&rows);
    let later = set.set.root();
    let (proof, _) = Tsp2NullifierUpdateProof::build_back(&set.store, later, rows).unwrap();
    let bytes = proof.encode();
    assert!(bytes.len() < 8 << 20, "{} bytes", bytes.len());
    eprintln!(
        "{} rows: {} bytes, {} nodes",
        proof.nullifiers().len(),
        bytes.len(),
        proof.nodes.len()
    );
    proof.verify(earlier, later).unwrap();
}
