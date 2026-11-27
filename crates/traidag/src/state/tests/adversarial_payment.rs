use super::payment_test_support::*;
use super::*;
use crate::PosState;
use crate::pos::PosMemoryNodeStore;
use tenrai_auth::MlDsa65KeygenSeed;

const ROUNDS_PER_SEQUENCE: u8 = 5;
const CONFLICTS_PER_ROUND: usize = 4;

#[test]
fn conflicting_spend_sequences_keep_value_conserved_across_cuts() {
    for sequence in 0_u8..16 {
        run_conflicting_sequence(sequence);
    }
}

fn run_conflicting_sequence(sequence: u8) {
    let mut random = u64::from(sequence) + 1;
    let mut owner_seed = [sequence.wrapping_add(1); 32];
    let owner = MlDsa65KeygenSeed::from_bytes(owner_seed);
    let mut current = record(sequence.wrapping_add(80), 500_000, &owner);
    let (mut utxos, mut utxo_store) = map_with(&[current]);
    let (mut keys, mut key_store) = empty_key_registry();
    let mut stakes = PosState::empty();
    let mut stake_store = PosMemoryNodeStore::default();

    for height in 1..=u64::from(ROUNDS_PER_SEQUENCE) {
        let owner = MlDsa65KeygenSeed::from_bytes(owner_seed);
        let anchor_marker = sequence * ROUNDS_PER_SEQUENCE + height as u8 + 1;
        let anchor = anchor_for(&utxos, &keys, anchor_marker);
        let candidate_seeds = candidates(&mut random);
        let registrations = candidate_seeds
            .iter()
            .enumerate()
            .map(|(index, seed)| {
                let recipient = MlDsa65KeygenSeed::from_bytes(*seed);
                let output_amount = current.amount() - 10_000 - u128::try_from(index).unwrap();
                let transaction = signed_payment(
                    rules(1),
                    &[(&owner, current)],
                    output(output_amount, &recipient),
                    height,
                    height,
                    next_byte(&mut random),
                );
                register_payment(
                    transaction,
                    rules(1),
                    anchor,
                    &utxos,
                    &utxo_store,
                    &keys,
                    &key_store,
                )
                .expect("each conflicting payment is valid at its common anchor")
            })
            .collect::<Vec<_>>();

        let before = utxos.total(&utxo_store).unwrap();
        let mut batch = payment_batch(
            rules(1),
            height,
            utxos.clone(),
            keys.clone(),
            &utxo_store,
            &key_store,
            &stake_store,
        );
        let mut receipts = Vec::with_capacity(CONFLICTS_PER_ROUND);
        for index in shuffled_indices(&mut random) {
            receipts.push(
                batch
                    .execute_payment(&registrations[index], anchor.resolved())
                    .expect("a valid conflict resolves to a receipt"),
            );
        }

        assert_eq!(
            receipts
                .iter()
                .filter(|receipt| receipt.code() == 0)
                .count(),
            1,
            "one spend wins in sequence {sequence}, height {height}"
        );
        assert!(
            receipts
                .iter()
                .filter(|receipt| receipt.code() != 0)
                .all(|receipt| receipt.code() == 2),
            "losing spends must have no effect"
        );

        let winner = receipts
            .iter()
            .find(|receipt| receipt.code() == 0)
            .expect("one applied receipt")
            .transaction_id();
        let winner_index = registrations
            .iter()
            .position(|registration| registration.transaction().transaction_id() == winner)
            .expect("receipt belongs to a registered payment");
        let update = batch.finish().unwrap();
        let fees = update.totals().total_atoms();
        (utxos, keys, stakes) = update
            .apply_to_memory_stores(
                &utxos,
                &keys,
                &stakes,
                &mut utxo_store,
                &mut key_store,
                &mut stake_store,
            )
            .expect("a resolved sequence publishes atomically");
        assert_eq!(utxos.total(&utxo_store), Ok(before - fees));

        current = utxos
            .get(
                &utxo_store,
                crate::OutPoint {
                    transaction_id: winner,
                    output_index: 0,
                },
            )
            .unwrap()
            .expect("the winning output remains live");
        owner_seed = candidate_seeds[winner_index];
    }
}

fn candidates(random: &mut u64) -> [[u8; 32]; CONFLICTS_PER_ROUND] {
    core::array::from_fn(|_| [next_byte(random).max(1); 32])
}

fn shuffled_indices(random: &mut u64) -> [usize; CONFLICTS_PER_ROUND] {
    let mut indices = [0, 1, 2, 3];
    for last in (1..indices.len()).rev() {
        let swap = usize::from(next_byte(random)) % (last + 1);
        indices.swap(last, swap);
    }
    indices
}

fn next_byte(random: &mut u64) -> u8 {
    *random = random
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1);
    (*random >> 56) as u8
}
