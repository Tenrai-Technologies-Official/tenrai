use super::*;
use crate::patricia::ValidationLimits;
use crate::pos::PosMemoryNodeStore;
use crate::state::payment_test_support::*;
use crate::state::{PaymentAnchor, PaymentReceipt, PaymentRegistration, register_payment};
use crate::{
    KeyRegistry, KeyRegistryMemoryNodeStore, OutPoint, PaymentError, PaymentNoEffect, PosState,
    TxOutput, UtxoMap, UtxoMemoryNodeStore, UtxoRecord, UtxoSource, WireTransaction,
};
use std::collections::BTreeSet;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::{Hash384, SpendLock};

const HEIGHT: u64 = 7;
const OWNERS: usize = 6;

/// Runs payments the plain way: each through its own map update, read back from a store.
struct OneByOne {
    utxos: UtxoMap,
    store: UtxoMemoryNodeStore,
    seen: BTreeSet<Hash384>,
}

impl OneByOne {
    fn run(&mut self, registration: &PaymentRegistration) -> PaymentReceipt {
        let transaction = registration.transaction();
        let id = transaction.transaction_id();
        if !self.seen.insert(id) {
            return PaymentReceipt::no_effect(id, PaymentNoEffect::DuplicateCanonical);
        }
        let body = transaction.body();
        let held =
            body.inputs()
                .iter()
                .zip(registration.anchor_inputs())
                .all(|(outpoint, anchored)| {
                    self.utxos
                        .get(&self.store, *outpoint)
                        .unwrap()
                        .is_some_and(|record| {
                            record.amount() == anchored.amount && record.lock() == anchored.lock
                        })
                });
        if !held {
            return PaymentReceipt::no_effect(id, PaymentNoEffect::InputUnavailable);
        }
        if HEIGHT < body.valid_from_height() || HEIGHT > body.valid_until_height() {
            return PaymentReceipt::no_effect(id, PaymentNoEffect::OutsideValidityInterval);
        }
        let mut overlay = self.utxos.overlay(&self.store);
        for outpoint in body.inputs() {
            overlay
                .remove(*outpoint)
                .unwrap()
                .expect("the input was just read");
        }
        for (index, output) in body.outputs().iter().enumerate() {
            if output.lock == SpendLock::BURN {
                continue;
            }
            let outpoint = OutPoint {
                transaction_id: id,
                output_index: u32::try_from(index).unwrap(),
            };
            overlay
                .insert(
                    UtxoRecord::new(
                        outpoint,
                        output.amount,
                        output.lock,
                        HEIGHT,
                        UtxoSource::Regular,
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        let update = overlay.finish().unwrap();
        self.utxos = self
            .utxos
            .apply_to_memory_store(&mut self.store, &update)
            .unwrap();
        PaymentReceipt::applied(id, registration.fee())
    }
}

struct Funded {
    owners: Vec<MlDsa65KeygenSeed>,
    records: Vec<UtxoRecord>,
    utxos: UtxoMap,
    store: UtxoMemoryNodeStore,
    keys: KeyRegistry,
    key_store: KeyRegistryMemoryNodeStore,
    anchor: PaymentAnchor,
}

impl Funded {
    fn new(count: u16, extra: &[UtxoRecord]) -> Self {
        let owners: Vec<_> = (0..OWNERS)
            .map(|index| MlDsa65KeygenSeed::from_bytes([0xb0 + index as u8; 32]))
            .collect();
        let records: Vec<_> = (0..count)
            .map(|index| {
                let mut transaction_id = [0x40_u8; 48];
                transaction_id[..2].copy_from_slice(&index.to_be_bytes());
                UtxoRecord::new(
                    OutPoint {
                        transaction_id: Hash384(transaction_id),
                        output_index: 0,
                    },
                    1_000_000,
                    SpendLock::for_mldsa65(
                        owners[usize::from(index) % OWNERS].public_key().as_bytes(),
                    ),
                    0,
                    UtxoSource::Genesis,
                )
                .unwrap()
            })
            .collect();
        let all: Vec<_> = records.iter().chain(extra).copied().collect();
        let (utxos, store) = map_with(&all);
        let (keys, key_store) = empty_key_registry();
        let anchor = anchor_for(&utxos, &keys, 40);
        Self {
            owners,
            records,
            utxos,
            store,
            keys,
            key_store,
            anchor,
        }
    }

    fn owner(&self, record: usize) -> &MlDsa65KeygenSeed {
        &self.owners[record % OWNERS]
    }

    fn signed(
        &self,
        inputs: &[usize],
        outputs: Vec<TxOutput>,
        valid_from: u64,
        mark: u8,
    ) -> WireTransaction {
        let inputs: Vec<_> = inputs
            .iter()
            .map(|&record| (self.owner(record), self.records[record]))
            .collect();
        signed_payment_outputs(rules(1), &inputs, outputs, valid_from, valid_from + 2, mark)
    }

    fn registered(&self, transaction: WireTransaction) -> PaymentRegistration {
        register_payment(
            transaction,
            rules(1),
            self.anchor,
            &self.utxos,
            &self.store,
            &self.keys,
            &self.key_store,
        )
        .expect("the payment is valid at the anchor")
    }

    fn one_by_one(&self) -> OneByOne {
        OneByOne {
            utxos: self.utxos.clone(),
            store: self.store.clone(),
            seen: BTreeSet::new(),
        }
    }
}

fn next(random: &mut u64) -> usize {
    *random = random
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    (*random >> 33) as usize
}

/// Ordinary payments mixed with second spends, repeats, payments not valid yet and burns.
fn mixed_payments(funded: &Funded, count: usize) -> Vec<PaymentRegistration> {
    let recipient = MlDsa65KeygenSeed::from_bytes([0x5a; 32]);
    let mut random = 0x7e4a_11d5_u64;
    let mut fresh = 0..funded.records.len();
    let mut spent = Vec::new();
    let mut order: Vec<PaymentRegistration> = Vec::with_capacity(count);
    for step in 0..count {
        let mark = step as u8;
        let registration = match step % 12 {
            3 if !spent.is_empty() => {
                let again = spent[next(&mut random) % spent.len()];
                funded.registered(funded.signed(
                    &[again],
                    vec![output(800_000 + step as u128, &recipient)],
                    HEIGHT,
                    mark,
                ))
            }
            5 if !order.is_empty() => order[next(&mut random) % order.len()].clone(),
            7 => {
                let record = fresh.next().unwrap();
                funded.registered(funded.signed(
                    &[record],
                    vec![output(900_000, &recipient)],
                    HEIGHT + 1,
                    mark,
                ))
            }
            9 => {
                let (first, second) = (fresh.next().unwrap(), fresh.next().unwrap());
                spent.extend([first, second]);
                funded.registered(funded.signed(
                    &[first, second],
                    vec![
                        output(600_000, &recipient),
                        TxOutput {
                            amount: 100_000,
                            lock: SpendLock::BURN,
                        },
                        output(900_000, funded.owner(first)),
                    ],
                    HEIGHT,
                    mark,
                ))
            }
            _ => {
                let record = fresh.next().unwrap();
                spent.push(record);
                funded.registered(funded.signed(
                    &[record],
                    vec![
                        output(500_000, &recipient),
                        output(400_000, funded.owner(record)),
                    ],
                    HEIGHT,
                    mark,
                ))
            }
        };
        order.push(registration);
    }
    order
}

#[test]
fn payments_run_together_end_where_running_them_one_by_one_ends() {
    let mut funded = Funded::new(240, &[]);
    let order = mixed_payments(&funded, 160);
    let stake_store = PosMemoryNodeStore::default();
    let mut batch = payment_batch(
        rules(1),
        HEIGHT,
        funded.utxos.clone(),
        funded.keys.clone(),
        &funded.store,
        &funded.key_store,
        &stake_store,
    );
    let mut reference = funded.one_by_one();
    let mut outcomes = BTreeSet::new();
    for registration in &order {
        let receipt = batch
            .execute_payment(registration, funded.anchor.resolved())
            .unwrap();
        assert_eq!(receipt, reference.run(registration));
        outcomes.insert(receipt.code());
    }
    assert_eq!(outcomes.len(), 4, "every outcome is part of the run");
    assert_eq!(batch.utxo_root(), reference.utxos.root());

    let update = batch.finish().unwrap();
    assert_eq!(update.utxo_root(), reference.utxos.root());
    let mut stake_store = PosMemoryNodeStore::default();
    let (utxos, _, _) = update
        .apply_to_memory_stores(
            &funded.utxos,
            &funded.keys,
            &PosState::empty(),
            &mut funded.store,
            &mut funded.key_store,
            &mut stake_store,
        )
        .unwrap();
    assert_eq!(utxos.root(), reference.utxos.root());
    assert_eq!(
        utxos.total(&funded.store),
        reference.utxos.total(&reference.store)
    );
    utxos
        .validate_structure(&funded.store, ValidationLimits::default())
        .unwrap();
    utxos
        .validate_records(&funded.store, ValidationLimits::default())
        .unwrap();
}

#[test]
fn a_payment_that_fails_leaves_the_payments_around_it_as_they_were() {
    let recipient = MlDsa65KeygenSeed::from_bytes([0x5a; 32]);
    let plain = Funded::new(3, &[]);
    let colliding = plain.signed(&[1], vec![output(900_000, &recipient)], HEIGHT, 1);
    let taken = UtxoRecord::new(
        OutPoint {
            transaction_id: colliding.transaction_id(),
            output_index: 0,
        },
        5,
        SpendLock::for_mldsa65(recipient.public_key().as_bytes()),
        0,
        UtxoSource::Genesis,
    )
    .unwrap();
    let funded = Funded::new(3, &[taken]);
    let before =
        funded.registered(funded.signed(&[0], vec![output(900_000, &recipient)], HEIGHT, 0));
    let failing = funded.registered(colliding);
    let after =
        funded.registered(funded.signed(&[2], vec![output(900_000, &recipient)], HEIGHT, 2));

    let stake_store = PosMemoryNodeStore::default();
    let mut batch = payment_batch(
        rules(1),
        HEIGHT,
        funded.utxos.clone(),
        funded.keys.clone(),
        &funded.store,
        &funded.key_store,
        &stake_store,
    );
    let mut reference = funded.one_by_one();
    let anchor = funded.anchor.resolved();
    assert_eq!(
        batch.execute_payment(&before, anchor).unwrap(),
        reference.run(&before)
    );
    let held = batch.utxo_root();
    assert!(matches!(
        batch.execute_payment(&failing, anchor),
        Err(CutStateError::Payment(PaymentError::OutputCollision))
    ));
    assert_eq!(batch.utxo_root(), held);
    assert_eq!(
        batch.execute_payment(&after, anchor).unwrap(),
        reference.run(&after)
    );
    assert_eq!(batch.finish().unwrap().utxo_root(), reference.utxos.root());
}
