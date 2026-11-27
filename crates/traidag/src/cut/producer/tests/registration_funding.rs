use super::super::private_effects::{apply_private_effects, apply_registration_keys};
use super::*;
use crate::state::StagedNodeReader;
use crate::tsp2::registration_funding_tests::{Fixture, INPUT_ATOMS};
use crate::{EmissionAccounting, EmissionPolicy, OutPoint, ValueDomain};

fn accounting() -> EmissionAccounting {
    EmissionAccounting::new(EmissionPolicy::tenrai_release().unwrap(), Hash384([1; 48])).unwrap()
}

#[test]
fn funded_publication_change_fees_and_key_records_preserve_the_full_value_equation() {
    let fixture = Fixture::new();
    let frame = fixture.frame(0x32, 0x41);
    let admitted = fixture.admit(frame.clone());
    let outcome = fixture.outcome(&[&admitted]);
    let mut staged = BTreeMap::new();
    let mut accounting = accounting();
    // Other existing transparent coins are unchanged by this isolated effect.
    let other_atoms = accounting
        .minted_atoms()
        .checked_sub(2 * INPUT_ATOMS)
        .unwrap();
    accounting
        .validate_value_domain(ValueDomain::new(2 * INPUT_ATOMS + other_atoms, 0, 0, 0))
        .unwrap();
    accounting
        .credit_private_fees(
            outcome.burned_fee_atoms(),
            outcome.distributable_fee_atoms(),
        )
        .unwrap();
    let after = apply_private_effects(
        fixture.utxos.clone(),
        &fixture.nodes,
        &mut staged,
        &outcome,
        2,
        &mut accounting,
    )
    .unwrap();
    let keys = apply_registration_keys(fixture.keys.clone(), &fixture.nodes, &mut staged, &outcome)
        .unwrap();
    let reader = StagedNodeReader::new(&fixture.nodes, &staged);
    assert!(after.get(&reader, Fixture::coin(0x41)).unwrap().is_none());
    assert_eq!(
        after
            .get(&reader, Fixture::coin(0x42))
            .unwrap()
            .unwrap()
            .amount(),
        INPUT_ATOMS
    );
    let change = OutPoint {
        transaction_id: frame.funding().transaction_id(),
        output_index: 0,
    };
    let record = after.get(&reader, change).unwrap().unwrap();
    assert_eq!(record.amount(), INPUT_ATOMS - admitted.fee_atoms());
    assert_eq!(record.lock(), frame.funding().body().outputs()[0].lock);
    assert_eq!(record.created_finalized_height(), 2);
    assert_eq!(record.source(), crate::UtxoSource::Regular);
    let subtotal = after.commitment(&reader).unwrap().subtotal();
    assert_eq!(subtotal + admitted.fee_atoms(), 2 * INPUT_ATOMS);
    assert_eq!(accounting.burned_atoms(), admitted.fee_atoms() / 2);
    assert_eq!(
        accounting.stake_reserve_atoms(),
        admitted.fee_atoms() - admitted.fee_atoms() / 2
    );
    accounting
        .validate_value_domain(ValueDomain::new(
            subtotal + other_atoms,
            outcome.confidential_atoms(),
            0,
            0,
        ))
        .unwrap();
    let sponsor = SpendLock::for_mldsa65(fixture.sponsor.public_key().as_bytes());
    assert_eq!(
        keys.get(&reader, sponsor).unwrap().unwrap().public_key(),
        fixture.sponsor.public_key().as_bytes()
    );
}

#[test]
fn a_funding_replay_cannot_recreate_its_change_or_credit_another_spend() {
    let fixture = Fixture::new();
    let admitted = fixture.admit(fixture.frame(0x32, 0x41));
    let outcome = fixture.outcome(&[&admitted]);
    let mut staged = BTreeMap::new();
    let mut accounting = accounting();
    let after = apply_private_effects(
        fixture.utxos.clone(),
        &fixture.nodes,
        &mut staged,
        &outcome,
        2,
        &mut accounting,
    )
    .unwrap();
    let before_nodes = staged.clone();
    let before_accounting = accounting.clone();
    assert!(matches!(
        apply_private_effects(
            after.clone(),
            &fixture.nodes,
            &mut staged,
            &outcome,
            3,
            &mut accounting
        ),
        Err(ProducedCutError::PrivateRegistrationFunding)
    ));
    assert_eq!(staged, before_nodes);
    assert_eq!(accounting, before_accounting);
    let reader = StagedNodeReader::new(&fixture.nodes, &staged);
    assert_eq!(
        after.commitment(&reader).unwrap().subtotal(),
        2 * INPUT_ATOMS - admitted.fee_atoms()
    );
}

#[test]
fn independently_admitted_registrations_cannot_spend_one_sponsor_coin_twice() {
    let fixture = Fixture::new();
    let first = fixture.admit(fixture.frame(0x32, 0x41));
    let second = fixture.admit(fixture.frame(0x33, 0x41));
    let outcome = fixture.outcome(&[&first, &second]);
    assert_eq!(
        outcome.records().len(),
        2,
        "private staging alone does not inspect transparent UTXOs"
    );
    let mut staged = BTreeMap::new();
    let mut accounting = accounting();
    let previous_accounting = accounting.clone();
    assert!(matches!(
        apply_private_effects(
            fixture.utxos.clone(),
            &fixture.nodes,
            &mut staged,
            &outcome,
            2,
            &mut accounting
        ),
        Err(ProducedCutError::PrivateRegistrationFunding)
    ));
    assert!(
        staged.is_empty(),
        "a failed candidate publishes no partial funding state"
    );
    assert_eq!(accounting, previous_accounting);
    assert_eq!(
        fixture.utxos.commitment(&fixture.nodes).unwrap().subtotal(),
        2 * INPUT_ATOMS
    );
}

#[test]
fn a_normal_prefix_spend_refuses_the_whole_funded_registration_candidate() {
    let fixture = Fixture::new();
    let admitted = fixture.admit(fixture.frame(0x32, 0x41));
    let outcome = fixture.outcome(&[&admitted]);
    let update = {
        let mut overlay = fixture.utxos.overlay(&fixture.nodes);
        overlay.remove(Fixture::coin(0x41)).unwrap().unwrap();
        overlay.finish().unwrap()
    };
    let prefix = fixture.utxos.apply(&update).unwrap();
    let mut staged: BTreeMap<_, _> = update
        .nodes()
        .map(|(id, bytes)| (id, bytes.to_vec()))
        .collect();
    let before = staged.clone();
    assert!(matches!(
        apply_private_effects(
            prefix.clone(),
            &fixture.nodes,
            &mut staged,
            &outcome,
            2,
            &mut accounting()
        ),
        Err(ProducedCutError::PrivateRegistrationFunding)
    ));
    assert_eq!(staged, before);
    let reader = StagedNodeReader::new(&fixture.nodes, &staged);
    assert_eq!(prefix.commitment(&reader).unwrap().subtotal(), INPUT_ATOMS);
}
