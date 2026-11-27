//! The transparent side of a cut's ENTERs: a coin is spent once, whatever a proposal names.

use super::super::private_effects::apply_private_effects;
use super::*;
use crate::tsp2::chain::Tsp2CutOutcome;
use crate::tsp2::cut_transition::Tsp2CutEnter;
use crate::{EmissionPolicy, OutPoint, UtxoMap, UtxoRecord, UtxoSource};

const COIN: u128 = 700;

fn coin(marker: u8) -> OutPoint {
    OutPoint {
        transaction_id: hash(marker),
        output_index: 0,
    }
}

fn enter(marker: u8, inputs: Vec<OutPoint>, entered_atoms: u128) -> Tsp2CutEnter {
    Tsp2CutEnter {
        statement_digest: hash(marker),
        inputs,
        entered_atoms,
    }
}

struct Held {
    utxos: UtxoMap,
    staged: BTreeMap<Hash384, Vec<u8>>,
    base: Nodes,
}

/// Two coins of `COIN` atoms, and the outcome of a cut with `enters`.
fn run(enters: Vec<Tsp2CutEnter>) -> (Held, Result<UtxoMap, ProducedCutError>) {
    let base = Nodes::default();
    let mut staged = BTreeMap::new();
    let lock = SpendLock::for_mldsa65(
        MlDsa65KeygenSeed::from_bytes([0x71; 32])
            .public_key()
            .as_bytes(),
    );
    let mut utxos = UtxoMap::empty();
    for marker in [0x61, 0x62] {
        let record = UtxoRecord::new(coin(marker), COIN, lock, 1, UtxoSource::Regular).unwrap();
        let update = {
            let reader = StagedNodeReader::new(&base, &staged);
            let mut overlay = utxos.overlay(&reader);
            overlay.insert(record).unwrap();
            overlay.finish().unwrap()
        };
        merge_staged_nodes(&mut staged, update.nodes()).unwrap();
        utxos = utxos.apply(&update).unwrap();
    }
    let mut accounting =
        EmissionAccounting::new(EmissionPolicy::tenrai_release().unwrap(), hash(1)).unwrap();
    let outcome = Tsp2CutOutcome::with_enters(enters);
    let result = apply_private_effects(
        utxos.clone(),
        &base,
        &mut staged,
        &outcome,
        9,
        &mut accounting,
    );
    (
        Held {
            utxos,
            staged,
            base,
        },
        result,
    )
}

#[test]
fn an_enter_spends_its_coins() {
    let (held, result) = run(vec![enter(1, vec![coin(0x61)], COIN)]);
    let after = result.unwrap();
    let reader = StagedNodeReader::new(&held.base, &held.staged);
    assert!(after.get(&reader, coin(0x61)).unwrap().is_none());
    assert!(after.get(&reader, coin(0x62)).unwrap().is_some());
    assert!(
        held.utxos.get(&reader, coin(0x61)).unwrap().is_some(),
        "the map before the cut still holds it"
    );
}

#[test]
fn two_enters_cannot_spend_one_coin() {
    let (_, result) = run(vec![
        enter(1, vec![coin(0x61)], COIN),
        enter(2, vec![coin(0x61)], COIN),
    ]);
    assert!(matches!(result, Err(ProducedCutError::PrivateEnterInputs)));
    let (_, result) = run(vec![enter(1, vec![coin(0x61), coin(0x61)], 2 * COIN)]);
    assert!(
        matches!(result, Err(ProducedCutError::PrivateEnterInputs)),
        "nor one ENTER twice"
    );
}

#[test]
fn an_enter_of_a_coin_that_is_gone_or_holds_another_amount_fails_the_cut() {
    let (_, result) = run(vec![enter(1, vec![coin(0x63)], COIN)]);
    assert!(matches!(result, Err(ProducedCutError::PrivateEnterInputs)));
    let (_, result) = run(vec![enter(1, vec![coin(0x61)], COIN + 1)]);
    assert!(matches!(result, Err(ProducedCutError::PrivateEnterInputs)));
}
