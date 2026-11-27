use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, engine, manifest, mine_to};
use tenrai_traidag::{PosState, UtxoMap, ValueDomain};
use tenrai_traidag_storage::FinalizedStateView;

/// Every atom is spendable, bonded, reserved or burned.
pub(crate) fn assert_value_conserved(view: &FinalizedStateView<'_>) {
    let reader = view.state_nodes();
    let state = view.state();
    let utxo = UtxoMap::from_root(state.utxo().root())
        .total(&reader)
        .unwrap();
    assert_eq!(
        utxo,
        state.utxo().subtotal(),
        "the committed subtotal matches the map"
    );
    let bonded = PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )
    .unwrap()
    .stake_principal(&reader)
    .unwrap();

    view.emission_accounting()
        .unwrap()
        .validate_value_domain(ValueDomain::new(utxo, 0, bonded, 0))
        .expect("issued value is conserved");
}

fn state(node: &CutEngine) -> FinalizedStateView<'_> {
    let chain = node.chain();
    chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap()
}

#[test]
fn an_empty_cut_collects_no_fee_and_conserves_value() {
    let path = directory("fees-empty");
    let mut node = engine(&path);
    for _ in 0..3 {
        let outcome = node.advance_detailed().unwrap();
        assert_eq!(outcome.fees.total_atoms, 0, "no transactions, no fees");
        assert_value_conserved(&state(&node));
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_fee_quote_reports_mass_limits_in_their_correct_units() {
    let path = directory("fee-quote-mass");
    let node = engine(&path);
    let quote = crate::chain::view::fee_quote(node.chain().rules().at(1));

    assert_eq!(quote.max_transaction_mass, "95999");
    assert_eq!(quote.max_work_payload_mass, "96000");
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_fee_carry_is_committed_and_survives_a_restart() {
    let path = directory("fees-restart");
    let (residue, height) = {
        let mut node = engine(&path);
        node.advance().unwrap();
        node.advance().unwrap();
        let view = state(&node);
        (
            view.emission_accounting().unwrap().fee_split_residue(),
            view.state().height(),
        )
    };

    let reopened = ChainStore::open(&path, &manifest()).unwrap();
    let view = reopened
        .store()
        .finalized_state(reopened.genesis(), reopened.rules())
        .unwrap();
    assert_eq!(
        view.state().height(),
        height,
        "the head reopens where it was"
    );
    assert_eq!(
        view.emission_accounting().unwrap().fee_split_residue(),
        residue,
        "a restarted node continues from the committed carry"
    );
    assert_value_conserved(&view);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn several_work_blocks_in_one_cut_are_attributed_separately() {
    let path = directory("fees-multi");
    let mut node = engine(&path);
    node.advance().unwrap();
    let first = mine_to(&mut node, 2, [7; 40], 0);
    let second = mine_to(&mut node, 2, [8; 40], 1);
    assert_ne!(first, second, "two distinct blocks against one anchor");

    let registered = node.advance_detailed().unwrap();
    assert_eq!(registered.head.height(), 2);
    assert_eq!(registered.payload.availability_admissions.len(), 2);
    assert_eq!(registered.payload.registrations.len(), 2);
    assert_eq!(node.queue().entries().len(), 2);

    let executed = node.advance_detailed().unwrap();
    assert_eq!(executed.head.height(), 3);
    assert_eq!(
        executed.fees.total_atoms, 0,
        "empty work bodies carry no transaction fee"
    );
    assert_eq!(executed.fees.work_claim(first), 0);
    assert_eq!(executed.fees.work_claim(second), 0);
    assert_value_conserved(&state(&node));
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn an_executed_block_is_never_credited_or_paid_twice() {
    let path = directory("fees-replay");
    let mut node = engine(&path);
    node.advance().unwrap();
    let block_id = mine_to(&mut node, 2, [7; 40], 0);

    let mut claimed = 0_u128;
    let mut payments = 0;
    for _ in 0..crate::chain::engine::tests::REGISTRATION_WINDOW_PROBE {
        let outcome = node.advance_detailed().unwrap();
        claimed += outcome.fees.work_claim(block_id);
        payments += outcome
            .paid
            .iter()
            .filter(|paid| paid.block_id == block_id)
            .count();
        if payments > 0 {
            break;
        }
    }
    assert_eq!(payments, 1, "the block is paid once");
    assert_eq!(claimed, 0, "an empty body never earns a fee claim");

    for _ in 0..4 {
        let outcome = node.advance_detailed().unwrap();
        assert!(
            !outcome.paid.iter().any(|paid| paid.block_id == block_id),
            "a paid block is never paid again"
        );
        assert_eq!(outcome.fees.work_claim(block_id), 0);
    }
    assert_value_conserved(&state(&node));
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn the_stake_reserve_and_the_interval_pool_agree() {
    let path = directory("fees-stake");
    let mut node = engine(&path);
    for _ in 0..3 {
        node.advance().unwrap();
    }

    let view = state(&node);
    let reader = view.state_nodes();
    let pool = view
        .settlement_state()
        .unwrap()
        .stake_pool(&reader, 0)
        .unwrap()
        .expect("the first interval opens a pool");
    assert_eq!(
        pool.accrued_atoms(),
        view.emission_accounting().unwrap().stake_reserve_atoms(),
        "the open pool holds exactly the stake reserve"
    );
    assert_value_conserved(&view);
    drop(node);
    let _ = std::fs::remove_dir_all(&path);
}
