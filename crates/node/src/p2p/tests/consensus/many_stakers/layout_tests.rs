use super::*;
use tenrai_primitives::params::economics::DEVELOPER_ALLOCATION_ATOMS;

fn asked(full: usize, others: usize) -> Layout {
    let mut layout = Layout::from_env();
    layout.full = full;
    layout.others = others;
    layout
}

fn genesis_cost(layout: Layout, funding: &Funding) -> u128 {
    funding.per_spender() * SPENDERS as u128 + SEATS as u128 * layout.bond
}

#[test]
fn every_validator_at_its_limit_needs_more_than_the_whole_genesis_supply() {
    let layout = asked(SEATS, 0);
    assert_eq!(layout.positions(), SEATS * layout.limit);
    let staked = SEATS as u128 * layout.bond + layout.delegators() as u128 * layout.minimum;
    assert!(
        staked > DEVELOPER_ALLOCATION_ATOMS,
        "{staked} atoms of stake against a genesis of {DEVELOPER_ALLOCATION_ATOMS}"
    );
}

#[test]
fn a_layout_within_the_genesis_funds_needs_no_work_subsidy() {
    let layout = asked(16, 154);
    let outputs = layout.delegators() + 2;
    let funding = layout.funded_by(outputs, genesis_funds());
    assert_eq!(funding.earned, None);
    assert!(funding.genesis_outputs >= outputs);
    assert!(genesis_cost(layout, &funding) <= genesis_funds());
}

#[test]
fn the_genesis_pays_what_its_allocations_hold_and_the_work_subsidy_the_rest() {
    let layout = asked(SEATS, 0);
    let outputs = layout.delegators() + 2;
    let funding = layout.funded_by(outputs, genesis_funds());
    assert!(genesis_cost(layout, &funding) <= genesis_funds());
    let each = funding.genesis.iter().product::<usize>();
    let more = Funding {
        genesis: widths(each + 1),
        ..funding.clone()
    };
    assert!(
        genesis_cost(layout, &more) > genesis_funds(),
        "one more output a spender is past the genesis funds"
    );
    assert!(funding.genesis_outputs < outputs);
    assert!(funding.genesis_outputs + funding.earned_outputs() >= outputs);
    assert!(
        funding.earned_atoms().unwrap()
            >= (outputs - funding.genesis_outputs) as u128 * funding.leaf
    );
}
