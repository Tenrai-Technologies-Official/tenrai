use super::*;
use crate::consensus_profile::canonical::NetworkIdentity;
use crate::patricia::{MapError, NodeReader};
use crate::{ExecutionIdentity, ExecutionRules, Network, SettlementLimits, Target, ValueDomain};

#[derive(Default)]
struct Nodes(BTreeMap<Hash384, Vec<u8>>);

impl NodeReader for Nodes {
    fn read_node(&self, id: Hash384) -> Result<Option<Vec<u8>>, MapError> {
        Ok(self.0.get(&id).cloned())
    }
}

impl OrderedIndexNodeReader for Nodes {
    fn read_ordered_index_node(
        &self,
        id: Hash384,
    ) -> Result<Option<Vec<u8>>, crate::ordered_index::OrderedIndexError> {
        Ok(self.0.get(&id).cloned())
    }
}

fn hash(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn lock(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; 40]).unwrap()
}

fn profile(protocol_version: u16) -> ConsensusProfile {
    let profile = ConsensusProfile::for_network(
        Network::Development,
        NetworkIdentity {
            chain_id: hash(1),
            work_profile_id: hash(2),
            registration_profile_id: hash(3),
            controller_segment_id: hash(4),
            initial_target: Target::from_be_bytes([1; 32]).unwrap(),
            pow_limit: Target::from_be_bytes([2; 32]).unwrap(),
        },
    )
    .unwrap();
    let rules = profile.execution_rules();
    ConsensusProfile::new_with_stake_admission_and_rule_set(
        ExecutionRules::new(
            ExecutionIdentity::new(
                rules.network(),
                rules.chain_id(),
                protocol_version,
                rules.tenq_profile(),
                rules.work_profile_id(),
            ),
            rules.ledger(),
            rules.work_body(),
            rules.work_mass(),
        )
        .unwrap(),
        profile.operating_work(),
        profile.daa(),
        profile.admission(),
        profile.queue_limits(),
        profile.execution_limits(),
        profile.committee_limits(),
        profile.emission(),
        profile.stake_admission_policy(),
        profile.rule_set_parameters(),
        profile.registration_window_version(),
        profile.controller_segment_id(),
    )
    .unwrap()
}

fn phase(
    profile: ConsensusProfile,
    anchor_height: u64,
    nodes: &Nodes,
) -> SettlementPhase<'_, Nodes> {
    SettlementPhase {
        profile,
        height: anchor_height + 9,
        reader: nodes,
        anchor: FinalizedAnchorDescriptor::new(
            hash(9),
            anchor_height,
            hash(9),
            Target::from_be_bytes([1; 32]).unwrap(),
            1,
            96,
            hash(4),
            hash(3),
            hash(2),
        )
        .unwrap(),
        scheduled_work_atoms: 0,
        registrations: &[],
        closed: None,
        executed: &[],
        slash_forfeitures: &[],
        stake: StakePhase {
            income_interval: 1,
            source_state_root: hash(9),
            source_height: 0,
            opens_pool: false,
            income_atoms: 0,
            closing: None,
            payout_interval: None,
            payout_rule_set: None,
            payouts: Vec::new(),
            payout_positions: 0,
            settles_pool: None,
        },
    }
}

fn assert_reward_burn_settlement(protocol_version: u16) {
    let profile = profile(protocol_version);
    let chain_id = profile.execution_rules().chain_id();
    let mut nodes = Nodes::default();
    let mut accounting = EmissionAccounting::new(profile.emission(), chain_id).unwrap();
    let minted = accounting.minted_atoms();
    // Collect real fees from existing supply, preserving the complete issued-value equation.
    let fees = 100;
    accounting.credit_transaction_fees(fees).unwrap();
    let work_total = accounting.work_reserve_atoms();
    let stake_total = accounting.stake_reserve_atoms();
    let work_burn = work_total / 2;
    let stake_burn = stake_total / 2;
    assert!(work_burn > 0 && stake_burn > 0);
    let initial_output = UtxoRecord::new(
        OutPoint {
            transaction_id: hash(10),
            output_index: 0,
        },
        minted - fees,
        lock(10),
        0,
        UtxoSource::Genesis,
    )
    .unwrap();
    let utxos = UtxoMap::empty();
    let update = utxos.insert(&nodes, initial_output).unwrap();
    nodes
        .0
        .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    let utxos = utxos.apply(&update).unwrap();
    accounting
        .validate_value_domain(ValueDomain::new(utxos.total(&nodes).unwrap(), 0, 0, 0))
        .unwrap();

    let mut settlement =
        SettlementState::empty(SettlementLimits::from_profile(profile).unwrap(), 0).unwrap();
    let block_status = BlockStatus::empty();
    let mut overlay = block_status
        .overlay(
            &nodes,
            BlockStatusOverlayLimits {
                max_nodes: 1_024,
                max_changes: 2,
            },
        )
        .unwrap();
    for (block_id, reward_lock, amount) in [
        (hash(20), SpendLock::BURN, work_burn),
        (hash(21), lock(21), work_total - work_burn),
    ] {
        let record = BlockStatusRecord::test_registered_with(block_id, reward_lock)
            .mark_executed(7, amount)
            .unwrap()
            .mark_anchor_closed(0, 0)
            .unwrap()
            .enqueue_payment(8)
            .unwrap();
        overlay.insert_test_record(record).unwrap();
    }
    let update = overlay.finish().unwrap();
    nodes
        .0
        .extend(update.nodes().map(|(id, bytes)| (id, bytes.to_vec())));
    let block_status = block_status.apply(&update).unwrap();
    for block_id in [hash(20), hash(21)] {
        let update = settlement
            .enqueue_ready_payment(&nodes, 8, block_id)
            .unwrap();
        nodes.0.extend(update.nodes());
        settlement = settlement.apply(&update).unwrap();
    }
    let update = settlement
        .credit_stake_income(&nodes, 0, hash(9), 0, stake_total)
        .unwrap();
    nodes.0.extend(update.nodes());
    settlement = settlement.apply(&update).unwrap();
    let update = settlement.close_accounting_pool(&nodes, 0, 2, 2).unwrap();
    nodes.0.extend(update.nodes());
    settlement = settlement.apply(&update).unwrap();

    let shares = vec![
        StakeShare::new(hash(30), hash(31), SpendLock::BURN, stake_burn, 0, true),
        StakeShare::new(
            hash(32),
            hash(33),
            lock(33),
            stake_total - stake_burn,
            0,
            true,
        ),
    ];
    let mut payout = phase(profile, 0, &nodes);
    payout.stake.payout_interval = Some(0);
    payout.stake.payout_rule_set = Some(profile.rule_set_parameters());
    payout.stake.payouts = shares.clone();
    payout.stake.payout_positions = 2;
    payout.stake.settles_pool = Some(0);
    let settled = settle(payout, settlement, block_status, accounting, utxos).unwrap();
    nodes.0.extend(settled.nodes.iter().cloned());
    let burned = if protocol_version >= 2 {
        work_burn + stake_burn
    } else {
        0
    };
    assert_eq!(settled.accounting.minted_atoms(), minted);
    assert_eq!(settled.accounting.burned_atoms(), burned);
    assert_eq!(settled.accounting.work_reserve_atoms(), 0);
    assert_eq!(settled.accounting.stake_reserve_atoms(), 0);
    assert_eq!(settled.utxos.total(&nodes).unwrap(), minted - burned);
    settled
        .accounting
        .validate_value_domain(ValueDomain::new(
            settled.utxos.total(&nodes).unwrap(),
            0,
            0,
            0,
        ))
        .unwrap();
    assert_eq!(
        settled.paid.iter().map(|paid| paid.amount).sum::<u128>(),
        work_total
    );
    assert_eq!(
        settled
            .paid_stake
            .iter()
            .map(|paid| paid.amount)
            .sum::<u128>(),
        stake_total
    );
    assert_eq!(settled.settlement.record().paid_work_receipt_count(), 2);
    assert_eq!(settled.settlement.record().ready_payment_count(), 0);
    assert_eq!(settled.block_status.record_count(&nodes).unwrap(), 0);
    assert!(settled.settlement.stake_pool(&nodes, 0).unwrap().is_none());
    for (outpoint, amount, expected_lock) in [
        (
            work_reward_outpoint(chain_id, hash(20)),
            work_burn,
            SpendLock::BURN,
        ),
        (
            stake_reward_outpoint(chain_id, 0, hash(31)),
            stake_burn,
            SpendLock::BURN,
        ),
        (
            work_reward_outpoint(chain_id, hash(21)),
            work_total - work_burn,
            lock(21),
        ),
        (
            stake_reward_outpoint(chain_id, 0, hash(33)),
            stake_total - stake_burn,
            lock(33),
        ),
    ] {
        let output = settled.utxos.get(&nodes, outpoint).unwrap();
        if protocol_version >= 2 && expected_lock == SpendLock::BURN {
            assert!(output.is_none(), "burned claims must not grow the UTXO set");
        } else {
            let output = output.unwrap();
            assert_eq!(output.amount(), amount);
            assert_eq!(output.lock(), expected_lock);
        }
    }

    let next = settle(
        phase(profile, 1, &nodes),
        settled.settlement.clone(),
        settled.block_status.clone(),
        settled.accounting.clone(),
        settled.utxos.clone(),
    )
    .unwrap();
    assert!(next.paid.is_empty() && next.paid_stake.is_empty());
    assert_eq!(next.accounting, settled.accounting);
    assert_eq!(next.utxos, settled.utxos);
    assert_eq!(next.settlement.record().paid_work_receipt_count(), 2);

    // Even a reintroduced queue entry cannot reuse a retired work claim.
    let update = settled
        .settlement
        .enqueue_ready_payment(&nodes, 8, hash(20))
        .unwrap();
    nodes.0.extend(update.nodes());
    let replay = settled.settlement.apply(&update).unwrap();
    assert!(matches!(
        settle(
            phase(profile, 1, &nodes),
            replay,
            settled.block_status.clone(),
            settled.accounting.clone(),
            settled.utxos.clone()
        ),
        Err(ProducedCutError::MissingBlockStatus)
    ));
    // Stake burns consume the same pool cursor and removal guard as ordinary payouts.
    let mut replay = phase(profile, 1, &nodes);
    replay.stake.payout_interval = Some(0);
    replay.stake.payout_rule_set = Some(profile.rule_set_parameters());
    replay.stake.payouts = shares;
    replay.stake.payout_positions = 2;
    replay.stake.settles_pool = Some(0);
    assert!(
        settle(
            replay,
            settled.settlement,
            settled.block_status,
            settled.accounting,
            settled.utxos
        )
        .is_err()
    );
}

#[test]
fn protocol_two_reward_burns_conserve_supply_and_retire_work_and_stake_claims_once() {
    assert_reward_burn_settlement(2);
}

#[test]
fn protocol_one_keeps_burn_utxos_and_reward_retirement() {
    assert_reward_burn_settlement(1);
}
