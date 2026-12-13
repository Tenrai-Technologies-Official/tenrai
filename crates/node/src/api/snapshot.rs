use crate::chain::{bootstrap::ChainStore, events::finalized_cut};
use tenrai_client_api::{
    ApiVersion, AtomAmount, CoinSupply, DaaInfo, EmissionSchedule, EpochInfo, FinalizedCut,
    Hash384Hex, ManifestError, Network, NodeStatus, RuleChange, TransactionLimitsDto,
    TransactionManifest, TransactionMassRulesDto,
};
use tenrai_primitives::{
    Hash384,
    params::consensus::{DAY_MILLIS, MAX_TRANSACTION_VALIDITY_CUTS, MAX_TRANSPARENT_PAYLOAD_BYTES},
};
use tenrai_traidag::{
    ConsensusProfile, EmissionError, EpochRulesError, FinalizedAnchorDescriptor, FinalizedHead,
    PosState, PosStateError, WorkMassError, patricia::WalkLimits,
};
use tenrai_traidag_storage::{FinalizedAnchorStoreError, FinalizedStateStoreError};
use thiserror::Error;

/// Everything status routes answer from, rebuilt once per finalized cut.
pub(crate) struct ChainSnapshot {
    pub(crate) head: FinalizedHead,
    pub(crate) cut: FinalizedCut,
    pub(crate) network: Network,
    /// The rules the next cut follows, which is what a block or transaction made now meets.
    pub(crate) profile: ConsensusProfile,
    pub(crate) next_upgrade: Option<RuleChange>,
    pub(crate) epoch: EpochInfo,
    pub(crate) daa: DaaInfo,
    pub(crate) supply: CoinSupply,
    pub(crate) emission: EmissionSchedule,
    pub(crate) manifest: TransactionManifest,
    pub(crate) total_bonded: u128,
    pub(crate) stake_state_root: Hash384,
    pub(crate) work_subsidy_per_day: u128,
    pub(crate) stake_subsidy_per_day: u128,
}

#[derive(Debug, Error)]
pub(crate) enum SnapshotError {
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Stake(#[from] PosStateError),
    #[error(transparent)]
    Anchor(#[from] FinalizedAnchorStoreError),
    #[error(transparent)]
    Epoch(#[from] EpochRulesError),
    #[error(transparent)]
    Emission(#[from] EmissionError),
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    WorkMass(#[from] WorkMassError),
    #[error("unbonding principal exceeds the total held stake")]
    StakePrincipal,
    #[error("a protocol value does not fit the client schema")]
    Range,
}

impl ChainSnapshot {
    pub(crate) fn node_status(&self) -> NodeStatus {
        NodeStatus {
            api_version: ApiVersion::V1,
            network: self.network,
            chain_id: self.manifest.chain_id,
            protocol_version: self.manifest.protocol_version,
            params_hash: self.manifest.params_hash,
            finalized: self.cut,
            next_upgrade: self.next_upgrade,
            update_required: None,
            update_announced: None,
        }
    }
}

pub(crate) fn client_network(network: tenrai_traidag::Network) -> Network {
    match network {
        tenrai_traidag::Network::Development => Network::Development,
        tenrai_traidag::Network::Testnet => Network::Testnet,
        tenrai_traidag::Network::Testnet100 => Network::Testnet100,
        tenrai_traidag::Network::Mainnet => Network::Mainnet,
    }
}

#[cfg(test)]
pub(crate) fn build(
    chain: &ChainStore,
    anchor: Option<FinalizedAnchorDescriptor>,
) -> Result<ChainSnapshot, SnapshotError> {
    build_with_previous(chain, anchor, None)
}

pub(crate) fn build_with_previous(
    chain: &ChainStore,
    anchor: Option<FinalizedAnchorDescriptor>,
    previous: Option<&ChainSnapshot>,
) -> Result<ChainSnapshot, SnapshotError> {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())?;
    let head = view.head();
    let profile = chain.rules().at(head.height().saturating_add(1));
    let next_upgrade = chain
        .rules()
        .next_after(head.height())
        .map(|upgrade| RuleChange {
            height: upgrade.height(),
            protocol_version: upgrade.id().protocol_version,
            params_hash: Hash384Hex::new(upgrade.id().params_hash),
        });
    let cut = finalized_cut(head);
    let network = client_network(profile.execution_rules().network());
    let state = view.state();
    let reader = view.state_nodes();
    let committee = view.active_committee()?;
    let stake_state_root = state.stake_state_root();
    let stake = PosState::from_roots(
        state.validator_registry_root(),
        stake_state_root,
        state.pending_exit_root(),
    )?;
    let limits = chain.rules().widest().epoch_snapshot_limits();
    let unbonding = stake.unbonding_principal(
        &reader,
        WalkLimits::new(
            limits.max_nodes_per_map() as usize,
            limits.max_stake_positions() as usize,
        ),
        previous.map(|snapshot| (snapshot.stake_state_root, snapshot.supply.unbonding.atoms())),
    )?;
    let bonded = stake
        .stake_principal(&reader)?
        .checked_sub(unbonding)
        .ok_or(SnapshotError::StakePrincipal)?;
    let daa = view.successor_daa()?;
    let emission = view.emission_state()?;
    let accounting = view.emission_accounting()?;

    let work = profile.operating_work();
    let cut_interval = u64::from(work.rate().target_cut_interval_millis());
    let target = daa.target().to_be_bytes();

    let epochs = profile.epoch_rules();
    let epoch = epochs.epoch_at_finalized_height(head.height());
    let first_height = epochs.epoch_start_height(epoch)?;
    let cuts_per_epoch = epochs.epoch_length(epoch)?;
    let last_height = first_height.saturating_add(cuts_per_epoch.saturating_sub(1));
    let epoch_remaining = last_height.saturating_sub(head.height());

    let policy = emission.policy();
    let (next, reward) = emission.transition()?;
    let interval_cuts = policy.reduction_interval_heights();
    let cuts_until_reduction = next.cuts_remaining_in_interval().saturating_add(1);
    let next_interval = next.next_interval_release()?;

    let minted = accounting.minted_atoms();
    let burned = accounting.burned_atoms();
    let circulating = state.utxo().subtotal();
    let private = view
        .tsp2_state()?
        .map_or(0, |private| private.confidential_atoms());

    let execution = profile.execution_rules();
    let ledger = execution.ledger();

    Ok(ChainSnapshot {
        head,
        cut,
        network,
        profile,
        next_upgrade,
        epoch: EpochInfo {
            api_version: ApiVersion::V1,
            finalized_height: head.height(),
            epoch,
            cuts_per_epoch,
            first_height,
            last_height,
            cuts_remaining: epoch_remaining,
            estimated_millis_remaining: epoch_remaining.saturating_mul(cut_interval),
            validator_set_id: Hash384Hex::new(committee.validator_set_id()),
            active_validators: u32::try_from(committee.active().len())
                .map_err(|_| SnapshotError::Range)?,
            bonded: AtomAmount::new(bonded),
        },
        daa: DaaInfo {
            api_version: ApiVersion::V1,
            finalized_height: head.height(),
            target: hex::encode(target),
            expected_hashes_per_block: expected_hashes(target),
            target_blocks_per_second: work.rate().work_blocks_per_second(),
            target_cut_interval_millis: work.rate().target_cut_interval_millis(),
            registration_window_heights: work.registration_window_heights(),
            half_life_blocks: daa.parameters().half_life_blocks(),
            work_ref: anchor.map(|anchor| Hash384Hex::new(anchor.work_ref())),
            registration_height: anchor.map(|anchor| anchor.finalized_height().saturating_add(1)),
        },
        supply: CoinSupply {
            api_version: ApiVersion::V1,
            finalized_height: head.height(),
            max_supply: AtomAmount::new(policy.total_supply_atoms()),
            total_supply: AtomAmount::new(minted.saturating_sub(burned)),
            circulating_supply: AtomAmount::new(circulating),
            bonded: AtomAmount::new(bonded),
            unbonding: AtomAmount::new(unbonding),
            private_supply: AtomAmount::new(private),
            minted: AtomAmount::new(minted),
            burned: AtomAmount::new(burned),
            work_reserve: AtomAmount::new(accounting.work_reserve_atoms()),
            stake_reserve: AtomAmount::new(accounting.stake_reserve_atoms()),
            unscheduled_emission: AtomAmount::new(emission.unscheduled_atoms()),
        },
        emission: EmissionSchedule {
            api_version: ApiVersion::V1,
            finalized_height: head.height(),
            interval: reward.interval,
            reduction_interval_cuts: interval_cuts,
            reduction_numerator: u64::try_from(policy.reduction_numerator())
                .map_err(|_| SnapshotError::Range)?,
            reduction_denominator: u64::try_from(policy.reduction_denominator())
                .map_err(|_| SnapshotError::Range)?,
            cut_subsidy: AtomAmount::new(reward.scheduled_atoms),
            cut_work_subsidy: AtomAmount::new(reward.scheduled_work_atoms),
            cut_stake_subsidy: AtomAmount::new(reward.scheduled_stake_atoms),
            interval_subsidy: AtomAmount::new(
                reward
                    .scheduled_atoms
                    .saturating_mul(u128::from(interval_cuts)),
            ),
            cuts_until_reduction,
            estimated_millis_until_reduction: cuts_until_reduction.saturating_mul(cut_interval),
            next_cut_subsidy: AtomAmount::new(next_interval.div_ceil(u128::from(interval_cuts))),
            next_interval_subsidy: AtomAmount::new(next_interval),
        },
        manifest: TransactionManifest {
            api_version: ApiVersion::V1,
            network,
            chain_id: Hash384Hex::new(execution.chain_id()),
            protocol_version: execution.protocol_version(),
            params_hash: Hash384Hex::new(profile.params_hash()),
            ledger_rules_hash: Hash384Hex::new(ledger.hash()),
            finalized: cut,
            transaction_limits: TransactionLimitsDto::try_from_wire(ledger.transaction_limits())?,
            transaction_mass_rules: TransactionMassRulesDto::from_wire(ledger.mass_rules()),
            minimum_fee_per_mass: AtomAmount::new(ledger.fee_rules().minimum_fee_per_mass),
            max_transaction_mass: execution.work_mass().maximum_single_transaction_mass()?,
            max_transparent_payload_bytes: u32::try_from(MAX_TRANSPARENT_PAYLOAD_BYTES)
                .map_err(|_| SnapshotError::Range)?,
            max_validity_cuts: MAX_TRANSACTION_VALIDITY_CUTS,
        },
        total_bonded: bonded,
        stake_state_root,
        work_subsidy_per_day: per_day(reward.scheduled_work_atoms, cut_interval),
        stake_subsidy_per_day: per_day(reward.scheduled_stake_atoms, cut_interval),
    })
}

/// The inclusive Target256 check succeeds with probability (target + 1) / 2^256.
pub(crate) fn expected_hashes(target: [u8; 32]) -> f64 {
    let value = target
        .iter()
        .fold(0.0_f64, |total, byte| total * 256.0 + f64::from(*byte));
    2_f64.powi(256) / (value + 1.0)
}

fn per_day(per_cut: u128, cut_interval_millis: u64) -> u128 {
    if cut_interval_millis == 0 {
        return 0;
    }
    per_cut.saturating_mul(u128::from(DAY_MILLIS / cut_interval_millis))
}
