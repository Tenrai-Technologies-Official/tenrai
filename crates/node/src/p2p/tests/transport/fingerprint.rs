use crate::chain::bootstrap::ChainStore;
use crate::genesis::manifest::GenesisManifest;
use std::path::Path;
use tenrai_primitives::Hash384;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Fingerprint {
    pub(crate) chain_id: Hash384,
    pub(crate) protocol_version: u16,
    pub(crate) height: u64,
    pub(crate) cut_id: Hash384,
    pub(crate) state_root: Hash384,
    pub(crate) params_hash: Hash384,
    pub(crate) validator_set_id: Hash384,

    pub(crate) utxo_root: Hash384,
    pub(crate) utxo_subtotal: u128,
    pub(crate) queue_root: Hash384,
    pub(crate) block_status_root: Hash384,
    pub(crate) validator_registry_root: Hash384,
    pub(crate) key_registry_root: Hash384,
    pub(crate) stake_state_root: Hash384,
    pub(crate) pending_exit_root: Hash384,
    pub(crate) proposer_priority_root: Hash384,
    pub(crate) epoch_state_root: Hash384,
    pub(crate) emission_root: Hash384,
    pub(crate) emission_accounting_root: Hash384,
    pub(crate) daa_root: Hash384,
    pub(crate) settlement_root: Hash384,
    pub(crate) compute_root: Hash384,

    pub(crate) emission_height: u64,
    pub(crate) emission_interval: u64,
    pub(crate) scheduled_atoms: u128,
    pub(crate) unscheduled_atoms: u128,

    pub(crate) minted_atoms: u128,
    pub(crate) burned_atoms: u128,
    pub(crate) work_reserve_atoms: u128,
    pub(crate) stake_reserve_atoms: u128,
    pub(crate) outstanding_scheduled_work_atoms: u128,
    pub(crate) unminted_work_carry_atoms: u128,
    pub(crate) fee_split_residue: u128,
    pub(crate) last_applied_schedule_height: u64,

    pub(crate) settlement_anchor_map_root: Hash384,
    pub(crate) settlement_ready_queue_root: Hash384,
    pub(crate) next_anchor_to_schedule: u64,
    pub(crate) next_anchor_to_close: u64,
    pub(crate) ready_payment_count: u32,

    pub(crate) daa_commitment: Hash384,
    pub(crate) committee_id: Hash384,
    pub(crate) queue_entries: usize,
}

pub(crate) fn fingerprint(path: &Path, manifest: &GenesisManifest) -> Fingerprint {
    let chain = ChainStore::open(path, manifest).expect("the store opens");
    let rules = chain.rules();
    let genesis = chain.genesis();
    let head = chain.finalized_head().expect("a finalized head");
    let view = chain
        .store()
        .finalized_state(genesis, rules)
        .expect("a finalized state");
    let state = view.state();
    let emission = view.emission_state().expect("emission state");
    let accounting = view.emission_accounting().expect("emission accounting");
    let settlement = view.settlement_state().expect("settlement state");
    let queue = view.registration_queue().expect("the registration queue");
    let committee = view.active_committee().expect("the active committee");
    let daa = view.daa_record().expect("the DAA record");

    let taken = Fingerprint {
        chain_id: head.chain_id(),
        protocol_version: state.protocol_version(),
        height: head.height(),
        cut_id: head.cut_id(),
        state_root: head.state_root(),
        params_hash: state.params_hash(),
        validator_set_id: head.validator_set_id(),

        utxo_root: state.utxo().root(),
        utxo_subtotal: state.utxo().subtotal(),
        queue_root: state.queue_root(),
        block_status_root: state.block_status_root(),
        validator_registry_root: state.validator_registry_root(),
        key_registry_root: state.key_registry_root(),
        stake_state_root: state.stake_state_root(),
        pending_exit_root: state.pending_exit_root(),
        proposer_priority_root: state.proposer_priority_root(),
        epoch_state_root: state.epoch_state_root(),
        emission_root: state.emission_root(),
        emission_accounting_root: state.emission_accounting_root(),
        daa_root: state.daa_root(),
        settlement_root: state.settlement_root(),
        compute_root: state.compute_root(),

        emission_height: emission.height(),
        emission_interval: emission.interval(),
        scheduled_atoms: emission.scheduled_atoms(),
        unscheduled_atoms: emission.unscheduled_atoms(),

        minted_atoms: accounting.minted_atoms(),
        burned_atoms: accounting.burned_atoms(),
        work_reserve_atoms: accounting.work_reserve_atoms(),
        stake_reserve_atoms: accounting.stake_reserve_atoms(),
        outstanding_scheduled_work_atoms: accounting.outstanding_scheduled_work_atoms(),
        unminted_work_carry_atoms: accounting.unminted_work_carry_atoms(),
        fee_split_residue: accounting.fee_split_residue(),
        last_applied_schedule_height: accounting.last_applied_schedule_height(),

        settlement_anchor_map_root: settlement.anchor_map_root(),
        settlement_ready_queue_root: settlement.ready_queue_root(),
        next_anchor_to_schedule: settlement.next_anchor_to_schedule(),
        next_anchor_to_close: settlement.next_anchor_to_close(),
        ready_payment_count: settlement.ready_payment_count(),

        daa_commitment: daa.commitment(),
        committee_id: committee.validator_set_id(),
        queue_entries: queue.entries().len(),
    };
    drop(chain);
    taken
}

pub(crate) fn differences(left: &Fingerprint, right: &Fingerprint) -> Vec<String> {
    let mut out = Vec::new();
    macro_rules! compare {
        ($($field:ident),* $(,)?) => {
            $(if left.$field != right.$field {
                out.push(format!(
                    "{}: {:?} vs {:?}",
                    stringify!($field),
                    left.$field,
                    right.$field
                ));
            })*
        };
    }
    compare!(
        chain_id,
        protocol_version,
        height,
        cut_id,
        state_root,
        params_hash,
        validator_set_id,
        utxo_root,
        utxo_subtotal,
        queue_root,
        block_status_root,
        validator_registry_root,
        key_registry_root,
        stake_state_root,
        pending_exit_root,
        proposer_priority_root,
        epoch_state_root,
        emission_root,
        emission_accounting_root,
        daa_root,
        settlement_root,
        compute_root,
        emission_height,
        emission_interval,
        scheduled_atoms,
        unscheduled_atoms,
        minted_atoms,
        burned_atoms,
        work_reserve_atoms,
        stake_reserve_atoms,
        outstanding_scheduled_work_atoms,
        unminted_work_carry_atoms,
        fee_split_residue,
        last_applied_schedule_height,
        settlement_anchor_map_root,
        settlement_ready_queue_root,
        next_anchor_to_schedule,
        next_anchor_to_close,
        ready_payment_count,
        daa_commitment,
        committee_id,
        queue_entries,
    );
    out
}
