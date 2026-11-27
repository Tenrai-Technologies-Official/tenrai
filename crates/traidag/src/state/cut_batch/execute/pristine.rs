use super::CutStateBatch;
use crate::ordered_index::OrderedIndexNodeReader;
use crate::patricia::NodeReader;
use crate::{KeyRegistryNodeReader, PaymentFee, UtxoNodeReader};

impl<'u, 'k, 's, U, K, V, P, Q> CutStateBatch<'u, 'k, 's, U, K, V, P, Q>
where
    U: UtxoNodeReader,
    K: KeyRegistryNodeReader,
    V: NodeReader,
    P: NodeReader,
    Q: OrderedIndexNodeReader,
{
    pub const fn totals(&self) -> PaymentFee {
        self.totals
    }

    /// Whether transparent execution can start without inheriting an earlier operation or phase.
    pub(crate) fn is_pristine(&self) -> bool {
        self.utxo_root() == self.base_utxo_root()
            && self.key_registry_root() == self.base_key_registry_root()
            && self.validator_registry_root() == self.base_validator_registry_root()
            && self.stake_state_root() == self.base_stake_state_root()
            && self.pending_exit_root() == self.base_pending_exit_root()
            && self.state_nodes.is_empty()
            && self.seen_transaction_ids.is_empty()
            && self.receipts.is_empty()
            && self.totals == PaymentFee::zero()
            && self.evidence_operations == 0
            && self.slashed_principal == 0
            && self.burned_outputs == 0
            && self.applied_slashes.is_empty()
            && !self.system_transitions_applied
    }
}
