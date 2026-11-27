use super::*;
use tenrai_traidag::tsp2::class_admission::Tsp2TransparentInputs;

impl PrivateAdmissionContext {
    pub(super) fn precheck_state(
        &self,
        owner: Option<SpendLock>,
        nullifiers: &[tenrai_traidag::tsp2::Tsp2NoteNullifier],
        points: &[OutPoint],
    ) -> Result<(), CutEngineError> {
        let view = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), self.chain.rules())?;
        let current = view.tsp2_state()?.ok_or(CutEngineError::PrivateInactive)?;
        let nodes = view.state_nodes();
        for nf in nullifiers {
            if current.is_spent(&nodes, *nf).map_err(refused)? {
                return Err(Tsp2PoolError::SpentFinal.into());
            }
        }
        if let Some(owner) = owner
            && current.recipient(&nodes, owner).map_err(refused)?.is_some()
        {
            return Err(Tsp2PoolError::Registered.into());
        }
        let utxos = UtxoMap::from_root(view.state().utxo().root());
        for point in points {
            if utxos.get(&nodes, *point).map_err(refused)?.is_none() {
                return Err(Tsp2PoolError::Artifact(Tsp2ArtifactError::InputSpent).into());
            }
        }
        Ok(())
    }
    /// All state-node reads finish outside both the engine and reservation locks. Installation
    /// may advance while this runs; the final cached-head comparison rejects that race.
    pub(super) fn check_current(
        self,
        item: Tsp2PreparedPoolItem,
        named: bool,
    ) -> Result<CheckedPrivateAdmission, CutEngineError> {
        let view = self
            .chain
            .store()
            .finalized_state(self.chain.genesis(), self.chain.rules())?;
        let head = view.head();
        let height = head
            .height()
            .checked_add(1)
            .ok_or(CutEngineError::PrivateAdmissionBusy)?;
        let current = view.tsp2_state()?.ok_or(CutEngineError::PrivateInactive)?;
        let rules = self.chain.rules().at(height);
        let payments = PaymentRules::from_execution_rules(rules.execution_rules());
        let (from, until) = item.validity();
        if height < from
            || height > until
            || item.rules() != head.rules()
            || item.rules() != self.chain.rules().id_at(height)
            || !item.matches_payments(payments)
        {
            return Err(CutEngineError::PrivateAdmissionBusy);
        }
        let nodes = view.state_nodes();
        for nf in item.nullifiers() {
            if current.is_spent(&nodes, nf).map_err(refused)? {
                return Err(Tsp2PoolError::SpentFinal.into());
            }
        }
        if let Some(owner) = item.owner()
            && current.recipient(&nodes, owner).map_err(refused)?.is_some()
        {
            return Err(Tsp2PoolError::Registered.into());
        }
        let utxos = UtxoMap::from_root(view.state().utxo().root());
        let keys = KeyRegistry::from_root(view.state().key_registry_root());
        let inputs = Tsp2FinalizedInputs {
            utxos: &utxos,
            utxo_reader: &nodes,
            key_registry: &keys,
            key_reader: &nodes,
        };
        if item.inputs().len() != item.anchor_inputs().len() {
            return Err(refused("verified input metadata differs"));
        }
        for (point, expected) in item.inputs().iter().zip(item.anchor_inputs()) {
            let actual = inputs
                .unspent(*point)
                .map_err(refused)?
                .ok_or(Tsp2PoolError::Artifact(Tsp2ArtifactError::InputSpent))?;
            if &actual != expected {
                return Err(refused(
                    "a verified input changed its immutable amount or lock",
                ));
            }
        }
        #[cfg(test)]
        self.stage.hooks.before_commit();
        Ok(CheckedPrivateAdmission {
            stage: self.stage,
            head,
            item,
            named,
        })
    }
}
