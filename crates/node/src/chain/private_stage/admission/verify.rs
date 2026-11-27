use super::*;
use tenrai_traidag::tsp2::{
    Tsp2RegistrationFrame,
    class_admission::{Tsp2AdmittedEnter, Tsp2AdmittedExit, Tsp2AdmittedRegistration},
};

impl PrivateAdmissionContext {
    pub(crate) fn verify(
        self,
        class: PrivateAdmissionClass,
        expected: Option<Tsp2ItemId>,
        bytes: &[u8],
    ) -> Result<CheckedPrivateAdmission, CutEngineError> {
        self.require_current_head()?;
        #[expect(
            clippy::large_enum_variant,
            reason = "one candidate an admission, matched right after it is parsed"
        )]
        enum Candidate {
            Transfer(Tsp2ParsedArtifact),
            Enter(Tsp2EnterFrame),
            Exit(Tsp2ExitFrame),
            Registration(Tsp2RegistrationFrame),
        }
        let candidate = match class {
            PrivateAdmissionClass::Transfer => Candidate::Transfer(
                Tsp2ParsedArtifact::parse(bytes, self.profile).map_err(malformed)?,
            ),
            PrivateAdmissionClass::Enter => Candidate::Enter(
                Tsp2EnterFrame::from_canonical_bytes(
                    bytes,
                    self.profile.max_proof_bytes(),
                    self.payments.ledger().transaction_limits(),
                )
                .map_err(malformed)?,
            ),
            PrivateAdmissionClass::Exit => Candidate::Exit(
                Tsp2ExitFrame::from_canonical_bytes(bytes, self.profile.max_proof_bytes())
                    .map_err(malformed)?,
            ),
            PrivateAdmissionClass::Registration => Candidate::Registration(
                Tsp2RegistrationFrame::from_canonical_bytes(
                    bytes,
                    self.payments.ledger().transaction_limits(),
                )
                .map_err(malformed)?,
            ),
        };
        let (id, owner, nullifiers, inputs, (from, until)) = match &candidate {
            Candidate::Transfer(v) => (
                statement_item(Tsp2StatementClass::Transfer, v.statement_digest()),
                None,
                v.nullifiers().to_vec(),
                Vec::new(),
                (v.valid_from_height(), v.valid_until_height()),
            ),
            Candidate::Enter(v) => (
                statement_item(Tsp2StatementClass::Enter, v.statement().digest()),
                None,
                Vec::new(),
                v.inputs().body().inputs().to_vec(),
                (
                    v.statement().prefix().valid_from_height,
                    v.statement().prefix().valid_until_height,
                ),
            ),
            Candidate::Exit(v) => (
                statement_item(Tsp2StatementClass::Exit, v.statement().digest()),
                None,
                v.statement().nullifiers().to_vec(),
                Vec::new(),
                (
                    v.statement().prefix().valid_from_height,
                    v.statement().prefix().valid_until_height,
                ),
            ),
            Candidate::Registration(v) => (
                Tsp2ItemId::Registration(v.id()),
                Some(v.authorization().owner()),
                Vec::new(),
                v.funding().body().inputs().to_vec(),
                (
                    v.funding().body().valid_from_height(),
                    v.funding().body().valid_until_height(),
                ),
            ),
        };
        if expected.is_some_and(|wanted| wanted != id) {
            return Err(Tsp2PoolError::Artifact(Tsp2ArtifactError::Malformed(
                "private item identity differs".into(),
            ))
            .into());
        }
        let made_under = match &candidate {
            Candidate::Transfer(value) => value.rules(),
            Candidate::Enter(value) => value.statement().prefix().rules(),
            Candidate::Exit(value) => value.statement().prefix().rules(),
            Candidate::Registration(value) => RuleSetId {
                protocol_version: value.funding().body().protocol_version(),
                params_hash: value.authorization().rules_hash(),
            },
        };
        if made_under != self.chain.rules().id_at(self.height) {
            return Err(refused("the private item names other execution rules"));
        }
        require_valid_at(until, self.height)?;
        if self.height < from {
            // Keep the retryable response while leaving the verifier available for this cut.
            return Err(CutEngineError::PrivateAdmissionBusy);
        }
        let named = expected.is_some();
        let due = named && self.stage.wanted_at(id).is_some_and(|at| at <= self.height);
        self.stage.lock().preflight_candidate(
            id,
            bytes.len() as u64,
            owner,
            &nullifiers,
            &inputs,
            due,
        )?;
        self.precheck_state(owner, &nullifiers, &inputs)?;
        // The blocking worker holds the guard through verification, even if HTTP is cancelled.
        // Return busy immediately to keep contenders off the engine lock
        // and out of the blocking pool.
        let mut verifier = match self.stage.verification.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(CutEngineError::PrivateAdmissionBusy),
        };
        self.require_current_head()?;
        #[cfg(test)]
        self.stage.hooks.before_verification();
        let item = match candidate {
            Candidate::Transfer(value) => {
                let anchor = self.anchor(
                    value.anchor_height(),
                    value.anchor_cut_id(),
                    value.anchor_state_root(),
                )?;
                Tsp2PreparedPoolItem::transfer(
                    verifier
                        .transfer(
                            self.stage.verifier(Tsp2Circuit::Transfer),
                            self.profile,
                            value,
                            &anchor,
                        )
                        .map_err(Tsp2PoolError::from)?,
                )
            }
            Candidate::Enter(value) => {
                let prefix = value.statement().prefix();
                let anchor = prefix.anchor;
                let anchor = self.anchor(anchor.height(), anchor.cut_id(), anchor.state_root())?;
                let circuit = tsp2_enter_circuit(value.statement().outputs().len())
                    .ok_or_else(|| refused("ENTER outputs"))?;
                let view = self
                    .chain
                    .store()
                    .finalized_state(self.chain.genesis(), self.chain.rules())?;
                let nodes = view.state_nodes();
                let utxos = UtxoMap::from_root(view.state().utxo().root());
                let keys = KeyRegistry::from_root(view.state().key_registry_root());
                let inputs = Tsp2FinalizedInputs {
                    utxos: &utxos,
                    utxo_reader: &nodes,
                    key_registry: &keys,
                    key_reader: &nodes,
                };
                Tsp2PreparedPoolItem::enter(
                    Tsp2AdmittedEnter::admit(
                        value,
                        self.stage.verifier(circuit),
                        self.profile,
                        &anchor,
                        self.payments,
                        &inputs,
                    )
                    .map_err(Tsp2PoolError::from)?,
                )
            }
            Candidate::Exit(value) => {
                let prefix = value.statement().prefix();
                let anchor = prefix.anchor;
                let anchor = self.anchor(anchor.height(), anchor.cut_id(), anchor.state_root())?;
                let circuit = tsp2_exit_circuit(value.statement().nullifiers().len())
                    .ok_or_else(|| refused("EXIT sources"))?;
                Tsp2PreparedPoolItem::exit(
                    Tsp2AdmittedExit::admit(
                        value,
                        self.stage.verifier(circuit),
                        self.profile,
                        &anchor,
                    )
                    .map_err(Tsp2PoolError::from)?,
                )
            }
            Candidate::Registration(value) => {
                let view = self
                    .chain
                    .store()
                    .finalized_state(self.chain.genesis(), self.chain.rules())?;
                let nodes = view.state_nodes();
                let utxos = UtxoMap::from_root(view.state().utxo().root());
                let keys = KeyRegistry::from_root(view.state().key_registry_root());
                let inputs = Tsp2FinalizedInputs {
                    utxos: &utxos,
                    utxo_reader: &nodes,
                    key_registry: &keys,
                    key_reader: &nodes,
                };
                Tsp2PreparedPoolItem::registration(
                    Tsp2AdmittedRegistration::admit_funded(
                        value,
                        self.chain.rules().chain_id(),
                        self.captured.params_hash(),
                        self.payments,
                        self.height,
                        &inputs,
                    )
                    .map_err(|error| Tsp2PoolError::Registration(error.to_string()))?,
                )
            }
        };
        drop(verifier);
        self.check_current(item, named)
    }
}
