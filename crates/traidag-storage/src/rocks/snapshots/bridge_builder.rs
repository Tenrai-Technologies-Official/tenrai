use super::{
    CertifiedSnapshotBridgeStoreError, CommitteeMembersStoreError, FinalizedStateLocator,
    FinalizedStateStoreError, FinalizedStateView, HistoryError, TraiDagStore,
    VerifiedStoredSnapshotBridge,
};
use tenrai_traidag::{
    ActiveCommittee, CertifiedSnapshotBridge, CertifiedSnapshotBridgeError,
    CertifiedSnapshotBridgeLimits, CertifiedSnapshotBridgeLink, CommitteeMembers, EpochSnapshot,
    EpochSnapshotError, EpochSnapshotProof, EpochState, EpochStateError, FinalizedCutProof,
    FinalizedHead, GenesisDescriptor, RuleSchedule, SnapshotBridgeBody, SnapshotBridgeCertificate,
    SnapshotBridgeCommitteeWitness, StateCommitment, VerifiedSnapshotAnchor,
    VerifiedSnapshotAnchorError, disabled_compute_root, finality_source_height,
    next_snapshot_bridge_anchor_height, no_transition_id,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SnapshotBridgeBuildError {
    #[error("height {height} is no snapshot bridge target this chain has finalized")]
    NotATarget { height: u64 },
    #[error("the snapshot bridge certificate signs another range than this chain finalized")]
    BodyMismatch,
    #[error("the source state records no committee for epoch {epoch}")]
    CommitteeMissing { epoch: u64 },
    #[error("the recorded committee is not the validator set the bridge range names")]
    CommitteeMismatch,
    #[error(transparent)]
    EpochSnapshot(#[from] EpochSnapshotError),
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error(transparent)]
    State(#[from] FinalizedStateStoreError),
    #[error(transparent)]
    Epoch(#[from] EpochStateError),
    #[error(transparent)]
    Committee(#[from] CommitteeMembersStoreError),
    #[error(transparent)]
    Bridge(#[from] CertifiedSnapshotBridgeError),
    #[error(transparent)]
    Anchor(#[from] VerifiedSnapshotAnchorError),
    #[error(transparent)]
    Store(#[from] CertifiedSnapshotBridgeStoreError),
}

impl TraiDagStore {
    /// The range the committee signs for the epoch end at `target_height`, taken from this node's
    /// finalized chain; `None` when that height is no bridge target or is not finalized here yet.
    pub fn snapshot_bridge_body_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        target_height: u64,
    ) -> Result<Option<SnapshotBridgeBody>, SnapshotBridgeBuildError> {
        let Some(source_height) = bridge_source_height(rules, target_height) else {
            return Ok(None);
        };
        let Some(target) = self.raw_certified_cut_at(genesis, rules, target_height)? else {
            return Ok(None);
        };
        let candidate = target.candidate();
        let private = rules
            .at(target_height)
            .tsp2_parameters()
            .private_profile()
            .is_some();
        // A link must end at an ordinary cut; such an epoch end gets no bridge.
        if candidate.commitment().transition_id() != no_transition_id()
            || private == (candidate.state().compute_root() == disabled_compute_root())
        {
            return Ok(None);
        }
        // A node that let go of the epoch end before cannot judge this one any more.
        if source_height > 0
            && self
                .finalized_locator_at(genesis, rules, source_height)?
                .is_none()
        {
            return Ok(None);
        }
        let source = self.bridge_source_state(genesis, rules, source_height)?;
        Ok(Some(SnapshotBridgeBody::new(
            source.head(),
            FinalizedHead::from_candidate(candidate),
            rules
                .at(target_height)
                .epoch_rules()
                .epoch_at_finalized_height(target_height),
            candidate.commitment().validator_set_id(),
        )))
    }

    /// The head of the newest epoch end at or below `height` this store still holds; `None` in
    /// the first epoch and where its cut is gone.
    pub fn held_epoch_end(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<FinalizedHead>, SnapshotBridgeBuildError> {
        let next = next_snapshot_bridge_anchor_height(rules, height)?;
        let Some(end) = bridge_source_height(rules, next).filter(|end| *end > 0) else {
            return Ok(None);
        };
        Ok(self
            .raw_certified_cut_at(genesis, rules, end)?
            .map(|cut| FinalizedHead::from_candidate(cut.candidate())))
    }

    /// Builds the link `certificate` attests from this node's chain: the target cut with the
    /// certificate that finalized it here, and the committee as the source state records it.
    pub fn certified_snapshot_bridge(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        certificate: SnapshotBridgeCertificate,
    ) -> Result<CertifiedSnapshotBridge, SnapshotBridgeBuildError> {
        let body = certificate.body();
        let target_height = body.target_head().height();
        let expected = self
            .snapshot_bridge_body_at(genesis, rules, target_height)?
            .ok_or(SnapshotBridgeBuildError::NotATarget {
                height: target_height,
            })?;
        if expected != body {
            return Err(SnapshotBridgeBuildError::BodyMismatch);
        }
        let target = self
            .raw_certified_cut_at(genesis, rules, target_height)?
            .ok_or(SnapshotBridgeBuildError::NotATarget {
                height: target_height,
            })?;
        let witness = self.bridge_committee_witness(
            genesis,
            rules,
            body.source_head().height(),
            body.target_epoch(),
        )?;
        let link = CertifiedSnapshotBridgeLink::new(
            target.candidate(),
            target.certificate().clone(),
            certificate,
            SnapshotBridgeCommitteeWitness::new(
                &witness.snapshot,
                &witness.proof,
                &witness.members,
            ),
        );
        Ok(CertifiedSnapshotBridge::new(
            witness.source,
            vec![link],
            CertifiedSnapshotBridgeLimits::standard(),
        )?)
    }

    /// Packages a retained cut, its quorum certificate and the committee witness
    /// from the previous epoch end. Returns `None` if the cut is unavailable.
    pub fn finalized_cut_proof_at(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<Option<FinalizedCutProof>, SnapshotBridgeBuildError> {
        let Some(target) = self.raw_certified_cut_at(genesis, rules, height)? else {
            return Ok(None);
        };
        let epoch = rules
            .at(height)
            .epoch_rules()
            .epoch_at_finalized_height(height);
        let source_height = finality_source_height(rules, height)?;
        let witness = self.bridge_committee_witness(genesis, rules, source_height, epoch)?;
        Ok(Some(FinalizedCutProof::new(
            target.candidate(),
            target.certificate().clone(),
            SnapshotBridgeCommitteeWitness::new(
                &witness.snapshot,
                &witness.proof,
                &witness.members,
            ),
        )))
    }

    /// The committee that signs `body`, resolved as a bridge verifier resolves it: from the
    /// source state's record of the target epoch.
    pub fn snapshot_bridge_committee(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        body: SnapshotBridgeBody,
    ) -> Result<ActiveCommittee, SnapshotBridgeBuildError> {
        let witness = self.bridge_committee_witness(
            genesis,
            rules,
            body.source_head().height(),
            body.target_epoch(),
        )?;
        let committee = witness
            .snapshot
            .resolve_committee(rules, &witness.members)?;
        if committee.validator_set_id() != body.attesting_validator_set_id() {
            return Err(SnapshotBridgeBuildError::CommitteeMismatch);
        }
        Ok(committee)
    }

    fn bridge_committee_witness(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        source_height: u64,
        target_epoch: u64,
    ) -> Result<CommitteeWitness, SnapshotBridgeBuildError> {
        let source = self.bridge_source_state(genesis, rules, source_height)?;
        let epoch_state = EpochState::from_root(source.state().epoch_state_root());
        let reader = source.state_nodes();
        let snapshot = epoch_state.snapshot(rules, &reader, target_epoch)?.ok_or(
            SnapshotBridgeBuildError::CommitteeMissing {
                epoch: target_epoch,
            },
        )?;
        let proof = epoch_state.prove_snapshot(&reader, snapshot.epoch())?;
        let members = self.resolve_committee_members_read_only(genesis, rules, &snapshot)?;
        Ok(CommitteeWitness {
            source: source.state(),
            snapshot,
            proof,
            members,
        })
    }

    /// Verifies a one-link bridge from this node's own finalized source state and stores it. A
    /// bridge from genesis starts at `genesis_anchor`, the compiled trust root.
    pub fn store_snapshot_bridge_on_local_chain(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        bridge: &CertifiedSnapshotBridge,
        genesis_anchor: VerifiedSnapshotAnchor,
    ) -> Result<VerifiedStoredSnapshotBridge, SnapshotBridgeBuildError> {
        let source_height = bridge.source_state().height();
        let anchor = if source_height == 0 {
            genesis_anchor
        } else {
            let source = self.bridge_source_state(genesis, rules, source_height)?;
            VerifiedSnapshotAnchor::from_local_finalized_state(genesis, source.resolved())?
        };
        Ok(self.store_certified_snapshot_bridge_from_anchor(
            genesis,
            rules,
            anchor,
            bridge,
            CertifiedSnapshotBridgeLimits::standard(),
        )?)
    }

    fn bridge_source_state(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        height: u64,
    ) -> Result<FinalizedStateView<'_>, SnapshotBridgeBuildError> {
        let locator = if height == 0 {
            let head = genesis.finalized_head();
            FinalizedStateLocator::new(0, head.cut_id(), head.state_root())
        } else {
            self.finalized_locator_at(genesis, rules, height)?
                .ok_or(HistoryError::HeightMissing)?
        };
        Ok(self.finalized_state_at(genesis, rules, locator)?)
    }
}

/// The source state of a bridge range and its record of the committee that signs it.
struct CommitteeWitness {
    source: StateCommitment,
    snapshot: EpochSnapshot,
    proof: EpochSnapshotProof,
    members: CommitteeMembers,
}

/// The previous bridge anchor of an epoch end: the end of the epoch before, or genesis. `None`
/// when `target_height` ends no epoch.
pub(super) fn bridge_source_height(rules: RuleSchedule, target_height: u64) -> Option<u64> {
    let epochs = rules.at(target_height).epoch_rules();
    let start = epochs
        .epoch_start_height(epochs.epoch_at_finalized_height(target_height))
        .ok()?;
    let source = start.saturating_sub(1);
    (next_snapshot_bridge_anchor_height(rules, source).ok()? == target_height).then_some(source)
}
