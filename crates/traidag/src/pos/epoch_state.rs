use super::{
    AttendanceError, AttendanceState, EpochSnapshot, EpochSnapshotError, PosState, PosStateError,
};
#[cfg(test)]
use crate::patricia::MemoryNodeStore;
use crate::patricia::{
    Key, MapError, MapValue, NodeReader, PatriciaOverlay, StateMap, StateUpdate, ValidationLimits,
    WalkError, WalkLimits,
};
use crate::state::StateNodeClosureSink;
use crate::{ResolvedFinalizedState, RuleSchedule};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const EPOCH_STATE_MAP_DOMAIN: &[u8] = b"TRAI_EPOCH_STATE_MAP_V1";
pub const EPOCH_STATE_KEY_DOMAIN: &[u8] = b"TRAI_EPOCH_STATE_KEY_V1";

use crate::patricia::maps::EPOCH_STATE_MAP as EPOCH_STATE_MAP_CONFIG;
const ACTIVE_SNAPSHOT_MAX_LEAVES: usize = 3;

// The previous, active, and frozen successor committees coexist briefly at a boundary.
const ACTIVE_SNAPSHOT_MAX_NODES: usize = 12;

/// Maximum encoded size of one authenticated epoch-snapshot proof.
pub const MAX_EPOCH_SNAPSHOT_MEMBERSHIP_PROOF_BYTES: usize =
    EPOCH_STATE_MAP_CONFIG.max_proof_bytes();

pub use crate::patricia::Proof as EpochSnapshotProof;

/// The retained, active, and frozen successor committees.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochState {
    map: StateMap,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EpochStateError {
    #[error("the resolved state does not commit to this epoch-state root")]
    RootMismatch,
    #[error("the resolved state does not commit to the supplied stake state")]
    StakeRootMismatch,
    #[error("finalized-height arithmetic overflowed")]
    HeightOverflow,
    #[error("epoch state has no snapshot for the requested epoch")]
    MissingSnapshot,
    #[error("genesis epoch state must start from an empty map")]
    GenesisBootstrapState,
    #[error("epoch state contains more than three snapshots")]
    SnapshotCount,
    #[error("epoch state snapshot ranges overlap")]
    SnapshotOverlap,
    #[error("epoch state snapshot ranges leave an uncovered epoch")]
    SnapshotGap,
    #[error("epoch state contains a snapshot that is not scheduled for this finalized height")]
    UnexpectedSnapshot,
    #[error("epoch state snapshot is for another epoch")]
    ActiveEpoch,
    #[error("epoch snapshot was not frozen at its scheduled finalized height")]
    SnapshotSourceHeight,
    #[error("epoch state key does not match its snapshot")]
    KeyMismatch,
    #[error("epoch state value is not canonical")]
    Value,
    #[error(transparent)]
    Snapshot(#[from] EpochSnapshotError),
    #[error(transparent)]
    Epoch(#[from] super::EpochRulesError),
    #[error(transparent)]
    StateMap(#[from] MapError),
    #[error(transparent)]
    PosState(#[from] PosStateError),
    #[error(transparent)]
    Attendance(#[from] AttendanceError),
}

impl EpochState {
    pub fn empty() -> Self {
        Self {
            map: StateMap::new(EPOCH_STATE_MAP_CONFIG),
        }
    }

    pub fn from_root(root: Hash384) -> Self {
        Self {
            map: StateMap::from_root(EPOCH_STATE_MAP_CONFIG, root),
        }
    }

    pub const fn root(&self) -> Hash384 {
        self.map.root()
    }

    /// Proves the record committed at one exact snapshot epoch.
    pub fn prove_snapshot<R: NodeReader>(
        &self,
        reader: &R,
        snapshot_epoch: u64,
    ) -> Result<EpochSnapshotProof, EpochStateError> {
        Ok(self.map.prove(reader, snapshot_key(snapshot_epoch))?)
    }

    /// Encodes a proof with the fixed epoch-state Patricia configuration.
    pub fn encode_membership_proof(proof: &EpochSnapshotProof) -> Vec<u8> {
        proof.encode()
    }

    /// Decodes a proof without accepting sender-provided limits.
    pub fn decode_membership_proof(bytes: &[u8]) -> Result<EpochSnapshotProof, EpochStateError> {
        Ok(EpochSnapshotProof::decode(bytes, EPOCH_STATE_MAP_CONFIG)?)
    }

    /// Verifies an epoch snapshot against this authenticated epoch-state root.
    pub fn verify_snapshot_membership(
        &self,
        rules: RuleSchedule,
        snapshot_epoch: u64,
        record_bytes: &[u8],
        proof: &EpochSnapshotProof,
    ) -> Result<EpochSnapshot, EpochStateError> {
        let key = snapshot_key(snapshot_epoch);
        let subtotal = self.map.verify(key, Some(record_bytes), proof)?;
        decode_snapshot_value(rules, key, record_bytes, subtotal)
    }

    /// Verifies an encoded epoch snapshot proof against an authenticated root.
    pub fn verify_snapshot_membership_bytes(
        &self,
        rules: RuleSchedule,
        snapshot_epoch: u64,
        record_bytes: &[u8],
        proof_bytes: &[u8],
    ) -> Result<EpochSnapshot, EpochStateError> {
        let proof = Self::decode_membership_proof(proof_bytes)?;
        self.verify_snapshot_membership(rules, snapshot_epoch, record_bytes, &proof)
    }

    /// Verifies an epoch snapshot against a root authenticated by the caller.
    pub fn verify_snapshot_membership_at_root(
        rules: RuleSchedule,
        epoch_state_root: Hash384,
        snapshot_epoch: u64,
        record_bytes: &[u8],
        proof: &EpochSnapshotProof,
    ) -> Result<EpochSnapshot, EpochStateError> {
        Self::from_root(epoch_state_root).verify_snapshot_membership(
            rules,
            snapshot_epoch,
            record_bytes,
            proof,
        )
    }

    /// Decodes and verifies an epoch snapshot proof against an authenticated root.
    pub fn verify_snapshot_membership_bytes_at_root(
        rules: RuleSchedule,
        epoch_state_root: Hash384,
        snapshot_epoch: u64,
        record_bytes: &[u8],
        proof_bytes: &[u8],
    ) -> Result<EpochSnapshot, EpochStateError> {
        Self::from_root(epoch_state_root).verify_snapshot_membership_bytes(
            rules,
            snapshot_epoch,
            record_bytes,
            proof_bytes,
        )
    }

    pub fn snapshot<R: NodeReader>(
        &self,
        rules: RuleSchedule,
        reader: &R,
        epoch: u64,
    ) -> Result<Option<EpochSnapshot>, EpochStateError> {
        Ok(self
            .snapshots(rules, reader)?
            .into_iter()
            .find(|snapshot| snapshot.covers(epoch)))
    }

    /// Returns the finalized height that froze the snapshot covering `epoch`.
    pub fn snapshot_source_height<R: NodeReader>(
        &self,
        rules: RuleSchedule,
        reader: &R,
        epoch: u64,
    ) -> Result<u64, EpochStateError> {
        self.snapshot(rules, reader, epoch)?
            .map(|snapshot| snapshot.source_height())
            .ok_or(EpochStateError::MissingSnapshot)
    }

    /// Validates the bounded snapshot set committed after `finalized_height`.
    pub fn validate_for_finalized_height<R: NodeReader>(
        &self,
        rules: RuleSchedule,
        reader: &R,
        finalized_height: u64,
    ) -> Result<(), EpochStateError> {
        self.snapshots_for_finalized_height(rules, reader, finalized_height)
            .map(|_| ())
    }

    pub fn overlay<'a, R: NodeReader>(
        &'a self,
        rules: RuleSchedule,
        reader: &'a R,
    ) -> EpochStateOverlay<'a, R> {
        EpochStateOverlay {
            rules,
            inner: self.map.overlay(reader),
        }
    }

    pub fn apply(&self, update: &EpochStateUpdate) -> Result<Self, EpochStateError> {
        Ok(Self {
            map: self.map.apply(&update.inner)?,
        })
    }

    #[cfg(test)]
    pub(crate) fn apply_to_memory_store(
        &self,
        store: &mut MemoryNodeStore,
        update: &EpochStateUpdate,
    ) -> Result<Self, EpochStateError> {
        let next = self.apply(update)?;
        store.apply(&self.map, update.inner.clone())?;
        Ok(next)
    }

    pub fn validate_structure<R: NodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), EpochStateError> {
        self.map.validate(reader, limits)?;
        Ok(())
    }

    pub(crate) fn collect_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        &self,
        rules: RuleSchedule,
        sink: &mut S,
    ) -> Result<(), EpochStateError> {
        let snapshots = sink.retain_state_map(&self.map)?;
        for (key, value) in snapshots {
            let snapshot = decode_value(rules, key, &value)?;
            PosState::collect_snapshot_closure_nodes(
                snapshot.validator_registry_root(),
                snapshot.stake_state_root(),
                sink,
            )?;
            AttendanceState::from_root(snapshot.attendance_root()).collect_closure_nodes(sink)?;
        }
        Ok(())
    }

    pub fn bootstrap_genesis<V: NodeReader, P: NodeReader, E: NodeReader>(
        &self,
        rules: RuleSchedule,
        stake: &PosState,
        epoch_reader: &E,
        validator_reader: &V,
        position_reader: &P,
    ) -> Result<EpochStateUpdate, EpochStateError> {
        if !self.map.is_empty() {
            return Err(EpochStateError::GenesisBootstrapState);
        }
        let (snapshot, members) = EpochSnapshot::derive_genesis(
            rules.genesis(),
            stake,
            validator_reader,
            position_reader,
        )?;
        let mut overlay = self.overlay(rules, epoch_reader);
        overlay.insert(snapshot)?;
        Ok(overlay.finish()?.with_committee_members(members))
    }

    /// Prepares the epoch state committed by the candidate after `source`.
    pub fn advance<V: NodeReader, P: NodeReader, E: NodeReader>(
        &self,
        rules: RuleSchedule,
        source: ResolvedFinalizedState,
        source_stake: &PosState,
        epoch_reader: &E,
        validator_reader: &V,
        position_reader: &P,
    ) -> Result<EpochStateUpdate, EpochStateError> {
        if source.state().epoch_state_root() != self.root() {
            return Err(EpochStateError::RootMismatch);
        }
        if source.state().validator_registry_root() != source_stake.validator_registry_root()
            || source.state().stake_state_root() != source_stake.stake_state_root()
        {
            return Err(EpochStateError::StakeRootMismatch);
        }
        let source_height = source.head().height();
        let snapshots = self.snapshots_for_finalized_height(rules, epoch_reader, source_height)?;
        let candidate_height = source_height
            .checked_add(1)
            .ok_or(EpochStateError::HeightOverflow)?;
        let next_candidate_height = candidate_height
            .checked_add(1)
            .ok_or(EpochStateError::HeightOverflow)?;
        let epochs = rules.at(candidate_height).epoch_rules();
        let active_epoch = epochs.epoch_at_finalized_height(candidate_height);
        let next_epoch = epochs.epoch_at_finalized_height(next_candidate_height);
        let active = snapshots
            .iter()
            .find(|snapshot| snapshot.covers(active_epoch))
            .ok_or(EpochStateError::ActiveEpoch)?;
        let mut overlay = self.overlay(rules, epoch_reader);

        // Keep one prior epoch for the evidence window after an activation.
        if epochs.is_epoch_activation_boundary(candidate_height) {
            let prior_epoch = active_epoch.checked_sub(1);
            for snapshot in &snapshots {
                if !snapshot.covers(active_epoch)
                    && !prior_epoch.is_some_and(|epoch| snapshot.covers(epoch))
                {
                    overlay.remove(snapshot.epoch())?;
                }
            }
        }
        if next_epoch <= active.final_epoch() {
            return overlay.finish();
        }
        if source_height != epochs.snapshot_source_height(next_epoch)? {
            return Err(EpochStateError::SnapshotSourceHeight);
        }

        let successor = EpochSnapshot::derive_for_epoch(
            rules,
            source,
            source_stake,
            validator_reader,
            position_reader,
            epoch_reader,
            next_epoch,
        );
        let (replacement, members) = match successor {
            Ok((replacement, members)) => (replacement, Some(members)),
            Err(error) if is_successor_coverage_failure(&error) => (active.extended()?, None),
            Err(error) => return Err(error.into()),
        };
        match members {
            Some(members) => {
                overlay.insert(replacement)?;
                let update = overlay.finish()?.with_committee_members(members);
                return Ok(update);
            }
            None => {
                // An extended committee must not coexist with a snapshot for the same epoch.
                overlay.remove(active.epoch())?;
                overlay.insert(replacement)?;
            }
        }
        let update = overlay.finish()?;
        Ok(update)
    }

    #[cfg(test)]
    pub(crate) fn active_snapshot<R: NodeReader>(
        &self,
        rules: RuleSchedule,
        reader: &R,
    ) -> Result<EpochSnapshot, EpochStateError> {
        self.snapshots(rules, reader)?
            .into_iter()
            .next()
            .ok_or(EpochStateError::MissingSnapshot)
    }

    /// Returns the committed snapshots valid at this finalized height.
    pub fn snapshots_for_finalized_height<R: NodeReader>(
        &self,
        rules: RuleSchedule,
        reader: &R,
        finalized_height: u64,
    ) -> Result<Vec<EpochSnapshot>, EpochStateError> {
        let snapshots = self.snapshots(rules, reader)?;
        let epochs = rules.at(finalized_height).epoch_rules();
        let active_epoch = epochs.epoch_at_finalized_height(finalized_height);
        let active = snapshots
            .iter()
            .find(|snapshot| snapshot.covers(active_epoch))
            .ok_or(EpochStateError::ActiveEpoch)?;
        let next_height = finalized_height
            .checked_add(1)
            .ok_or(EpochStateError::HeightOverflow)?;
        let prior_epoch = active_epoch.checked_sub(1);
        let incoming_epoch = epochs
            .is_epoch_activation_boundary(next_height)
            .then(|| epochs.epoch_at_finalized_height(next_height));

        if snapshots.iter().any(|snapshot| {
            !snapshot.covers(active_epoch)
                && !prior_epoch.is_some_and(|epoch| snapshot.covers(epoch))
                && !incoming_epoch.is_some_and(|epoch| snapshot.covers(epoch))
        }) {
            return Err(EpochStateError::UnexpectedSnapshot);
        }

        let Some(incoming_epoch) = incoming_epoch else {
            return (active.final_epoch() == active_epoch)
                .then_some(snapshots)
                .ok_or(EpochStateError::UnexpectedSnapshot);
        };

        if active.covers(incoming_epoch) {
            return (active.final_epoch() == incoming_epoch)
                .then_some(snapshots)
                .ok_or(EpochStateError::UnexpectedSnapshot);
        }

        let incoming = snapshots
            .iter()
            .find(|snapshot| snapshot.epoch() == incoming_epoch)
            .ok_or(EpochStateError::MissingSnapshot)?;
        if !incoming.covers(incoming_epoch)
            || incoming.extension_index() != 0
            || incoming.source_height() != epochs.snapshot_source_height(incoming_epoch)?
        {
            return Err(EpochStateError::UnexpectedSnapshot);
        }
        Ok(snapshots)
    }

    /// Resolves the committee snapshot retained for evidence at one vote height.
    pub fn evidence_snapshot_for_height<R: NodeReader>(
        &self,
        rules: RuleSchedule,
        reader: &R,
        state_height: u64,
        evaluation_height: u64,
        evidence_height: u64,
    ) -> Result<Option<EpochSnapshot>, EpochStateError> {
        let evaluated = rules.at(evaluation_height);
        let window = evaluated
            .unbonding_policy()
            .evidence_window_finalized_cuts();
        if evidence_height > evaluation_height
            || evaluation_height.saturating_sub(evidence_height) > window
        {
            return Ok(None);
        }
        let snapshots = self.snapshots_for_finalized_height(rules, reader, state_height)?;
        let epoch = evaluated
            .epoch_rules()
            .epoch_at_finalized_height(evidence_height);
        Ok(snapshots
            .into_iter()
            .find(|snapshot| snapshot.covers(epoch)))
    }

    fn snapshots<R: NodeReader>(
        &self,
        rules: RuleSchedule,
        reader: &R,
    ) -> Result<Vec<EpochSnapshot>, EpochStateError> {
        let mut snapshots = Vec::new();
        let stats = self.map.visit_leaves(
            reader,
            WalkLimits::new(ACTIVE_SNAPSHOT_MAX_NODES, ACTIVE_SNAPSHOT_MAX_LEAVES),
            |key, value| {
                snapshots.push(decode_value(rules, key, value)?);
                Ok::<(), EpochStateError>(())
            },
        );
        let stats = match stats {
            Ok(stats) => stats,
            Err(WalkError::Map(error)) => return Err(error.into()),
            Err(WalkError::Visitor(error)) => return Err(error),
        };
        match stats.leaf_count() {
            0 => return Err(EpochStateError::MissingSnapshot),
            1..=ACTIVE_SNAPSHOT_MAX_LEAVES => {}
            _ => return Err(EpochStateError::SnapshotCount),
        }
        snapshots.sort_unstable_by_key(EpochSnapshot::epoch);
        for pair in snapshots.windows(2) {
            let [outgoing, incoming] = pair else {
                unreachable!("windows(2) always yields pairs");
            };
            if outgoing.final_epoch() >= incoming.epoch() {
                return Err(EpochStateError::SnapshotOverlap);
            }
            if outgoing
                .final_epoch()
                .checked_add(1)
                .filter(|epoch| *epoch == incoming.epoch())
                .is_none()
            {
                return Err(EpochStateError::SnapshotGap);
            }
        }
        Ok(snapshots)
    }
}

pub struct EpochStateOverlay<'a, R: NodeReader> {
    rules: RuleSchedule,
    inner: PatriciaOverlay<'a, R>,
}

impl<R: NodeReader> EpochStateOverlay<'_, R> {
    pub fn snapshot(&self, epoch: u64) -> Result<Option<EpochSnapshot>, EpochStateError> {
        let key = snapshot_key(epoch);
        self.inner
            .get(key)?
            .map(|value| decode_value(self.rules, key, &value))
            .transpose()
    }

    pub fn insert(&mut self, snapshot: EpochSnapshot) -> Result<(), EpochStateError> {
        let key = snapshot_key(snapshot.epoch());
        self.inner.insert(key, snapshot_value(&snapshot))?;
        Ok(())
    }

    pub(crate) fn remove(&mut self, epoch: u64) -> Result<(), EpochStateError> {
        let key = snapshot_key(epoch);
        self.inner.remove(key)?;
        Ok(())
    }

    pub fn finish(self) -> Result<EpochStateUpdate, EpochStateError> {
        Ok(EpochStateUpdate {
            committee_members: None,
            inner: self.inner.finish()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochStateUpdate {
    inner: StateUpdate,
    committee_members: Option<crate::CommitteeMembers>,
}

impl EpochStateUpdate {
    pub const fn committee_members(&self) -> Option<&crate::CommitteeMembers> {
        self.committee_members.as_ref()
    }

    pub fn with_committee_members(mut self, members: crate::CommitteeMembers) -> Self {
        self.committee_members = Some(members);
        self
    }

    pub const fn base_root(&self) -> Hash384 {
        self.inner.base_root()
    }

    pub const fn root(&self) -> Hash384 {
        self.inner.root()
    }

    pub fn nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.inner.nodes()
    }
}

fn snapshot_key(epoch: u64) -> Key {
    *epoch_snapshot_map_key(epoch).as_bytes()
}

/// Returns the fixed Patricia key for an epoch snapshot record.
pub fn epoch_snapshot_map_key(epoch: u64) -> Hash384 {
    sha384_domain_hash(EPOCH_STATE_KEY_DOMAIN, &[&epoch.to_be_bytes()])
}

fn snapshot_value(snapshot: &EpochSnapshot) -> MapValue {
    MapValue::new(snapshot.encode_record(), 0)
}

fn decode_value(
    rules: RuleSchedule,
    key: Key,
    value: &MapValue,
) -> Result<EpochSnapshot, EpochStateError> {
    decode_snapshot_value(rules, key, value.bytes(), value.subtotal())
}

fn decode_snapshot_value(
    rules: RuleSchedule,
    key: Key,
    record_bytes: &[u8],
    subtotal: u128,
) -> Result<EpochSnapshot, EpochStateError> {
    if subtotal != 0 {
        return Err(EpochStateError::Value);
    }
    let snapshot = EpochSnapshot::decode_record(rules, record_bytes)?;
    if snapshot_key(snapshot.epoch()) != key {
        return Err(EpochStateError::KeyMismatch);
    }
    Ok(snapshot)
}

fn is_successor_coverage_failure(error: &EpochSnapshotError) -> bool {
    matches!(
        error,
        EpochSnapshotError::Committee(
            crate::CommitteeError::Empty
                | crate::CommitteeError::InsufficientCoverage
                | crate::CommitteeError::InsufficientQuorumCapacity
        )
    )
}
