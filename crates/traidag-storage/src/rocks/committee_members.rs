use super::{
    EpochSnapshotStoreError, FinalizedStateLocator, FinalizedStateStoreError, TraiDagStore, schema,
};
use crate::StoreError;
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    CommitteeMembers, EpochSnapshot, EpochSnapshotError, EpochSnapshotOrigin, GenesisDescriptor,
    PosState, RuleSchedule,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CommitteeMembersStoreError {
    #[error("committee membership for this root is not stored")]
    Missing,
    #[error("stored committee membership does not hash to its key")]
    RootMismatch,
    #[error("the committed genesis state cannot be used to rederive membership")]
    GenesisState(#[source] Box<FinalizedStateStoreError>),
    #[error("the rederived committee does not match the committed epoch snapshot")]
    RederivedMismatch,
    #[error(transparent)]
    Committee(#[from] tenrai_traidag::CommitteeError),
    #[error(transparent)]
    Snapshot(#[from] EpochSnapshotError),
    #[error(transparent)]
    SourceState(#[from] Box<EpochSnapshotStoreError>),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<FinalizedStateStoreError> for CommitteeMembersStoreError {
    fn from(error: FinalizedStateStoreError) -> Self {
        Self::GenesisState(Box::new(error))
    }
}

impl TraiDagStore {
    pub(crate) fn stage_committee_members(
        &self,
        batch: &mut WriteBatch,
        members: &CommitteeMembers,
    ) -> Result<Hash384, CommitteeMembersStoreError> {
        let root = members.root()?;
        batch.put_cf(
            &self.cf(schema::CF_COMMITTEE_MEMBERS)?,
            root.as_bytes(),
            members.encode(),
        );
        Ok(root)
    }

    pub fn put_committee_members(
        &self,
        members: &CommitteeMembers,
    ) -> Result<Hash384, CommitteeMembersStoreError> {
        let mut batch = WriteBatch::default();
        let root = self.stage_committee_members(&mut batch, members)?;
        self.write_sync(batch)?;
        Ok(root)
    }

    pub fn committee_members(
        &self,
        rules: RuleSchedule,
        root: Hash384,
    ) -> Result<CommitteeMembers, CommitteeMembersStoreError> {
        let bytes = self
            .db
            .get_cf(&self.cf(schema::CF_COMMITTEE_MEMBERS)?, root.as_bytes())
            .map_err(StoreError::from)?
            .ok_or(CommitteeMembersStoreError::Missing)?;
        let members = CommitteeMembers::decode(
            &bytes,
            rules.widest_committee_limits().max_active_validators,
        )?;
        if members.root()? != root {
            return Err(CommitteeMembersStoreError::RootMismatch);
        }
        Ok(members)
    }

    pub fn resolve_committee_members(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        snapshot: &EpochSnapshot,
    ) -> Result<CommitteeMembers, CommitteeMembersStoreError> {
        let (members, cache_miss) =
            self.resolve_committee_members_inner(genesis, rules, snapshot)?;
        if cache_miss {
            self.put_committee_members(&members)?;
        }
        Ok(members)
    }

    /// Rebuilds a missing membership object without changing local storage.
    pub(crate) fn resolve_committee_members_read_only(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        snapshot: &EpochSnapshot,
    ) -> Result<CommitteeMembers, CommitteeMembersStoreError> {
        self.resolve_committee_members_inner(genesis, rules, snapshot)
            .map(|(members, _)| members)
    }

    fn resolve_committee_members_inner(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        snapshot: &EpochSnapshot,
    ) -> Result<(CommitteeMembers, bool), CommitteeMembersStoreError> {
        let root = snapshot.committee_members_root();
        match self.committee_members(rules, root) {
            Err(CommitteeMembersStoreError::Missing) => {}
            result => return result.map(|members| (members, false)),
        }

        let (rederived, members) = match snapshot.origin() {
            EpochSnapshotOrigin::Genesis => {
                let head = genesis.finalized_head();
                let source = self.resolve_genesis_state(
                    rules,
                    genesis,
                    FinalizedStateLocator::new(0, head.cut_id(), head.state_root()),
                )?;
                if snapshot.validator_registry_root() != source.state().validator_registry_root()
                    || snapshot.stake_state_root() != source.state().stake_state_root()
                {
                    return Err(CommitteeMembersStoreError::RederivedMismatch);
                }
                let state = PosState::from_roots(
                    source.state().validator_registry_root(),
                    source.state().stake_state_root(),
                    source.state().pending_exit_root(),
                )
                .map_err(|_| CommitteeMembersStoreError::RederivedMismatch)?;
                let reader = self.state_node_reader();
                EpochSnapshot::derive_genesis(rules.genesis(), &state, &reader, &reader)?
            }
            EpochSnapshotOrigin::Finalized {
                height,
                cut_id,
                state_root,
            } => {
                let source = self
                    .resolve_finalized_state(genesis, rules, height, cut_id, state_root)
                    .map_err(|error| CommitteeMembersStoreError::SourceState(Box::new(error)))?;
                let state = PosState::from_roots(
                    snapshot.validator_registry_root(),
                    snapshot.stake_state_root(),
                    source.state().pending_exit_root(),
                )
                .map_err(|_| CommitteeMembersStoreError::RederivedMismatch)?;
                let reader = self.state_node_reader();
                EpochSnapshot::derive_for_epoch(
                    rules,
                    source,
                    &state,
                    &reader,
                    &reader,
                    &reader,
                    snapshot.epoch(),
                )?
            }
        };
        if rederived.committee() != snapshot.committee() || members.root()? != root {
            return Err(CommitteeMembersStoreError::RederivedMismatch);
        }
        Ok((members, true))
    }
}
