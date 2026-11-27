use super::{
    CommitteeMembersStoreError, EpochSnapshotStoreError, FinalizedStateStoreError, TraiDagStore,
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    CommitteeMembers, EpochSnapshot, EpochSnapshotRequest, EpochSnapshotResolution,
    EpochSnapshotResolutionError, EpochSnapshotResolver, EpochSnapshotSource, EpochState,
    EpochStateError, EvidenceCommitteeResolution, EvidenceCommitteeResolver,
    EvidenceCommitteeResolverError, GenesisDescriptor, ResolvedFinalizedState, RuleSchedule,
};
use thiserror::Error;

/// Resolves the committee snapshot rooted in a finalized RocksDB state.
pub struct RocksEpochSnapshotResolver<'a> {
    store: &'a TraiDagStore,
    rules: RuleSchedule,
    genesis: GenesisDescriptor,
    genesis_state: ResolvedFinalizedState,
    cache: Mutex<SnapshotResolutionCache>,
}

/// Resolves an evidence committee from a retained snapshot in one evaluation state.
pub struct RocksEvidenceCommitteeResolver<'a> {
    store: &'a TraiDagStore,
    rules: RuleSchedule,
    evaluation: ResolvedFinalizedState,
    evaluation_height: u64,
}

const SNAPSHOT_CACHE_CAPACITY: usize = 8;

#[derive(Default)]
struct SnapshotResolutionCache {
    entries: VecDeque<CachedSnapshotResolution>,
}

struct CachedSnapshotResolution {
    epoch_state_root: Hash384,
    epoch: u64,
    resolution: EpochSnapshotResolution,
}

#[derive(Debug, Error)]
pub enum RocksEpochSnapshotResolverError {
    #[error("the resolver profile does not match the genesis descriptor")]
    ProfileIdentity,
    #[error("the supplied genesis state does not match the immutable genesis head")]
    GenesisState,
    #[error("a genesis-origin snapshot does not describe epoch zero")]
    GenesisSnapshot,
    #[error("the epoch snapshot origin does not match the requested epoch")]
    SnapshotOrigin,
    #[error("the local epoch snapshot cache is unavailable")]
    CachePoisoned,
    #[error("the durable evidence resolver context is invalid")]
    EvidenceContext(#[from] FinalizedStateStoreError),
    #[error("the evidence evaluation height is beyond its finalized state")]
    EvidenceHeight,
    #[error(transparent)]
    Store(#[from] EpochSnapshotStoreError),
    #[error(transparent)]
    CommitteeMembers(#[from] CommitteeMembersStoreError),
    #[error(transparent)]
    EpochState(#[from] EpochStateError),
}

impl<'a> RocksEpochSnapshotResolver<'a> {
    pub fn new(
        store: &'a TraiDagStore,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        genesis_state: ResolvedFinalizedState,
    ) -> Result<Self, RocksEpochSnapshotResolverError> {
        if !rules.starts_from(genesis) {
            return Err(RocksEpochSnapshotResolverError::ProfileIdentity);
        }
        if genesis_state.head() != genesis.finalized_head() {
            return Err(RocksEpochSnapshotResolverError::GenesisState);
        }
        Ok(Self {
            store,
            rules,
            genesis,
            genesis_state,
            cache: Mutex::new(SnapshotResolutionCache::default()),
        })
    }

    /// Resolves one request with an error suitable for node diagnostics.
    pub fn resolve(
        &self,
        request: EpochSnapshotRequest,
    ) -> Result<Option<EpochSnapshotResolution>, RocksEpochSnapshotResolverError> {
        if let Some(resolution) = self.cached(request)? {
            return Ok(Some(resolution));
        }

        let resolution = self.resolve_uncached(request)?;
        self.cache(
            request.epoch_state_root(),
            request.expected_epoch(),
            resolution.clone(),
        )?;
        Ok(Some(resolution))
    }

    fn resolve_uncached(
        &self,
        request: EpochSnapshotRequest,
    ) -> Result<EpochSnapshotResolution, RocksEpochSnapshotResolverError> {
        let (snapshot, members) = self.snapshot(request)?;
        match snapshot.origin() {
            tenrai_traidag::EpochSnapshotOrigin::Genesis => {
                // An extended genesis committee stays anchored in the genesis state.
                if snapshot.epoch() != 0 {
                    return Err(RocksEpochSnapshotResolverError::GenesisSnapshot);
                }
                Ok(EpochSnapshotResolution::from_shared(
                    snapshot,
                    members,
                    request.epoch_state_root(),
                    EpochSnapshotSource::genesis(self.genesis_state.state()),
                ))
            }
            tenrai_traidag::EpochSnapshotOrigin::Finalized {
                height,
                cut_id,
                state_root,
            } => {
                if request.expected_epoch() == 0 {
                    return Err(RocksEpochSnapshotResolverError::SnapshotOrigin);
                }
                let source = self.store.resolve_finalized_state(
                    self.genesis,
                    self.rules,
                    height,
                    cut_id,
                    state_root,
                )?;
                Ok(EpochSnapshotResolution::from_shared(
                    snapshot,
                    members,
                    request.epoch_state_root(),
                    EpochSnapshotSource::finalized(source),
                ))
            }
        }
    }

    fn cached(
        &self,
        request: EpochSnapshotRequest,
    ) -> Result<Option<EpochSnapshotResolution>, RocksEpochSnapshotResolverError> {
        let cache = self
            .cache
            .lock()
            .map_err(|_| RocksEpochSnapshotResolverError::CachePoisoned)?;
        let Some(entry) = cache.entries.iter().find(|entry| {
            entry.epoch_state_root == request.epoch_state_root()
                && entry.epoch == request.expected_epoch()
        }) else {
            return Ok(None);
        };
        if !entry.resolution.snapshot().covers(request.expected_epoch()) {
            return Err(RocksEpochSnapshotResolverError::SnapshotOrigin);
        }
        Ok(Some(entry.resolution.clone()))
    }

    fn cache(
        &self,
        epoch_state_root: Hash384,
        epoch: u64,
        resolution: EpochSnapshotResolution,
    ) -> Result<(), RocksEpochSnapshotResolverError> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| RocksEpochSnapshotResolverError::CachePoisoned)?;
        if cache
            .entries
            .iter()
            .any(|entry| entry.epoch_state_root == epoch_state_root && entry.epoch == epoch)
        {
            return Ok(());
        }
        if cache.entries.len() == SNAPSHOT_CACHE_CAPACITY {
            cache.entries.pop_front();
        }
        cache.entries.push_back(CachedSnapshotResolution {
            epoch_state_root,
            epoch,
            resolution,
        });
        Ok(())
    }

    fn snapshot(
        &self,
        request: EpochSnapshotRequest,
    ) -> Result<(Arc<EpochSnapshot>, Arc<CommitteeMembers>), RocksEpochSnapshotResolverError> {
        let state = EpochState::from_root(request.epoch_state_root());
        let reader = self.store.state_node_reader();
        let snapshot = state
            .snapshot(self.rules, &reader, request.expected_epoch())?
            .ok_or(RocksEpochSnapshotResolverError::EpochState(
                EpochStateError::MissingSnapshot,
            ))?;
        let members =
            self.store
                .resolve_committee_members_read_only(self.genesis, self.rules, &snapshot)?;
        Ok((Arc::new(snapshot), Arc::new(members)))
    }
}

impl<'a> RocksEvidenceCommitteeResolver<'a> {
    pub fn new(
        store: &'a TraiDagStore,
        rules: RuleSchedule,
        genesis: GenesisDescriptor,
        evaluation: ResolvedFinalizedState,
        evaluation_height: u64,
    ) -> Result<Self, RocksEpochSnapshotResolverError> {
        if !rules.starts_from(genesis) {
            return Err(RocksEpochSnapshotResolverError::ProfileIdentity);
        }
        if evaluation.head().height() != evaluation.state().height()
            || rules.of_head(evaluation.head()).is_none()
        {
            return Err(RocksEpochSnapshotResolverError::EvidenceHeight);
        }
        if evaluation_height
            > evaluation
                .state()
                .height()
                .checked_add(1)
                .ok_or(RocksEpochSnapshotResolverError::EvidenceHeight)?
        {
            return Err(RocksEpochSnapshotResolverError::EvidenceHeight);
        }
        store.require_evidence_context(genesis, rules)?;
        Ok(Self {
            store,
            rules,
            evaluation,
            evaluation_height,
        })
    }
}

impl EvidenceCommitteeResolver for RocksEvidenceCommitteeResolver<'_> {
    fn resolve_evidence_committee(
        &self,
        evidence_height: u64,
    ) -> Result<Option<EvidenceCommitteeResolution>, EvidenceCommitteeResolverError> {
        // State nodes and membership frames are read as one installed-state view.
        let _guard = self
            .store
            .install_lock
            .lock()
            .map_err(|_| EvidenceCommitteeResolverError::Unavailable)?;
        let state = self.evaluation.state();
        let epoch_state = EpochState::from_root(state.epoch_state_root());
        let reader = self.store.state_node_reader();
        let snapshot = epoch_state
            .evidence_snapshot_for_height(
                self.rules,
                &reader,
                state.height(),
                self.evaluation_height,
                evidence_height,
            )
            .map_err(|_| EvidenceCommitteeResolverError::Unavailable)?;
        let Some(snapshot) = snapshot else {
            return Ok(None);
        };
        let members = match self
            .store
            .committee_members(self.rules, snapshot.committee_members_root())
        {
            Ok(members) => members,
            Err(CommitteeMembersStoreError::Missing) => {
                return Err(EvidenceCommitteeResolverError::Unavailable);
            }
            Err(_) => return Err(EvidenceCommitteeResolverError::Invalid),
        };
        let committee = snapshot
            .resolve_committee(self.rules, &members)
            .map_err(|_| EvidenceCommitteeResolverError::Invalid)?;
        Ok(Some(EvidenceCommitteeResolution::new(
            self.evaluation_height,
            evidence_height,
            committee,
        )))
    }
}

impl EpochSnapshotResolver for RocksEpochSnapshotResolver<'_> {
    fn resolve_epoch_snapshot(
        &self,
        request: EpochSnapshotRequest,
    ) -> Result<Option<EpochSnapshotResolution>, EpochSnapshotResolutionError> {
        self.resolve(request)
            .map_err(|error| EpochSnapshotResolutionError::Resolver(error.to_string()))
    }
}
