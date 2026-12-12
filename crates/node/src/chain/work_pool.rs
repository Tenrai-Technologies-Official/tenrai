use super::mempool::{TemplateBook, TemplateHandle};
use super::served::{ServedHandle, ServedIndex};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tenrai_primitives::Hash384;
use tenrai_traidag::state::{WorkArtifactError, WorkArtifacts, WorkEnvelope};
use tenrai_traidag::{
    AnchorIndexError, AvailabilityTransitionError, ConsensusProfile, DaaControllerError,
    DaaControllerState, ExecutionSet, FinalizedAnchorIndex, QueueEntry, QueueLimits,
    RegistrationBatchError, RuleSchedule, TenQAnchor, TenQCache, TenQCacheKey, TenQError,
    TenQVerifier, VerifiedWork, WorkBody, WorkHeader, WorkRegistration, WorkRegistrationError,
    validate_availability_admission,
};
use thiserror::Error;

mod live_check;
mod wanted;

mod verified;
pub(crate) use live_check::{CheckedLiveWork, FailedLiveCheck, LiveCheck};
use verified::*;

/// Caches only structural failures of the work under the checked rules.
fn cacheable_registration_failure(
    error: &WorkRegistrationError,
    header: &WorkHeader,
    body: &WorkBody,
) -> bool {
    match error {
        WorkRegistrationError::RegistrationOutsideWindow
        | WorkRegistrationError::RegistrationWindowOverflow
        | WorkRegistrationError::TransactionNotYetValid { .. } => false,
        // The block ID covers only the header.
        WorkRegistrationError::Body(_) => body_belongs_to(header, body),
        WorkRegistrationError::AuthorizationCountOverflow
        | WorkRegistrationError::AnchorMismatch
        | WorkRegistrationError::Rules(_) => true,
        WorkRegistrationError::TenQ(error) => matches!(
            error,
            TenQError::TargetNotMet | TenQError::WorkReferenceMismatch
        ),
    }
}

fn body_belongs_to(header: &WorkHeader, body: &WorkBody) -> bool {
    body.parents_root() == header.parents_root()
        && body.payload_root() == header.payload_root()
        && u32::try_from(body.encode().len()).ok() == Some(header.payload_length())
}

/// Full needs a resident dataset; an epoch without one is checked from its cache until it arrives.
fn epoch_verifier(verifier: TenQVerifier, cache: &TenQCache) -> TenQVerifier {
    if verifier == TenQVerifier::Full && !cache.has_dataset() {
        TenQVerifier::Auto
    } else {
        verifier
    }
}

/// Work accepted by this node and held until a cut registers it.
#[derive(Clone)]
pub struct WorkPool {
    rules: RuleSchedule,
    limits: QueueLimits,
    anchors: FinalizedAnchorIndex,
    caches: BTreeMap<TenQCacheKey, TenQCache>,
    dataset_pins: BTreeSet<TenQCacheKey>,
    cache_leases: Arc<CacheLeaseRegistry>,
    /// Shared, so that copying the pool for a cut build copies no block bodies.
    admitted: BTreeMap<Hash384, Arc<AdmittedWork>>,
    available: BTreeSet<Hash384>,
    registered: BTreeSet<Hash384>,
    held_transactions: BTreeMap<Hash384, usize>,
    encoded_bytes: u64,
    verifier: TenQVerifier,
    rejected: BTreeSet<(u64, Hash384)>,
    wanted: BTreeSet<Hash384>,
    served: ServedHandle,
    templates: TemplateHandle,
}

#[derive(Clone, Debug)]
pub struct AdmittedWork {
    pub(crate) verified: VerifiedWork,
    pub(crate) header: WorkHeader,
    pub(crate) body: WorkBody,
    cache_key: TenQCacheKey,
    admitted_at_height: u64,
    held_since: Instant,
}

/// Verified raw work awaiting pool admission.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedRawWork {
    pub(crate) verified: VerifiedWork,
    pub(crate) header: WorkHeader,
    pub(crate) body: WorkBody,
    cache_key: TenQCacheKey,
    admitted_at_height: u64,
}

impl VerifiedRawWork {
    pub(crate) const fn admitted_at_height(&self) -> u64 {
        self.admitted_at_height
    }

    pub(crate) const fn tenq_cache_key(&self) -> TenQCacheKey {
        self.cache_key
    }
}

/// Tracks cache users that temporarily live outside the engine lock.
#[derive(Debug, Default)]
struct CacheLeaseRegistry {
    active: Mutex<BTreeMap<TenQCacheKey, usize>>,
}

impl CacheLeaseRegistry {
    fn reserve(self: &Arc<Self>, key: TenQCacheKey) -> Result<CacheLease, WorkPoolError> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let count = active.entry(key).or_default();
        *count = count.checked_add(1).ok_or(WorkPoolError::Full)?;
        Ok(CacheLease {
            key,
            registry: Arc::clone(self),
        })
    }

    fn active_keys(&self) -> BTreeSet<TenQCacheKey> {
        self.active
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .keys()
            .copied()
            .collect()
    }

    fn release(&self, key: TenQCacheKey) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let remove = match active.get_mut(&key) {
            Some(count) => {
                debug_assert!(*count > 0);
                *count = count.saturating_sub(1);
                *count == 0
            }
            None => {
                debug_assert!(
                    false,
                    "a cache lease must be registered before it is released"
                );
                false
            }
        };
        if remove {
            active.remove(&key);
        }
    }
}

/// Keeps an epoch cache alive until raw-work admission finishes.
#[derive(Debug)]
pub(crate) struct CacheLease {
    key: TenQCacheKey,
    registry: Arc<CacheLeaseRegistry>,
}

impl Drop for CacheLease {
    fn drop(&mut self) {
        self.registry.release(self.key);
    }
}

/// Work removed because it can no longer register.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExpiredWork {
    pub(crate) block_id: Hash384,
    pub(crate) transaction_ids: Vec<Hash384>,
}

fn expired_work(block_id: Hash384, body: &WorkBody) -> ExpiredWork {
    ExpiredWork {
        block_id,
        transaction_ids: body
            .transactions()
            .iter()
            .map(tenrai_traidag::WireTransaction::transaction_id)
            .collect(),
    }
}

#[derive(Debug, Error)]
pub enum WorkPoolError {
    #[error("work block is already held")]
    Duplicate,
    #[error("work block was already rejected")]
    AlreadyRejected,
    #[error("the work pool is full")]
    Full,
    #[error("work registration exceeds the queue byte budget")]
    ByteBudget,
    #[error(transparent)]
    Anchor(#[from] AnchorIndexError),
    #[error(transparent)]
    Registration(#[from] WorkRegistrationError),
    #[error(transparent)]
    Availability(#[from] AvailabilityTransitionError),
    #[error(transparent)]
    Batch(#[from] RegistrationBatchError),
    #[error(transparent)]
    Artifacts(#[from] WorkArtifactError),
    #[error("the execution set names work this node does not hold")]
    MissingArtifact,
    #[error("the work pool has no verification cache for queued work")]
    MissingCache,
    #[error("registration queue accounting overflowed")]
    QueueAccounting,
    #[error("work artifact cache capacity overflowed")]
    ArtifactCapacity,
    #[error(transparent)]
    Daa(#[from] DaaControllerError),
    #[error(transparent)]
    TenQ(#[from] tenrai_traidag::TenQError),
    #[error(transparent)]
    Rules(#[from] tenrai_traidag::ExecutionRulesError),
}

impl WorkPool {
    /// The pool holds work of every rule set of the chain, so its bounds are those of the one
    /// that takes the most; each block is checked by the rules of the height that takes it.
    pub fn new(rules: RuleSchedule) -> Result<Self, WorkPoolError> {
        Ok(Self {
            rules,
            limits: artifact_limits(rules.widest())?,
            anchors: FinalizedAnchorIndex::new(rules.chain_id())?,
            caches: BTreeMap::new(),
            dataset_pins: BTreeSet::new(),
            cache_leases: Arc::new(CacheLeaseRegistry::default()),
            admitted: BTreeMap::new(),
            available: BTreeSet::new(),
            registered: BTreeSet::new(),
            held_transactions: BTreeMap::new(),
            encoded_bytes: 0,
            verifier: TenQVerifier::Auto,
            rejected: BTreeSet::new(),
            wanted: BTreeSet::new(),
            served: ServedHandle::default(),
            templates: TemplateHandle::default(),
        })
    }

    /// Publishes every held block to `index` from now on, those held already included.
    pub(crate) fn serve_into(&mut self, index: Arc<ServedIndex>) {
        for (block_id, work) in &self.admitted {
            index.insert_work(*block_id, Arc::clone(work));
        }
        self.served = ServedHandle::new(index);
    }

    /// Track existing and future block references in the template book.
    pub(crate) fn carry_into(&mut self, book: TemplateBook) {
        book.replace_held(&self.held_transactions);
        self.templates = TemplateHandle::new(book);
    }

    /// Updates cached verifiers.
    pub fn set_verifier(&mut self, verifier: TenQVerifier) {
        self.verifier = verifier;
        for cache in self.caches.values_mut() {
            let mode = epoch_verifier(verifier, cache);
            cache.set_verifier(mode);
        }
    }

    /// Full even without a dataset, so a test sees every check that reaches TenQ.
    #[cfg(test)]
    pub(crate) fn blind(&mut self) {
        self.verifier = TenQVerifier::Full;
        for cache in self.caches.values_mut() {
            cache.set_verifier(TenQVerifier::Full);
        }
    }

    pub const fn verifier(&self) -> TenQVerifier {
        self.verifier
    }

    /// Prepares the cache for an anchor epoch.
    pub fn prepare_cache(&mut self, anchor: TenQAnchor) -> Result<&TenQCache, WorkPoolError> {
        let key = TenQCacheKey::from_anchor(anchor);
        if !self.caches.contains_key(&key) {
            let mut cache = TenQCache::prepare(anchor)?;
            cache.set_verifier(epoch_verifier(self.verifier, &cache));
            self.caches.insert(key, cache);
        }
        Ok(&self.caches[&key])
    }

    /// Attaches and retains a locally built epoch dataset.
    pub fn attach_dataset(
        &mut self,
        key: TenQCacheKey,
        dataset: std::sync::Arc<Vec<u32>>,
    ) -> Result<(), WorkPoolError> {
        let cache = self
            .caches
            .get_mut(&key)
            .ok_or(TenQError::DatasetMismatch)?;
        cache.attach_shared(dataset)?;
        cache.set_verifier(self.verifier);
        self.dataset_pins.insert(key);
        Ok(())
    }

    /// Installs a cache built outside the engine lock, even before its epoch has an anchor.
    pub fn adopt_epoch_cache(&mut self, cache: TenQCache) -> Result<(), WorkPoolError> {
        let key = cache.key();
        let known = self
            .rules
            .profiles()
            .any(|profile| profile.execution_rules().tenq_profile() == key.profile());
        if key.chain_id() != self.rules.chain_id() || !known {
            return Err(TenQError::DatasetMismatch.into());
        }
        let held = match self.caches.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let held = entry.into_mut();
                if let Some(dataset) = cache.dataset() {
                    held.attach_shared(dataset)?;
                }
                held
            }
            std::collections::btree_map::Entry::Vacant(entry) => entry.insert(cache),
        };
        if held.has_dataset() {
            self.dataset_pins.insert(key);
        }
        let mode = epoch_verifier(self.verifier, held);
        held.set_verifier(mode);
        Ok(())
    }

    /// Keeps datasets needed by local work, open anchors, and selected epochs.
    pub fn retain_epoch_datasets(
        &mut self,
        keys: impl IntoIterator<Item = TenQCacheKey>,
    ) -> Result<(), WorkPoolError> {
        let selected = keys.into_iter().collect::<BTreeSet<_>>();
        let retained = self.retained_cache_keys(&selected)?;
        let expired = self
            .dataset_pins
            .difference(&retained)
            .copied()
            .collect::<Vec<_>>();
        self.dataset_pins = selected;
        for key in expired {
            if let Some(cache) = self.caches.get_mut(&key) {
                cache.clear_dataset();
            }
        }
        self.retain_caches(&retained);
        Ok(())
    }

    /// Drops the datasets of the epochs outside `kept`. Their caches stay, so their work is
    /// checked light until a dataset is attached again.
    pub(crate) fn release_epoch_datasets(&mut self, kept: &BTreeSet<TenQCacheKey>) {
        let verifier = self.verifier;
        for (key, cache) in &mut self.caches {
            if cache.has_dataset() && !kept.contains(key) {
                cache.clear_dataset();
                cache.set_verifier(epoch_verifier(verifier, cache));
            }
        }
    }

    pub fn has_epoch_dataset(&self, key: TenQCacheKey) -> bool {
        self.caches.get(&key).is_some_and(TenQCache::has_dataset)
    }

    pub fn epoch_cache(&self, key: TenQCacheKey) -> Option<&TenQCache> {
        self.caches.get(&key)
    }

    pub(crate) fn epoch_caches(&self) -> impl Iterator<Item = &TenQCache> {
        self.caches.values()
    }

    pub fn anchors_mut(&mut self) -> &mut FinalizedAnchorIndex {
        &mut self.anchors
    }

    pub const fn anchors(&self) -> &FinalizedAnchorIndex {
        &self.anchors
    }

    pub fn len(&self) -> usize {
        self.admitted.len()
    }

    /// Whether a block nobody asked for could still be held.
    pub(crate) fn has_room(&self) -> bool {
        self.admitted.len() < self.limits.max_entries as usize
            && self.encoded_bytes < self.limits.max_encoded_bytes
    }

    /// Whether a block mined here could still be held, or is already. The rest of the pool is kept
    /// for the blocks of other nodes: where relay falls behind, pools full of what only their own
    /// miners found could take nothing the others hold, a proposer names only what a quorum holds,
    /// and nothing would leave them before its window ends.
    pub(crate) fn has_room_for_mined(&self, block_id: Hash384) -> bool {
        self.admitted.contains_key(&block_id)
            || (self.admitted.len() < self.limits.max_entries as usize / 2
                && self.encoded_bytes < self.limits.max_encoded_bytes / 2)
    }

    #[cfg(test)]
    pub(crate) fn hold_at_most_for_test(&mut self, entries: u32) {
        self.limits.max_entries = entries;
    }

    pub fn is_empty(&self) -> bool {
        self.admitted.is_empty()
    }

    /// Validates one work block without admitting it.
    pub(crate) fn verify_raw_at(
        &mut self,
        registration_height: u64,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<VerifiedRawWork, WorkPoolError> {
        self.verify_raw_at_height(registration_height, header, body, true)
    }

    /// Validates work before it enters the certified availability queue.
    pub(crate) fn verify_available_raw_at(
        &mut self,
        availability_height: u64,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<VerifiedRawWork, WorkPoolError> {
        let block_id = header.block_id();
        if self.admitted.contains_key(&block_id) {
            return Err(WorkPoolError::Duplicate);
        }
        let verified = self.verify_raw_at_height(availability_height, header, body, false)?;
        let anchor = self
            .anchors
            .resolve(verified.header.work_ref(), availability_height)?;
        let validation = validate_availability_admission(
            verified.verified,
            availability_height,
            anchor,
            self.rules
                .at(availability_height)
                .admission()
                .registration_limits(),
        );
        if let Err(error) = validation {
            // An existing receipt can register work after the deadline for new receipts.
            // Cache only validity intervals that cannot intersect
            // this anchor's registration window.
            if error == AvailabilityTransitionError::TransactionValidityAfterWindow {
                self.remember_rejection(availability_height, block_id);
            }
            return Err(error.into());
        }
        Ok(verified)
    }

    fn verify_raw_at_height(
        &mut self,
        height: u64,
        header: WorkHeader,
        body: WorkBody,
        require_registration: bool,
    ) -> Result<VerifiedRawWork, WorkPoolError> {
        let block_id = header.block_id();
        if self.is_rejected(height, block_id) {
            return Err(WorkPoolError::AlreadyRejected);
        }
        let anchor = self.anchors.resolve(header.work_ref(), height)?;
        let rules = self.rules.at(height).execution_rules();
        let tenq_anchor = rules.tenq_anchor(anchor)?;
        let cache_key = TenQCacheKey::from_anchor(tenq_anchor);
        let cache = self.epoch_cache_for(tenq_anchor)?;
        let verified = match VerifiedWork::admit(&header, &body, anchor, rules, cache) {
            Ok(registered) => registered,
            Err(error) => {
                if cacheable_registration_failure(&error, &header, &body) {
                    self.remember_rejection(height, block_id);
                }
                return Err(error.into());
            }
        };
        if require_registration
            && let Err(error) = verified.validate_registration_at(height, anchor)
        {
            if cacheable_registration_failure(&error, &header, &body) {
                self.remember_rejection(height, block_id);
            }
            return Err(error.into());
        }
        Ok(VerifiedRawWork {
            verified,
            header,
            body,
            cache_key,
            admitted_at_height: height,
        })
    }
}

#[cfg(test)]
#[path = "tests/execution/work_pool.rs"]
mod tests;
