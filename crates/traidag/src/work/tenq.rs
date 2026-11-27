use super::{PowAlgorithm, WorkHeader};
use crate::Target;
use core::cmp::Ordering;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
};
use tenq::tenq as engine;
use tenrai_primitives::Hash384;
use thiserror::Error;

pub const TENQ_WORK_VALUE_BYTES: usize = 32;
pub const TENQ_EPOCH_HEIGHTS: u64 = engine::EPOCH_HEIGHTS;
pub const MAX_DATASET_BUILD_THREADS: usize = 64;

/// Spot checks on attach; they catch a mismatched local dataset, not a hostile one.
const DATASET_PROBES: u32 = 64;

/// Shared by cloned epoch verifiers; holds the blocks between admission and execution (about 8 MiB).
const EVALUATED_WORK_CACHE_ENTRIES: usize = 32_768;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum TenQProfile {
    Test,
    Bench,
    Production2GiB,
}

impl TenQProfile {
    pub const fn id(self) -> u32 {
        match self {
            Self::Test => engine::PROFILE_TEST,
            Self::Bench => engine::PROFILE_BENCH,
            Self::Production2GiB => engine::PROFILE_PROD2G,
        }
    }

    pub fn cache_bytes(self) -> u64 {
        self.engine().cache_words() as u64 * 4
    }

    pub fn dataset_bytes(self) -> u64 {
        self.engine().dataset_words() as u64 * 4
    }

    fn engine(self) -> engine::Profile {
        engine::profile(self.id()).expect("every TenQ profile is an engine profile")
    }
}

impl TryFrom<u32> for TenQProfile {
    type Error = TenQError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            engine::PROFILE_TEST => Ok(Self::Test),
            engine::PROFILE_BENCH => Ok(Self::Bench),
            engine::PROFILE_PROD2G => Ok(Self::Production2GiB),
            _ => Err(TenQError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TenQAnchor {
    chain_id: Hash384,
    work_ref: Hash384,
    height: u64,
    epoch: u32,
    profile: TenQProfile,
    target: Target,
}

impl TenQAnchor {
    pub(crate) fn new(
        chain_id: Hash384,
        work_ref: Hash384,
        height: u64,
        profile: TenQProfile,
        target: Target,
    ) -> Result<Self, TenQError> {
        let epoch = engine::epoch_of_anchor_height_checked(height)
            .ok_or(TenQError::AnchorHeightOutOfRange)?;
        Ok(Self {
            chain_id,
            work_ref,
            height,
            epoch,
            profile,
            target,
        })
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn work_ref(self) -> Hash384 {
        self.work_ref
    }

    pub const fn epoch(self) -> u32 {
        self.epoch
    }

    pub const fn profile(self) -> TenQProfile {
        self.profile
    }

    pub const fn target(self) -> Target {
        self.target
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TenQCacheKey {
    profile: TenQProfile,
    chain_id: Hash384,
    epoch: u32,
}

impl TenQCacheKey {
    pub const fn for_epoch(chain_id: Hash384, profile: TenQProfile, epoch: u32) -> Self {
        Self {
            profile,
            chain_id,
            epoch,
        }
    }

    pub const fn from_anchor(anchor: TenQAnchor) -> Self {
        Self::for_epoch(anchor.chain_id, anchor.profile, anchor.epoch)
    }

    pub fn for_anchor_height(
        chain_id: Hash384,
        profile: TenQProfile,
        height: u64,
    ) -> Result<Self, TenQError> {
        let epoch = engine::epoch_of_anchor_height_checked(height)
            .ok_or(TenQError::AnchorHeightOutOfRange)?;
        Ok(Self::for_epoch(chain_id, profile, epoch))
    }

    pub const fn profile(self) -> TenQProfile {
        self.profile
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn epoch(self) -> u32 {
        self.epoch
    }
}

/// Both paths give the same value, so this is operator policy, not consensus.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum TenQVerifier {
    #[default]
    Auto,
    Full,
    Light,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct EvaluatedWorkKey {
    block_id: Hash384,
    anchor: TenQAnchor,
}

impl EvaluatedWorkKey {
    fn new(header: &WorkHeader, anchor: TenQAnchor) -> Self {
        Self {
            block_id: header.block_id(),
            anchor,
        }
    }
}

#[derive(Debug, Default)]
struct EvaluatedWorkCache {
    entries: Mutex<EvaluatedWorkEntries>,
    #[cfg(test)]
    evaluations: AtomicUsize,
}

/// Oldest entries leave first, since the newest blocks are the ones still waiting for execution.
#[derive(Debug, Default)]
struct EvaluatedWorkEntries {
    values: BTreeMap<EvaluatedWorkKey, [u8; TENQ_WORK_VALUE_BYTES]>,
    order: VecDeque<EvaluatedWorkKey>,
}

impl EvaluatedWorkCache {
    fn get(&self, key: EvaluatedWorkKey) -> Option<[u8; TENQ_WORK_VALUE_BYTES]> {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values
            .get(&key)
            .copied()
    }

    fn insert(&self, key: EvaluatedWorkKey, value: [u8; TENQ_WORK_VALUE_BYTES]) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if entries.values.insert(key, value).is_none() {
            entries.order.push_back(key);
        }
        while entries.values.len() > EVALUATED_WORK_CACHE_ENTRIES {
            let Some(oldest) = entries.order.pop_front() else {
                break;
            };
            entries.values.remove(&oldest);
        }
    }

    #[cfg(test)]
    fn record_evaluation(&self) {
        self.evaluations.fetch_add(1, AtomicOrdering::Relaxed);
    }

    #[cfg(test)]
    fn evaluations(&self) -> usize {
        self.evaluations.load(AtomicOrdering::Relaxed)
    }
}

#[derive(Clone, Debug)]
pub struct TenQCache {
    key: TenQCacheKey,
    epoch_seed: [u8; 64],
    words: Arc<Vec<u32>>,
    dataset: Option<Arc<Vec<u32>>>,
    verifier: TenQVerifier,
    evaluated_work: Arc<EvaluatedWorkCache>,
}

impl PartialEq for TenQCache {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
            && self.epoch_seed == other.epoch_seed
            && self.words == other.words
            && self.dataset == other.dataset
            && self.verifier == other.verifier
    }
}

impl Eq for TenQCache {}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TenQError {
    #[error("unsupported TenQ profile")]
    UnsupportedProfile,
    #[error("anchor height exceeds the TenQ epoch range")]
    AnchorHeightOutOfRange,
    #[error("TenQ cache does not match the header anchor")]
    CacheContextMismatch,
    #[error("work header does not reference the finalized proof-of-work anchor")]
    WorkReferenceMismatch,
    #[error("TenQ cache is invalid")]
    InvalidCache,
    #[error("TenQ evaluation failed")]
    EvaluationFailed,
    #[error("proof of work does not meet the target")]
    TargetNotMet,
    #[error("TenQ dataset does not belong to this cache")]
    DatasetMismatch,
    #[error("TenQ dataset construction needs between one and {MAX_DATASET_BUILD_THREADS} workers")]
    DatasetBuildThreads,
    #[error("the host could not reserve memory for the TenQ dataset")]
    DatasetAllocation,
    #[error("the full verifier was selected without a resident dataset")]
    DatasetMissing,
}

impl TenQCache {
    pub fn prepare(anchor: TenQAnchor) -> Result<Self, TenQError> {
        Self::prepare_for_key(TenQCacheKey::from_anchor(anchor))
    }

    /// Prepares an epoch cache before its finalized work anchor is available.
    pub fn prepare_for_epoch(
        chain_id: Hash384,
        profile: TenQProfile,
        epoch: u32,
    ) -> Result<Self, TenQError> {
        Self::prepare_for_key(TenQCacheKey::for_epoch(chain_id, profile, epoch))
    }

    fn prepare_for_key(key: TenQCacheKey) -> Result<Self, TenQError> {
        let epoch_seed = engine::epoch_seed(key.profile.id(), key.chain_id.as_bytes(), key.epoch)
            .ok_or(TenQError::UnsupportedProfile)?;
        let words = engine::make_cache(key.profile.id(), key.chain_id.as_bytes(), key.epoch)
            .ok_or(TenQError::EvaluationFailed)?;
        let cache = Self {
            key,
            epoch_seed,
            words: Arc::new(words),
            dataset: None,
            verifier: TenQVerifier::Auto,
            evaluated_work: Arc::new(EvaluatedWorkCache::default()),
        };
        cache.validate()?;
        Ok(cache)
    }

    pub fn dataset_words(&self) -> Result<usize, TenQError> {
        engine::dataset_words(self.key.profile.id()).ok_or(TenQError::UnsupportedProfile)
    }

    /// For callers building the dataset across threads.
    pub fn dataset_node(&self, index: u32, out: &mut [u32; 32]) {
        let profile = self.key.profile.engine();
        engine::dataset_node(&profile, &self.words, &self.epoch_seed, index, out);
    }

    /// The eight nodes of item `item`, for about the cost of one.
    pub fn dataset_item(&self, item: u32, out: &mut [u32; engine::ITEM_WORDS]) {
        let profile = self.key.profile.engine();
        engine::dataset_item(&profile, &self.words, &self.epoch_seed, item, out);
    }

    pub fn attach_dataset(&mut self, dataset: Vec<u32>) -> Result<(), TenQError> {
        self.attach_shared(Arc::new(dataset))
    }

    pub fn attach_shared(&mut self, dataset: Arc<Vec<u32>>) -> Result<(), TenQError> {
        self.validate_dataset(&dataset)?;
        self.dataset = Some(dataset);
        Ok(())
    }

    /// Builds the deterministic full dataset with bounded caller-selected parallelism.
    pub fn build_dataset_parallel(&self, threads: usize) -> Result<Arc<Vec<u32>>, TenQError> {
        self.build_dataset_parallel_inner(
            threads,
            #[cfg(test)]
            &[],
        )
    }

    fn build_dataset_parallel_inner(
        &self,
        threads: usize,
        #[cfg(test)] failed_spawns: &[usize],
    ) -> Result<Arc<Vec<u32>>, TenQError> {
        if !(1..=MAX_DATASET_BUILD_THREADS).contains(&threads) {
            return Err(TenQError::DatasetBuildThreads);
        }
        let words = self.dataset_words()?;
        let items = words / engine::ITEM_WORDS;
        let workers = threads.min(items).max(1);
        let items_per_worker = items.div_ceil(workers);
        let mut dataset = Vec::new();
        dataset
            .try_reserve_exact(words)
            .map_err(|_| TenQError::DatasetAllocation)?;
        dataset.resize(words, 0);

        let per_worker = items_per_worker * engine::ITEM_WORDS;
        let mut failed = [false; MAX_DATASET_BUILD_THREADS];
        std::thread::scope(|scope| {
            for (slot, chunk) in dataset.chunks_mut(per_worker).enumerate() {
                let first = slot * items_per_worker;
                if spawn_dataset_worker(
                    scope,
                    move || self.fill_dataset_chunk(first, chunk),
                    #[cfg(test)]
                    failed_spawns.contains(&slot),
                )
                .is_err()
                {
                    failed[slot] = true;
                }
            }
        });
        // All started workers have joined before failed spans are borrowed again.
        for (slot, chunk) in dataset.chunks_mut(per_worker).enumerate() {
            if failed[slot] {
                self.fill_dataset_chunk(slot * items_per_worker, chunk);
            }
        }

        let dataset = Arc::new(dataset);
        self.validate_dataset(&dataset)?;
        Ok(dataset)
    }

    fn fill_dataset_chunk(&self, first: usize, chunk: &mut [u32]) {
        let (items, _) = chunk.as_chunks_mut::<{ engine::ITEM_WORDS }>();
        for (offset, item) in items.iter_mut().enumerate() {
            self.dataset_item((first + offset) as u32, item);
        }
    }

    pub fn dataset(&self) -> Option<Arc<Vec<u32>>> {
        self.dataset.clone()
    }

    pub const fn has_dataset(&self) -> bool {
        self.dataset.is_some()
    }

    /// Releases the optional local acceleration dataset.
    pub fn clear_dataset(&mut self) {
        self.dataset = None;
    }

    pub const fn verifier(&self) -> TenQVerifier {
        self.verifier
    }

    pub const fn set_verifier(&mut self, verifier: TenQVerifier) {
        self.verifier = verifier;
    }

    pub const fn key(&self) -> TenQCacheKey {
        self.key
    }

    pub fn evaluate(
        &self,
        header: &WorkHeader,
        anchor: TenQAnchor,
    ) -> Result<[u8; TENQ_WORK_VALUE_BYTES], TenQError> {
        self.validate_context(header, anchor)?;
        self.evaluate_after_context(header)
    }

    pub fn verify(
        &self,
        header: &WorkHeader,
        anchor: TenQAnchor,
    ) -> Result<[u8; TENQ_WORK_VALUE_BYTES], TenQError> {
        // The cache only remembers a successful evaluation; context validation still runs.
        self.validate_context(header, anchor)?;
        let _ = self.selected_dataset()?;
        let key = EvaluatedWorkKey::new(header, anchor);
        if let Some(value) = self.evaluated_work.get(key) {
            return Self::meets_target(&value, &anchor.target.to_be_bytes())
                .then_some(value)
                .ok_or(TenQError::TargetNotMet);
        }

        #[cfg(test)]
        self.evaluated_work.record_evaluation();
        let value = self.evaluate_after_context(header)?;
        // Cache target misses so admission can reject them without rehashing under its write lock.
        // Apply context and dataset policy at the caller.
        self.evaluated_work.insert(key, value);
        if !Self::meets_target(&value, &anchor.target.to_be_bytes()) {
            return Err(TenQError::TargetNotMet);
        }
        Ok(value)
    }

    pub fn meets_target(
        value: &[u8; TENQ_WORK_VALUE_BYTES],
        target: &[u8; TENQ_WORK_VALUE_BYTES],
    ) -> bool {
        matches!(value.cmp(target), Ordering::Less | Ordering::Equal)
    }

    fn validate_context(&self, header: &WorkHeader, anchor: TenQAnchor) -> Result<(), TenQError> {
        self.validate()?;
        if header.algorithm() != PowAlgorithm::TenQ
            || header.chain_id() != anchor.chain_id
            || self.key.chain_id != anchor.chain_id
            || self.key.epoch != anchor.epoch
            || self.key.profile != anchor.profile
        {
            return Err(TenQError::CacheContextMismatch);
        }
        if header.work_ref() != anchor.work_ref {
            return Err(TenQError::WorkReferenceMismatch);
        }
        Ok(())
    }

    fn evaluate_after_context(
        &self,
        header: &WorkHeader,
    ) -> Result<[u8; TENQ_WORK_VALUE_BYTES], TenQError> {
        let preimage = header.pow_preimage();
        match self.selected_dataset()? {
            Some(dataset) => {
                engine::evaluate(self.key.profile.id(), &preimage, &self.epoch_seed, dataset)
            }
            None => engine::evaluate_light(
                self.key.profile.id(),
                &preimage,
                &self.epoch_seed,
                &self.words,
            ),
        }
        .ok_or(TenQError::EvaluationFailed)
    }

    fn selected_dataset(&self) -> Result<Option<&Arc<Vec<u32>>>, TenQError> {
        Ok(match self.verifier {
            TenQVerifier::Full => Some(self.dataset.as_ref().ok_or(TenQError::DatasetMissing)?),
            TenQVerifier::Auto => self.dataset.as_ref(),
            TenQVerifier::Light => None,
        })
    }

    fn validate_dataset(&self, dataset: &[u32]) -> Result<(), TenQError> {
        if dataset.len() != self.dataset_words()? {
            return Err(TenQError::DatasetMismatch);
        }
        let nodes = (dataset.len() / 32) as u64;
        let mut expected = [0_u32; 32];
        for probe in 0..DATASET_PROBES {
            let index = (probe.wrapping_mul(0x9e37_79b9).wrapping_add(0x85eb_ca6b)
                % nodes.max(1) as u32) as usize;
            self.dataset_node(index as u32, &mut expected);
            if dataset[index * 32..index * 32 + 32] != expected {
                return Err(TenQError::DatasetMismatch);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn evaluated_work_evaluations(&self) -> usize {
        self.evaluated_work.evaluations()
    }

    fn validate(&self) -> Result<(), TenQError> {
        let expected_words =
            engine::cache_words(self.key.profile.id()).ok_or(TenQError::UnsupportedProfile)?;
        if self.words.len() != expected_words {
            return Err(TenQError::InvalidCache);
        }
        let expected_seed = engine::epoch_seed(
            self.key.profile.id(),
            self.key.chain_id.as_bytes(),
            self.key.epoch,
        )
        .ok_or(TenQError::UnsupportedProfile)?;
        if self.epoch_seed != expected_seed {
            return Err(TenQError::InvalidCache);
        }
        Ok(())
    }
}

fn spawn_dataset_worker<'scope, 'env: 'scope>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    work: impl FnOnce() + Send + 'scope,
    #[cfg(test)] reject: bool,
) -> std::io::Result<std::thread::ScopedJoinHandle<'scope, ()>> {
    #[cfg(test)]
    if reject {
        return Err(std::io::ErrorKind::WouldBlock.into());
    }
    std::thread::Builder::new().spawn_scoped(scope, work)
}
#[cfg(test)]
#[path = "tenq/fixtures.rs"]
mod fixtures;

#[cfg(test)]
#[path = "tenq/verifier_tests.rs"]
mod verifier_tests;

#[cfg(test)]
#[path = "tests/tenq.rs"]
mod tests;
