use crate::{
    MiningTemplate,
    background::{
        Background, FreeMemory, Prepared, Purpose, Setup, dataset_for, free_memory, prepare_cache,
    },
    dataset,
};
use std::{sync::Arc, time::Instant};
use tenq::tenq as engine;
use tenrai_primitives::{
    Hash384,
    params::node::{TENQ_DATASET_RETRY, TENQ_PREFETCH_HEIGHTS},
};
use tenrai_traidag::{Network, WorkHeader};
use thiserror::Error;

pub const POW_PREIMAGE_BYTES: usize = engine::POW_PREIMAGE_BYTES;
pub const NONCE_OFFSET: usize = engine::OFF_NONCE;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TenQMode {
    #[default]
    Light,
    Full,
}

/// Local TenQ context for mining, not consensus state.
#[derive(Clone)]
pub struct TenQContext {
    profile_id: u32,
    chain_id: Hash384,
    mode: TenQMode,
    build_threads: usize,
    epoch: Option<u32>,
    seed: [u8; 64],
    cache: Arc<Vec<u32>>,
    dataset: Option<Arc<Vec<u32>>>,
    ahead: Option<Arc<Background>>,
    retry: Arc<Background>,
    retry_at: Option<Instant>,
    free: FreeMemory,
}

#[derive(Debug, Error)]
pub enum TenQContextError {
    #[error("TenQ header belongs to another chain")]
    ChainId,
    #[error("template registration height is invalid")]
    RegistrationHeight,
    #[error("TenQ profile setup failed")]
    Setup,
    #[error("TenQ evaluation failed")]
    Evaluation,
    #[error("TenQ value does not meet the work target")]
    TargetNotMet,
    #[error("candidate header does not belong to its template")]
    Template,
}

pub const fn profile_for(network: Network) -> u32 {
    match network {
        Network::Development => engine::PROFILE_TEST,
        Network::Testnet | Network::Testnet100 | Network::Mainnet => engine::PROFILE_PROD2G,
    }
}

pub fn epoch_for_height(registration_height: u64) -> Result<u32, TenQContextError> {
    let anchor_height = registration_height
        .checked_sub(1)
        .ok_or(TenQContextError::RegistrationHeight)?;
    engine::epoch_of_anchor_height_checked(anchor_height)
        .ok_or(TenQContextError::RegistrationHeight)
}

impl TenQContext {
    pub fn new(
        network: Network,
        chain_id: Hash384,
        mode: TenQMode,
    ) -> Result<Self, TenQContextError> {
        if chain_id == Hash384::ZERO {
            return Err(TenQContextError::ChainId);
        }
        Ok(Self {
            profile_id: profile_for(network),
            chain_id,
            mode,
            build_threads: 1,
            epoch: None,
            seed: [0; 64],
            cache: Arc::new(Vec::new()),
            dataset: None,
            ahead: None,
            retry: Arc::default(),
            retry_at: None,
            free: free_memory,
        })
    }

    pub fn with_build_threads(mut self, threads: usize) -> Self {
        self.build_threads = threads.max(1);
        self
    }

    /// Builds the next epoch on its own thread shortly before it starts; holds a second dataset until then.
    pub fn with_prefetch(mut self, enabled: bool) -> Self {
        self.ahead = enabled.then(|| Arc::new(Background::default()));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_free_memory(mut self, free: FreeMemory) -> Self {
        self.free = free;
        self
    }

    pub const fn profile_id(&self) -> u32 {
        self.profile_id
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub const fn epoch(&self) -> Option<u32> {
        self.epoch
    }

    pub const fn epoch_seed(&self) -> &[u8; 64] {
        &self.seed
    }

    pub fn dataset(&self) -> Option<&Arc<Vec<u32>>> {
        self.dataset.as_ref()
    }

    pub fn cache(&self) -> &Arc<Vec<u32>> {
        &self.cache
    }

    pub fn prepare_template(&mut self, template: &MiningTemplate) -> Result<(), TenQContextError> {
        if template.header().chain_id() != self.chain_id {
            return Err(TenQContextError::ChainId);
        }
        self.prepare_height(template.registration_height())
    }

    pub fn prepare_height(&mut self, registration_height: u64) -> Result<(), TenQContextError> {
        self.prepare(epoch_for_height(registration_height)?)?;
        self.retry_dataset();
        self.prefetch_after(registration_height);
        Ok(())
    }

    fn setup(&self) -> Setup {
        Setup {
            profile: self.profile_id,
            chain: self.chain_id,
            mode: self.mode,
            threads: self.build_threads,
            free: self.free,
        }
    }

    /// Full mode without room for the dataset at the epoch start builds it once there is.
    fn retry_dataset(&mut self) {
        let Some(epoch) = self.epoch else {
            return;
        };
        let ready = self.retry.take_ready(epoch);
        if self.mode == TenQMode::Light || self.dataset.is_some() {
            return;
        }
        let (prefetched, building) = self
            .ahead
            .as_ref()
            .map_or((None, false), |ahead| ahead.take_upgrade(epoch));
        if let Some(prepared) = ready.or(prefetched) {
            tracing::info!("the TenQ dataset for epoch {epoch} is ready; TenQ runs full again");
            self.install(prepared);
            return;
        }
        if building {
            return;
        }
        let now = Instant::now();
        if self.retry_at.is_none_or(|at| now >= at) {
            self.retry_at = Some(now + TENQ_DATASET_RETRY);
            let cached = Prepared {
                epoch,
                seed: self.seed,
                cache: Arc::clone(&self.cache),
                dataset: None,
            };
            self.retry
                .start(epoch, Purpose::Again, self.setup(), now, Some(cached));
        }
    }

    fn prefetch_after(&self, registration_height: u64) {
        let (Some(ahead), Some(epoch)) = (&self.ahead, self.epoch) else {
            return;
        };
        let Some(next) = epoch.checked_add(1) else {
            return;
        };
        let starts = u64::from(next)
            .saturating_mul(engine::EPOCH_HEIGHTS)
            .saturating_add(1);
        if starts.saturating_sub(registration_height) > TENQ_PREFETCH_HEIGHTS {
            return;
        }
        ahead.start(next, Purpose::Next, self.setup(), Instant::now(), None);
    }

    pub fn meets_target(
        &mut self,
        template: &MiningTemplate,
        header: &WorkHeader,
    ) -> Result<bool, TenQContextError> {
        self.prepare_template(template)?;
        self.meets_target_prepared(template, header)
    }

    pub fn meets_target_prepared(
        &self,
        template: &MiningTemplate,
        header: &WorkHeader,
    ) -> Result<bool, TenQContextError> {
        let value = self.value_prepared(template, header)?;
        Ok(engine::meets_target(&value, &template.target()))
    }

    pub fn value(
        &mut self,
        template: &MiningTemplate,
        header: &WorkHeader,
    ) -> Result<[u8; 32], TenQContextError> {
        self.prepare_template(template)?;
        self.value_prepared(template, header)
    }

    pub fn value_prepared(
        &self,
        template: &MiningTemplate,
        header: &WorkHeader,
    ) -> Result<[u8; 32], TenQContextError> {
        let base = template.header();
        if header.work_ref() != base.work_ref()
            || header.parents_root() != base.parents_root()
            || header.payload_root() != base.payload_root()
            || header.payload_length() != base.payload_length()
            || header.payload_mass() != base.payload_mass()
            || header.reward_lock() != base.reward_lock()
            || header.extranonce() != base.extranonce()
        {
            return Err(TenQContextError::Template);
        }
        if self.epoch != Some(epoch_for_height(template.registration_height())?) {
            return Err(TenQContextError::Setup);
        }
        self.evaluate(&header.pow_preimage())
    }

    pub fn evaluate(
        &self,
        preimage: &[u8; POW_PREIMAGE_BYTES],
    ) -> Result<[u8; 32], TenQContextError> {
        if preimage[engine::OFF_CHAIN..engine::OFF_CHAIN + 48] != *self.chain_id.as_bytes() {
            return Err(TenQContextError::ChainId);
        }
        if self.epoch.is_none() {
            return Err(TenQContextError::Setup);
        }
        match self.dataset.as_deref() {
            Some(dataset) => engine::evaluate(self.profile_id, preimage, &self.seed, dataset),
            None => engine::evaluate_light(self.profile_id, preimage, &self.seed, &self.cache),
        }
        .ok_or(TenQContextError::Evaluation)
    }

    fn prepare(&mut self, epoch: u32) -> Result<(), TenQContextError> {
        self.prepare_with_dataset(epoch, |profile, cache, seed, threads| {
            dataset::build(profile, cache, seed, threads, epoch)
        })
    }

    fn prepare_with_dataset<F>(
        &mut self,
        epoch: u32,
        build_dataset: F,
    ) -> Result<(), TenQContextError>
    where
        F: FnOnce(u32, &[u32], &[u8; 64], usize) -> Option<Vec<u32>>,
    {
        if self.epoch == Some(epoch) {
            return Ok(());
        }
        if let Some(prepared) = self
            .ahead
            .as_ref()
            .and_then(|ahead| ahead.take_prefetched(epoch))
        {
            if self.mode == TenQMode::Full {
                if prepared.dataset.is_some() {
                    tracing::info!("switching to TenQ epoch {epoch}, built ahead of time");
                } else {
                    tracing::info!("switching to TenQ epoch {epoch} with the prefetched cache");
                    self.retry_at = None;
                }
            }
            self.install(prepared);
            return Ok(());
        }
        // Free the prior dataset before allocating the next epoch.
        self.clear_prepared_epoch();
        let prepared =
            prepare_cache(self.profile_id, self.chain_id, epoch).ok_or(TenQContextError::Setup)?;
        let prepared = self.with_dataset(prepared, build_dataset);
        self.install(prepared);
        Ok(())
    }

    /// Without room for the dataset, full mode runs light from the cache until there is.
    fn with_dataset<F>(&mut self, mut prepared: Prepared, build_dataset: F) -> Prepared
    where
        F: FnOnce(u32, &[u32], &[u8; 64], usize) -> Option<Vec<u32>>,
    {
        if self.mode == TenQMode::Light {
            return prepared;
        }
        let epoch = prepared.epoch;
        let built = dataset_for(
            &prepared,
            self.setup(),
            0,
            |profile, cache, seed, threads| {
                tracing::info!("building the TenQ dataset for epoch {epoch}");
                build_dataset(profile, cache, seed, threads)
            },
        );
        match built {
            Ok(dataset) => prepared.dataset = Some(dataset),
            Err(missing) => {
                tracing::warn!(
                    "the TenQ dataset for epoch {epoch} cannot be built: {missing}; TenQ runs light until there is room"
                );
                self.retry_at = Some(Instant::now() + TENQ_DATASET_RETRY);
            }
        }
        prepared
    }

    fn install(&mut self, prepared: Prepared) {
        self.epoch = Some(prepared.epoch);
        self.seed = prepared.seed;
        self.cache = prepared.cache;
        self.dataset = prepared.dataset;
    }

    fn clear_prepared_epoch(&mut self) {
        self.epoch = None;
        self.seed = [0; 64];

        let dataset = self.dataset.take();
        let cache = std::mem::replace(&mut self.cache, Arc::new(Vec::new()));
        drop(dataset);
        drop(cache);
    }
}

#[cfg(test)]
#[path = "tests/tenq.rs"]
mod tests;
