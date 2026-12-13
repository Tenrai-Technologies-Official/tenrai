//! TenQ Stratum V1 jobs, CPU nonce search and dataset tables for WebGPU.

mod tables;
mod work;

pub use tables::Tables;
pub use work::{
    Found, Job, MAX_MESSAGE_BYTES, MAX_SEARCH, PROTOCOL, Work, compose, difficulty, profile_for,
};

use tenq::tenq as engine;
use wasm_bindgen::prelude::*;

/// The work identity miners send in the mandatory subscribe handshake.
#[wasm_bindgen(js_name = powAlgorithmId)]
pub fn pow_algorithm_id() -> u8 {
    engine::ALGORITHM_ID
}

#[wasm_bindgen(js_name = specRevision)]
pub fn spec_revision() -> u32 {
    engine::SPEC_REVISION
}

#[wasm_bindgen]
pub struct Miner(Work);

#[wasm_bindgen]
pub struct Share {
    job_id: String,
    counter: u64,
    nonce: String,
    value: String,
    block: bool,
}

#[wasm_bindgen]
impl Miner {
    /// `address` is the mining address of the login; with `allowPool`, work may pay the address a
    /// pool announced in its subscribe result, as `tenrai-miner --pool` allows.
    #[wasm_bindgen(constructor)]
    pub fn new(address: &str, allow_pool: bool) -> Result<Miner, JsError> {
        Work::new(address, allow_pool).map(Miner).map_err(failure)
    }

    /// The `result` of the `mining.subscribe` answer, as JSON.
    pub fn subscribed(&mut self, result: &str) -> Result<(), JsError> {
        self.0.subscribed(result).map_err(failure)
    }

    /// The `params` of a `mining.notify`, as JSON. True when the epoch's tables were built anew;
    /// a GPU backend uploads them again then.
    pub fn notify(&mut self, params: &str) -> Result<bool, JsError> {
        self.0.notify(params).map_err(failure)
    }

    /// Full (the default) hashes from the dataset once it is built, light always from the cache.
    #[wasm_bindgen(js_name = setFull)]
    pub fn set_full(&mut self, full: bool) {
        self.0.set_full(full);
    }

    /// On (the default), the next epoch is prepared from 1024 cuts before it starts, so mining goes on at the switch.
    #[wasm_bindgen(js_name = setPrefetch)]
    pub fn set_prefetch(&mut self, prefetch: bool) {
        self.0.set_prefetch(prefetch);
    }

    /// The epoch `prepareAhead` works on now, or `undefined`.
    #[wasm_bindgen(getter, js_name = aheadDue)]
    pub fn ahead_due(&self) -> Option<u32> {
        self.0.ahead_due()
    }

    /// One step of the next epoch: its cache first, then in full mode one dataset part per call; false when done.
    #[wasm_bindgen(js_name = prepareAhead)]
    pub fn prepare_ahead(&mut self) -> Result<bool, JsError> {
        self.0.prepare_ahead().map_err(failure)
    }

    /// The next epoch's number once its cache exists, for a GPU that builds its dataset ahead.
    #[wasm_bindgen(getter, js_name = aheadEpoch)]
    pub fn ahead_epoch(&self) -> Option<u32> {
        self.0.ahead().map(|tables| tables.epoch)
    }

    #[wasm_bindgen(js_name = aheadCache)]
    pub fn ahead_cache(&self) -> Result<Vec<u32>, JsError> {
        Ok(self.ahead()?.cache.clone())
    }

    #[wasm_bindgen(js_name = aheadEpochSeed)]
    pub fn ahead_epoch_seed(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.ahead()?.seed.to_vec())
    }

    /// The next epoch's round templates as WGSL.
    #[wasm_bindgen(js_name = aheadTemplates)]
    pub fn ahead_templates(&self) -> Result<String, JsError> {
        Ok(tenq::kernels::wgsl_templates(&self.ahead()?.seed))
    }

    /// Share of the next epoch's dataset built so far, 0 to 1.
    #[wasm_bindgen(getter, js_name = aheadProgress)]
    pub fn ahead_progress(&self) -> f64 {
        self.0.ahead().map_or(0.0, Tables::progress)
    }

    /// Builds one part of the epoch's dataset for full mode, false when none is left to claim. Workers
    /// sharing a threads build's memory split the parts; hashing uses the cache until the last is done.
    #[wasm_bindgen(js_name = buildDataset)]
    pub fn build_dataset(&self) -> Result<bool, JsError> {
        self.0.build_dataset().map_err(failure)
    }

    /// Share of the dataset built, 0 to 1.
    #[wasm_bindgen(getter, js_name = datasetProgress)]
    pub fn dataset_progress(&self) -> f64 {
        self.0.tables().map_or(0.0, Tables::progress)
    }

    /// Whether hashing uses the dataset now.
    #[wasm_bindgen(getter)]
    pub fn full(&self) -> bool {
        self.0.dataset().is_some()
    }

    /// Tries `count` counters of `unit` from `counter`, at most 1,048,576; the first share, or `undefined`.
    pub fn search(&self, unit: u32, counter: u64, count: u32) -> Result<Option<Share>, JsError> {
        Ok(self
            .0
            .search(unit, counter, count)
            .map_err(failure)?
            .map(Share::from))
    }

    /// A counter another backend reported: its share, or `undefined` when its value misses the target.
    pub fn check(&self, unit: u32, counter: u64) -> Result<Option<Share>, JsError> {
        Ok(self
            .0
            .check(unit, counter)
            .map_err(failure)?
            .map(Share::from))
    }

    /// The TenQ value of one counter, as hex.
    pub fn value(&self, unit: u32, counter: u64) -> Result<String, JsError> {
        Ok(hex::encode(self.0.value(unit, counter).map_err(failure)?))
    }

    /// The nonce `mining.submit` takes for one counter, as hex.
    pub fn nonce(&self, unit: u32, counter: u64) -> Result<String, JsError> {
        Ok(hex::encode(self.0.nonce(unit, counter).map_err(failure)?))
    }

    #[wasm_bindgen(getter, js_name = jobId)]
    pub fn job_id(&self) -> Option<String> {
        self.0.job().map(|job| job.id.clone())
    }

    /// The height the work builds on.
    #[wasm_bindgen(getter)]
    pub fn height(&self) -> Option<u64> {
        self.0.job().map(|job| job.height)
    }

    #[wasm_bindgen(getter)]
    pub fn epoch(&self) -> Option<u32> {
        self.0.tables().map(|tables| tables.epoch)
    }

    #[wasm_bindgen(getter, js_name = shareDifficulty)]
    pub fn share_difficulty(&self) -> Option<f64> {
        self.0.job().map(|job| difficulty(&job.share_target))
    }

    #[wasm_bindgen(getter, js_name = networkDifficulty)]
    pub fn network_difficulty(&self) -> Option<f64> {
        self.0.job().map(|job| difficulty(&job.block_target))
    }

    #[wasm_bindgen(getter, js_name = poolAddress)]
    pub fn pool_address(&self) -> Option<String> {
        self.0.pool_address().map(str::to_owned)
    }

    /// The 323 bytes TenQ hashes for `unit` with counter zero; counters go into bytes 259..267
    /// little-endian.
    pub fn preimage(&self, unit: u32) -> Result<Vec<u8>, JsError> {
        Ok(self.0.preimage(unit).map_err(failure)?.to_vec())
    }

    /// GPU job of `unit`: midstate (50 words), last block (34) and search target (8), little-endian.
    #[wasm_bindgen(js_name = jobWords)]
    pub fn job_words(&self, unit: u32) -> Result<Vec<u32>, JsError> {
        let (mid, last) = engine::attempt_midstate(&self.0.preimage(unit).map_err(failure)?);
        let mut words: Vec<u32> = mid
            .iter()
            .chain(&last)
            .flat_map(|lane| [*lane as u32, (*lane >> 32) as u32])
            .collect();
        let target = self.job()?.target;
        words.extend(
            target
                .as_chunks::<4>()
                .0
                .iter()
                .map(|bytes| u32::from_le_bytes(*bytes)),
        );
        Ok(words)
    }

    /// Search target for shares and blocks, in big-endian order.
    pub fn target(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.job()?.target.to_vec())
    }

    #[wasm_bindgen(js_name = blockTarget)]
    pub fn block_target(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.job()?.block_target.to_vec())
    }

    #[wasm_bindgen(js_name = epochSeed)]
    pub fn epoch_seed(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.tables()?.seed.to_vec())
    }

    /// The light cache: the GPU builds the dataset from it, or in light mode hashes from it.
    pub fn cache(&self) -> Result<Vec<u32>, JsError> {
        Ok(self.tables()?.cache.clone())
    }

    /// The epoch's round templates as WGSL.
    pub fn templates(&self) -> Result<String, JsError> {
        Ok(tenq::kernels::wgsl_templates(&self.tables()?.seed))
    }

    #[wasm_bindgen(getter)]
    pub fn profile(&self) -> Option<u32> {
        self.0.tables().map(|tables| tables.profile)
    }

    #[wasm_bindgen(getter)]
    pub fn rounds(&self) -> Option<u32> {
        let tables = self.0.tables()?;
        engine::profile(tables.profile).map(|profile| profile.rounds)
    }

    /// Cache rows read per dataset node.
    #[wasm_bindgen(getter, js_name = nodeReads)]
    pub fn node_reads(&self) -> Option<u32> {
        let tables = self.0.tables()?;
        engine::profile(tables.profile).map(|profile| profile.node_reads)
    }

    /// The dataset's size in bytes, a power of two.
    #[wasm_bindgen(getter, js_name = datasetBytes)]
    pub fn dataset_bytes(&self) -> Option<f64> {
        let tables = self.0.tables()?;
        engine::dataset_words(tables.profile).map(|words| (words * 4) as f64)
    }

    /// cSHAKE256 prefix states of the lane digests and the final hash, as 100 little-endian words.
    #[wasm_bindgen(js_name = cshakePrefix)]
    pub fn cshake_prefix(&self) -> Vec<u32> {
        engine::cshake_prefix_states()
            .iter()
            .flatten()
            .flat_map(|lane| [*lane as u32, (*lane >> 32) as u32])
            .collect()
    }

    fn job(&self) -> Result<&Job, JsError> {
        self.0.job().ok_or_else(|| JsError::new("no work yet"))
    }

    fn tables(&self) -> Result<&Tables, JsError> {
        self.0.tables().ok_or_else(|| JsError::new("no work yet"))
    }

    fn ahead(&self) -> Result<&Tables, JsError> {
        self.0
            .ahead()
            .ok_or_else(|| JsError::new("the next epoch is not prepared"))
    }
}

#[wasm_bindgen]
impl Share {
    #[wasm_bindgen(getter, js_name = jobId)]
    pub fn job_id(&self) -> String {
        self.job_id.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// For `mining.submit`: `[worker, jobId, nonce]`.
    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> String {
        self.nonce.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn value(&self) -> String {
        self.value.clone()
    }

    /// The value also meets the block target.
    #[wasm_bindgen(getter)]
    pub fn block(&self) -> bool {
        self.block
    }
}

impl From<Found> for Share {
    fn from(found: Found) -> Self {
        Self {
            job_id: found.job_id,
            counter: found.counter,
            nonce: hex::encode(found.nonce),
            value: hex::encode(found.value),
            block: found.block,
        }
    }
}

/// The memory of a threads build, for the workers that join it.
#[wasm_bindgen(js_name = sharedMemory)]
pub fn shared_memory() -> JsValue {
    wasm_bindgen::memory()
}

fn failure(message: String) -> JsError {
    JsError::new(&message)
}
