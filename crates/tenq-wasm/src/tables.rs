use std::alloc::{Layout, alloc, dealloc};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use tenq::tenq as engine;

/// Datasets up to this size are built as soon as a full-mode job needs them; the 2 GiB one is built in parts.
const SMALL_DATASET_BYTES: usize = 16 << 20;
/// Dataset items one part holds: small enough that a browser builds a part without stalling.
const PART_ITEMS: usize = 256;
/// Words of one allocation; wasm32 allows no single allocation of the 2 GiB dataset.
#[cfg(not(test))]
const BLOCK_WORDS: usize = 1 << 26;
/// Small blocks, so the tests' 4 MiB dataset spans 64 of them.
#[cfg(test)]
const BLOCK_WORDS: usize = 1 << 14;

/// Every miner in this memory finds its epoch's tables here; in a threads build that is every worker.
static SHARED: Mutex<Vec<Weak<Tables>>> = Mutex::new(Vec::new());

/// The epoch's TenQ tables: the light cache, and the dataset once full-mode miners built it.
pub struct Tables {
    pub profile: u32,
    pub chain: [u8; 48],
    pub epoch: u32,
    pub seed: [u8; 64],
    pub cache: Vec<u32>,
    dataset: OnceLock<Dataset>,
    allocating: Mutex<()>,
}

impl Tables {
    /// The tables of this epoch, built by the first miner that asks for them.
    pub fn shared(profile: u32, chain: [u8; 48], epoch: u32) -> Result<Arc<Self>, String> {
        let mut shared = SHARED.lock().map_err(|_| "the TenQ tables are unusable")?;
        shared.retain(|tables| tables.strong_count() > 0);
        let existing = shared.iter().filter_map(Weak::upgrade).find(|tables| {
            tables.profile == profile && tables.chain == chain && tables.epoch == epoch
        });
        if let Some(tables) = existing {
            return Ok(tables);
        }
        let setup = "the TenQ tables could not be built";
        let tables = Arc::new(Self {
            profile,
            chain,
            epoch,
            seed: engine::epoch_seed(profile, &chain, epoch).ok_or(setup)?,
            cache: engine::make_cache(profile, &chain, epoch).ok_or(setup)?,
            dataset: OnceLock::new(),
            allocating: Mutex::new(()),
        });
        shared.push(Arc::downgrade(&tables));
        Ok(tables)
    }

    pub fn dataset_bytes(&self) -> usize {
        engine::dataset_words(self.profile).unwrap_or(0) * 4
    }

    pub fn small(&self) -> bool {
        self.dataset_bytes() <= SMALL_DATASET_BYTES
    }

    /// Whether a second dataset fits beside this one; in wasm32 two of 2 GiB would fill all 4 GiB.
    pub fn fits_twice(&self) -> bool {
        (self.dataset_bytes() as u128) * 2 < 1_u128 << usize::BITS
    }

    /// Builds the next unclaimed part of the dataset; false when every part is claimed.
    pub fn build_part(&self) -> Result<bool, String> {
        let profile = engine::profile(self.profile).ok_or("unknown TenQ profile")?;
        Ok(self
            .allocated()?
            .build_part(&profile, &self.cache, &self.seed))
    }

    /// A failed allocation is not kept, so it can succeed once another epoch's dataset is gone.
    fn allocated(&self) -> Result<&Dataset, String> {
        if let Some(dataset) = self.dataset.get() {
            return Ok(dataset);
        }
        let _one = self
            .allocating
            .lock()
            .map_err(|_| "the TenQ tables are unusable")?;
        if let Some(dataset) = self.dataset.get() {
            return Ok(dataset);
        }
        let dataset = Dataset::allocate(self.profile)?;
        Ok(self.dataset.get_or_init(|| dataset))
    }

    /// The finished dataset; `None` while parts are missing.
    pub fn dataset(&self) -> Option<DatasetView<'_>> {
        self.dataset.get()?.ready()
    }

    /// Share of the dataset built so far, 0 to 1.
    pub fn progress(&self) -> f64 {
        self.dataset.get().map_or(0.0, Dataset::progress)
    }
}

/// A finished dataset, read node by node across its blocks.
pub struct DatasetView<'a> {
    blocks: Vec<&'a [u32]>,
}

impl DatasetView<'_> {
    pub fn node(&self, index: u32, out: &mut [u32; engine::NODE_WORDS]) {
        let word = index as usize * engine::NODE_WORDS;
        let at = word % BLOCK_WORDS;
        out.copy_from_slice(&self.blocks[word / BLOCK_WORDS][at..at + engine::NODE_WORDS]);
    }

    #[cfg(test)]
    pub fn to_vec(&self) -> Vec<u32> {
        self.blocks.concat()
    }
}

struct Dataset {
    blocks: Vec<(NonNull<u32>, usize)>,
    words: usize,
    parts: usize,
    next: AtomicUsize,
    done: AtomicUsize,
}

// SAFETY: `next` gives each writer a disjoint part.
// Readers wait until `done` includes every part.
unsafe impl Send for Dataset {}
unsafe impl Sync for Dataset {}

impl Dataset {
    fn allocate(profile: u32) -> Result<Self, String> {
        let words = engine::dataset_words(profile).ok_or("unknown TenQ profile")?;
        let mut dataset = Self {
            blocks: Vec::new(),
            words,
            parts: (words / engine::ITEM_WORDS).div_ceil(PART_ITEMS),
            next: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
        };
        let missing = || format!("there is no room for the {} MiB dataset", (words * 4) >> 20);
        let mut left = words;
        while left > 0 {
            let len = left.min(BLOCK_WORDS);
            let layout = Layout::array::<u32>(len).map_err(|_| missing())?;
            // SAFETY: the layout is not empty; a null pointer is handled below.
            let block = NonNull::new(unsafe { alloc(layout) }.cast::<u32>()).ok_or_else(missing)?;
            dataset.blocks.push((block, len));
            left -= len;
        }
        Ok(dataset)
    }

    fn build_part(&self, profile: &engine::Profile, cache: &[u32], seed: &[u8; 64]) -> bool {
        let Ok(part) = self
            .next
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                (next < self.parts).then(|| next + 1)
            })
        else {
            return false;
        };
        let items = self.words / engine::ITEM_WORDS;
        let mut item = [0_u32; engine::ITEM_WORDS];
        for index in part * PART_ITEMS..((part + 1) * PART_ITEMS).min(items) {
            engine::dataset_item(profile, cache, seed, index as u32, &mut item);
            let word = index * engine::ITEM_WORDS;
            let (block, _) = self.blocks[word / BLOCK_WORDS];
            // SAFETY: the words of this part belong to this call alone, and an item never crosses a block.
            unsafe {
                block
                    .as_ptr()
                    .add(word % BLOCK_WORDS)
                    .copy_from_nonoverlapping(item.as_ptr(), engine::ITEM_WORDS);
            }
        }
        self.done.fetch_add(1, Ordering::Release);
        true
    }

    fn progress(&self) -> f64 {
        self.done.load(Ordering::Relaxed) as f64 / self.parts as f64
    }

    fn ready(&self) -> Option<DatasetView<'_>> {
        if self.done.load(Ordering::Acquire) != self.parts {
            return None;
        }
        // SAFETY: every part wrote its words before counting itself with Release, and the Acquire above saw them all.
        let blocks = self
            .blocks
            .iter()
            .map(|(block, len)| unsafe { std::slice::from_raw_parts(block.as_ptr(), *len) })
            .collect();
        Some(DatasetView { blocks })
    }
}

impl Drop for Dataset {
    fn drop(&mut self) {
        for (block, len) in &self.blocks {
            if let Ok(layout) = Layout::array::<u32>(*len) {
                // SAFETY: allocated in `allocate` with this layout.
                unsafe { dealloc(block.as_ptr().cast(), layout) }
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/tables.rs"]
mod tests;
