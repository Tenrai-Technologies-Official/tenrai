use super::*;

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn search_workers() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
}

/// A browser worker has no threads of its own, only the pool its page set up, if any.
#[cfg(target_arch = "wasm32")]
pub(super) fn search_workers() -> usize {
    rayon::current_num_threads()
}

#[cfg(not(target_arch = "wasm32"))]
fn run_search_workers(workers: usize, search: &(impl Fn(u128) + Sync)) {
    std::thread::scope(|scope| {
        let mut tasks = Vec::with_capacity(workers);
        for worker in 0..workers {
            let worker = u128::try_from(worker).expect("the worker index fits u128");
            tasks.push(scope.spawn(move || search(worker)));
        }
        for task in tasks {
            task.join().expect("SHAKE proof-of-work worker panicked");
        }
    });
}

/// On the page's pool, or one after another on the worker's own thread without one.
#[cfg(target_arch = "wasm32")]
fn run_search_workers(workers: usize, search: &(impl Fn(u128) + Sync)) {
    rayon::scope(|scope| {
        for worker in 0..workers {
            let worker = u128::try_from(worker).expect("the worker index fits u128");
            scope.spawn(move |_| search(worker));
        }
    });
}

/// Searches fixed, consecutive nonce windows in parallel but returns the
/// smallest valid nonce overall. The transcript is therefore independent of
/// scheduler timing and worker count.
pub(super) fn deterministic_parallel_pow_nonce(
    prepared: &NonceBatch,
    pow_bits: u32,
    workers: usize,
) -> u64 {
    deterministic_parallel_pow_nonce_with_chunk(prepared, pow_bits, workers, POW_NONCE_SEARCH_CHUNK)
}

pub(super) fn deterministic_parallel_pow_nonce_with_chunk(
    prepared: &NonceBatch,
    pow_bits: u32,
    workers: usize,
    window_len: u64,
) -> u64 {
    assert_ne!(window_len, 0, "SHAKE proof-of-work window must be nonzero");
    // Assign one residue class per worker and keep short windows from creating empty classes.
    let workers = workers
        .max(1)
        .min(usize::try_from(window_len).unwrap_or(usize::MAX));
    let stride = u128::try_from(workers).expect("the worker count fits u128");
    let nonce_space_end = u128::from(u64::MAX) + 1;
    let mut window_start = 0_u128;
    loop {
        let window_end = window_start
            .checked_add(u128::from(window_len))
            .expect("SHAKE proof-of-work nonce window overflow")
            .min(nonce_space_end);
        let smallest = AtomicU64::new(u64::MAX);
        let found = AtomicBool::new(false);
        let search = |worker: u128| {
            let mut nonce = window_start + worker;
            let mut cancellation_countdown = 0_usize;
            while nonce < window_end {
                // Each worker checks increasing nonces. A stale `smallest` can only add work,
                // so polling it in batches preserves the lowest valid nonce.
                if cancellation_countdown == 0 {
                    if found.load(Ordering::Relaxed)
                        && nonce >= u128::from(smallest.load(Ordering::Relaxed))
                    {
                        break;
                    }
                    cancellation_countdown = POW_NONCE_CANCELLATION_INTERVAL;
                }
                let candidates: [u128; 4] = std::array::from_fn(|way| nonce + way as u128 * stride);
                let matches =
                    prepared.matches(candidates.map(|candidate| candidate as u64), pow_bits);
                let first = candidates
                    .iter()
                    .zip(matches)
                    .find(|&(&candidate, matched)| matched && candidate < window_end);
                if let Some((&candidate, _)) = first {
                    smallest.fetch_min(candidate as u64, Ordering::Relaxed);
                    found.store(true, Ordering::Relaxed);
                    break;
                }
                nonce += 4 * stride;
                cancellation_countdown -= 1;
            }
        };
        run_search_workers(workers, &search);
        if found.load(Ordering::Relaxed) {
            return smallest.load(Ordering::Relaxed);
        }
        if window_end == nonce_space_end {
            panic!("SHAKE proof-of-work nonce space contains no valid nonce");
        }
        window_start = window_end;
    }
}

pub(super) fn pow_nonce_matches(prepared: &Shake256, n_bits: u32, nonce: u64) -> bool {
    let mut state = prepared.clone();
    state.update(&nonce.to_le_bytes());
    let output = finish_xof(state);
    let low = u128::from_le_bytes(output.0[..16].try_into().expect("fixed digest width"));
    low.trailing_zeros() >= n_bits
}

fn shake_lifted_merkle_leaf(
    column_slices: &[&[BaseField]],
    groups: &[(u32, std::ops::Range<usize>)],
    row: usize,
) -> Shake256384Hash {
    shake_lifted_merkle_leaf_salted(column_slices, groups, row, None)
}

fn shake_lifted_merkle_leaf_salted(
    column_slices: &[&[BaseField]],
    groups: &[(u32, std::ops::Range<usize>)],
    row: usize,
    salt: Option<&[BaseField]>,
) -> Shake256384Hash {
    const COLS_PER_CHUNK: usize = 16;
    let mut hasher = Shake256384MerkleHasher::default();
    let mut values = [BaseField::default(); COLS_PER_CHUNK];
    for (shift, group) in groups {
        let source_row = ((row >> (shift + 1)) << 1) | (row & 1);
        for chunk in column_slices[group.clone()].chunks(COLS_PER_CHUNK) {
            for (value, column) in values.iter_mut().zip(chunk.iter()) {
                // SIMD arithmetic may encode zero as P. Match Column::at(), which
                // reduces packed lanes before a verifier hashes an opened value.
                *value = BaseField::partial_reduce(column[source_row].0);
            }
            hasher.update_leaf(&values[..chunk.len()]);
        }
    }
    if let Some(salt) = salt {
        hasher.update_leaf(salt);
    }
    hasher.finalize()
}

#[cfg(test)]
pub(super) fn sequential_pow_nonce(prepared: &Shake256, pow_bits: u32) -> u64 {
    let mut nonce = 0_u64;
    loop {
        if pow_nonce_matches(prepared, pow_bits, nonce) {
            return nonce;
        }
        nonce = nonce
            .checked_add(1)
            .expect("SHAKE proof-of-work nonce overflow");
    }
}

impl ColumnOps<Shake256384Hash> for SimdBackend {
    type Column = Vec<Shake256384Hash>;

    fn bit_reverse_column(_column: &mut Self::Column) {
        unreachable!("SHAKE256-384 uses only the lifted Merkle backend")
    }
}

impl MerkleOpsLifted<Shake256384MerkleHasher> for SimdBackend {
    fn build_leaves(
        columns: &[&Col<Self, BaseField>],
        lifting_log_size: u32,
    ) -> Col<Self, Shake256384Hash> {
        // STWO supplies columns sorted by size. A lifted row uses the same value as its source row
        // except for the omitted domain bits; its low bit is retained. Applying this map directly
        // from the final domain is equivalent to the successive lifts of the CPU reference. Hash
        // one row at a time instead of cloning every SIMD column and retaining one SHAKE state per
        // row.
        if columns.is_empty() {
            return vec![Shake256384MerkleHasher::default().finalize()];
        }
        let column_slices: Vec<&[BaseField]> =
            columns.iter().map(|column| column.as_slice()).collect();
        assert!(
            column_slices[0].len() >= 2,
            "A column must be of length >= 2."
        );

        let mut groups = Vec::new();
        let mut start = 0;
        while start < column_slices.len() {
            let log_size = column_slices[start].len().ilog2();
            assert!(log_size <= lifting_log_size, "column exceeds lifted domain");
            let mut end = start + 1;
            while end < column_slices.len() && column_slices[end].len().ilog2() == log_size {
                end += 1;
            }
            if end < column_slices.len() {
                assert!(
                    column_slices[end].len().ilog2() > log_size,
                    "columns are not size sorted"
                );
            }
            groups.push((lifting_log_size - log_size, start..end));
            start = end;
        }

        let n_rows = 1_usize
            .checked_shl(lifting_log_size)
            .expect("lifted Merkle domain exceeds address space");

        {
            let _span = tracing::span!(
                tracing::Level::INFO,
                "SHAKE lifted Merkle leaves",
                class = "ShakeMerkleLeaves"
            )
            .entered();
            (0..n_rows)
                .into_par_iter()
                .map(|row| shake_lifted_merkle_leaf(&column_slices, &groups, row))
                .collect()
        }
    }

    fn build_next_layer(prev_layer: &Vec<Shake256384Hash>) -> Vec<Shake256384Hash> {
        let _span = tracing::span!(
            tracing::Level::INFO,
            "SHAKE lifted Merkle inner layer",
            class = "ShakeMerkleInnerLayers"
        )
        .entered();
        let nodes = NodeBatches::new();
        prev_layer
            .par_chunks(NODE_CHUNK)
            .flat_map_iter(|chunk| {
                let mut layer = chunk.to_vec();
                nodes.fold_level(&mut layer);
                layer
            })
            .collect()
    }

    fn build_capped_layer(
        columns: &[&Col<Self, BaseField>],
        lifting_log_size: u32,
        omitted_levels: u32,
    ) -> Col<Self, Shake256384Hash> {
        let _span = tracing::span!(
            tracing::Level::INFO,
            "SHAKE capped Merkle layer",
            class = "ShakeMerkleCappedLayer"
        )
        .entered();
        let leaves = ShakeLeaves::new(columns, lifting_log_size);
        let nodes = NodeBatches::new();
        (0..1_usize << (lifting_log_size - omitted_levels))
            .into_par_iter()
            .map(|subtree| {
                let first = subtree << omitted_levels;
                let mut layer = vec![Shake256384Hash::default(); 1 << omitted_levels];
                leaves.fill_leaves(first, None, &mut layer);
                while layer.len() > 1 {
                    nodes.fold_level(&mut layer);
                }
                layer[0]
            })
            .collect()
    }

    fn build_leaf_range(
        columns: &[&Col<Self, BaseField>],
        lifting_log_size: u32,
        rows: std::ops::Range<usize>,
    ) -> Vec<Shake256384Hash> {
        let column_slices: Vec<&[BaseField]> =
            columns.iter().map(|column| column.as_slice()).collect();
        let groups = size_groups(&column_slices, lifting_log_size);
        rows.map(|row| shake_lifted_merkle_leaf(&column_slices, &groups, row))
            .collect()
    }

    fn build_capped_layer_salted(
        columns: &[&Col<Self, BaseField>],
        lifting_log_size: u32,
        omitted_levels: u32,
        salt: Option<&dyn LeafSalt>,
    ) -> Col<Self, Shake256384Hash> {
        let Some(salt) = salt else {
            return <Self as MerkleOpsLifted<Shake256384MerkleHasher>>::build_capped_layer(
                columns,
                lifting_log_size,
                omitted_levels,
            );
        };
        let _span = tracing::span!(
            tracing::Level::INFO,
            "SHAKE salted Merkle layer",
            class = "ShakeMerkleSaltedLayer"
        )
        .entered();
        let leaves = ShakeLeaves::new(columns, lifting_log_size);
        let nodes = NodeBatches::new();
        let chunk_log = omitted_levels.max(SALT_CHUNK_LOG).min(lifting_log_size);
        let per_chunk = 1_usize << (chunk_log - omitted_levels);
        (0..1_usize << (lifting_log_size - chunk_log))
            .into_par_iter()
            .flat_map_iter(|chunk| {
                let first = chunk << chunk_log;
                let salts = salt.salts(first..first + (1 << chunk_log));
                let mut layer = vec![Shake256384Hash::default(); 1 << chunk_log];
                leaves.fill_leaves(first, Some(&salts), &mut layer);
                for _ in 0..omitted_levels {
                    nodes.fold_level(&mut layer);
                }
                debug_assert_eq!(layer.len(), per_chunk);
                layer
            })
            .collect()
    }

    fn build_leaf_range_salted(
        columns: &[&Col<Self, BaseField>],
        lifting_log_size: u32,
        rows: std::ops::Range<usize>,
        salt: Option<&dyn LeafSalt>,
    ) -> Vec<Shake256384Hash> {
        let Some(salt) = salt else {
            return <Self as MerkleOpsLifted<Shake256384MerkleHasher>>::build_leaf_range(
                columns,
                lifting_log_size,
                rows,
            );
        };
        let column_slices: Vec<&[BaseField]> =
            columns.iter().map(|column| column.as_slice()).collect();
        let groups = size_groups(&column_slices, lifting_log_size);
        let salts = salt.salts(rows.clone());
        rows.enumerate()
            .map(|(offset, row)| {
                let words = &salts[offset * LEAF_SALT_WORDS..(offset + 1) * LEAF_SALT_WORDS];
                shake_lifted_merkle_leaf_salted(&column_slices, &groups, row, Some(words))
            })
            .collect()
    }
}

/// Salts are drawn for at least this many consecutive leaves at a time.
const SALT_CHUNK_LOG: u32 = 6;

/// Children hashed by one worker at a time when a whole Merkle level is built.
const NODE_CHUNK: usize = 1 << 12;

/// Merkle nodes, four at a time.
pub(super) struct NodeBatches {
    pub(super) template: ShakeBatch,
    pub(super) prefix: ShakeState,
}

impl NodeBatches {
    pub(super) fn new() -> Self {
        let prefix = labelled_state(MERKLE_NODE_LABEL);
        Self {
            template: ShakeBatch::new([&prefix; 4]),
            prefix,
        }
    }

    /// Replaces a level by its parents, in place: each parent is written at or before the
    /// position of its children.
    fn fold_level(&self, layer: &mut Vec<Shake256384Hash>) {
        let parents = layer.len() / 2;
        let mut index = 0;
        while index + 4 <= parents {
            let mut batch = self.template.clone();
            batch.absorb(std::array::from_fn(|way| {
                layer[2 * (index + way)].as_bytes().as_slice()
            }));
            batch.absorb(std::array::from_fn(|way| {
                layer[2 * (index + way) + 1].as_bytes().as_slice()
            }));
            for (way, digest) in batch.finish().into_iter().enumerate() {
                layer[index + way] = Shake256384Hash(digest);
            }
            index += 4;
        }
        while index < parents {
            let mut state = self.prefix;
            state.absorb(layer[2 * index].as_bytes());
            state.absorb(layer[2 * index + 1].as_bytes());
            layer[index] = Shake256384Hash(state.finish());
            index += 1;
        }
        layer.truncate(parents);
    }
}

fn size_groups(
    column_slices: &[&[BaseField]],
    lifting_log_size: u32,
) -> Vec<(u32, std::ops::Range<usize>)> {
    let mut groups = Vec::new();
    let mut start = 0;
    while start < column_slices.len() {
        let log_size = column_slices[start].len().ilog2();
        assert!(log_size <= lifting_log_size, "column exceeds lifted domain");
        let mut end = start + 1;
        while end < column_slices.len() && column_slices[end].len().ilog2() == log_size {
            end += 1;
        }
        groups.push((lifting_log_size - log_size, start..end));
        start = end;
    }
    groups
}

/// The bytes of one row, as `update_leaf` hashes them.
fn row_bytes(columns: &[&[BaseField]], row: usize, bytes: &mut [u8]) {
    for (cell, column) in bytes.chunks_exact_mut(4).zip(columns) {
        // SIMD arithmetic may encode zero as P. Match Column::at(), which
        // reduces packed lanes before a verifier hashes an opened value.
        cell.copy_from_slice(&BaseField::partial_reduce(column[row].0).0.to_le_bytes());
    }
}

/// The hash state after all columns below the tallest size, so that each leaf
/// only absorbs the tallest columns itself. The states match the lifted row map.
pub(super) struct ShakeLeaves<'a> {
    pub(super) tallest: Vec<&'a [BaseField]>,
    pub(super) tallest_shift: u32,
    pub(super) prefix: Vec<ShakeState>,
    pub(super) prefix_shift: u32,
}

impl<'a> ShakeLeaves<'a> {
    pub(super) fn new(columns: &[&'a Col<SimdBackend, BaseField>], lifting_log_size: u32) -> Self {
        let column_slices: Vec<&[BaseField]> =
            columns.iter().map(|column| column.as_slice()).collect();
        assert!(
            column_slices[0].len() >= 2,
            "A column must be of length >= 2."
        );
        let groups = size_groups(&column_slices, lifting_log_size);
        let (last, smaller) = groups.split_last().expect("there are columns");
        let mut prefix = vec![labelled_state(MERKLE_LEAF_LABEL); 2];
        let mut prefix_log = 1_u32;
        for (shift, group) in smaller {
            let log_size = lifting_log_size - shift;
            let ratio = log_size - prefix_log;
            let group_columns = &column_slices[group.clone()];
            let mut next = vec![ShakeState::default(); 1_usize << log_size];
            next.par_chunks_mut(4).enumerate().for_each_init(
                || vec![vec![0_u8; 4 * group_columns.len()]; 4],
                |buffers, (chunk, states)| {
                    let rows: [usize; 4] = std::array::from_fn(|way| 4 * chunk + way);
                    for (buffer, &row) in buffers.iter_mut().zip(&rows) {
                        row_bytes(group_columns, row, buffer);
                    }
                    let mut batch = ShakeBatch::new(
                        rows.map(|row| &prefix[((row >> (ratio + 1)) << 1) | (row & 1)]),
                    );
                    batch.absorb(std::array::from_fn(|way| buffers[way].as_slice()));
                    states.copy_from_slice(&batch.into_states());
                },
            );
            prefix = next;
            prefix_log = log_size;
        }
        let tallest_log = lifting_log_size - last.0;
        Self {
            tallest: column_slices[last.1.clone()].to_vec(),
            tallest_shift: last.0,
            prefix,
            prefix_shift: tallest_log - prefix_log,
        }
    }

    pub(super) fn source(&self, row: usize) -> usize {
        ((row >> (self.tallest_shift + 1)) << 1) | (row & 1)
    }

    pub(super) fn state(&self, source: usize) -> &ShakeState {
        &self.prefix[((source >> (self.prefix_shift + 1)) << 1) | (source & 1)]
    }

    /// The leaves of the rows from `first` on, with one set of salt words per leaf.
    fn fill_leaves(
        &self,
        first: usize,
        salts: Option<&[BaseField]>,
        leaves: &mut [Shake256384Hash],
    ) {
        let salt_words = salts.map_or(0, |_| LEAF_SALT_WORDS);
        let row_length = 4 * self.tallest.len();
        let mut buffers = vec![vec![0_u8; row_length + 4 * salt_words]; 4];
        let fill = |buffer: &mut [u8], row: usize| {
            row_bytes(&self.tallest, self.source(row), buffer);
            if let Some(salts) = salts {
                let words =
                    &salts[(row - first) * LEAF_SALT_WORDS..(row - first + 1) * LEAF_SALT_WORDS];
                for (cell, word) in buffer[row_length..].chunks_exact_mut(4).zip(words) {
                    cell.copy_from_slice(&word.0.to_le_bytes());
                }
            }
        };
        let mut chunks = leaves.chunks_exact_mut(4);
        let mut row = first;
        for chunk in &mut chunks {
            let rows: [usize; 4] = std::array::from_fn(|way| row + way);
            for (buffer, &row) in buffers.iter_mut().zip(&rows) {
                fill(buffer, row);
            }
            let mut batch = ShakeBatch::new(rows.map(|row| self.state(self.source(row))));
            batch.absorb(std::array::from_fn(|way| buffers[way].as_slice()));
            for (leaf, digest) in chunk.iter_mut().zip(batch.finish()) {
                *leaf = Shake256384Hash(digest);
            }
            row += 4;
        }
        for leaf in chunks.into_remainder() {
            fill(&mut buffers[0], row);
            let mut state = *self.state(self.source(row));
            state.absorb(&buffers[0]);
            *leaf = Shake256384Hash(state.finish());
            row += 1;
        }
    }
}
