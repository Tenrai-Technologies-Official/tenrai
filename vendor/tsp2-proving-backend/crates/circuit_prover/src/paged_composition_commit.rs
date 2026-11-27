use std::marker::PhantomData;
use std::path::Path;
use std::sync::{Arc, Mutex};

use num_traits::Zero;
use stwo::core::channel::MerkleChannel;
use stwo::core::circle::Coset;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::{CanonicCoset, CircleDomain, MAX_CIRCLE_DOMAIN_LOG_SIZE};
use stwo::core::utils::MaybeOwned;
use stwo::core::vcs::blake2_hash::Blake2sHasher;
use stwo::prover::backend::Column;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::fri::paged::PagedSecureSource;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleCoefficients, CircleEvaluation};
use stwo::prover::poly::twiddles::{TwiddleBuffer, TwiddleTree};
use stwo::prover::vcs_lifted::persistent::{
    MAX_VALUE_PAGE_ROWS, OodsWeightCache, PersistentLiftedMerkleTree, PersistentMerkleHashCodec,
    PersistentMerkleStorageBudget, PersistentMerkleTreeError,
};
use stwo::prover::{
    CommitmentSchemeProver, CommitmentTreeProver, CommitmentTreeStorageError,
    PagedCompositionCommitter, PagedCompositionEvaluation,
};
use stwo_constraint_framework::{
    TransactionInteractionStoreLayout, TransactionPrivateInteractionStore,
    TransactionPrivateInteractionStoreWriter,
};

use crate::persistent_preprocessed_tree::{evaluate_lde_block, static_column_lde_memory_plan};
use crate::witness::trace::PrivateTraceAttemptDirectory;

const PAGE_ROWS: usize = 1 << 14;
const SCRATCH_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub(crate) struct PrivateCompositionCommitBudget {
    pub maximum_working_bytes: usize,
    pub maximum_storage_bytes: u64,
    pub maximum_oods_weight_cache_bytes: usize,
}

#[derive(Clone, Copy, Debug)]
struct CommitPlan {
    working_bytes: usize,
    spool_bytes: u64,
    tree_bytes: u64,
    storage_bytes: u64,
}

/// Uses the existing IFFT, coefficient split, block FFT and PCS tree, one coordinate at a time.
pub(crate) struct PrivateCompositionCommitter<C: PersistentMerkleHashCodec> {
    context: [u8; 32],
    budget: PrivateCompositionCommitBudget,
    oods_weights: Arc<Mutex<OodsWeightCache>>,
    attempted: bool,
    merkle_cap_log_size: Option<u32>,
    codec: PhantomData<C>,
    // The scheme's external tree is borrowed from this proof-attempt lifetime.
    directory: PrivateTraceAttemptDirectory,
}

impl<C: PersistentMerkleHashCodec> PrivateCompositionCommitter<C> {
    pub(crate) fn new(
        destination: impl AsRef<Path>,
        context: [u8; 32],
        budget: PrivateCompositionCommitBudget,
        oods_weights: Arc<Mutex<OodsWeightCache>>,
    ) -> Result<Self, CommitmentTreeStorageError> {
        let directory = PrivateTraceAttemptDirectory::create(destination)?;
        Ok(Self {
            context,
            budget,
            oods_weights,
            attempted: false,
            merkle_cap_log_size: None,
            codec: PhantomData,
            directory,
        })
    }

    pub(crate) fn with_merkle_cap(
        mut self,
        log_size: u32,
    ) -> Result<Self, CommitmentTreeStorageError> {
        if log_size > MAX_CIRCLE_DOMAIN_LOG_SIZE || self.attempted {
            return Err(error("composition Merkle cap is outside the existing circle domain"));
        }
        self.merkle_cap_log_size = Some(log_size);
        Ok(self)
    }

    fn plan(
        &self,
        log_size: u32,
        config: PcsConfig,
        twiddles: &TwiddleTree<SimdBackend>,
    ) -> Result<CommitPlan, CommitmentTreeStorageError> {
        if self.attempted || !(2..=MAX_CIRCLE_DOMAIN_LOG_SIZE).contains(&log_size) {
            return Err(error("private composition committer has an invalid or consumed layout"));
        }
        let lde_log = (log_size - 1)
            .checked_add(config.fri_config.log_blowup_factor)
            .filter(|&log| {
                log <= MAX_CIRCLE_DOMAIN_LOG_SIZE && log <= config.trace_lifting_log_size
            })
            .ok_or_else(|| error("composition half exceeds its PCS domain"))?;
        if config.trace_lifting_log_size > MAX_CIRCLE_DOMAIN_LOG_SIZE
            || twiddles.root_coset
                != CanonicCoset::new(twiddles.root_coset.log_size + 1).circle_domain().half_coset
            || !CanonicCoset::new(lde_log)
                .circle_domain()
                .half_coset
                .is_doubling_of(twiddles.root_coset)
            || twiddles.itwiddles.len() < (1usize << (log_size - 1))
        {
            return Err(error(
                "composition twiddles do not cover its interpolation and PCS domains",
            ));
        }
        let weights = self.oods_weights.lock().map_err(storage_error)?;
        if weights.maximum_bytes() > self.budget.maximum_oods_weight_cache_bytes {
            return Err(error("shared OODS weight cache exceeds the composition working budget"));
        }
        drop(weights);
        let rows = 1usize << log_size;
        let coordinate_bytes =
            rows.checked_mul(4).ok_or_else(|| error("composition coordinate size overflows"))?;
        let shared_bytes = twiddles
            .twiddles
            .len()
            .checked_add(twiddles.itwiddles.len())
            .and_then(|count| count.checked_mul(4))
            .ok_or_else(|| error("composition twiddle size overflows"))?;
        // IFFT is in place. Extracted inverse twiddles are dropped before split_at_mid;
        // the split's right allocation is as large as those extracted twiddles.
        let interpolation_bytes = shared_bytes
            .checked_add(coordinate_bytes)
            .and_then(|bytes| bytes.checked_add(coordinate_bytes / 2))
            .ok_or_else(|| error("composition interpolation size overflows"))?;
        let lde_plan =
            static_column_lde_memory_plan(log_size - 1, twiddles).map_err(storage_error)?;
        let value_bytes = (1u64 << lde_log)
            .checked_mul(8 * 4)
            .ok_or_else(|| error("composition PCS value size overflows"))?;
        let metadata = value_bytes
            .div_ceil((MAX_VALUE_PAGE_ROWS * 4) as u64)
            .checked_mul(64)
            .and_then(|bytes| bytes.checked_add(2 * 1024 * 1024))
            .ok_or_else(|| error("composition PCS metadata size overflows"))?;
        let mut working_bytes = interpolation_bytes
            .max(lde_plan.working_bytes)
            .checked_add(
                usize::try_from(metadata)
                    .map_err(storage_error)?
                    .checked_mul(2)
                    .ok_or_else(|| error("composition metadata memory overflows"))?,
            )
            .and_then(|bytes| bytes.checked_add(SCRATCH_BYTES))
            .and_then(|bytes| bytes.checked_add(self.budget.maximum_oods_weight_cache_bytes))
            .ok_or_else(|| error("composition working memory overflows"))?;
        let spool_layout = coefficient_layout(log_size);
        let spool_bytes = spool_layout
            .encoded_size_bytes()
            .map_err(storage_error)?
            .checked_mul(2)
            .ok_or_else(|| error("composition coefficient storage size overflows"))?;
        let full_merkle_bytes = ((1u64 << (config.trace_lifting_log_size + 1)) - 1)
            .checked_mul(C::HASH_BYTES as u64)
            .ok_or_else(|| error("composition Merkle size overflows"))?;
        let (merkle_bytes, footprint) = if let Some(cap) = self.merkle_cap_log_size {
            let footprint = PersistentLiftedMerkleTree::<C>::cap_storage_footprint(
                &[lde_log; 8],
                config.trace_lifting_log_size,
                cap.min(config.trace_lifting_log_size),
            )
            .map_err(storage_error)?;
            working_bytes = working_bytes.max(
                shared_bytes
                    .checked_add(footprint.working_bytes)
                    .and_then(|bytes| {
                        bytes.checked_add(self.budget.maximum_oods_weight_cache_bytes)
                    })
                    .ok_or_else(|| error("composition Merkle working size overflows"))?,
            );
            (footprint.retained_layer_bytes, Some(footprint))
        } else {
            (full_merkle_bytes, None)
        };
        let tree_bytes = value_bytes
            .checked_add(merkle_bytes)
            .and_then(|bytes| bytes.checked_add(metadata))
            .ok_or_else(|| error("composition PCS storage size overflows"))?
            .max(footprint.map_or(0, |footprint| footprint.total_ssd_bytes));
        let storage_bytes = spool_bytes
            .checked_add(tree_bytes)
            .ok_or_else(|| error("composition private storage size overflows"))?;
        if working_bytes > self.budget.maximum_working_bytes {
            return Err(error(format!(
                "composition commit requires up to {working_bytes} working bytes; limit is {}",
                self.budget.maximum_working_bytes
            )));
        }
        if storage_bytes > self.budget.maximum_storage_bytes {
            return Err(error(format!(
                "composition coefficient spools and PCS require up to {storage_bytes} SSD bytes; \
                 limit is {}",
                self.budget.maximum_storage_bytes
            )));
        }
        Ok(CommitPlan { working_bytes, spool_bytes, tree_bytes, storage_bytes })
    }

    fn interpolate_to_spools(
        &self,
        mut evaluation: PagedCompositionEvaluation,
        binding: &[u8],
        twiddles: &TwiddleTree<SimdBackend>,
    ) -> Result<CoefficientSpools, CommitmentTreeStorageError> {
        let domain = evaluation.domain();
        let log_size = evaluation.log_size();
        let expansion = (0..=MAX_CIRCLE_DOMAIN_LOG_SIZE - log_size)
            .find(|&expansion| {
                let committed = CanonicCoset::new(log_size + expansion).circle_domain();
                CircleDomain::new(Coset::new(committed.half_coset.initial_index, log_size - 1))
                    == domain
            })
            .ok_or_else(|| error("composition source is not an admitted canonical subdomain"))?;
        if !CanonicCoset::new(log_size + expansion)
            .circle_domain()
            .half_coset
            .is_doubling_of(twiddles.root_coset)
        {
            return Err(error("composition subdomain is outside its admitted twiddle tower"));
        }
        let layout = coefficient_layout(log_size);
        let mut left = TransactionPrivateInteractionStoreWriter::begin(
            self.directory.path().join("left-coefficients"),
            spool_context(binding, 0),
            layout,
        )
        .map_err(storage_error)?;
        let mut right = TransactionPrivateInteractionStoreWriter::begin(
            self.directory.path().join("right-coefficients"),
            spool_context(binding, 1),
            layout,
        )
        .map_err(storage_error)?;
        for coordinate in 0..4 {
            let _span =
                tracing::info_span!("Interpolate private composition coordinate", coordinate)
                    .entered();
            let mut values = BaseColumn::zeros(1usize << log_size);
            let mut page = vec![
                SecureField::zero();
                PAGE_ROWS.min(evaluation.max_page_rows()).min(1usize << log_size)
            ];
            for start in (0..1usize << log_size).step_by(page.len()) {
                let count = page.len().min((1usize << log_size) - start);
                evaluation.read_qm31_page(start, &mut page[..count])?;
                for (target, value) in
                    values.as_mut_slice()[start..start + count].iter_mut().zip(&page)
                {
                    *target = value.to_m31_array()[coordinate];
                }
            }
            drop(page);
            let evaluation =
                CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::new(domain, values);
            let polynomial = if expansion == 0 {
                evaluation.interpolate_with_twiddles(twiddles)
            } else {
                let inverse = TwiddleTree {
                    root_coset: domain.half_coset,
                    twiddles: <Vec<u32> as TwiddleBuffer<BitReversedOrder>>::empty(),
                    itwiddles: twiddles
                        .itwiddles
                        .extract_subdomain_twiddles(log_size + expansion, log_size),
                };
                // `inverse` must be released before the half allocation in split_at_mid.
                evaluation.interpolate_with_twiddles(&inverse)
            };
            let (left_half, right_half) = polynomial.split_at_mid();
            write_coefficient_half(&mut left, coordinate, left_half)?;
            write_coefficient_half(&mut right, coordinate, right_half)?;
        }
        let mut spools = CoefficientSpools { left: None, right: None, half_log_size: log_size - 1 };
        spools.left = Some(left.finish().map_err(storage_error)?);
        spools.right = Some(right.finish().map_err(storage_error)?);
        Ok(spools)
    }
}

impl<C, MC> PagedCompositionCommitter<SimdBackend, MC> for PrivateCompositionCommitter<C>
where
    C: PersistentMerkleHashCodec,
    MC: MerkleChannel<H = C::MerkleHasher>,
    SimdBackend: stwo::prover::backend::BackendForChannel<MC>,
{
    fn validate(
        &self,
        log_size: u32,
        config: PcsConfig,
        twiddles: &TwiddleTree<SimdBackend>,
    ) -> Result<(), CommitmentTreeStorageError> {
        self.plan(log_size, config, twiddles).map(|_| ())
    }

    fn commit(
        &mut self,
        evaluation: PagedCompositionEvaluation,
        scheme: &mut CommitmentSchemeProver<'_, SimdBackend, MC>,
        channel: &mut MC::C,
    ) -> Result<(), CommitmentTreeStorageError> {
        let log_size = evaluation.log_size();
        let plan = self.plan(log_size, scheme.config, scheme.twiddles)?;
        if scheme.trees.is_empty() {
            return Err(error("composition must follow committed trace trees"));
        }
        self.attempted = true;
        tracing::debug!(
            working_bytes = plan.working_bytes,
            spool_bytes = plan.spool_bytes,
            tree_bytes = plan.tree_bytes,
            storage_bytes = plan.storage_bytes,
            "Private composition resource admission"
        );
        let tree_index = scheme.trees.len();
        let binding = composition_binding::<C>(self.context, log_size, scheme.config, tree_index);
        let spools = self.interpolate_to_spools(evaluation, &binding, scheme.twiddles)?;
        let tree = persist_spools::<C>(
            self.directory.path().join("pcs"),
            &binding,
            &spools,
            scheme.config,
            scheme.twiddles,
            self.merkle_cap_log_size,
            PersistentMerkleStorageBudget {
                max_working_bytes: self.budget.maximum_working_bytes,
                max_ssd_bytes: self.budget.maximum_storage_bytes - plan.spool_bytes,
            },
        )?;
        spools.remove()?;
        let mut reader = tree.open_value_reader_for_tree(tree_index).map_err(storage_error)?;
        reader.set_shared_oods_weight_cache(Arc::clone(&self.oods_weights));
        let commitment =
            CommitmentTreeProver::<SimdBackend, MC>::from_external_storage(Box::new(tree))?;
        scheme.commit_tree(MaybeOwned::Owned(commitment), channel);
        scheme.attach_paged_lde(tree_index, Box::new(reader))?;
        Ok(())
    }
}

struct CoefficientSpools {
    left: Option<TransactionPrivateInteractionStore>,
    right: Option<TransactionPrivateInteractionStore>,
    half_log_size: u32,
}

impl CoefficientSpools {
    fn polynomial(
        &self,
        column: usize,
    ) -> Result<CircleCoefficients<SimdBackend>, CommitmentTreeStorageError> {
        if column >= 8 {
            return Err(error("composition coefficient column is outside its layout"));
        }
        let store = if column < 4 { self.left.as_ref() } else { self.right.as_ref() }
            .ok_or_else(|| error("composition coefficient store is unavailable"))?;
        let column = column % 4;
        let mut coefficients = BaseColumn::zeros(1usize << self.half_log_size);
        let mut offset = 0usize;
        for page in 0..store.page_count(column).map_err(storage_error)? {
            for packed in store.read_page(column, page).map_err(storage_error)? {
                for value in packed.to_m31_array() {
                    if offset < coefficients.len() {
                        coefficients.as_mut_slice()[offset] = value;
                        offset += 1;
                    } else if value != BaseField::zero() {
                        return Err(error("composition coefficient packing has nonzero padding"));
                    }
                }
            }
        }
        if offset != coefficients.len() {
            return Err(error("composition coefficient pages are incomplete"));
        }
        Ok(CircleCoefficients::new(coefficients))
    }

    fn remove(mut self) -> Result<(), CommitmentTreeStorageError> {
        if let Some(store) = self.left.take() {
            store.remove().map_err(storage_error)?;
        }
        if let Some(store) = self.right.take() {
            store.remove().map_err(storage_error)?;
        }
        Ok(())
    }
}

impl Drop for CoefficientSpools {
    fn drop(&mut self) {
        for store in [self.left.take(), self.right.take()].into_iter().flatten() {
            if let Err(error) = store.remove() {
                tracing::warn!(%error, "Composition coefficient cleanup failed");
            }
        }
    }
}

fn write_coefficient_half(
    writer: &mut TransactionPrivateInteractionStoreWriter,
    column: usize,
    polynomial: CircleCoefficients<SimdBackend>,
) -> Result<(), CommitmentTreeStorageError> {
    writer
        .write_column(column, |writer| {
            let coefficients = polynomial.coeffs.as_slice();
            for block in coefficients.chunks(PAGE_ROWS * 4) {
                let values = block
                    .chunks(4)
                    .map(|values| {
                        SecureField::from_m31_array(std::array::from_fn(|index| {
                            values.get(index).copied().unwrap_or_else(BaseField::zero)
                        }))
                    })
                    .collect::<Vec<_>>();
                writer.write_page(&values)?;
            }
            Ok(())
        })
        .map_err(storage_error)
}

fn persist_spools<C: PersistentMerkleHashCodec>(
    destination: impl AsRef<Path>,
    binding: &[u8],
    spools: &CoefficientSpools,
    config: PcsConfig,
    twiddles: &TwiddleTree<SimdBackend>,
    cap: Option<u32>,
    budget: PersistentMerkleStorageBudget,
) -> Result<PersistentLiftedMerkleTree<C>, CommitmentTreeStorageError> {
    let logs = vec![spools.half_log_size + config.fri_config.log_blowup_factor; 8];
    let mut current_column = 0usize;
    let mut next_row = 0usize;
    let mut polynomial = None;
    let mut block: Option<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>> = None;
    let mut block_index = usize::MAX;
    let mut source_error = None;
    let fill = |column, row| {
        let result = (|| -> Result<BaseField, CommitmentTreeStorageError> {
            if column != current_column || row != next_row {
                return Err(error("composition PCS must consume halves in original column order"));
            }
            if polynomial.is_none() {
                polynomial = Some(spools.polynomial(column)?);
            }
            let coefficients = polynomial.as_ref().expect("loaded coefficient spool");
            let rows = 1usize << coefficients.log_size();
            let wanted_block = row / rows;
            if wanted_block != block_index {
                block = None;
                block = Some(
                    evaluate_lde_block(
                        coefficients,
                        config.fri_config.log_blowup_factor,
                        twiddles,
                        wanted_block,
                    )
                    .map_err(storage_error)?,
                );
                block_index = wanted_block;
            }
            let value =
                block.as_ref().expect("evaluated composition LDE block").values.at(row % rows);
            next_row += 1;
            if next_row == 1usize << logs[column] {
                block = None;
                polynomial = None;
                block_index = usize::MAX;
                next_row = 0;
                current_column += 1;
            }
            Ok(value)
        })();
        result.map_err(|error| {
            source_error = Some(error);
            PersistentMerkleTreeError::InvalidFormat("composition coefficient source failed")
        })
    };
    let tree = if let Some(cap) = cap {
        PersistentLiftedMerkleTree::<C>::write_from_rows_with_cap(
            destination,
            binding,
            &logs,
            config.trace_lifting_log_size,
            cap.min(config.trace_lifting_log_size),
            budget,
            fill,
        )
    } else {
        PersistentLiftedMerkleTree::<C>::write_from_rows(
            destination,
            binding,
            &logs,
            config.trace_lifting_log_size,
            fill,
        )
    };
    if let Some(error) = source_error {
        return Err(error);
    }
    tree.map_err(storage_error)
}

fn coefficient_layout(log_size: u32) -> TransactionInteractionStoreLayout {
    TransactionInteractionStoreLayout {
        row_count: (1usize << (log_size - 1)).div_ceil(4),
        column_count: 4,
        page_values: PAGE_ROWS,
    }
}

fn composition_binding<C: PersistentMerkleHashCodec>(
    context: [u8; 32],
    log_size: u32,
    config: PcsConfig,
    tree: usize,
) -> Vec<u8> {
    let mut binding = Vec::from(b"TSP2/PRIVATE-COMPOSITION-PCS/V1".as_slice());
    binding.extend_from_slice(&(C::IDENTIFIER.len() as u64).to_le_bytes());
    binding.extend_from_slice(C::IDENTIFIER);
    binding.extend_from_slice(&context);
    for value in [
        log_size,
        config.trace_lifting_log_size,
        config.preprocessed_lifting_log_size,
        config.fri_config.pow_bits,
        config.fri_config.log_blowup_factor,
        config.fri_config.log_last_layer_degree_bound,
        config.fri_config.fold_step,
    ] {
        binding.extend_from_slice(&value.to_le_bytes());
    }
    binding.extend_from_slice(&(config.fri_config.n_queries as u64).to_le_bytes());
    binding.extend_from_slice(&(tree as u64).to_le_bytes());
    binding
}

fn spool_context(binding: &[u8], side: u8) -> [u8; 32] {
    let mut hasher = Blake2sHasher::new();
    hasher.update(b"TSP2/PRIVATE-COMPOSITION-COEFFICIENTS/V1");
    hasher.update(binding);
    hasher.update(&[side]);
    hasher.finalize().0
}

fn error(message: impl Into<String>) -> CommitmentTreeStorageError {
    CommitmentTreeStorageError::new(message)
}
fn storage_error(error: impl std::fmt::Display) -> CommitmentTreeStorageError {
    self::error(error.to_string())
}

#[cfg(test)]
mod tests {
    use stwo::core::channel::Channel;
    use stwo::core::fri::FriConfig;
    use stwo::core::vcs_lifted::blake2_merkle::Blake2sM31MerkleChannel;
    use stwo::prover::poly::circle::PolyOps;
    use stwo::prover::vcs_lifted::persistent::Blake2sPersistentMerkleCodec;
    use stwo::prover::{
        CompositionPageLimits, DomainEvaluationAccumulator, EvaluationMode,
        PagedDomainEvaluationAccumulator,
    };

    use super::*;
    use crate::private_proof_pages::PrivateProofPageStorage;

    fn directory() -> tempfile::TempDir {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/composition-commit-tests");
        std::fs::create_dir_all(&root).unwrap();
        tempfile::Builder::new().prefix("case-").tempdir_in(root).unwrap()
    }

    fn budget() -> PrivateCompositionCommitBudget {
        PrivateCompositionCommitBudget {
            maximum_working_bytes: 32 * 1024 * 1024,
            maximum_storage_bytes: 32 * 1024 * 1024,
            maximum_oods_weight_cache_bytes: 0,
        }
    }

    fn values(rows: usize) -> Vec<SecureField> {
        (0..rows)
            .map(|row| {
                SecureField::from_m31_array(std::array::from_fn(|coordinate| {
                    BaseField::from((row as u32 + 1).pow(2) + coordinate as u32 * (row as u32 + 7))
                }))
            })
            .collect()
    }

    fn evaluation(root: &Path, log: u32, expansion: u32) -> PagedCompositionEvaluation {
        let mut storage = PrivateProofPageStorage::new(root, [37; 32], 16 * 1024 * 1024).unwrap();
        let mut accumulator = PagedDomainEvaluationAccumulator::new::<SimdBackend>(
            SecureField::from(7),
            log,
            1,
            EvaluationMode::SubDomain { log_expansion: expansion },
            &mut storage,
            CompositionPageLimits {
                max_page_rows: 16,
                max_working_bytes: 1024 * 1024,
                max_storage_bytes: 16 * 1024 * 1024,
            },
        )
        .unwrap();
        let source = values(1usize << log);
        accumulator
            .accumulate_component(log, 1, 16, &mut |_, start, output| {
                output.copy_from_slice(&source[start..start + output.len()]);
                Ok(())
            })
            .unwrap();
        accumulator.finalize().unwrap()
    }

    fn seed_scheme(
        scheme: &mut CommitmentSchemeProver<'_, SimdBackend, Blake2sM31MerkleChannel>,
        channel: &mut <Blake2sM31MerkleChannel as MerkleChannel>::C,
    ) {
        let mut builder = scheme.tree_builder();
        builder.extend_polys([CircleCoefficients::new(BaseColumn::zeros(16))]);
        builder.commit(channel);
    }

    #[test]
    fn paged_composition_commit_matches_resident_halves_root_decommitment_and_transcript() {
        type MC = Blake2sM31MerkleChannel;
        for (log, blowup, expansion) in
            [(6, 1, 0), (6, 1, 1), (6, 1, 2), (6, 2, 0), (6, 2, 1), (6, 2, 2), (12, 1, 1)]
        {
            let scratch = directory();
            let config = PcsConfig::from_fri_and_lifting_size(
                FriConfig::new(0, 0, blowup, 1, 1),
                log + blowup + expansion,
            );
            let twiddles = SimdBackend::precompute_twiddles(
                CanonicCoset::new(config.trace_lifting_log_size).circle_domain().half_coset,
            );
            let mut resident = DomainEvaluationAccumulator::<SimdBackend>::new(
                SecureField::from(7),
                log,
                1,
                EvaluationMode::SubDomain { log_expansion: expansion },
            );
            let [column] = resident.columns([(log, 1)]);
            for (row, value) in values(1usize << log).into_iter().enumerate() {
                column.col.set(row, value);
            }
            let polynomial = resident.finalize(&twiddles);
            let mut resident_channel = <MC as MerkleChannel>::C::default();
            let mut resident_scheme =
                CommitmentSchemeProver::<SimdBackend, MC>::new(config, &twiddles);
            seed_scheme(&mut resident_scheme, &mut resident_channel);
            let (left, right) = polynomial.split_at_mid();
            let mut builder = resident_scheme.tree_builder();
            builder.extend_polys(left.into_coordinate_polys());
            builder.extend_polys(right.into_coordinate_polys());
            builder.commit(&mut resident_channel);

            let mut actual_channel = <MC as MerkleChannel>::C::default();
            let mut actual_scheme =
                CommitmentSchemeProver::<SimdBackend, MC>::new(config, &twiddles);
            seed_scheme(&mut actual_scheme, &mut actual_channel);
            let committer = PrivateCompositionCommitter::<Blake2sPersistentMerkleCodec>::new(
                scratch.path().join("commit"),
                [91; 32],
                budget(),
                Arc::new(Mutex::new(OodsWeightCache::new(0))),
            )
            .unwrap();
            let mut committer = if expansion == 2 || log == 12 {
                committer.with_merkle_cap(3).unwrap()
            } else {
                committer
            };
            <PrivateCompositionCommitter<Blake2sPersistentMerkleCodec> as PagedCompositionCommitter<SimdBackend, MC>>::validate(
                    &committer, log, config, &twiddles,
                ).unwrap();
            committer
                .commit(
                    evaluation(&scratch.path().join("pages"), log, expansion),
                    &mut actual_scheme,
                    &mut actual_channel,
                )
                .unwrap();
            assert_eq!(actual_scheme.roots().0, resident_scheme.roots().0);
            assert_eq!(actual_channel.draw_secure_felt(), resident_channel.draw_secure_felt());
            let queries = [0, 1, 7, (1usize << config.trace_lifting_log_size) - 1];
            let (actual_values, actual_decommitment) =
                actual_scheme.trees.last().unwrap().decommit(&queries).unwrap();
            let (resident_values, resident_decommitment) =
                resident_scheme.trees.last().unwrap().decommit(&queries).unwrap();
            assert_eq!(actual_values, resident_values);
            assert_eq!(
                actual_decommitment.decommitment.hash_witness,
                resident_decommitment.decommitment.hash_witness
            );
            assert_eq!(
                actual_decommitment.aux.all_node_values,
                resident_decommitment.aux.all_node_values
            );
            assert!(!committer.directory.path().join("left-coefficients").exists());
            assert!(!committer.directory.path().join("right-coefficients").exists());
            assert!(committer.directory.path().join("pcs").exists());
            let committed_path = committer.directory.path().to_owned();
            drop(actual_scheme);
            drop(committer);
            assert!(!committed_path.exists());
        }
    }

    #[test]
    fn coefficient_spool_corruption_never_publishes_composition_pcs() {
        let scratch = directory();
        let config = PcsConfig::from_fri_and_lifting_size(FriConfig::new(0, 0, 1, 1, 1), 7);
        let twiddles =
            SimdBackend::precompute_twiddles(CanonicCoset::new(7).circle_domain().half_coset);
        let committer = PrivateCompositionCommitter::<Blake2sPersistentMerkleCodec>::new(
            scratch.path().join("commit"),
            [93; 32],
            budget(),
            Arc::new(Mutex::new(OodsWeightCache::new(0))),
        )
        .unwrap();
        let spools = committer
            .interpolate_to_spools(
                evaluation(&scratch.path().join("pages"), 6, 1),
                b"corruption-test",
                &twiddles,
            )
            .unwrap();
        let file = committer.directory.path().join("left-coefficients/column-000000.bin");
        let mut data = std::fs::read(&file).unwrap();
        *data.last_mut().unwrap() ^= 1;
        std::fs::write(file, data).unwrap();
        let destination = committer.directory.path().join("rejected-pcs");
        assert!(
            persist_spools::<Blake2sPersistentMerkleCodec>(
                &destination,
                b"corruption-test",
                &spools,
                config,
                &twiddles,
                None,
                PersistentMerkleStorageBudget {
                    max_working_bytes: 32 * 1024 * 1024,
                    max_ssd_bytes: 32 * 1024 * 1024
                },
            )
            .is_err()
        );
        assert!(!destination.exists());
    }

    #[test]
    fn composition_resource_preflight_rejects_before_coefficient_or_pcs_writes() {
        let scratch = directory();
        let config = PcsConfig::from_fri_and_lifting_size(FriConfig::new(0, 0, 1, 1, 1), 7);
        let twiddles =
            SimdBackend::precompute_twiddles(CanonicCoset::new(7).circle_domain().half_coset);
        for (index, budget) in [
            PrivateCompositionCommitBudget { maximum_working_bytes: 1, ..budget() },
            PrivateCompositionCommitBudget { maximum_storage_bytes: 1, ..budget() },
        ]
        .into_iter()
        .enumerate()
        {
            let committer = PrivateCompositionCommitter::<Blake2sPersistentMerkleCodec>::new(
                scratch.path().join(format!("rejected-{index}")),
                [94; 32],
                budget,
                Arc::new(Mutex::new(OodsWeightCache::new(0))),
            )
            .unwrap();
            assert!(committer.plan(6, config, &twiddles).is_err());
            assert_eq!(std::fs::read_dir(committer.directory.path()).unwrap().count(), 0);
        }
    }
}
