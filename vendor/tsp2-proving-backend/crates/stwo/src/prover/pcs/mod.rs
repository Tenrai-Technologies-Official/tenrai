use std::array;
use std::collections::BTreeMap;

use hashbrown::HashMap;
use itertools::Itertools;
#[cfg(feature = "parallel")]
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use num_traits::Zero;
use thiserror::Error;
use tracing::{Level, info, span};

use super::ProvingError;
use crate::core::ColumnVec;
use crate::core::channel::{Channel, MerkleChannel};
use crate::core::circle::CirclePoint;
use crate::core::fields::m31::BaseField;
use crate::core::fields::qm31::SecureField;
use crate::core::pcs::quotients::{
    BatchingCoefficients, CommitmentSchemeProof, CommitmentSchemeProofAux,
    ExtendedCommitmentSchemeProof, PointSample, build_samples_with_randomness_and_periodicity,
    draw_independent_coefficients,
};
use crate::core::pcs::utils::prepare_preprocessed_query_positions;
use crate::core::pcs::{PcsConfig, PcsHardening, PcsHardeningNonces, TreeSubspan, TreeVec};
use crate::core::poly::circle::CanonicCoset;
use crate::core::utils::MaybeOwned;
use crate::core::vcs_lifted::hasher::Hasher;
use crate::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use crate::core::vcs_lifted::verifier::ExtendedMerkleDecommitmentLifted;
use crate::prover::air::component_prover::{Poly, Trace, WeightsHashMap};
use crate::prover::backend::{Backend, BackendForChannel, Col, Column};
use crate::prover::fri::paged::PagedSecureSource;
use crate::prover::fri::{FriDecommitResult, FriProver};
use crate::prover::mempool::BaseColumnPool;
use crate::prover::pcs::quotient_ops::{
    PagedLdeColumns, PagedLdeColumnsError, compute_fri_quotients, compute_fri_quotients_paged,
};
use crate::prover::poly::BitReversedOrder;
use crate::prover::poly::circle::{CircleCoefficients, CircleEvaluation};
use crate::prover::poly::twiddles::TwiddleTree;
use crate::prover::secure_column::SecureColumnByCoords;
use crate::prover::vcs_lifted::ops::LeafSalt;
use crate::prover::vcs_lifted::ops::MerkleOpsLifted;
use crate::prover::vcs_lifted::prover::{MerkleProverLifted, SaltSource};

/// Gives the salt of each tree that must hide its leaves, by tree index.
pub trait TreeSalts: Send + Sync {
    fn for_tree(&self, tree_index: usize) -> Option<std::sync::Arc<dyn LeafSalt>>;
}

pub mod direct_quotient_pages;
pub mod quotient_ops;

/// Stores the existing FRI layers outside the resident PCS buffers.
/// Implementations must preserve the FRI transcript, query PoW and proof encoding.
pub trait PagedFriCommitment<MC: MerkleChannel> {
    fn validate(&self, config: PcsConfig) -> Result<(), CommitmentTreeStorageError>;

    fn prove(
        &mut self,
        source: &mut dyn PagedSecureSource,
        channel: &mut MC::C,
        config: PcsConfig,
    ) -> Result<(u64, FriDecommitResult<MC::H>), CommitmentTreeStorageError>;
}

/// Failure while reading an externally stored commitment tree.
///
/// The in-memory tree path cannot produce this error. File-backed callers use
/// it to fail the proof instead of silently substituting unverified data.
#[derive(Debug, Error)]
#[error("external commitment tree storage failed: {0}")]
pub struct CommitmentTreeStorageError(pub String);

impl CommitmentTreeStorageError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Merkle storage for one committed polynomial tree.
///
/// The PCS still owns the polynomials used for OODS and quotient construction.
/// This trait only supplies the commitment root and transcript-selected
/// decommitments, so an immutable public tree can keep its Merkle layers and
/// LDE values outside RAM without changing the commitment or proof grammar.
pub trait CommitmentTreeStorage<H: MerkleHasherLifted>: Send + Sync {
    fn root(&self) -> H::Hash;

    fn lifting_log_size(&self) -> u32;

    fn column_log_sizes(&self) -> &[u32];

    fn decommit(
        &self,
        query_positions: &[usize],
    ) -> Result<
        (ColumnVec<Vec<BaseField>>, ExtendedMerkleDecommitmentLifted<H>),
        CommitmentTreeStorageError,
    >;
}

enum CommitmentTreeCommitment<B, H>
where
    B: Backend + MerkleOpsLifted<H>,
    H: MerkleHasherLifted,
{
    InMemory(MerkleProverLifted<B, H>),
    External(Box<dyn CommitmentTreeStorage<H>>),
}

type PagedLdeSources = BTreeMap<usize, Box<dyn PagedLdeColumns>>;

/// Multiplexes verified persisted LDE sources with the resident trees.
struct AttachedPagedLdeSource<'a, B: Backend> {
    sources: &'a mut PagedLdeSources,
    in_memory: TreeVec<ColumnVec<&'a Col<B, BaseField>>>,
}

impl<B: Backend> PagedLdeColumns for AttachedPagedLdeSource<'_, B> {
    fn tree_index(&self) -> usize {
        *self.sources.first_key_value().expect("at least one paged tree is attached").0
    }

    fn column_log_sizes(&self) -> &[u32] {
        self.sources
            .first_key_value()
            .expect("at least one paged tree is attached")
            .1
            .column_log_sizes()
    }

    fn read_page(
        &mut self,
        tree_index: usize,
        column_index: usize,
        rows: std::ops::Range<usize>,
    ) -> Result<Vec<BaseField>, PagedLdeColumnsError> {
        if let Some(source) = self.sources.get_mut(&tree_index) {
            return source.read_page(tree_index, column_index, rows);
        }
        let column = self.in_memory.get(tree_index).and_then(|tree| tree.get(column_index)).ok_or(
            PagedLdeColumnsError::Layout("in-memory tree is missing a paged quotient column"),
        )?;
        if rows.start > rows.end || rows.end > column.len() {
            return Err(PagedLdeColumnsError::Layout(
                "in-memory quotient page is outside its column domain",
            ));
        }
        Ok(rows.map(|row| column.at(row)).collect())
    }

    fn evaluate_oods_point(
        &mut self,
        tree_index: usize,
        column_index: usize,
        point: CirclePoint<SecureField>,
    ) -> Result<SecureField, PagedLdeColumnsError> {
        self.sources
            .get_mut(&tree_index)
            .ok_or(PagedLdeColumnsError::Layout("the selected PCS tree has no paged OODS source"))?
            .evaluate_oods_point(tree_index, column_index, point)
    }
}

impl<B, H> CommitmentTreeCommitment<B, H>
where
    B: Backend + MerkleOpsLifted<H>,
    H: MerkleHasherLifted,
{
    fn root(&self) -> H::Hash {
        match self {
            Self::InMemory(tree) => tree.root(),
            Self::External(tree) => tree.root(),
        }
    }

    fn lifting_log_size(&self) -> u32 {
        match self {
            Self::InMemory(tree) => tree.height(),
            Self::External(tree) => tree.lifting_log_size(),
        }
    }

    fn decommit(
        &self,
        query_positions: &[usize],
        columns: Vec<&Col<B, BaseField>>,
    ) -> Result<
        (ColumnVec<Vec<BaseField>>, ExtendedMerkleDecommitmentLifted<H>),
        CommitmentTreeStorageError,
    > {
        match self {
            Self::InMemory(tree) => Ok(tree.decommit(query_positions, columns)),
            Self::External(tree) => tree.decommit(query_positions),
        }
    }
}

/// The prover side of a FRI polynomial commitment scheme. See [super].
pub struct CommitmentSchemeProver<'a, B: BackendForChannel<MC>, MC: MerkleChannel> {
    pub trees: TreeVec<MaybeOwned<'a, CommitmentTreeProver<B, MC>>>,
    pub config: PcsConfig,
    pub twiddles: &'a TwiddleTree<B>,
    pub store_polynomials_coefficients: bool,
    /// Lowest Merkle levels each new tree leaves out of memory.
    pub merkle_omitted_levels: u32,
    /// Salts for the trees whose leaves must hide their values.
    pub tree_salts: Option<std::sync::Arc<dyn TreeSalts>>,
    /// Pre-allocated base field column pool for polynomial evaluation during commit.
    pub base_column_pool: MaybeOwned<'a, BaseColumnPool<B>>,
    /// Rounds of a hardened profile; the default adds none.
    pub hardening: PcsHardening,
    paged_lde: PagedLdeSources,
}
impl<'a, B: BackendForChannel<MC>, MC: MerkleChannel> CommitmentSchemeProver<'a, B, MC> {
    /// Creates a new empty commitment scheme prover with the given configuration and twiddles. The
    /// commitment scheme does not store the polynomials coefficients by default.
    pub fn new(config: PcsConfig, twiddles: &'a TwiddleTree<B>) -> Self {
        CommitmentSchemeProver {
            trees: TreeVec::default(),
            config,
            twiddles,
            store_polynomials_coefficients: false,
            merkle_omitted_levels: 0,
            tree_salts: None,
            base_column_pool: MaybeOwned::Owned(BaseColumnPool::new()),
            hardening: PcsHardening::default(),
            paged_lde: PagedLdeSources::new(),
        }
    }

    pub fn with_memory_pool(
        config: PcsConfig,
        twiddles: &'a TwiddleTree<B>,
        base_column_pool: &'a BaseColumnPool<B>,
    ) -> Self {
        CommitmentSchemeProver {
            trees: TreeVec::default(),
            config,
            twiddles,
            store_polynomials_coefficients: false,
            merkle_omitted_levels: 0,
            tree_salts: None,
            base_column_pool: MaybeOwned::Borrowed(base_column_pool),
            hardening: PcsHardening::default(),
            paged_lde: PagedLdeSources::new(),
        }
    }

    /// Sets the commitment scheme to store the polynomials coefficients starting from the next
    /// commit.
    pub const fn set_store_polynomials_coefficients(&mut self) {
        self.store_polynomials_coefficients = true;
    }

    /// Evaluates the given polynomials, commits them into a Merkle tree, mixes the root into
    /// the channel, and appends the resulting tree to the scheme.
    ///
    /// [`PcsConfig::lifting_log_size`] gives the tree its height by index: the first tree
    /// committed is the preprocessed one, every later one a trace tree.
    fn commit(&mut self, polynomials: ColumnVec<CircleCoefficients<B>>, channel: &mut MC::C) {
        let _span = span!(Level::INFO, "Commitment").entered();
        let lifting_log_size = self.config.lifting_log_size(self.trees.len());
        let salt = self.tree_salts.as_ref().and_then(|salts| salts.for_tree(self.trees.len()));
        let tree = CommitmentTreeProver::new_salted(
            polynomials,
            self.config.fri_config.log_blowup_factor,
            self.twiddles,
            self.store_polynomials_coefficients,
            lifting_log_size,
            &self.base_column_pool,
            self.merkle_omitted_levels,
            salt.map(SaltSource),
        );
        MC::mix_hash(channel, tree.commitment_root());
        self.trees.push(MaybeOwned::Owned(tree));
    }

    /// Appends an externally constructed [`CommitmentTreeProver`] to the scheme and mixes its
    /// Merkle root into the channel. Accepts both owned and borrowed trees.
    pub fn commit_tree(
        &mut self,
        tree: MaybeOwned<'a, CommitmentTreeProver<B, MC>>,
        channel: &mut MC::C,
    ) {
        MC::mix_hash(channel, tree.commitment_root());
        self.trees.push(tree);
    }

    pub fn tree_builder(&mut self) -> TreeBuilder<'_, 'a, B, MC> {
        TreeBuilder { tree_index: self.trees.len(), commitment_scheme: self, polys: Vec::default() }
    }

    pub fn roots(&self) -> TreeVec<<MC::H as Hasher>::Hash> {
        self.trees.as_ref().map(|tree| tree.commitment_root())
    }

    pub fn polynomials(&self) -> TreeVec<ColumnVec<&Poly<B>>> {
        self.trees.as_ref().map(|tree| tree.polynomials.iter().collect())
    }

    pub fn evaluations(
        &self,
    ) -> TreeVec<ColumnVec<&CircleEvaluation<B, BaseField, BitReversedOrder>>> {
        self.trees.as_ref().map(|tree| tree.polynomials.iter().map(|poly| &poly.evals).collect())
    }

    pub fn trace(&self) -> Trace<'_, B> {
        let polys = self.polynomials();
        let externally_backed_preprocessed = self
            .trees
            .get(0)
            .is_some_and(|tree| tree.uses_external_storage() && !tree.has_resident_polynomials());
        Trace { polys, externally_backed_preprocessed }
    }

    /// Attaches the LDE source for one already committed, externally verified
    /// PCS tree.
    ///
    /// The source's explicit tree binding, its column layout, and the tree's
    /// external commitment boundary are all checked before it can serve OODS
    /// or quotient data.
    pub fn attach_paged_lde(
        &mut self,
        tree_index: usize,
        source: Box<dyn PagedLdeColumns>,
    ) -> Result<(), CommitmentTreeStorageError> {
        if self.paged_lde.contains_key(&tree_index) {
            return Err(CommitmentTreeStorageError::new(
                "a paged LDE source is already attached for this PCS tree",
            ));
        }
        if source.tree_index() != tree_index {
            return Err(CommitmentTreeStorageError::new(
                "paged LDE source is bound to a different PCS tree",
            ));
        }
        let tree = self.trees.get(tree_index).ok_or_else(|| {
            CommitmentTreeStorageError::new(
                "cannot attach a paged source before its PCS tree is committed",
            )
        })?;
        if !matches!(&tree.commitment, CommitmentTreeCommitment::External(_)) {
            return Err(CommitmentTreeStorageError::new(
                "a paged LDE source requires verified external Merkle storage",
            ));
        }
        if source.column_log_sizes() != tree.column_log_sizes() {
            return Err(CommitmentTreeStorageError::new(
                "paged LDE source layout does not match its PCS tree",
            ));
        }
        self.paged_lde.insert(tree_index, source);
        Ok(())
    }

    /// Compatibility entry point for the persistent preprocessed tree.
    pub fn attach_preprocessed_paged_lde(
        &mut self,
        source: Box<dyn PagedLdeColumns>,
    ) -> Result<(), CommitmentTreeStorageError> {
        self.attach_paged_lde(0, source)
    }

    /// Computes the barycentric weights for every (column size, sampled point) pair, on buffers
    /// taken from [`Self::base_column_pool`]. The buffers are returned to the pool by
    /// [`Self::compute_samples()`].
    pub fn build_weights_hash_map(
        &self,
        sampled_points: &TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>>,
        max_log_size: u32,
    ) -> WeightsHashMap<B> {
        self.build_resident_weights_hash_map(sampled_points, max_log_size, &self.paged_lde)
    }

    fn build_resident_weights_hash_map(
        &self,
        sampled_points: &TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>>,
        max_log_size: u32,
        paged_sources: &PagedLdeSources,
    ) -> WeightsHashMap<B> {
        let weights_dashmap = WeightsHashMap::<B>::new();

        for (tree_index, (tree, tree_points)) in
            self.trees.iter().zip_eq(sampled_points.iter()).enumerate()
        {
            if tree.column_log_sizes().len() != tree_points.len() {
                panic!("sampled-point layout does not match the committed column layout");
            }
            if paged_sources.contains_key(&tree_index) {
                continue;
            }
            for (&log_size, points) in tree.column_log_sizes().iter().zip_eq(tree_points.iter()) {
                let compute_weights = |(log_size, point): (u32, CirclePoint<SecureField>)| {
                    weights_dashmap.entry((log_size, point)).or_insert_with(|| {
                    let buffer = SecureColumnByCoords {
                        columns: array::from_fn(|_| self.base_column_pool.take_or_alloc(log_size)),
                    };
                    CircleEvaluation::<B, BaseField, BitReversedOrder>::barycentric_weights_into(
                        CanonicCoset::new(log_size),
                        point,
                        buffer,
                    )
                });
                };

                // For each sample point, compute the weights needed to evaluate the polynomial at
                // the folded sample point.
                // TODO(Leo): the computation `point.repeated_double(max_log_size - log_size)` is
                // likely repeated a bunch of times in a typical flat air. Consider moving it
                // outside the loop.
                #[cfg(not(feature = "parallel"))]
                points.iter().for_each(|&point| {
                    compute_weights((log_size, point.repeated_double(max_log_size - log_size)))
                });

                #[cfg(feature = "parallel")]
                points.par_iter().for_each(|&point| {
                    compute_weights((log_size, point.repeated_double(max_log_size - log_size)))
                });
            }
        }

        weights_dashmap
    }

    /// Evaluates the resident polynomials on the sampled points from their evaluations. The weights
    /// of one (column size, point) pair are built at a time, serve every column that needs them
    /// and are freed, so one weight buffer is resident instead of one per pair.
    pub fn compute_samples_pairwise(
        &self,
        sampled_points: &TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>>,
        lifting_log_size: u32,
    ) -> TreeVec<Vec<Vec<PointSample>>> {
        let polynomials = self.polynomials();
        let mut pairs: HashMap<(u32, CirclePoint<SecureField>), Vec<(usize, usize, usize)>> =
            HashMap::new();
        for (tree_index, (tree, points)) in
            polynomials.iter().zip_eq(sampled_points.iter()).enumerate()
        {
            for (column_index, (poly, points)) in tree.iter().zip_eq(points.iter()).enumerate() {
                let log_size = poly.evals.domain.log_size();
                for (sample_index, point) in points.iter().enumerate() {
                    let folded = point.repeated_double(lifting_log_size - log_size);
                    let entry = pairs.entry((log_size, folded)).or_default();
                    entry.push((tree_index, column_index, sample_index));
                }
            }
        }
        let mut values: Vec<Vec<Vec<SecureField>>> = sampled_points
            .iter()
            .map(|tree| {
                tree.iter().map(|points| vec![SecureField::default(); points.len()]).collect()
            })
            .collect();
        for ((log_size, point), entries) in pairs {
            let buffer = SecureColumnByCoords {
                columns: array::from_fn(|_| Col::<B, BaseField>::zeros(1 << log_size)),
            };
            let weights =
                CircleEvaluation::<B, BaseField, BitReversedOrder>::barycentric_weights_into(
                    CanonicCoset::new(log_size),
                    point,
                    buffer,
                );
            let evaluate = |&(tree, column, _): &(usize, usize, usize)| {
                polynomials[tree][column].evals.barycentric_eval_at_point(&weights)
            };
            #[cfg(not(feature = "parallel"))]
            let results: Vec<SecureField> = entries.iter().map(evaluate).collect();
            #[cfg(feature = "parallel")]
            let results: Vec<SecureField> = entries.par_iter().map(evaluate).collect();
            for (&(tree, column, sample), value) in entries.iter().zip(results) {
                values[tree][column][sample] = value;
            }
        }
        TreeVec::new(
            sampled_points
                .iter()
                .zip(values)
                .map(|(tree, values)| {
                    tree.iter()
                        .zip(values)
                        .map(|(points, values)| {
                            points
                                .iter()
                                .zip(values)
                                .map(|(&point, value)| PointSample { point, value })
                                .collect()
                        })
                        .collect()
                })
                .collect(),
        )
    }

    /// Evaluates the committed polynomials on the sampled points.
    fn compute_samples(
        &self,
        sampled_points: &TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>>,
        lifting_log_size: u32,
        paged_sources: &mut PagedLdeSources,
    ) -> Result<TreeVec<Vec<Vec<PointSample>>>, CommitmentTreeStorageError> {
        let _span =
            span!(Level::INFO, "Evaluate columns out of domain", class = "EvaluateOutOfDomain")
                .entered();

        if !self.store_polynomials_coefficients && paged_sources.is_empty() {
            if self.trees.iter().any(|tree| tree.polynomials.len() != tree.column_log_sizes().len())
            {
                return Err(CommitmentTreeStorageError::new(
                    "external committed columns require a paged LDE source for OODS evaluation",
                ));
            }
            return Ok(self.compute_samples_pairwise(sampled_points, lifting_log_size));
        }

        let weights_hash_map = if self.store_polynomials_coefficients {
            None
        } else {
            Some(self.build_resident_weights_hash_map(
                sampled_points,
                lifting_log_size,
                paged_sources,
            ))
        };

        // Lambda that evaluates a polynomial on a collection of circle points and returns a vector
        // of point samples.
        let eval_at_points = |(poly, points): (&Poly<B>, &Vec<CirclePoint<SecureField>>)| {
            points
                .iter()
                .map(|&point| PointSample {
                    point,
                    value: poly.eval_at_point(
                        point.repeated_double(lifting_log_size - poly.evals.domain.log_size()),
                        weights_hash_map.as_ref(),
                    ),
                })
                .collect_vec()
        };

        let samples = if !paged_sources.is_empty() {
            let mut samples = Vec::with_capacity(self.trees.len());
            for (tree_index, (tree, tree_points)) in
                self.trees.iter().zip_eq(sampled_points.iter()).enumerate()
            {
                if tree.column_log_sizes().len() != tree_points.len() {
                    return Err(CommitmentTreeStorageError::new(
                        "sampled-point layout does not match the committed column layout",
                    ));
                }
                let paged_source = paged_sources.get_mut(&tree_index);
                if let Some(source) = paged_source.as_ref() {
                    if source.tree_index() != tree_index
                        || source.column_log_sizes() != tree.column_log_sizes()
                    {
                        return Err(CommitmentTreeStorageError::new(
                            "paged LDE source identity or layout changed after attachment",
                        ));
                    }
                } else if tree.polynomials.len() != tree_points.len() {
                    return Err(CommitmentTreeStorageError::new(
                        "a PCS tree without a paged source is missing resident polynomials",
                    ));
                }
                let mut paged_source = paged_source;
                let mut tree_samples = Vec::with_capacity(tree_points.len());
                for (column_index, (&log_size, points)) in
                    tree.column_log_sizes().iter().zip_eq(tree_points.iter()).enumerate()
                {
                    let samples_for_column = if let Some(source) = paged_source.as_mut() {
                        let source_log_size =
                            source.column_log_sizes().get(column_index).copied().ok_or_else(
                                || {
                                    CommitmentTreeStorageError::new(
                                        "paged LDE source is missing an OODS column",
                                    )
                                },
                            )?;
                        if source_log_size != log_size {
                            return Err(CommitmentTreeStorageError::new(
                                "paged LDE source has an OODS column with a mismatched domain",
                            ));
                        }
                        points
                            .iter()
                            .map(|&point| {
                                let folded = point.repeated_double(lifting_log_size - log_size);
                                let value = source
                                    .evaluate_oods_point(tree_index, column_index, folded)
                                    .map_err(|error| {
                                        CommitmentTreeStorageError::new(error.to_string())
                                    })?;
                                Ok(PointSample { point, value })
                            })
                            .collect::<Result<Vec<_>, CommitmentTreeStorageError>>()?
                    } else {
                        let poly = tree
                            .polynomials
                            .get(column_index)
                            .expect("resident polynomial layout was checked above");
                        eval_at_points((poly, points))
                    };
                    tree_samples.push(samples_for_column);
                }
                samples.push(tree_samples);
            }
            TreeVec::new(samples)
        } else {
            if self.trees.iter().any(|tree| tree.polynomials.len() != tree.column_log_sizes().len())
            {
                return Err(CommitmentTreeStorageError::new(
                    "external committed columns require a paged LDE source for OODS evaluation",
                ));
            }
            #[cfg(not(feature = "parallel"))]
            let samples = self.polynomials().zip_cols(sampled_points).map_cols(eval_at_points);
            #[cfg(feature = "parallel")]
            let samples = self.polynomials().zip_cols(sampled_points).par_map_cols(eval_at_points);
            samples
        };

        // Return the weights buffers to the memory pool for reuse.
        if let Some(weights_hash_map) = weights_hash_map {
            for ((log_size, _), weights) in weights_hash_map {
                for column in weights.columns {
                    self.base_column_pool.give_back(log_size, column);
                }
            }
        }

        Ok(samples)
    }

    pub fn prove_values(
        self,
        sampled_points: TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>>,
        channel: &mut MC::C,
        // Ground before the OODS point was drawn, so it cannot be produced here.
        oods_proof_of_work: u64,
    ) -> Result<ExtendedCommitmentSchemeProof<MC::H>, CommitmentTreeStorageError> {
        self.prove_values_inner(sampled_points, channel, oods_proof_of_work, None)
            .map_err(storage_error)
    }

    pub fn prove_values_with_paged_fri(
        self,
        sampled_points: TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>>,
        channel: &mut MC::C,
        oods_proof_of_work: u64,
        fri: &mut dyn PagedFriCommitment<MC>,
    ) -> Result<ExtendedCommitmentSchemeProof<MC::H>, CommitmentTreeStorageError> {
        fri.validate(self.config)?;
        self.prove_values_inner(sampled_points, channel, oods_proof_of_work, Some(fri))
            .map_err(storage_error)
    }

    pub(super) fn prove_values_inner(
        mut self,
        sampled_points: TreeVec<ColumnVec<Vec<CirclePoint<SecureField>>>>,
        channel: &mut MC::C,
        oods_proof_of_work: u64,
        fri: Option<&mut dyn PagedFriCommitment<MC>>,
    ) -> Result<ExtendedCommitmentSchemeProof<MC::H>, ProvingError> {
        let lifting_log_size = self.trees.last().unwrap().commitment.lifting_log_size();

        // Evaluate polynomials on open points. An attached source is consumed
        // for its bound tree here and again during quotient construction; no
        // reader error may fall back to resident values.
        let mut paged_sources = std::mem::take(&mut self.paged_lde);
        let samples =
            self.compute_samples(&sampled_points, lifting_log_size, &mut paged_sources)?;

        let sampled_values =
            samples.as_cols_ref().map_cols(|x| x.iter().map(|o| o.value).collect());
        channel.mix_felts(&sampled_values.clone().flatten_cols());

        let column_log_sizes = self.trees.as_ref().map(|tree| tree.column_log_sizes().to_vec());
        print_column_size_histogram_from_layout::<B, MC>(&column_log_sizes);
        // Compute oods quotients for boundary constraints on the sampled points.
        let hardening = self.hardening;
        if fri.is_some() && hardening != PcsHardening::default() {
            return Err(CommitmentTreeStorageError::new(
                "a hardened profile needs the resident FRI prover",
            ).into());
        }
        let mut hardening_nonces = PcsHardeningNonces::default();
        if hardening.batching_pow_bits > 0 {
            let _span = span!(Level::INFO, "Grind", class = "Batching POW").entered();
            hardening_nonces.batching = B::grind(channel, hardening.batching_pow_bits);
            channel.mix_u64(hardening_nonces.batching);
        }
        let (quotient_random_coeff, batching) = if hardening.independent_batching {
            let terms = sampled_points.iter().flatten().map(|points| points.len()).collect_vec();
            let coefficients = draw_independent_coefficients(
                channel,
                &terms,
                hardening.mask_columns,
                hardening.periodicity_points,
            );
            if hardening.mask_columns != 0 {
                let BatchingCoefficients::Independent(weights) = &coefficients else {
                    return Err(ProvingError::UnsupportedHardening("expected independent batching"));
                };
                // The first mask coordinate has basis element one.
                if weights[weights.len() - hardening.mask_columns].is_zero() {
                    return Err(ProvingError::ZeroMaskCoefficient);
                }
                // Match the verifier, including translated periodicity samples.
                let expanded = build_samples_with_randomness_and_periodicity(
                    &samples,
                    column_log_sizes.iter().map(|sizes| sizes.iter().copied()).collect(),
                    lifting_log_size,
                    hardening.periodicity_points,
                    &coefficients,
                );
                if expanded.iter().flatten().flatten().any(|(sample, _)| sample.point.y.1.is_zero()) {
                    return Err(ProvingError::DegenerateOodsPoint);
                }
            }
            (SecureField::default(), coefficients)
        } else {
            let random_coeff = channel.draw_secure_felt();
            (random_coeff, BatchingCoefficients::Powers(random_coeff))
        };
        let (
            proof_of_work,
            FriDecommitResult { fri_proof, query_positions, unsorted_query_locations },
        ) = if let Some(fri) = fri {
            let in_memory = self.trees.as_ref().map(|tree| {
                tree.polynomials.iter().map(|polynomial| &polynomial.evals.values).collect()
            });
            let mut source: AttachedPagedLdeSource<'_, B> =
                AttachedPagedLdeSource { sources: &mut paged_sources, in_memory };
            let mut quotients = direct_quotient_pages::DirectFriQuotientSource::new(
                &mut source,
                &column_log_sizes,
                &samples,
                quotient_random_coeff,
                lifting_log_size,
                quotient_ops::PAGED_QUOTIENT_PAGE_ROWS,
                32 * 1024 * 1024,
            )
            .map_err(|error| CommitmentTreeStorageError::new(error.to_string()))?;
            fri.prove(&mut quotients, channel, self.config)?
        } else {
            let quotients = if !paged_sources.is_empty() {
                let in_memory = self.trees.as_ref().map(|tree| {
                    tree.polynomials.iter().map(|polynomial| &polynomial.evals.values).collect()
                });
                let mut source: AttachedPagedLdeSource<'_, B> =
                    AttachedPagedLdeSource { sources: &mut paged_sources, in_memory };
                compute_fri_quotients_paged(
                    &mut source,
                    &column_log_sizes,
                    &samples,
                    &batching,
                    lifting_log_size,
                    hardening.periodicity_points,
                    self.twiddles,
                    self.config.fri_config.log_blowup_factor,
                )
                .map_err(|error| CommitmentTreeStorageError::new(error.to_string()))?
            } else {
                let columns = self.evaluations();
                compute_fri_quotients(
                    &columns,
                    &samples,
                    &batching,
                    lifting_log_size,
                    hardening.periodicity_points,
                    self.twiddles,
                    self.config.fri_config.log_blowup_factor,
                )
            };

            // Run FRI commitment phase on the oods quotients.
            let fri_commit_span =
                span!(Level::INFO, "Commit FRI layers", class = "FriCommit").entered();
            let fri_prover = FriProver::<B, MC>::commit_with_fold_pow(
                channel,
                self.config.fri_config,
                &quotients,
                self.twiddles,
                &hardening.fold_pow_bits,
                &mut |channel, bits| B::grind(channel, bits),
            );
            hardening_nonces.folds = fri_prover.fold_nonces.clone();
            fri_commit_span.exit();

            // Proof of work.
            let span1 = span!(Level::INFO, "Grind", class = "Queries POW").entered();
            let proof_of_work = B::grind(channel, self.config.fri_config.pow_bits);
            span1.exit();
            channel.mix_u64(proof_of_work);

            // FRI decommitment phase.
            let fri_decommit_span =
                span!(Level::INFO, "Decommit FRI layers", class = "FriDecommit").entered();
            let FriDecommitResult { fri_proof, query_positions, unsorted_query_locations } =
                fri_prover.decommit(channel);
            fri_decommit_span.exit();
            (
                proof_of_work,
                FriDecommitResult { fri_proof, query_positions, unsorted_query_locations },
            )
        };
        // Build the query position tree.
        let preprocessed_query_positions = prepare_preprocessed_query_positions(
            &query_positions,
            lifting_log_size,
            self.trees[0].commitment.lifting_log_size(),
        );
        let query_positions_tree = TreeVec::new(
            self.trees
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    if i == 0 {
                        preprocessed_query_positions.as_slice()
                    } else {
                        query_positions.as_slice()
                    }
                })
                .collect::<Vec<_>>(),
        );
        let commitments = self.roots();
        let trace_decommit_span =
            span!(Level::INFO, "Decommit trace trees", class = "TraceDecommit").entered();
        let decommitments = self
            .trees
            .as_ref()
            .zip_eq(query_positions_tree)
            .map(|(tree, query_positions)| tree.decommit(query_positions))
            .0
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        trace_decommit_span.exit();
        let (queried_values, decommitments, aux): (Vec<_>, Vec<_>, Vec<_>) = decommitments
            .into_iter()
            .map(|(values, decommitment)| (values, decommitment.decommitment, decommitment.aux))
            .multiunzip();

        // Return evaluation buffers to the memory pool for reuse (owned trees only).
        for tree in &mut self.trees.0 {
            if let MaybeOwned::Owned(tree) = tree {
                for poly in tree.polynomials.drain(..) {
                    let log_size = poly.evals.domain.log_size();
                    self.base_column_pool.give_back(log_size, poly.evals.values);
                }
            }
        }

        Ok(ExtendedCommitmentSchemeProof {
            proof: CommitmentSchemeProof {
                commitments,
                sampled_values,
                decommitments: TreeVec(decommitments),
                queried_values: TreeVec(queried_values),
                proof_of_work,
                fri_proof: fri_proof.proof,
                config: self.config,
                oods_proof_of_work,
            },
            aux: CommitmentSchemeProofAux {
                unsorted_query_locations,
                trace_decommitment: TreeVec(aux),
                fri: fri_proof.aux,
            },
            hardening_nonces,
        })
    }
}

fn storage_error(error: ProvingError) -> CommitmentTreeStorageError {
    match error {
        ProvingError::CommitmentTreeStorage(error) => error,
        other => CommitmentTreeStorageError::new(other.to_string()),
    }
}

/// Helper struct for aggregating polynomials and evaluations for a commitment tree.
pub struct TreeBuilder<'a, 'b, B: BackendForChannel<MC>, MC: MerkleChannel> {
    tree_index: usize,
    commitment_scheme: &'a mut CommitmentSchemeProver<'b, B, MC>,
    polys: ColumnVec<CircleCoefficients<B>>,
}
impl<B: BackendForChannel<MC>, MC: MerkleChannel> TreeBuilder<'_, '_, B, MC> {
    pub fn extend_evals(
        &mut self,
        columns: Vec<CircleEvaluation<B, BaseField, BitReversedOrder>>,
    ) -> TreeSubspan {
        let span =
            span!(Level::INFO, "Interpolation for commitment", class = "Interpolation").entered();
        let polys = B::interpolate_columns(columns, self.commitment_scheme.twiddles);
        span.exit();

        self.extend_polys(polys)
    }

    pub fn extend_polys(
        &mut self,
        columns: impl IntoIterator<Item = CircleCoefficients<B>>,
    ) -> TreeSubspan {
        let col_start = self.polys.len();
        self.polys.extend(columns);
        let col_end = self.polys.len();
        TreeSubspan { tree_index: self.tree_index, col_start, col_end }
    }

    pub fn commit(self, channel: &mut MC::C) {
        let _span = span!(Level::INFO, "Commitment").entered();
        self.commitment_scheme.commit(self.polys, channel);
    }
}

/// Prover data for a single commitment tree in a commitment scheme. The commitment scheme allows to
/// commit on a set of polynomials at a time. This corresponds to such a set.
pub struct CommitmentTreeProver<B: BackendForChannel<MC>, MC: MerkleChannel> {
    pub polynomials: ColumnVec<Poly<B>>,
    column_log_sizes: ColumnVec<u32>,
    commitment: CommitmentTreeCommitment<B, MC::H>,
}

impl<B: BackendForChannel<MC>, MC: MerkleChannel> CommitmentTreeProver<B, MC> {
    pub fn new(
        polynomials: ColumnVec<CircleCoefficients<B>>,
        log_blowup_factor: u32,
        twiddles: &TwiddleTree<B>,
        store_polynomials_coefficients: bool,
        lifting_log_size: u32,
        base_column_pool: &BaseColumnPool<B>,
    ) -> Self {
        Self::new_capped(
            polynomials,
            log_blowup_factor,
            twiddles,
            store_polynomials_coefficients,
            lifting_log_size,
            base_column_pool,
            0,
        )
    }

    /// Like [`Self::new`], without keeping the lowest `omitted_levels` Merkle levels.
    pub fn new_capped(
        polynomials: ColumnVec<CircleCoefficients<B>>,
        log_blowup_factor: u32,
        twiddles: &TwiddleTree<B>,
        store_polynomials_coefficients: bool,
        lifting_log_size: u32,
        base_column_pool: &BaseColumnPool<B>,
        omitted_levels: u32,
    ) -> Self {
        Self::new_salted(
            polynomials,
            log_blowup_factor,
            twiddles,
            store_polynomials_coefficients,
            lifting_log_size,
            base_column_pool,
            omitted_levels,
            None,
        )
    }

    /// Like [`Self::new_capped`]; with a salt, every leaf hides its values.
    #[allow(clippy::too_many_arguments)]
    pub fn new_salted(
        polynomials: ColumnVec<CircleCoefficients<B>>,
        log_blowup_factor: u32,
        twiddles: &TwiddleTree<B>,
        store_polynomials_coefficients: bool,
        lifting_log_size: u32,
        base_column_pool: &BaseColumnPool<B>,
        omitted_levels: u32,
        salt: Option<SaltSource>,
    ) -> Self {
        let span = span!(Level::INFO, "Extension", class = "Extension").entered();
        let polynomials = B::evaluate_polynomials(
            polynomials,
            log_blowup_factor,
            twiddles,
            store_polynomials_coefficients,
            base_column_pool,
        );
        span.exit();

        let _span = span!(Level::INFO, "Merkle").entered();
        let tree = MerkleProverLifted::commit_salted(
            polynomials.iter().map(|poly: &Poly<B>| &poly.evals.values).collect(),
            lifting_log_size,
            omitted_levels,
            salt,
        );
        let column_log_sizes =
            polynomials.iter().map(|polynomial| polynomial.evals.domain.log_size()).collect();

        CommitmentTreeProver {
            polynomials,
            column_log_sizes,
            commitment: CommitmentTreeCommitment::InMemory(tree),
        }
    }

    /// Builds a lightweight view over an already verified external commitment
    /// tree.  It deliberately has no resident polynomial evaluations: callers
    /// must attach a matching paged LDE source before attempting OODS,
    /// quotient, or decommitment work.
    pub fn from_external_storage(
        storage: Box<dyn CommitmentTreeStorage<MC::H>>,
    ) -> Result<Self, CommitmentTreeStorageError> {
        let column_log_sizes = storage.column_log_sizes().to_vec();
        if column_log_sizes.iter().any(|&log_size| log_size > storage.lifting_log_size()) {
            return Err(CommitmentTreeStorageError::new(
                "external commitment tree contains a column above its lifting height",
            ));
        }
        Ok(Self {
            polynomials: Vec::new(),
            column_log_sizes,
            commitment: CommitmentTreeCommitment::External(storage),
        })
    }

    /// Replaces only this tree's Merkle storage with an already verified
    /// external representation. The retained polynomials are still used for
    /// OODS evaluation and quotient construction.
    pub fn replace_commitment_with_external(
        &mut self,
        storage: Box<dyn CommitmentTreeStorage<MC::H>>,
    ) -> Result<(), CommitmentTreeStorageError> {
        if !matches!(&self.commitment, CommitmentTreeCommitment::InMemory(_)) {
            return Err(CommitmentTreeStorageError::new(
                "an external commitment tree cannot be replaced again",
            ));
        }
        if self.commitment.root() != storage.root() {
            return Err(CommitmentTreeStorageError::new(
                "external commitment root does not match the in-memory PCS root",
            ));
        }
        if self.commitment.lifting_log_size() != storage.lifting_log_size() {
            return Err(CommitmentTreeStorageError::new(
                "external commitment tree height does not match the in-memory PCS tree",
            ));
        }
        if self.column_log_sizes.as_slice() != storage.column_log_sizes() {
            return Err(CommitmentTreeStorageError::new(
                "external commitment columns do not match the in-memory PCS tree",
            ));
        }
        self.commitment = CommitmentTreeCommitment::External(storage);
        Ok(())
    }

    pub fn commitment_root(&self) -> <MC::H as Hasher>::Hash {
        self.commitment.root()
    }

    pub fn commitment_lifting_log_size(&self) -> u32 {
        self.commitment.lifting_log_size()
    }

    pub fn column_log_sizes(&self) -> &[u32] {
        &self.column_log_sizes
    }

    pub fn has_resident_polynomials(&self) -> bool {
        !self.column_log_sizes.is_empty() && !self.polynomials.is_empty()
    }

    pub fn uses_external_storage(&self) -> bool {
        matches!(&self.commitment, CommitmentTreeCommitment::External(_))
    }

    /// Decommits the merkle tree on the given query positions.
    /// Returns the values at the queried positions and the decommitment.
    /// The queries are given as a mapping from the log size of the layer size to the queried
    /// positions on each column of that size.
    pub fn decommit(
        &self,
        queries: &[usize],
    ) -> Result<
        (ColumnVec<Vec<BaseField>>, ExtendedMerkleDecommitmentLifted<MC::H>),
        CommitmentTreeStorageError,
    > {
        match &self.commitment {
            CommitmentTreeCommitment::External(_) => self.commitment.decommit(queries, Vec::new()),
            CommitmentTreeCommitment::InMemory(_) => {
                let eval_vec = self.polynomials.iter().map(|poly| &poly.evals.values).collect_vec();
                self.commitment.decommit(queries, eval_vec)
            }
        }
    }
}

fn print_column_size_histogram_from_layout<B: BackendForChannel<MC>, MC: MerkleChannel>(
    column_log_sizes: &TreeVec<ColumnVec<u32>>,
) {
    let mut log_size_histogram = HashMap::new();
    for columns in column_log_sizes.iter() {
        for &log_size in columns {
            *log_size_histogram.entry(log_size).or_insert(0) += 1;
        }
    }
    for (log_size, count) in log_size_histogram {
        info!("Log size {log_size}: {count}");
    }
}
