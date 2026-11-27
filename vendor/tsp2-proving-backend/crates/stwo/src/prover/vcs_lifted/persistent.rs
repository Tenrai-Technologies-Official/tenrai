use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use blake2::Blake2s256;
use blake2::digest::Digest;
use hashbrown::{HashMap, HashSet};
use num_traits::Zero;
use thiserror::Error;

use crate::core::ColumnVec;
use crate::core::circle::{CirclePoint, CirclePointIndex, Coset};
use crate::core::constraints::{coset_vanishing, coset_vanishing_derivative, point_vanishing};
use crate::core::fields::batch_inverse;
use crate::core::fields::m31::{BaseField, P};
use crate::core::fields::qm31::SecureField;
use crate::core::poly::circle::CanonicCoset;
use crate::core::utils::bit_reverse_index;
use crate::core::vcs::blake2_hash::Blake2sHash;
use crate::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;
use crate::core::vcs_lifted::hasher::Hasher;
use crate::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use crate::core::vcs_lifted::verifier::{
    ExtendedMerkleDecommitmentLifted, MerkleDecommitmentLifted, MerkleDecommitmentLiftedAux,
};
use crate::prover::pcs::quotient_ops::{PagedLdeColumns, PagedLdeColumnsError};
use crate::prover::{CommitmentTreeStorage, CommitmentTreeStorageError};

const MANIFEST_FILE_NAME: &str = "manifest.bin";
const LAYER_FILE_PREFIX: &str = "layer-";
const LAYER_FILE_SUFFIX: &str = ".bin";
const VALUE_FILE_PREFIX: &str = "values-";
const VALUE_FILE_SUFFIX: &str = ".bin";
const MANIFEST_MAGIC: [u8; 8] = *b"STWOLM01";
// Version four is the original full-layer artifact.  Version five changes
// only the storage codec: it can retain a bounded Merkle cap and reconstruct
// lower authentication nodes from the already authenticated value columns.
// It does not change the PCS commitment, hash function, leaf order, or proof
// encoding.
const LEGACY_FORMAT_VERSION: u32 = 4;
const FORMAT_VERSION: u32 = 5;
const HASH_BYTES: usize = 32;
const MAX_COMMITMENT_HASH_BYTES: usize = 128;
const VALUE_BLOCK_BYTES: usize = 64 * 1024;
const MAX_COLUMNS: usize = 1 << 16;
const MAX_VALUE_BLOCKS_PER_COLUMN: usize = 1 << 24;
const MANIFEST_DOMAIN: &[u8] = b"STWO/PERSISTENT-LIFTED-MERKLE/MANIFEST/V1";
const LAYER_DOMAIN: &[u8] = b"STWO/PERSISTENT-LIFTED-MERKLE/LAYER/V1";
const VALUE_DOMAIN: &[u8] = b"STWO/PERSISTENT-LIFTED-MERKLE/VALUES/V1";
const VALUE_BLOCK_DOMAIN: &[u8] = b"STWO/PERSISTENT-LIFTED-MERKLE/VALUE-BLOCK/V1";
const BINDING_DOMAIN: &[u8] = b"STWO/PERSISTENT-LIFTED-MERKLE/BINDING/V1";
const MERKLE_LAYER_WRITE_BUFFER_BYTES: usize = 64 * 1024;
static NEXT_TEMPORARY_TREE_ID: AtomicU64 = AtomicU64::new(0);

/// Largest logical LDE page returned by [`PersistentM31ValueReader::read_page`].
///
/// The reader authenticates every physical block it touches, so this bound
/// limits RAM without weakening the persisted PCS artifact's integrity checks.
pub const MAX_VALUE_PAGE_ROWS: usize = VALUE_BLOCK_BYTES / 4;

/// Explicit limits for the cap-backed storage builder.
///
/// The values are limits for a single build attempt: `max_working_bytes`
/// covers the bounded readers, Merkle stack, and layer write buffers, while
/// `max_ssd_bytes` covers the public value columns, retained cap, and small
/// manifest.  No private witness data is part of either amount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersistentMerkleStorageBudget {
    pub max_working_bytes: usize,
    pub max_ssd_bytes: u64,
}

/// Exact pre-flight footprint for a cap-backed public Merkle artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersistentMerkleStorageFootprint {
    pub value_bytes: u64,
    pub retained_layer_bytes: u64,
    pub working_bytes: usize,
    pub total_ssd_bytes: u64,
}

#[derive(Debug, Error)]
pub enum PersistentMerkleTreeError {
    #[error("persistent lifted Merkle tree I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("persistent lifted Merkle tree has an invalid format: {0}")]
    InvalidFormat(&'static str),
    #[error("persistent lifted Merkle tree integrity check failed: {0}")]
    Integrity(&'static str),
    #[error("persistent lifted Merkle tree query is outside its commitment domain")]
    QueryOutOfRange,
    #[error("persistent lifted Merkle tree cannot evaluate a column at a point on its domain")]
    EvaluationPointInDomain,
    #[error("persistent lifted Merkle tree exceeds its declared {0} budget")]
    BudgetExceeded(&'static str),
}

/// Lossless, explicitly versioned encoding for the hashes in a persisted
/// lifted Merkle tree.
///
/// The cache's own file-integrity digests remain Blake2s. This codec only
/// serializes the existing PCS Merkle hash type; it never substitutes a
/// different commitment function or transcript representation.
pub trait PersistentMerkleHashCodec:
    Clone + Default + std::fmt::Debug + Send + Sync + 'static
{
    type MerkleHasher: MerkleHasherLifted;

    /// Stable identifier bound into the persisted artifact manifest.
    const IDENTIFIER: &'static [u8];
    /// Exact serialized width of one Merkle hash.
    const HASH_BYTES: usize;

    fn encode_hash(hash: &<Self::MerkleHasher as Hasher>::Hash) -> Vec<u8>;

    fn decode_hash(
        bytes: &[u8],
    ) -> Result<<Self::MerkleHasher as Hasher>::Hash, PersistentMerkleTreeError>;
}

/// Codec for STWO's existing lifted Blake2s tree. Kept as the compatibility
/// alias used by all current callers.
#[derive(Clone, Debug, Default)]
pub struct Blake2sPersistentMerkleCodec;

impl PersistentMerkleHashCodec for Blake2sPersistentMerkleCodec {
    type MerkleHasher = Blake2sMerkleHasher;

    const IDENTIFIER: &'static [u8] = b"STWO/Blake2sLiftedM31/V1";
    const HASH_BYTES: usize = 32;

    fn encode_hash(hash: &Blake2sHash) -> Vec<u8> {
        hash.0.to_vec()
    }

    fn decode_hash(bytes: &[u8]) -> Result<Blake2sHash, PersistentMerkleTreeError> {
        let bytes: [u8; Self::HASH_BYTES] = bytes.try_into().map_err(|_| {
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle Blake2s hash has the wrong length",
            )
        })?;
        Ok(Blake2sHash(bytes))
    }
}

type CodecHash<C> = <<C as PersistentMerkleHashCodec>::MerkleHasher as Hasher>::Hash;

#[derive(Clone, Debug)]
struct LayerMetadata {
    log_size: u32,
    bytes: u64,
    digest: [u8; HASH_BYTES],
}

#[derive(Clone, Debug)]
struct ValueColumnMetadata {
    bytes: u64,
    digest: [u8; HASH_BYTES],
    block_digests: Vec<[u8; HASH_BYTES]>,
}

#[derive(Clone, Debug)]
struct TreeManifest {
    format_version: u32,
    binding_digest: [u8; HASH_BYTES],
    lifting_log_size: u32,
    cap_log_size: u32,
    codec_identifier: Vec<u8>,
    commitment_hash_bytes: usize,
    column_log_sizes: Vec<u32>,
    root: Vec<u8>,
    value_columns: Vec<ValueColumnMetadata>,
    layers: Vec<LayerMetadata>,
}

struct ValueBlock {
    offset: u64,
    bytes: Vec<u8>,
}

struct OodsWeights {
    log_size: u32,
    point: CirclePoint<SecureField>,
    values: Vec<SecureField>,
}

/// Per-proof public barycentric weights, shared across committed trees.
/// Entry metadata and weight allocations both count against the byte budget.
pub struct OodsWeightCache {
    maximum_bytes: usize,
    resident_bytes: usize,
    entries: VecDeque<OodsWeights>,
    hits: u64,
    misses: u64,
}

impl OodsWeightCache {
    pub fn new(maximum_bytes: usize) -> Self {
        let slots = (maximum_bytes
            / (std::mem::size_of::<OodsWeights>() + 2 * std::mem::size_of::<SecureField>()))
        .min(32);
        let entries = VecDeque::with_capacity(slots);
        let resident_bytes = entries.capacity() * std::mem::size_of::<OodsWeights>();
        Self { maximum_bytes, resident_bytes, entries, hits: 0, misses: 0 }
    }

    pub fn resident_bytes(&self) -> usize {
        self.resident_bytes
    }
    pub fn maximum_bytes(&self) -> usize {
        self.maximum_bytes
    }
    pub fn hits(&self) -> u64 {
        self.hits
    }
    pub fn misses(&self) -> u64 {
        self.misses
    }

    fn weights(
        &mut self,
        log_size: u32,
        point: CirclePoint<SecureField>,
    ) -> Result<Option<&[SecureField]>, PersistentMerkleTreeError> {
        if let Some(index) =
            self.entries.iter().position(|entry| entry.log_size == log_size && entry.point == point)
        {
            let entry = self.entries.remove(index).unwrap();
            self.entries.push_back(entry);
            self.hits = self.hits.saturating_add(1);
            return Ok(Some(&self.entries.back().unwrap().values));
        }
        self.misses = self.misses.saturating_add(1);
        let bytes = layer_len(log_size)?
            .checked_mul(std::mem::size_of::<SecureField>())
            .ok_or(PersistentMerkleTreeError::InvalidFormat("OODS weight size overflows"))?;
        let metadata_bytes = self.entries.capacity() * std::mem::size_of::<OodsWeights>();
        if self.entries.capacity() == 0 || bytes > self.maximum_bytes.saturating_sub(metadata_bytes)
        {
            return Ok(None);
        }
        while self.entries.len() == self.entries.capacity()
            || self.resident_bytes > self.maximum_bytes - bytes
        {
            let entry = self.entries.pop_front().expect("weight admission can evict an entry");
            self.resident_bytes -= entry.values.capacity() * std::mem::size_of::<SecureField>();
        }
        // The lock owner retains these values through the complete dot product.
        // No weight vector or reference can escape the shared-cache lock.
        let values = build_oods_weights(log_size, point)?;
        self.resident_bytes += values.capacity() * std::mem::size_of::<SecureField>();
        self.entries.push_back(OodsWeights { log_size, point, values });
        Ok(Some(&self.entries.back().unwrap().values))
    }
}

/// Bounded reader for the public LDE values of a verified persistent tree.
///
/// It is intentionally limited to the exact M31 value files stored next to
/// the existing PCS Merkle layers. It does not expose raw witness data or a
/// replacement commitment scheme.
pub struct PersistentM31ValueReader {
    files: Vec<File>,
    blocks: Vec<ValueBlock>,
    column_log_sizes: Vec<u32>,
    block_digests: Vec<Vec<[u8; HASH_BYTES]>>,
    format_version: u32,
    tree_index: usize,
    oods_weight_cache: Option<Arc<Mutex<OodsWeightCache>>>,
}

impl PersistentM31ValueReader {
    fn open(
        root: &Path,
        value_columns: &[ValueColumnMetadata],
        column_log_sizes: &[u32],
        format_version: u32,
    ) -> Result<Self, PersistentMerkleTreeError> {
        validate_format_version(format_version)?;
        if value_columns.len() != column_log_sizes.len() {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value-column layout is inconsistent",
            ));
        }
        let columns = value_columns.len();
        Ok(Self {
            files: (0..columns)
                .map(|column| File::open(root.join(value_file_name(column))))
                .collect::<Result<Vec<_>, _>>()?,
            blocks: (0..columns).map(|_| ValueBlock { offset: 0, bytes: Vec::new() }).collect(),
            column_log_sizes: column_log_sizes.to_vec(),
            block_digests: value_columns
                .iter()
                .map(|metadata| metadata.block_digests.clone())
                .collect(),
            format_version,
            tree_index: 0,
            oods_weight_cache: None,
        })
    }

    pub fn set_shared_oods_weight_cache(&mut self, cache: Arc<Mutex<OodsWeightCache>>) {
        self.oods_weight_cache = Some(cache);
    }

    fn read(&mut self, column: usize, row: usize) -> Result<BaseField, PersistentMerkleTreeError> {
        let byte_offset = u64::try_from(row).ok().and_then(|row| row.checked_mul(4)).ok_or(
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value offset overflows",
            ),
        )?;
        let block_offset = byte_offset / VALUE_BLOCK_BYTES as u64 * VALUE_BLOCK_BYTES as u64;
        let block = self.blocks.get_mut(column).ok_or(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle value column is missing",
        ))?;
        let value_end =
            byte_offset.checked_add(4).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value offset overflows",
            ))?;
        let block_end = block.offset.checked_add(block.bytes.len() as u64).ok_or(
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value block offset overflows",
            ),
        )?;
        if byte_offset < block.offset || value_end > block_end {
            let file =
                self.files.get_mut(column).ok_or(PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle value file is missing",
                ))?;
            let length = file.metadata()?.len();
            if block_offset >= length {
                return Err(PersistentMerkleTreeError::QueryOutOfRange);
            }
            let count = usize::try_from((length - block_offset).min(VALUE_BLOCK_BYTES as u64))
                .map_err(|_| {
                    PersistentMerkleTreeError::InvalidFormat(
                        "persistent lifted Merkle value block is too large",
                    )
                })?;
            file.seek(SeekFrom::Start(block_offset))?;
            block.bytes.clear();
            block.bytes.resize(count, 0);
            file.read_exact(&mut block.bytes)?;
            let block_index =
                usize::try_from(block_offset / VALUE_BLOCK_BYTES as u64).map_err(|_| {
                    PersistentMerkleTreeError::InvalidFormat(
                        "persistent lifted Merkle value block index overflows",
                    )
                })?;
            let log_size = *self.column_log_sizes.get(column).ok_or(
                PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle value column layout is missing",
                ),
            )?;
            let expected_digest =
                self.block_digests.get(column).and_then(|digests| digests.get(block_index)).ok_or(
                    PersistentMerkleTreeError::Integrity(
                        "persistent lifted Merkle value block is missing its digest",
                    ),
                )?;
            if value_block_digest(self.format_version, column, log_size, block_index, &block.bytes)
                != *expected_digest
            {
                return Err(PersistentMerkleTreeError::Integrity(
                    "persistent lifted Merkle value block digest does not match",
                ));
            }
            block.offset = block_offset;
        }
        let relative = usize::try_from(byte_offset - block.offset).map_err(|_| {
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value block offset overflows",
            )
        })?;
        let relative_end =
            relative.checked_add(4).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value block offset overflows",
            ))?;
        let bytes = block
            .bytes
            .get(relative..relative_end)
            .ok_or(PersistentMerkleTreeError::QueryOutOfRange)?;
        let value = u32::from_le_bytes(
            bytes.try_into().expect("persistent lifted Merkle value length was checked"),
        );
        if value >= P {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle value is not canonical M31",
            ));
        }
        Ok(BaseField::from_u32_unchecked(value))
    }

    /// Reads a bounded contiguous page of one logical LDE column in its
    /// stored (bit-reversed) order. Every block read from disk is checked
    /// against the manifest-bound digest before any value is returned.
    pub fn read_page(
        &mut self,
        column: usize,
        rows: Range<usize>,
    ) -> Result<Vec<BaseField>, PersistentMerkleTreeError> {
        let log_size =
            *self.column_log_sizes.get(column).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value column layout is missing",
            ))?;
        let length = layer_len(log_size)?;
        if rows.start > rows.end || rows.end > length {
            return Err(PersistentMerkleTreeError::QueryOutOfRange);
        }
        let count = rows.end - rows.start;
        if count > MAX_VALUE_PAGE_ROWS {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value page exceeds the bounded reader limit",
            ));
        }
        rows.map(|row| self.read(column, row)).collect()
    }

    /// Evaluates one public LDE column at an out-of-domain point without
    /// materializing the column or its barycentric weights in RAM.
    ///
    /// The stored order is the existing bit-reversed PCS order, which is also
    /// the order expected by the circle-domain barycentric formula. This is a
    /// bounded-memory fallback for the paged PCS path: its I/O and arithmetic
    /// are linear in the column length, so callers must not treat it as a
    /// replacement for a persisted coefficient representation.
    pub fn barycentric_eval_at_point(
        &mut self,
        column: usize,
        point: CirclePoint<SecureField>,
    ) -> Result<SecureField, PersistentMerkleTreeError> {
        let log_size =
            *self.column_log_sizes.get(column).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value column layout is missing",
            ))?;
        let length = layer_len(log_size)?;
        let weight_pages = OodsWeightPages::new(log_size, point)?;
        // Each evaluation re-authenticates its source pages, including cache hits.
        self.blocks[column].bytes.clear();
        if let Some(shared) = self.oods_weight_cache.clone() {
            let mut cache = shared.lock().map_err(|_| {
                PersistentMerkleTreeError::Integrity("shared OODS weight cache lock is poisoned")
            })?;
            if let Some(weights) = cache.weights(log_size, point)? {
                let mut value = SecureField::zero();
                for start in (0..length).step_by(MAX_VALUE_PAGE_ROWS) {
                    let end = (start + MAX_VALUE_PAGE_ROWS).min(length);
                    let values = self.read_page(column, start..end)?;
                    for (column_value, &weight) in values.into_iter().zip(&weights[start..end]) {
                        value += weight * SecureField::from(column_value);
                    }
                }
                return Ok(value);
            }
        }
        let mut value = SecureField::zero();

        for start in (0..length).step_by(MAX_VALUE_PAGE_ROWS) {
            let end = (start + MAX_VALUE_PAGE_ROWS).min(length);
            let values = self.read_page(column, start..end)?;
            for (column_value, weight) in values.into_iter().zip(weight_pages.read(start..end)?) {
                value += weight * SecureField::from(column_value);
            }
        }
        Ok(value)
    }
}

fn build_oods_weights(
    log_size: u32,
    point: CirclePoint<SecureField>,
) -> Result<Vec<SecureField>, PersistentMerkleTreeError> {
    let length = layer_len(log_size)?;
    let weight_pages = OodsWeightPages::new(log_size, point)?;
    let mut weights = Vec::with_capacity(length);
    for start in (0..length).step_by(MAX_VALUE_PAGE_ROWS) {
        let end = (start + MAX_VALUE_PAGE_ROWS).min(length);
        weights.extend(weight_pages.read(start..end)?);
    }
    Ok(weights)
}

struct OodsWeightPages {
    domain: crate::core::poly::circle::CircleDomain,
    point: CirclePoint<SecureField>,
    scaled_numerator: SecureField,
}

impl OodsWeightPages {
    fn new(
        log_size: u32,
        point: CirclePoint<SecureField>,
    ) -> Result<Self, PersistentMerkleTreeError> {
        let coset = CanonicCoset::new(log_size);
        let domain = coset.circle_domain();
        let numerator = coset_vanishing(coset.coset, point);
        if numerator.is_zero() {
            return Err(PersistentMerkleTreeError::EvaluationPointInDomain);
        }
        let first = domain.at(0);
        let scale = first.y
            * BaseField::from(-2)
            * coset_vanishing_derivative(
                Coset::new(CirclePointIndex::generator(), log_size),
                first,
            );
        if scale.is_zero() {
            return Err(PersistentMerkleTreeError::InvalidFormat("canonical OODS scale is zero"));
        }
        Ok(Self { domain, point, scaled_numerator: numerator * scale.inverse() })
    }

    fn read(&self, rows: Range<usize>) -> Result<Vec<SecureField>, PersistentMerkleTreeError> {
        if rows.start > rows.end
            || rows.end > self.domain.size()
            || rows.len() > MAX_VALUE_PAGE_ROWS
        {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "OODS weight page exceeds its bounded domain",
            ));
        }
        let start = rows.start;
        let log_size = self.domain.log_size();
        let denominators = rows
            .map(|row| {
                point_vanishing(
                    self.domain.at(bit_reverse_index(row, log_size)).into_ef::<SecureField>(),
                    self.point,
                )
            })
            .collect::<Vec<_>>();
        if denominators.iter().any(Zero::is_zero) {
            return Err(PersistentMerkleTreeError::EvaluationPointInDomain);
        }
        // The existing SIMD barycentric implementation uses one scale for
        // the half-coset and its negation on odd bit-reversed row indices.
        Ok(batch_inverse(&denominators)
            .into_iter()
            .enumerate()
            .map(|(index, inverse)| {
                let numerator = if (start + index) & 1 == 0 {
                    self.scaled_numerator
                } else {
                    -self.scaled_numerator
                };
                numerator * inverse
            })
            .collect())
    }
}

#[cfg(test)]
#[inline]
fn barycentric_denominator(
    domain_point: CirclePoint<BaseField>,
    derivative_coset: Coset,
    point: CirclePoint<SecureField>,
) -> SecureField {
    let interpolation_scale = domain_point.y
        * BaseField::from(-2)
        * coset_vanishing_derivative(derivative_coset, domain_point);
    interpolation_scale * point_vanishing(domain_point.into_ef::<SecureField>(), point)
}

impl PagedLdeColumns for PersistentM31ValueReader {
    fn tree_index(&self) -> usize {
        self.tree_index
    }

    fn column_log_sizes(&self) -> &[u32] {
        &self.column_log_sizes
    }

    fn read_page(
        &mut self,
        tree_index: usize,
        column_index: usize,
        rows: Range<usize>,
    ) -> Result<Vec<BaseField>, PagedLdeColumnsError> {
        if tree_index != self.tree_index {
            return Err(PagedLdeColumnsError::Layout(
                "persistent lifted Merkle reader is bound to a different PCS tree",
            ));
        }
        PersistentM31ValueReader::read_page(self, column_index, rows)
            .map_err(|error| PagedLdeColumnsError::source(error.to_string()))
    }

    fn evaluate_oods_point(
        &mut self,
        tree_index: usize,
        column_index: usize,
        point: CirclePoint<SecureField>,
    ) -> Result<SecureField, PagedLdeColumnsError> {
        if tree_index != self.tree_index {
            return Err(PagedLdeColumnsError::Layout(
                "persistent lifted Merkle reader is bound to a different PCS tree",
            ));
        }
        self.barycentric_eval_at_point(column_index, point)
            .map_err(|error| PagedLdeColumnsError::source(error.to_string()))
    }
}

/// A disk-backed representation of an existing lifted PCS Merkle tree.
///
/// The tree uses the exact leaf layout, child hash function, root, and
/// decommitment grammar of [`super::prover::MerkleProverLifted`]. It is a
/// storage implementation for that commitment, not a new commitment scheme.
/// Witness and interaction LDEs belong in private proof-attempt storage.
/// Only static preprocessing artifacts may enter the shared public cache.
#[derive(Clone, Debug)]
pub struct PersistentLiftedMerkleTree<C: PersistentMerkleHashCodec> {
    root: PathBuf,
    manifest: TreeManifest,
    codec: PhantomData<C>,
}

/// Compatibility name for the existing Blake2s-backed artifact format.
pub type PersistentBlake2sMerkleTree = PersistentLiftedMerkleTree<Blake2sPersistentMerkleCodec>;

/// A private, commitment-only Merkle cap for paged witness/FRI values.
///
/// Unlike [`PersistentLiftedMerkleTree`], this type never writes source LDE
/// values.  The caller owns the private source and supplies one lifted row at
/// a time for construction and decommitment.  Only Merkle hashes up to the
/// requested cap are stored in `destination`; lower authentication nodes are
/// replayed from that private source.  The leaf hash order, root and opening
/// grammar are identical to the normal lifted PCS tree.
#[derive(Clone, Debug)]
pub struct ExternalMerkleCap<C: PersistentMerkleHashCodec> {
    storage_root: PathBuf,
    binding_digest: [u8; HASH_BYTES],
    root: CodecHash<C>,
    column_log_sizes: Vec<u32>,
    lifting_log_size: u32,
    cap_log_size: u32,
    layers: Vec<LayerMetadata>,
    codec: PhantomData<C>,
}

impl<C: PersistentMerkleHashCodec> ExternalMerkleCap<C> {
    /// Computes the bounded footprint for an external, source-owned cap.
    pub fn storage_footprint(
        column_log_sizes: &[u32],
        lifting_log_size: u32,
        cap_log_size: u32,
    ) -> Result<PersistentMerkleStorageFootprint, PersistentMerkleTreeError> {
        validate_external_shape(column_log_sizes, lifting_log_size)?;
        if cap_log_size > lifting_log_size {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "external Merkle cap exceeds its lifting domain",
            ));
        }
        let retained_layer_bytes = (0..=cap_log_size).try_fold(0_u64, |total, log_size| {
            let bytes = u64::try_from(layer_len(log_size)?)
                .map_err(|_| {
                    PersistentMerkleTreeError::InvalidFormat(
                        "external Merkle cap layer size does not fit u64",
                    )
                })?
                .checked_mul(u64::try_from(C::HASH_BYTES).expect("hash width fits u64"))
                .ok_or(PersistentMerkleTreeError::InvalidFormat(
                    "external Merkle cap layer size overflows",
                ))?;
            total.checked_add(bytes).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "external Merkle cap retained size overflows",
            ))
        })?;
        let layer_metadata = u64::try_from(cap_log_size as usize + 1)
            .expect("cap layer count fits u64")
            .checked_mul(
                (std::mem::size_of::<u32>() + std::mem::size_of::<u64>() + HASH_BYTES) as u64,
            )
            .ok_or(PersistentMerkleTreeError::InvalidFormat(
                "external Merkle cap metadata size overflows",
            ))?;
        let total_ssd_bytes = retained_layer_bytes
            .checked_add(layer_metadata)
            .and_then(|bytes| bytes.checked_add(1024))
            .ok_or(PersistentMerkleTreeError::InvalidFormat(
                "external Merkle cap total storage size overflows",
            ))?;
        let working_bytes = (cap_log_size as usize + 1)
            .checked_mul(MERKLE_LAYER_WRITE_BUFFER_BYTES)
            .and_then(|bytes| {
                bytes.checked_add((lifting_log_size as usize + 1).checked_mul(C::HASH_BYTES)?)
            })
            .and_then(|bytes| bytes.checked_add(column_log_sizes.len() * 4))
            .ok_or(PersistentMerkleTreeError::InvalidFormat(
                "external Merkle cap working-memory size overflows",
            ))?;
        Ok(PersistentMerkleStorageFootprint {
            value_bytes: 0,
            retained_layer_bytes,
            working_bytes,
            total_ssd_bytes,
        })
    }

    /// Builds a private cap without persisting any source LDE values.
    ///
    /// `read_lifted_row(position, row)` must fill `row` in the caller's
    /// original column order.  Every column has the full lifting size; this
    /// deliberately matches the four equal QM31 coordinate columns used by
    /// paged FRI and prevents ambiguous source-row lifting in private storage.
    pub fn write<F>(
        destination: impl AsRef<Path>,
        binding: &[u8],
        column_log_sizes: &[u32],
        lifting_log_size: u32,
        cap_log_size: u32,
        budget: PersistentMerkleStorageBudget,
        mut read_lifted_row: F,
    ) -> Result<Self, PersistentMerkleTreeError>
    where
        F: FnMut(usize, &mut [BaseField]) -> Result<(), PersistentMerkleTreeError>,
    {
        let footprint = Self::storage_footprint(column_log_sizes, lifting_log_size, cap_log_size)?;
        if footprint.working_bytes > budget.max_working_bytes {
            return Err(PersistentMerkleTreeError::BudgetExceeded("working-memory"));
        }
        if footprint.total_ssd_bytes > budget.max_ssd_bytes {
            return Err(PersistentMerkleTreeError::BudgetExceeded("SSD"));
        }
        let destination = destination.as_ref();
        if destination.exists() {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "external Merkle cap destination already exists",
            ));
        }
        let parent = destination.parent().ok_or(PersistentMerkleTreeError::InvalidFormat(
            "external Merkle cap destination has no parent",
        ))?;
        fs::create_dir_all(parent)?;
        let temporary = parent.join(format!(
            ".{}-{}-{}",
            destination.file_name().and_then(|name| name.to_str()).ok_or(
                PersistentMerkleTreeError::InvalidFormat(
                    "external Merkle cap destination has no UTF-8 name",
                ),
            )?,
            std::process::id(),
            NEXT_TEMPORARY_TREE_ID.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&temporary)?;
        let result = (|| {
            let (layers, root) = write_cap_layers_from_external_rows::<C, _>(
                &temporary,
                FORMAT_VERSION,
                lifting_log_size,
                cap_log_size,
                column_log_sizes,
                &mut read_lifted_row,
            )?;
            fs::rename(&temporary, destination)?;
            Ok(Self {
                storage_root: destination.to_path_buf(),
                binding_digest: binding_digest(FORMAT_VERSION, binding),
                root,
                column_log_sizes: column_log_sizes.to_vec(),
                lifting_log_size,
                cap_log_size,
                layers,
                codec: PhantomData,
            })
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temporary);
        }
        result
    }

    pub fn root(&self) -> CodecHash<C> {
        self.root
    }

    pub fn binding_digest(&self) -> [u8; HASH_BYTES] {
        self.binding_digest
    }

    pub fn decommit_with<F>(
        &self,
        query_positions: &[usize],
        mut read_lifted_row: F,
    ) -> Result<ExtendedMerkleDecommitmentLifted<C::MerkleHasher>, PersistentMerkleTreeError>
    where
        F: FnMut(usize, &mut [BaseField]) -> Result<(), PersistentMerkleTreeError>,
    {
        let leaf_count = layer_len(self.lifting_log_size)?;
        if query_positions.iter().any(|&position| position >= leaf_count) {
            return Err(PersistentMerkleTreeError::QueryOutOfRange);
        }
        verify_cap_layers::<C>(&self.storage_root, FORMAT_VERSION, &self.layers)?;
        let mut row = vec![BaseField::zero(); self.column_log_sizes.len()];
        if self.cap_log_size == self.lifting_log_size {
            let mut queried_positions = query_positions.to_vec();
            queried_positions.sort_unstable();
            queried_positions.dedup();
            let mut leaves =
                File::open(self.storage_root.join(layer_file_name(self.lifting_log_size)))?;
            for position in queried_positions {
                row.fill(BaseField::zero());
                read_lifted_row(position, &mut row)?;
                if external_leaf_hash::<C>(&row, &self.column_log_sizes)?
                    != read_hash_from_file::<C>(&mut leaves, position)?
                {
                    return Err(PersistentMerkleTreeError::Integrity(
                        "external Merkle cap queried source row does not match its committed leaf",
                    ));
                }
            }
        }
        decommitment_from_leaf_source::<C, _>(
            &self.storage_root,
            self.lifting_log_size,
            self.cap_log_size,
            query_positions,
            |position| {
                row.fill(BaseField::zero());
                read_lifted_row(position, &mut row)?;
                external_leaf_hash::<C>(&row, &self.column_log_sizes)
            },
        )
    }
}

impl<C: PersistentMerkleHashCodec> PersistentLiftedMerkleTree<C> {
    /// Builds and atomically publishes a lifted tree in original column order.
    /// Only leaf hashing stably sorts columns by size, matching the resident PCS.
    ///
    /// `value_at(column, row)` supplies the original M31 evaluation at one
    /// source row. The builder retains only a pair of child hashes while it
    /// constructs each parent layer.
    pub fn write_from_rows<F>(
        destination: impl AsRef<Path>,
        binding: &[u8],
        column_log_sizes: &[u32],
        lifting_log_size: u32,
        mut value_at: F,
    ) -> Result<Self, PersistentMerkleTreeError>
    where
        F: FnMut(usize, usize) -> Result<BaseField, PersistentMerkleTreeError>,
    {
        validate_shape(column_log_sizes, lifting_log_size)?;
        let destination = destination.as_ref();
        if destination.exists() {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle destination already exists",
            ));
        }
        let parent = destination.parent().ok_or(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle destination has no parent",
        ))?;
        fs::create_dir_all(parent)?;
        let temporary = parent.join(format!(
            ".{}-{}-{}",
            destination.file_name().and_then(|name| name.to_str()).ok_or(
                PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle destination has no UTF-8 name",
                ),
            )?,
            std::process::id(),
            NEXT_TEMPORARY_TREE_ID.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&temporary)?;

        let result = (|| {
            let mut layers = Vec::with_capacity(lifting_log_size as usize + 1);
            let value_columns = write_value_columns(
                &temporary,
                LEGACY_FORMAT_VERSION,
                column_log_sizes,
                &mut value_at,
            )?;
            let mut values = PersistentM31ValueReader::open(
                &temporary,
                &value_columns,
                column_log_sizes,
                LEGACY_FORMAT_VERSION,
            )?;
            let leaf_metadata = write_leaf_layer::<C>(
                &temporary,
                LEGACY_FORMAT_VERSION,
                lifting_log_size,
                column_log_sizes,
                &mut values,
            )?;
            drop(values);
            layers.push(leaf_metadata);
            for child_log_size in (1..=lifting_log_size).rev() {
                layers.push(write_parent_layer::<C>(
                    &temporary,
                    LEGACY_FORMAT_VERSION,
                    child_log_size,
                )?);
            }
            layers.sort_by_key(|layer| layer.log_size);
            let root = read_hash::<C>(&temporary.join(layer_file_name(0)), 0)?;
            let manifest = TreeManifest {
                format_version: LEGACY_FORMAT_VERSION,
                binding_digest: binding_digest(LEGACY_FORMAT_VERSION, binding),
                lifting_log_size,
                cap_log_size: lifting_log_size,
                codec_identifier: C::IDENTIFIER.to_vec(),
                commitment_hash_bytes: C::HASH_BYTES,
                column_log_sizes: column_log_sizes.to_vec(),
                root: C::encode_hash(&root),
                value_columns,
                layers,
            };
            write_manifest(&temporary, &manifest)?;
            fs::rename(&temporary, destination)?;
            Ok(Self { root: destination.to_path_buf(), manifest, codec: PhantomData })
        })();

        if result.is_err() {
            let _ = fs::remove_dir_all(&temporary);
        }
        result
    }

    /// Calculates bounded public storage before a cap-backed build begins.
    pub fn cap_storage_footprint(
        column_log_sizes: &[u32],
        lifting_log_size: u32,
        cap_log_size: u32,
    ) -> Result<PersistentMerkleStorageFootprint, PersistentMerkleTreeError> {
        validate_shape(column_log_sizes, lifting_log_size)?;
        if cap_log_size > lifting_log_size {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle cap exceeds its lifting domain",
            ));
        }
        let value_bytes = column_log_sizes.iter().try_fold(0_u64, |total, &log_size| {
            let bytes = u64::try_from(layer_len(log_size)?)
                .map_err(|_| {
                    PersistentMerkleTreeError::InvalidFormat(
                        "persistent lifted Merkle value size does not fit u64",
                    )
                })?
                .checked_mul(4)
                .ok_or(PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle value size overflows",
                ))?;
            total.checked_add(bytes).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value total overflows",
            ))
        })?;
        let retained_layer_bytes = (0..=cap_log_size).try_fold(0_u64, |total, log_size| {
            let bytes = u64::try_from(layer_len(log_size)?)
                .map_err(|_| {
                    PersistentMerkleTreeError::InvalidFormat(
                        "persistent lifted Merkle layer size does not fit u64",
                    )
                })?
                .checked_mul(u64::try_from(C::HASH_BYTES).expect("hash width fits u64"))
                .ok_or(PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle retained layer size overflows",
                ))?;
            total.checked_add(bytes).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle retained layer total overflows",
            ))
        })?;
        let value_metadata_bytes =
            column_log_sizes.iter().try_fold(0_u64, |total, &log_size| {
                let bytes = u64::try_from(layer_len(log_size)?)
                    .map_err(|_| {
                        PersistentMerkleTreeError::InvalidFormat(
                            "persistent lifted Merkle value metadata size does not fit u64",
                        )
                    })?
                    .checked_mul(4)
                    .ok_or(PersistentMerkleTreeError::InvalidFormat(
                        "persistent lifted Merkle value metadata size overflows",
                    ))?;
                let blocks = u64::try_from(value_block_count(bytes)?).map_err(|_| {
                    PersistentMerkleTreeError::InvalidFormat(
                        "persistent lifted Merkle block count does not fit u64",
                    )
                })?;
                total
                    .checked_add(blocks.checked_mul(HASH_BYTES as u64).ok_or(
                        PersistentMerkleTreeError::InvalidFormat(
                            "persistent lifted Merkle block metadata size overflows",
                        ),
                    )?)
                    .ok_or(PersistentMerkleTreeError::InvalidFormat(
                        "persistent lifted Merkle manifest size overflows",
                    ))
            })?;
        let layer_metadata_bytes = u64::try_from(cap_log_size as usize + 1)
            .expect("cap layer count fits u64")
            .checked_mul(
                (std::mem::size_of::<u32>() + std::mem::size_of::<u64>() + HASH_BYTES) as u64,
            )
            .ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle layer metadata size overflows",
            ))?;
        let total_ssd_bytes = value_bytes
            .checked_add(retained_layer_bytes)
            .and_then(|bytes| bytes.checked_add(value_metadata_bytes))
            .and_then(|bytes| bytes.checked_add(layer_metadata_bytes))
            .and_then(|bytes| bytes.checked_add(4 * 1024))
            .ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle total storage size overflows",
            ))?;
        let writer_buffers = (cap_log_size as usize + 1)
            .checked_mul(MERKLE_LAYER_WRITE_BUFFER_BYTES)
            .ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle writer budget overflows",
            ))?;
        let reader_buffers = column_log_sizes.len().checked_mul(VALUE_BLOCK_BYTES).ok_or(
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle reader budget overflows",
            ),
        )?;
        let stack_bytes = (lifting_log_size as usize + 1).checked_mul(C::HASH_BYTES).ok_or(
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle stack budget overflows",
            ),
        )?;
        let working_bytes = writer_buffers
            .checked_add(reader_buffers)
            .and_then(|bytes| bytes.checked_add(stack_bytes))
            .ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle working-memory budget overflows",
            ))?;
        Ok(PersistentMerkleStorageFootprint {
            value_bytes,
            retained_layer_bytes,
            working_bytes,
            total_ssd_bytes,
        })
    }

    /// Builds a storage-codec-v5 artifact retaining only layers up to
    /// `cap_log_size`. Lower authentication nodes are reconstructed from the
    /// immutable, block-authenticated public LDE values during decommitment.
    /// The commitment root and opening grammar remain those of the resident
    /// lifted tree.
    pub fn write_from_rows_with_cap<F>(
        destination: impl AsRef<Path>,
        binding: &[u8],
        column_log_sizes: &[u32],
        lifting_log_size: u32,
        cap_log_size: u32,
        budget: PersistentMerkleStorageBudget,
        mut value_at: F,
    ) -> Result<Self, PersistentMerkleTreeError>
    where
        F: FnMut(usize, usize) -> Result<BaseField, PersistentMerkleTreeError>,
    {
        let footprint =
            Self::cap_storage_footprint(column_log_sizes, lifting_log_size, cap_log_size)?;
        if footprint.working_bytes > budget.max_working_bytes {
            return Err(PersistentMerkleTreeError::BudgetExceeded("working-memory"));
        }
        if footprint.total_ssd_bytes > budget.max_ssd_bytes {
            return Err(PersistentMerkleTreeError::BudgetExceeded("SSD"));
        }
        let destination = destination.as_ref();
        if destination.exists() {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle destination already exists",
            ));
        }
        let parent = destination.parent().ok_or(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle destination has no parent",
        ))?;
        fs::create_dir_all(parent)?;
        let temporary = parent.join(format!(
            ".{}-{}-{}",
            destination.file_name().and_then(|name| name.to_str()).ok_or(
                PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle destination has no UTF-8 name",
                ),
            )?,
            std::process::id(),
            NEXT_TEMPORARY_TREE_ID.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&temporary)?;
        let result = (|| {
            let value_columns =
                write_value_columns(&temporary, FORMAT_VERSION, column_log_sizes, &mut value_at)?;
            let mut values = PersistentM31ValueReader::open(
                &temporary,
                &value_columns,
                column_log_sizes,
                FORMAT_VERSION,
            )?;
            let (layers, root) = write_cap_layers_from_values::<C, _>(
                &temporary,
                FORMAT_VERSION,
                lifting_log_size,
                cap_log_size,
                column_log_sizes,
                |column, row| values.read(column, row),
            )?;
            drop(values);
            let manifest = TreeManifest {
                format_version: FORMAT_VERSION,
                binding_digest: binding_digest(FORMAT_VERSION, binding),
                lifting_log_size,
                cap_log_size,
                codec_identifier: C::IDENTIFIER.to_vec(),
                commitment_hash_bytes: C::HASH_BYTES,
                column_log_sizes: column_log_sizes.to_vec(),
                root: C::encode_hash(&root),
                value_columns,
                layers,
            };
            write_manifest(&temporary, &manifest)?;
            fs::rename(&temporary, destination)?;
            Ok(Self { root: destination.to_path_buf(), manifest, codec: PhantomData })
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&temporary);
        }
        result
    }

    /// Opens a tree only if it matches the caller's public commitment and
    /// canonical column layout. Every layer digest and parent-child relation
    /// is checked before the tree is returned.
    pub fn open_verified(
        root: impl AsRef<Path>,
        expected_binding: &[u8],
        expected_root: CodecHash<C>,
        expected_column_log_sizes: &[u32],
        expected_lifting_log_size: u32,
    ) -> Result<Self, PersistentMerkleTreeError> {
        validate_shape(expected_column_log_sizes, expected_lifting_log_size)?;
        let root = root.as_ref().to_path_buf();
        let manifest = read_manifest(&root)?;
        validate_codec::<C>(&manifest)?;
        if manifest.binding_digest != binding_digest(manifest.format_version, expected_binding) {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle binding does not match the expected PCS artifact",
            ));
        }
        if manifest.root != C::encode_hash(&expected_root) {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle root does not match the expected PCS root",
            ));
        }
        if manifest.column_log_sizes != expected_column_log_sizes
            || manifest.lifting_log_size != expected_lifting_log_size
        {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle layout does not match the expected PCS layout",
            ));
        }
        verify_layers::<C>(&root, &manifest)?;
        Ok(Self { root, manifest, codec: PhantomData })
    }

    pub fn root(&self) -> CodecHash<C> {
        C::decode_hash(&self.manifest.root)
            .expect("persistent lifted Merkle tree was validated before its root was exposed")
    }

    pub fn column_log_sizes(&self) -> &[u32] {
        &self.manifest.column_log_sizes
    }

    pub fn lifting_log_size(&self) -> u32 {
        self.manifest.lifting_log_size
    }

    /// Opens a bounded, authenticated reader bound to the preprocessed PCS
    /// tree (tree zero).
    pub fn open_value_reader(&self) -> Result<PersistentM31ValueReader, PersistentMerkleTreeError> {
        self.open_value_reader_for_tree(0)
    }

    /// Opens a bounded, authenticated LDE reader bound to one exact committed
    /// PCS tree. The caller must use the same index when attaching it to a
    /// commitment scheme; mismatches fail before page or OODS data is read.
    pub fn open_value_reader_for_tree(
        &self,
        tree_index: usize,
    ) -> Result<PersistentM31ValueReader, PersistentMerkleTreeError> {
        let mut reader = PersistentM31ValueReader::open(
            &self.root,
            &self.manifest.value_columns,
            &self.manifest.column_log_sizes,
            self.manifest.format_version,
        )?;
        reader.tree_index = tree_index;
        Ok(reader)
    }

    /// Decommits using the immutable LDE values persisted alongside the
    /// authenticated Merkle layers.
    pub fn decommit(
        &self,
        query_positions: &[usize],
    ) -> Result<
        (ColumnVec<Vec<BaseField>>, ExtendedMerkleDecommitmentLifted<C::MerkleHasher>),
        PersistentMerkleTreeError,
    > {
        let mut values = self.open_value_reader()?;
        self.decommit_with(query_positions, |column, row| values.read(column, row))
    }

    /// Decommits the persisted Merkle tree. The supplied source-row reader
    /// lets the caller page public LDE values instead of retaining them as a
    /// single in-memory column collection.
    pub fn decommit_with<F>(
        &self,
        query_positions: &[usize],
        mut value_at: F,
    ) -> Result<
        (ColumnVec<Vec<BaseField>>, ExtendedMerkleDecommitmentLifted<C::MerkleHasher>),
        PersistentMerkleTreeError,
    >
    where
        F: FnMut(usize, usize) -> Result<BaseField, PersistentMerkleTreeError>,
    {
        let leaf_count = layer_len(self.manifest.lifting_log_size)?;
        if query_positions.iter().any(|&position| position >= leaf_count) {
            return Err(PersistentMerkleTreeError::QueryOutOfRange);
        }

        let mut queried_values = ColumnVec::with_capacity(self.manifest.column_log_sizes.len());
        for (column, &column_log_size) in self.manifest.column_log_sizes.iter().enumerate() {
            queried_values.push(
                query_positions
                    .iter()
                    .map(|&position| {
                        value_at(
                            column,
                            lifted_source_row(
                                self.manifest.lifting_log_size,
                                column_log_size,
                                position,
                            ),
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }

        let decommitment = decommitment_from_leaf_source::<C, _>(
            &self.root,
            self.manifest.lifting_log_size,
            self.manifest.cap_log_size,
            query_positions,
            |position| {
                lifted_leaf_hash_from_values::<C, _>(
                    self.manifest.lifting_log_size,
                    &self.manifest.column_log_sizes,
                    position,
                    &mut value_at,
                )
            },
        )?;

        Ok((queried_values, decommitment))
    }
}

impl<C: PersistentMerkleHashCodec> CommitmentTreeStorage<C::MerkleHasher>
    for PersistentLiftedMerkleTree<C>
{
    fn root(&self) -> CodecHash<C> {
        PersistentLiftedMerkleTree::<C>::root(self)
    }

    fn lifting_log_size(&self) -> u32 {
        PersistentLiftedMerkleTree::<C>::lifting_log_size(self)
    }

    fn column_log_sizes(&self) -> &[u32] {
        PersistentLiftedMerkleTree::<C>::column_log_sizes(self)
    }

    fn decommit(
        &self,
        query_positions: &[usize],
    ) -> Result<
        (ColumnVec<Vec<BaseField>>, ExtendedMerkleDecommitmentLifted<C::MerkleHasher>),
        CommitmentTreeStorageError,
    > {
        PersistentLiftedMerkleTree::<C>::decommit(self, query_positions)
            .map_err(|error| CommitmentTreeStorageError::new(error.to_string()))
    }
}

fn validate_shape(
    column_log_sizes: &[u32],
    lifting_log_size: u32,
) -> Result<(), PersistentMerkleTreeError> {
    if column_log_sizes.len() > MAX_COLUMNS {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle tree has too many columns",
        ));
    }
    if lifting_log_size >= usize::BITS - 1 {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle tree exceeds the addressable domain",
        ));
    }
    if column_log_sizes.is_empty() {
        return (lifting_log_size == 0).then_some(()).ok_or(
            PersistentMerkleTreeError::InvalidFormat(
                "empty persistent lifted Merkle tree has a nonzero height",
            ),
        );
    }
    if column_log_sizes
        .iter()
        .any(|&column_log_size| column_log_size == 0 || column_log_size > lifting_log_size)
    {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle column size is outside its commitment domain",
        ));
    }
    Ok(())
}

fn validate_external_shape(
    column_log_sizes: &[u32],
    lifting_log_size: u32,
) -> Result<(), PersistentMerkleTreeError> {
    validate_shape(column_log_sizes, lifting_log_size)?;
    if column_log_sizes.is_empty()
        || column_log_sizes.iter().any(|&column_log_size| column_log_size != lifting_log_size)
    {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "external Merkle cap requires full-size source columns",
        ));
    }
    Ok(())
}

fn leaf_column_order(column_log_sizes: &[u32]) -> Vec<usize> {
    let mut columns = (0..column_log_sizes.len()).collect::<Vec<_>>();
    // Equal-size columns retain the caller's order, as in MerkleProverLifted.
    columns.sort_by_key(|&column| column_log_sizes[column]);
    columns
}

fn layer_file_name(log_size: u32) -> String {
    format!("{LAYER_FILE_PREFIX}{log_size}{LAYER_FILE_SUFFIX}")
}

fn value_file_name(column: usize) -> String {
    format!("{VALUE_FILE_PREFIX}{column}{VALUE_FILE_SUFFIX}")
}

fn layer_len(log_size: u32) -> Result<usize, PersistentMerkleTreeError> {
    1_usize.checked_shl(log_size).ok_or(PersistentMerkleTreeError::InvalidFormat(
        "persistent lifted Merkle layer length overflows",
    ))
}

fn validate_format_version(format_version: u32) -> Result<(), PersistentMerkleTreeError> {
    if matches!(format_version, LEGACY_FORMAT_VERSION | FORMAT_VERSION) {
        Ok(())
    } else {
        Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest version is not supported",
        ))
    }
}

fn value_block_count(bytes: u64) -> Result<usize, PersistentMerkleTreeError> {
    let count = bytes.checked_add(VALUE_BLOCK_BYTES as u64 - 1).ok_or(
        PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle value block count overflows",
        ),
    )? / VALUE_BLOCK_BYTES as u64;
    let count = usize::try_from(count).map_err(|_| {
        PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle value block count does not fit usize",
        )
    })?;
    if count > MAX_VALUE_BLOCKS_PER_COLUMN {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle value column exceeds the block-metadata limit",
        ));
    }
    Ok(count)
}

fn lifted_source_row(lifting_log_size: u32, column_log_size: u32, position: usize) -> usize {
    let log_ratio = lifting_log_size - column_log_size;
    (position >> (log_ratio + 1) << 1) + (position & 1)
}

fn write_value_columns<F>(
    root: &Path,
    format_version: u32,
    column_log_sizes: &[u32],
    value_at: &mut F,
) -> Result<Vec<ValueColumnMetadata>, PersistentMerkleTreeError>
where
    F: FnMut(usize, usize) -> Result<BaseField, PersistentMerkleTreeError>,
{
    let mut columns = Vec::with_capacity(column_log_sizes.len());
    for (column, &log_size) in column_log_sizes.iter().enumerate() {
        let path = root.join(value_file_name(column));
        let mut writer =
            BufWriter::new(OpenOptions::new().write(true).create_new(true).open(path)?);
        let mut hasher = value_hasher(format_version, column, log_size);
        let mut block = Vec::with_capacity(VALUE_BLOCK_BYTES);
        let mut block_digests = Vec::new();
        for row in 0..layer_len(log_size)? {
            let value = value_at(column, row)?;
            if value.0 >= P {
                return Err(PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle source contains a non-M31 value",
                ));
            }
            let bytes = value.0.to_le_bytes();
            writer.write_all(&bytes)?;
            hasher.update(&bytes);
            block.extend_from_slice(&bytes);
            if block.len() == VALUE_BLOCK_BYTES {
                let block_index = block_digests.len();
                block_digests.push(value_block_digest(
                    format_version,
                    column,
                    log_size,
                    block_index,
                    &block,
                ));
                block.clear();
            }
        }
        if !block.is_empty() {
            let block_index = block_digests.len();
            block_digests.push(value_block_digest(
                format_version,
                column,
                log_size,
                block_index,
                &block,
            ));
        }
        writer.flush()?;
        let bytes = u64::try_from(layer_len(log_size)? * 4).map_err(|_| {
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value column size overflows",
            )
        })?;
        if block_digests.len() != value_block_count(bytes)? {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle writer emitted an invalid value-block layout",
            ));
        }
        columns.push(ValueColumnMetadata {
            bytes,
            digest: hasher.finalize().into(),
            block_digests,
        });
    }
    Ok(columns)
}

fn write_leaf_layer<C: PersistentMerkleHashCodec>(
    root: &Path,
    format_version: u32,
    lifting_log_size: u32,
    column_log_sizes: &[u32],
    values: &mut PersistentM31ValueReader,
) -> Result<LayerMetadata, PersistentMerkleTreeError> {
    let path = root.join(layer_file_name(lifting_log_size));
    let mut writer = BufWriter::new(OpenOptions::new().write(true).create_new(true).open(path)?);
    let mut hasher = layer_hasher(format_version, lifting_log_size);
    let hash_order = leaf_column_order(column_log_sizes);
    for position in 0..layer_len(lifting_log_size)? {
        let mut leaf_hasher = C::MerkleHasher::default();
        for &column in &hash_order {
            let column_log_size = column_log_sizes[column];
            let value = values
                .read(column, lifted_source_row(lifting_log_size, column_log_size, position))?;
            leaf_hasher.update_leaf(&[value]);
        }
        let digest = leaf_hasher.finalize();
        let encoded = C::encode_hash(&digest);
        writer.write_all(&encoded)?;
        hasher.update(&encoded);
    }
    writer.flush()?;
    let bytes = u64::try_from(layer_len(lifting_log_size)? * C::HASH_BYTES).map_err(|_| {
        PersistentMerkleTreeError::InvalidFormat("persistent lifted Merkle layer size overflows")
    })?;
    Ok(LayerMetadata { log_size: lifting_log_size, bytes, digest: hasher.finalize().into() })
}

fn write_parent_layer<C: PersistentMerkleHashCodec>(
    root: &Path,
    format_version: u32,
    child_log_size: u32,
) -> Result<LayerMetadata, PersistentMerkleTreeError> {
    let parent_log_size = child_log_size - 1;
    let mut reader = BufReader::new(File::open(root.join(layer_file_name(child_log_size)))?);
    let mut writer = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(root.join(layer_file_name(parent_log_size)))?,
    );
    let mut hasher = layer_hasher(format_version, parent_log_size);
    for _ in 0..layer_len(parent_log_size)? {
        let left = read_hash_from_reader::<C, _>(&mut reader)?;
        let right = read_hash_from_reader::<C, _>(&mut reader)?;
        let parent = C::MerkleHasher::hash_children((left, right));
        let encoded = C::encode_hash(&parent);
        writer.write_all(&encoded)?;
        hasher.update(&encoded);
    }
    writer.flush()?;
    let bytes = u64::try_from(layer_len(parent_log_size)? * C::HASH_BYTES).map_err(|_| {
        PersistentMerkleTreeError::InvalidFormat("persistent lifted Merkle layer size overflows")
    })?;
    Ok(LayerMetadata { log_size: parent_log_size, bytes, digest: hasher.finalize().into() })
}

struct CapLayerWriter<C: PersistentMerkleHashCodec> {
    log_size: u32,
    writer: BufWriter<File>,
    hasher: Blake2s256,
    entries: usize,
    _codec: PhantomData<C>,
}

impl<C: PersistentMerkleHashCodec> CapLayerWriter<C> {
    fn create(
        root: &Path,
        format_version: u32,
        log_size: u32,
    ) -> Result<Self, PersistentMerkleTreeError> {
        let writer = BufWriter::with_capacity(
            MERKLE_LAYER_WRITE_BUFFER_BYTES,
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(root.join(layer_file_name(log_size)))?,
        );
        Ok(Self {
            log_size,
            writer,
            hasher: layer_hasher(format_version, log_size),
            entries: 0,
            _codec: PhantomData,
        })
    }

    fn write(&mut self, hash: CodecHash<C>) -> Result<(), PersistentMerkleTreeError> {
        let encoded = C::encode_hash(&hash);
        if encoded.len() != C::HASH_BYTES {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle codec emitted an invalid hash width",
            ));
        }
        self.writer.write_all(&encoded)?;
        self.hasher.update(&encoded);
        self.entries =
            self.entries.checked_add(1).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle cap entry count overflows",
            ))?;
        Ok(())
    }

    fn finish(mut self) -> Result<LayerMetadata, PersistentMerkleTreeError> {
        self.writer.flush()?;
        let expected_entries = layer_len(self.log_size)?;
        if self.entries != expected_entries {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle cap did not emit a complete layer",
            ));
        }
        let bytes = u64::try_from(expected_entries)
            .map_err(|_| {
                PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle cap layer length does not fit u64",
                )
            })?
            .checked_mul(u64::try_from(C::HASH_BYTES).expect("hash width fits u64"))
            .ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle cap layer size overflows",
            ))?;
        Ok(LayerMetadata { log_size: self.log_size, bytes, digest: self.hasher.finalize().into() })
    }
}

/// Streams a complete binary Merkle tree in leaf order.  The stack contains
/// at most one hash for each height, so neither construction nor later
/// reconstruction retains a lower Merkle layer in memory.
fn stream_cap_nodes<C, F, V>(
    lifting_log_size: u32,
    cap_log_size: u32,
    mut leaf_at: F,
    mut visit: V,
) -> Result<CodecHash<C>, PersistentMerkleTreeError>
where
    C: PersistentMerkleHashCodec,
    F: FnMut(usize) -> Result<CodecHash<C>, PersistentMerkleTreeError>,
    V: FnMut(u32, usize, CodecHash<C>) -> Result<(), PersistentMerkleTreeError>,
{
    if cap_log_size > lifting_log_size {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle cap exceeds its lifting domain",
        ));
    }
    let mut stack =
        (0..=lifting_log_size).map(|_| None::<(usize, CodecHash<C>)>).collect::<Vec<_>>();
    for position in 0..layer_len(lifting_log_size)? {
        let mut node = leaf_at(position)?;
        let mut node_index = position;
        let mut height = 0_u32;
        visit(lifting_log_size, node_index, node)?;
        loop {
            let slot =
                stack.get_mut(height as usize).ok_or(PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle stack exceeds its lifting domain",
                ))?;
            let Some((left_index, left)) = slot.take() else {
                *slot = Some((node_index, node));
                break;
            };
            if left_index.checked_add(1) != Some(node_index) {
                return Err(PersistentMerkleTreeError::Integrity(
                    "persistent lifted Merkle stream lost binary child order",
                ));
            }
            node = C::MerkleHasher::hash_children((left, node));
            node_index = left_index >> 1;
            height = height.checked_add(1).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle stack height overflows",
            ))?;
            let log_size = lifting_log_size.checked_sub(height).ok_or(
                PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle parent layer underflows",
                ),
            )?;
            visit(log_size, node_index, node)?;
        }
    }
    match stack.get_mut(lifting_log_size as usize).and_then(Option::take) {
        Some((0, root)) => Ok(root),
        _ => Err(PersistentMerkleTreeError::Integrity(
            "persistent lifted Merkle stream did not produce one root",
        )),
    }
}

fn lifted_leaf_hash_from_values<C, F>(
    lifting_log_size: u32,
    column_log_sizes: &[u32],
    position: usize,
    value_at: &mut F,
) -> Result<CodecHash<C>, PersistentMerkleTreeError>
where
    C: PersistentMerkleHashCodec,
    F: FnMut(usize, usize) -> Result<BaseField, PersistentMerkleTreeError>,
{
    let mut leaf_hasher = C::MerkleHasher::default();
    for column in leaf_column_order(column_log_sizes) {
        leaf_hasher.update_leaf(&[value_at(
            column,
            lifted_source_row(lifting_log_size, column_log_sizes[column], position),
        )?]);
    }
    Ok(leaf_hasher.finalize())
}

fn write_cap_layers_from_values<C, F>(
    root: &Path,
    format_version: u32,
    lifting_log_size: u32,
    cap_log_size: u32,
    column_log_sizes: &[u32],
    mut value_at: F,
) -> Result<(Vec<LayerMetadata>, CodecHash<C>), PersistentMerkleTreeError>
where
    C: PersistentMerkleHashCodec,
    F: FnMut(usize, usize) -> Result<BaseField, PersistentMerkleTreeError>,
{
    let mut writers = (0..=cap_log_size)
        .map(|log_size| CapLayerWriter::<C>::create(root, format_version, log_size))
        .collect::<Result<Vec<_>, _>>()?;
    let root_hash = stream_cap_nodes::<C, _, _>(
        lifting_log_size,
        cap_log_size,
        |position| {
            lifted_leaf_hash_from_values::<C, _>(
                lifting_log_size,
                column_log_sizes,
                position,
                &mut value_at,
            )
        },
        |log_size, _index, hash| {
            if log_size <= cap_log_size {
                writers
                    .get_mut(log_size as usize)
                    .ok_or(PersistentMerkleTreeError::InvalidFormat(
                        "persistent lifted Merkle cap writer is missing a layer",
                    ))?
                    .write(hash)?;
            }
            Ok(())
        },
    )?;
    let layers = writers.into_iter().map(CapLayerWriter::finish).collect::<Result<Vec<_>, _>>()?;
    Ok((layers, root_hash))
}

fn external_leaf_hash<C>(
    row: &[BaseField],
    column_log_sizes: &[u32],
) -> Result<CodecHash<C>, PersistentMerkleTreeError>
where
    C: PersistentMerkleHashCodec,
{
    if row.len() != column_log_sizes.len() {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "external Merkle cap callback returned an invalid row width",
        ));
    }
    let mut leaf_hasher = C::MerkleHasher::default();
    for column in leaf_column_order(column_log_sizes) {
        let value = row[column];
        if value.0 >= P {
            return Err(PersistentMerkleTreeError::Integrity(
                "external Merkle cap callback returned a non-M31 value",
            ));
        }
        leaf_hasher.update_leaf(&[value]);
    }
    Ok(leaf_hasher.finalize())
}

fn write_cap_layers_from_external_rows<C, F>(
    root: &Path,
    format_version: u32,
    lifting_log_size: u32,
    cap_log_size: u32,
    column_log_sizes: &[u32],
    read_lifted_row: &mut F,
) -> Result<(Vec<LayerMetadata>, CodecHash<C>), PersistentMerkleTreeError>
where
    C: PersistentMerkleHashCodec,
    F: FnMut(usize, &mut [BaseField]) -> Result<(), PersistentMerkleTreeError>,
{
    let mut row = vec![BaseField::zero(); column_log_sizes.len()];
    let mut writers = (0..=cap_log_size)
        .map(|log_size| CapLayerWriter::<C>::create(root, format_version, log_size))
        .collect::<Result<Vec<_>, _>>()?;
    let root_hash = stream_cap_nodes::<C, _, _>(
        lifting_log_size,
        cap_log_size,
        |position| {
            row.fill(BaseField::zero());
            read_lifted_row(position, &mut row)?;
            external_leaf_hash::<C>(&row, column_log_sizes)
        },
        |log_size, _index, hash| {
            if log_size <= cap_log_size {
                writers
                    .get_mut(log_size as usize)
                    .ok_or(PersistentMerkleTreeError::InvalidFormat(
                        "external Merkle cap writer is missing a layer",
                    ))?
                    .write(hash)?;
            }
            Ok(())
        },
    )?;
    let layers = writers.into_iter().map(CapLayerWriter::finish).collect::<Result<Vec<_>, _>>()?;
    Ok((layers, root_hash))
}

fn decommitment_required_nodes(
    lifting_log_size: u32,
    cap_log_size: u32,
    query_positions: &[usize],
) -> Result<Vec<HashSet<usize>>, PersistentMerkleTreeError> {
    let mut required = (0..=lifting_log_size).map(|_| HashSet::new()).collect::<Vec<_>>();
    let mut previous_queries = query_positions.to_vec();
    previous_queries.sort_unstable();
    previous_queries.dedup();
    for layer_log_size in (0..lifting_log_size).rev() {
        let child_log_size = layer_log_size + 1;
        let mut current_queries = Vec::with_capacity(previous_queries.len());
        let mut offset = 0;
        while offset < previous_queries.len() {
            let first = previous_queries[offset];
            let paired =
                offset + 1 < previous_queries.len() && previous_queries[offset + 1] == (first ^ 1);
            let parent = first >> 1;
            if child_log_size > cap_log_size {
                required[child_log_size as usize].insert(first ^ 1);
                required[child_log_size as usize].insert(2 * parent);
                required[child_log_size as usize].insert(2 * parent + 1);
            }
            current_queries.push(parent);
            offset += if paired { 2 } else { 1 };
        }
        previous_queries = current_queries;
    }
    Ok(required)
}

fn reconstruct_required_nodes<C, F>(
    root: &Path,
    lifting_log_size: u32,
    cap_log_size: u32,
    required: &[HashSet<usize>],
    mut leaf_at: F,
) -> Result<Vec<HashMap<usize, CodecHash<C>>>, PersistentMerkleTreeError>
where
    C: PersistentMerkleHashCodec,
    F: FnMut(usize) -> Result<CodecHash<C>, PersistentMerkleTreeError>,
{
    if required.len() != lifting_log_size as usize + 1 {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle reconstruction plan has an invalid height",
        ));
    }
    let mut recovered = (0..=lifting_log_size).map(|_| HashMap::new()).collect::<Vec<_>>();
    if cap_log_size >= lifting_log_size {
        return Ok(recovered);
    }
    let subtree_height = lifting_log_size - cap_log_size;
    let subtree_span = layer_len(subtree_height)?;
    let mut opened_subtrees = required[lifting_log_size as usize]
        .iter()
        .map(|&leaf| leaf / subtree_span)
        .collect::<Vec<_>>();
    // The required leaf set can be empty only for an empty query set.  It is
    // intentionally sorted before replay, so a page-backed source sees each
    // opened subtree in monotonically increasing row order.
    opened_subtrees.sort_unstable();
    opened_subtrees.dedup();
    let mut boundary = File::open(root.join(layer_file_name(cap_log_size)))?;
    for subtree_index in opened_subtrees {
        reconstruct_cap_subtree::<C, _>(
            lifting_log_size,
            cap_log_size,
            subtree_index,
            required,
            &mut recovered,
            &mut boundary,
            &mut leaf_at,
        )?;
    }
    for (log_size, required_indices) in required.iter().enumerate() {
        if log_size as u32 > cap_log_size
            && required_indices.iter().any(|index| !recovered[log_size].contains_key(index))
        {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle reconstruction omitted an authentication node",
            ));
        }
    }
    Ok(recovered)
}

/// Replays exactly one cap subtree and compares its root with the retained,
/// integrity-checked boundary node.  This is enough for an opening: the cap
/// commits that boundary node to the global root, while values outside this
/// subtree are neither opened nor needed for its proof.
fn reconstruct_cap_subtree<C, F>(
    lifting_log_size: u32,
    cap_log_size: u32,
    subtree_index: usize,
    required: &[HashSet<usize>],
    recovered: &mut [HashMap<usize, CodecHash<C>>],
    boundary: &mut File,
    leaf_at: &mut F,
) -> Result<(), PersistentMerkleTreeError>
where
    C: PersistentMerkleHashCodec,
    F: FnMut(usize) -> Result<CodecHash<C>, PersistentMerkleTreeError>,
{
    let subtree_height = lifting_log_size - cap_log_size;
    let subtree_span = layer_len(subtree_height)?;
    let first_leaf =
        subtree_index.checked_mul(subtree_span).ok_or(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle cap subtree offset overflows",
        ))?;
    let leaf_count = layer_len(lifting_log_size)?;
    let end_leaf =
        first_leaf.checked_add(subtree_span).ok_or(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle cap subtree end overflows",
        ))?;
    if end_leaf > leaf_count {
        return Err(PersistentMerkleTreeError::QueryOutOfRange);
    }
    let mut stack = (0..=subtree_height).map(|_| None::<(usize, CodecHash<C>)>).collect::<Vec<_>>();
    for leaf_index in first_leaf..end_leaf {
        let mut node = leaf_at(leaf_index)?;
        let mut node_index = leaf_index;
        let mut height = 0_u32;
        record_reconstructed_node::<C>(
            lifting_log_size,
            cap_log_size,
            node_index,
            node,
            required,
            recovered,
        )?;
        loop {
            let slot =
                stack.get_mut(height as usize).ok_or(PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle cap subtree stack exceeds its height",
                ))?;
            let Some((left_index, left)) = slot.take() else {
                *slot = Some((node_index, node));
                break;
            };
            if left_index.checked_add(1) != Some(node_index) {
                return Err(PersistentMerkleTreeError::Integrity(
                    "persistent lifted Merkle cap subtree lost binary child order",
                ));
            }
            node = C::MerkleHasher::hash_children((left, node));
            node_index = left_index >> 1;
            height = height.checked_add(1).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle cap subtree height overflows",
            ))?;
            let log_size = lifting_log_size.checked_sub(height).ok_or(
                PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle cap subtree layer underflows",
                ),
            )?;
            record_reconstructed_node::<C>(
                log_size,
                cap_log_size,
                node_index,
                node,
                required,
                recovered,
            )?;
        }
    }
    let rebuilt = match stack.get_mut(subtree_height as usize).and_then(Option::take) {
        Some((index, hash)) if index == subtree_index => hash,
        _ => {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle cap subtree did not produce one boundary node",
            ));
        }
    };
    if rebuilt != read_hash_from_file::<C>(boundary, subtree_index)? {
        return Err(PersistentMerkleTreeError::Integrity(
            "persistent lifted Merkle cap subtree does not match its retained boundary",
        ));
    }
    Ok(())
}

fn record_reconstructed_node<C: PersistentMerkleHashCodec>(
    log_size: u32,
    cap_log_size: u32,
    index: usize,
    hash: CodecHash<C>,
    required: &[HashSet<usize>],
    recovered: &mut [HashMap<usize, CodecHash<C>>],
) -> Result<(), PersistentMerkleTreeError> {
    if log_size > cap_log_size && required[log_size as usize].contains(&index) {
        match recovered[log_size as usize].insert(index, hash) {
            Some(previous) if previous != hash => {
                return Err(PersistentMerkleTreeError::Integrity(
                    "persistent lifted Merkle replay produced conflicting node hashes",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn decommitment_from_leaf_source<C, F>(
    root: &Path,
    lifting_log_size: u32,
    cap_log_size: u32,
    query_positions: &[usize],
    leaf_at: F,
) -> Result<ExtendedMerkleDecommitmentLifted<C::MerkleHasher>, PersistentMerkleTreeError>
where
    C: PersistentMerkleHashCodec,
    F: FnMut(usize) -> Result<CodecHash<C>, PersistentMerkleTreeError>,
{
    let required = decommitment_required_nodes(lifting_log_size, cap_log_size, query_positions)?;
    let recovered = if cap_log_size < lifting_log_size {
        reconstruct_required_nodes::<C, _>(
            root,
            lifting_log_size,
            cap_log_size,
            &required,
            leaf_at,
        )?
    } else {
        (0..=lifting_log_size).map(|_| HashMap::new()).collect()
    };
    let mut decommitment = MerkleDecommitmentLifted::<C::MerkleHasher>::default();
    let mut all_node_values = Vec::with_capacity(lifting_log_size as usize);
    let mut previous_queries = query_positions.to_vec();
    previous_queries.sort_unstable();
    previous_queries.dedup();
    for layer_log_size in (0..lifting_log_size).rev() {
        let child_log_size = layer_log_size + 1;
        let mut file = (child_log_size <= cap_log_size)
            .then(|| File::open(root.join(layer_file_name(child_log_size))))
            .transpose()?;
        let mut node_at = |index: usize| -> Result<CodecHash<C>, PersistentMerkleTreeError> {
            if let Some(file) = file.as_mut() {
                read_hash_from_file::<C>(file, index)
            } else {
                recovered
                    .get(child_log_size as usize)
                    .and_then(|nodes| nodes.get(&index))
                    .copied()
                    .ok_or(PersistentMerkleTreeError::Integrity(
                        "persistent lifted Merkle reconstructed node is missing",
                    ))
            }
        };
        let mut current_queries = Vec::with_capacity(previous_queries.len());
        let mut nodes = HashMap::new();
        let mut offset = 0;
        while offset < previous_queries.len() {
            let first = previous_queries[offset];
            let paired =
                offset + 1 < previous_queries.len() && previous_queries[offset + 1] == (first ^ 1);
            if !paired {
                decommitment.hash_witness.push(node_at(first ^ 1)?);
            }
            let parent = first >> 1;
            current_queries.push(parent);
            nodes.insert(2 * parent, node_at(2 * parent)?);
            nodes.insert(2 * parent + 1, node_at(2 * parent + 1)?);
            offset += if paired { 2 } else { 1 };
        }
        all_node_values.push(nodes);
        previous_queries = current_queries;
    }
    Ok(ExtendedMerkleDecommitmentLifted {
        decommitment,
        aux: MerkleDecommitmentLiftedAux { all_node_values },
    })
}

fn layer_hasher(format_version: u32, log_size: u32) -> Blake2s256 {
    let mut hasher = Blake2s256::new();
    hasher.update(LAYER_DOMAIN);
    hasher.update(format_version.to_le_bytes());
    hasher.update(log_size.to_le_bytes());
    hasher
}

fn value_hasher(format_version: u32, column: usize, log_size: u32) -> Blake2s256 {
    let mut hasher = Blake2s256::new();
    hasher.update(VALUE_DOMAIN);
    hasher.update(format_version.to_le_bytes());
    hasher.update(
        u32::try_from(column)
            .expect("column count is constrained by the manifest codec")
            .to_le_bytes(),
    );
    hasher.update(log_size.to_le_bytes());
    hasher
}

fn value_block_digest(
    format_version: u32,
    column: usize,
    log_size: u32,
    block_index: usize,
    bytes: &[u8],
) -> [u8; HASH_BYTES] {
    let mut hasher = Blake2s256::new();
    hasher.update(VALUE_BLOCK_DOMAIN);
    hasher.update(format_version.to_le_bytes());
    hasher.update(
        u32::try_from(column)
            .expect("column count is constrained by the manifest codec")
            .to_le_bytes(),
    );
    hasher.update(log_size.to_le_bytes());
    hasher.update(
        u64::try_from(block_index)
            .expect("block index is constrained by the manifest codec")
            .to_le_bytes(),
    );
    hasher.update(u64::try_from(bytes.len()).expect("slice length always fits u64").to_le_bytes());
    hasher.update(bytes);
    hasher.finalize().into()
}

fn binding_digest(format_version: u32, binding: &[u8]) -> [u8; HASH_BYTES] {
    let mut hasher = Blake2s256::new();
    hasher.update(BINDING_DOMAIN);
    hasher.update(format_version.to_le_bytes());
    hasher
        .update(u64::try_from(binding.len()).expect("slice length always fits u64").to_le_bytes());
    hasher.update(binding);
    hasher.finalize().into()
}

fn value_digest(
    path: &Path,
    format_version: u32,
    column: usize,
    log_size: u32,
) -> Result<([u8; HASH_BYTES], Vec<[u8; HASH_BYTES]>), PersistentMerkleTreeError> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = value_hasher(format_version, column, log_size);
    let mut block_digests = Vec::new();
    let mut buffer = [0_u8; VALUE_BLOCK_BYTES];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if buffer[..read]
            .chunks_exact(4)
            .any(|bytes| u32::from_le_bytes(bytes.try_into().expect("four-byte chunk")) >= P)
        {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle value is not canonical M31",
            ));
        }
        hasher.update(&buffer[..read]);
        let block_index = block_digests.len();
        block_digests.push(value_block_digest(
            format_version,
            column,
            log_size,
            block_index,
            &buffer[..read],
        ));
    }
    Ok((hasher.finalize().into(), block_digests))
}

fn layer_digest(
    path: &Path,
    format_version: u32,
    log_size: u32,
) -> Result<[u8; HASH_BYTES], PersistentMerkleTreeError> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = layer_hasher(format_version, log_size);
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().into())
}

fn read_hash<C: PersistentMerkleHashCodec>(
    path: &Path,
    index: usize,
) -> Result<CodecHash<C>, PersistentMerkleTreeError> {
    let mut file = File::open(path)?;
    read_hash_from_file::<C>(&mut file, index)
}

fn read_hash_from_file<C: PersistentMerkleHashCodec>(
    file: &mut File,
    index: usize,
) -> Result<CodecHash<C>, PersistentMerkleTreeError> {
    let offset = u64::try_from(index)
        .ok()
        .and_then(|index| index.checked_mul(C::HASH_BYTES as u64))
        .ok_or(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle hash offset overflows",
        ))?;
    file.seek(SeekFrom::Start(offset))?;
    read_hash_from_reader::<C, _>(file)
}

fn read_hash_from_reader<C: PersistentMerkleHashCodec, R: Read>(
    reader: &mut R,
) -> Result<CodecHash<C>, PersistentMerkleTreeError> {
    let mut bytes = vec![0_u8; C::HASH_BYTES];
    reader.read_exact(&mut bytes)?;
    C::decode_hash(&bytes)
}

fn validate_codec<C: PersistentMerkleHashCodec>(
    manifest: &TreeManifest,
) -> Result<(), PersistentMerkleTreeError> {
    if C::HASH_BYTES == 0 || C::HASH_BYTES > MAX_COMMITMENT_HASH_BYTES {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle codec has an unsupported hash width",
        ));
    }
    if manifest.codec_identifier != C::IDENTIFIER
        || manifest.commitment_hash_bytes != C::HASH_BYTES
        || manifest.root.len() != C::HASH_BYTES
    {
        return Err(PersistentMerkleTreeError::Integrity(
            "persistent lifted Merkle codec does not match the expected PCS tree",
        ));
    }
    C::decode_hash(&manifest.root)?;
    Ok(())
}

fn verify_cap_layers<C: PersistentMerkleHashCodec>(
    root: &Path,
    format_version: u32,
    layers: &[LayerMetadata],
) -> Result<(), PersistentMerkleTreeError> {
    for (expected_log_size, layer) in layers.iter().enumerate() {
        if layer.log_size != expected_log_size as u32 {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle cap has an invalid layer layout",
            ));
        }
        let expected_bytes = u64::try_from(layer_len(layer.log_size)?)
            .map_err(|_| {
                PersistentMerkleTreeError::Integrity(
                    "persistent lifted Merkle cap layer length does not fit u64",
                )
            })?
            .checked_mul(u64::try_from(C::HASH_BYTES).expect("hash width fits u64"))
            .ok_or(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle cap layer size overflows",
            ))?;
        let path = root.join(layer_file_name(layer.log_size));
        if layer.bytes != expected_bytes || fs::metadata(&path)?.len() != expected_bytes {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle cap layer has an unexpected length",
            ));
        }
        if layer_digest(&path, format_version, layer.log_size)? != layer.digest {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle cap layer digest does not match",
            ));
        }
    }
    Ok(())
}

fn verify_layers<C: PersistentMerkleHashCodec>(
    root: &Path,
    manifest: &TreeManifest,
) -> Result<(), PersistentMerkleTreeError> {
    validate_format_version(manifest.format_version)?;
    validate_codec::<C>(manifest)?;
    if manifest.value_columns.len() != manifest.column_log_sizes.len() {
        return Err(PersistentMerkleTreeError::Integrity(
            "persistent lifted Merkle manifest has an invalid value-column layout",
        ));
    }
    for (column, (&log_size, metadata)) in
        manifest.column_log_sizes.iter().zip(&manifest.value_columns).enumerate()
    {
        let path = root.join(value_file_name(column));
        let expected_bytes = u64::try_from(layer_len(log_size)? * 4).map_err(|_| {
            PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle value column size overflows",
            )
        })?;
        if metadata.bytes != expected_bytes || fs::metadata(&path)?.len() != expected_bytes {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle value column has an unexpected length",
            ));
        }
        if metadata.block_digests.len() != value_block_count(expected_bytes)? {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle value column has an invalid block-digest layout",
            ));
        }
        let (digest, block_digests) =
            value_digest(&path, manifest.format_version, column, log_size)?;
        if digest != metadata.digest {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle value column digest does not match",
            ));
        }
        if block_digests != metadata.block_digests {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle value block digests do not match",
            ));
        }
    }
    if manifest.layers.len() != manifest.cap_log_size as usize + 1
        || manifest.layers.iter().enumerate().any(|(index, layer)| layer.log_size != index as u32)
    {
        return Err(PersistentMerkleTreeError::Integrity(
            "persistent lifted Merkle manifest has an invalid layer layout",
        ));
    }
    verify_cap_layers::<C>(root, manifest.format_version, &manifest.layers)?;
    if C::encode_hash(&read_hash::<C>(&root.join(layer_file_name(0)), 0)?) != manifest.root {
        return Err(PersistentMerkleTreeError::Integrity(
            "persistent lifted Merkle root layer does not match the manifest",
        ));
    }
    if manifest.format_version == FORMAT_VERSION {
        return verify_cap_layers_from_values::<C>(root, manifest);
    }
    verify_leaf_layer_from_values::<C>(root, manifest)?;
    for child_log_size in 1..=manifest.lifting_log_size {
        let mut children = BufReader::new(File::open(root.join(layer_file_name(child_log_size)))?);
        let mut parents =
            BufReader::new(File::open(root.join(layer_file_name(child_log_size - 1)))?);
        for _ in 0..layer_len(child_log_size - 1)? {
            let left = read_hash_from_reader::<C, _>(&mut children)?;
            let right = read_hash_from_reader::<C, _>(&mut children)?;
            if C::MerkleHasher::hash_children((left, right))
                != read_hash_from_reader::<C, _>(&mut parents)?
            {
                return Err(PersistentMerkleTreeError::Integrity(
                    "persistent lifted Merkle layers do not link to their parent",
                ));
            }
        }
    }
    Ok(())
}

/// Rebuilds the existing lifted leaf hash at each row directly from the
/// persisted public LDE values. Checking value-file and Merkle-layer digests
/// independently is insufficient: both must be linked before an immutable
/// artifact can safely serve PCS openings after a restart.
fn verify_leaf_layer_from_values<C: PersistentMerkleHashCodec>(
    root: &Path,
    manifest: &TreeManifest,
) -> Result<(), PersistentMerkleTreeError> {
    let mut values = PersistentM31ValueReader::open(
        root,
        &manifest.value_columns,
        &manifest.column_log_sizes,
        manifest.format_version,
    )?;
    let mut leaves =
        BufReader::new(File::open(root.join(layer_file_name(manifest.lifting_log_size)))?);
    let hash_order = leaf_column_order(&manifest.column_log_sizes);
    for position in 0..layer_len(manifest.lifting_log_size)? {
        let mut leaf_hasher = C::MerkleHasher::default();
        for &column in &hash_order {
            let column_log_size = manifest.column_log_sizes[column];
            let value = values.read(
                column,
                lifted_source_row(manifest.lifting_log_size, column_log_size, position),
            )?;
            leaf_hasher.update_leaf(&[value]);
        }
        if leaf_hasher.finalize() != read_hash_from_reader::<C, _>(&mut leaves)? {
            return Err(PersistentMerkleTreeError::Integrity(
                "persistent lifted Merkle values do not match the leaf layer",
            ));
        }
    }
    Ok(())
}

/// Links every retained cap hash to the immutable value columns.  The
/// streaming reconstruction intentionally visits all lower nodes but retains
/// only one hash per height; it therefore proves that the small stored cap is
/// the exact cap of the normal full tree without re-materializing it.
fn verify_cap_layers_from_values<C: PersistentMerkleHashCodec>(
    root: &Path,
    manifest: &TreeManifest,
) -> Result<(), PersistentMerkleTreeError> {
    let mut values = PersistentM31ValueReader::open(
        root,
        &manifest.value_columns,
        &manifest.column_log_sizes,
        manifest.format_version,
    )?;
    let mut layers = (0..=manifest.cap_log_size)
        .map(|log_size| File::open(root.join(layer_file_name(log_size))).map(BufReader::new))
        .collect::<Result<Vec<_>, _>>()?;
    let mut read_value = |column, row| values.read(column, row);
    let rebuilt_root = stream_cap_nodes::<C, _, _>(
        manifest.lifting_log_size,
        manifest.cap_log_size,
        |position| {
            lifted_leaf_hash_from_values::<C, _>(
                manifest.lifting_log_size,
                &manifest.column_log_sizes,
                position,
                &mut read_value,
            )
        },
        |log_size, _index, hash| {
            if log_size <= manifest.cap_log_size
                && hash != read_hash_from_reader::<C, _>(&mut layers[log_size as usize])?
            {
                return Err(PersistentMerkleTreeError::Integrity(
                    "persistent lifted Merkle cap does not match its value columns",
                ));
            }
            Ok(())
        },
    )?;
    if C::encode_hash(&rebuilt_root) != manifest.root {
        return Err(PersistentMerkleTreeError::Integrity(
            "persistent lifted Merkle reconstructed root does not match the manifest",
        ));
    }
    Ok(())
}

fn write_manifest(root: &Path, manifest: &TreeManifest) -> Result<(), PersistentMerkleTreeError> {
    validate_format_version(manifest.format_version)?;
    if manifest.cap_log_size > manifest.lifting_log_size
        || (manifest.format_version == LEGACY_FORMAT_VERSION
            && manifest.cap_log_size != manifest.lifting_log_size)
    {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest has an invalid retained cap",
        ));
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MANIFEST_MAGIC);
    bytes.extend_from_slice(&manifest.format_version.to_le_bytes());
    bytes.extend_from_slice(&manifest.binding_digest);
    bytes.extend_from_slice(&manifest.lifting_log_size.to_le_bytes());
    if manifest.format_version >= FORMAT_VERSION {
        bytes.extend_from_slice(&manifest.cap_log_size.to_le_bytes());
    }
    write_len(&mut bytes, manifest.codec_identifier.len())?;
    bytes.extend_from_slice(&manifest.codec_identifier);
    bytes.extend_from_slice(
        &u32::try_from(manifest.commitment_hash_bytes)
            .map_err(|_| {
                PersistentMerkleTreeError::InvalidFormat(
                    "persistent lifted Merkle commitment hash width overflows",
                )
            })?
            .to_le_bytes(),
    );
    write_len(&mut bytes, manifest.column_log_sizes.len())?;
    for &log_size in &manifest.column_log_sizes {
        bytes.extend_from_slice(&log_size.to_le_bytes());
    }
    bytes.extend_from_slice(&manifest.root);
    write_len(&mut bytes, manifest.value_columns.len())?;
    for value_column in &manifest.value_columns {
        bytes.extend_from_slice(&value_column.bytes.to_le_bytes());
        bytes.extend_from_slice(&value_column.digest);
        write_len(&mut bytes, value_column.block_digests.len())?;
        for digest in &value_column.block_digests {
            bytes.extend_from_slice(digest);
        }
    }
    write_len(&mut bytes, manifest.layers.len())?;
    for layer in &manifest.layers {
        bytes.extend_from_slice(&layer.log_size.to_le_bytes());
        bytes.extend_from_slice(&layer.bytes.to_le_bytes());
        bytes.extend_from_slice(&layer.digest);
    }
    let mut hasher = Blake2s256::new();
    hasher.update(MANIFEST_DOMAIN);
    hasher.update(&bytes);
    bytes.extend_from_slice(&hasher.finalize());
    let mut writer = BufWriter::new(
        OpenOptions::new().write(true).create_new(true).open(root.join(MANIFEST_FILE_NAME))?,
    );
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

fn read_manifest(root: &Path) -> Result<TreeManifest, PersistentMerkleTreeError> {
    let bytes = fs::read(root.join(MANIFEST_FILE_NAME))?;
    if bytes.len() < MANIFEST_MAGIC.len() + HASH_BYTES {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest is truncated",
        ));
    }
    let (encoded, expected_digest) = bytes.split_at(bytes.len() - HASH_BYTES);
    let mut hasher = Blake2s256::new();
    hasher.update(MANIFEST_DOMAIN);
    hasher.update(encoded);
    if hasher.finalize().as_slice() != expected_digest {
        return Err(PersistentMerkleTreeError::Integrity(
            "persistent lifted Merkle manifest digest does not match",
        ));
    }
    let mut reader = SliceReader::new(encoded);
    if reader.read_array::<8>()? != MANIFEST_MAGIC {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest version is not supported",
        ));
    }
    let format_version = reader.read_u32()?;
    validate_format_version(format_version)?;
    let binding_digest = reader.read_array::<HASH_BYTES>()?;
    let lifting_log_size = reader.read_u32()?;
    let cap_log_size = if format_version == LEGACY_FORMAT_VERSION {
        lifting_log_size
    } else {
        reader.read_u32()?
    };
    if cap_log_size > lifting_log_size {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest has an invalid retained cap",
        ));
    }
    let codec_identifier_len = reader.read_len()?;
    if codec_identifier_len == 0 || codec_identifier_len > MAX_COMMITMENT_HASH_BYTES {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest has an invalid codec identifier",
        ));
    }
    let codec_identifier = reader.read_bytes(codec_identifier_len)?;
    let commitment_hash_bytes = usize::try_from(reader.read_u32()?).map_err(|_| {
        PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle commitment hash width does not fit usize",
        )
    })?;
    if commitment_hash_bytes == 0 || commitment_hash_bytes > MAX_COMMITMENT_HASH_BYTES {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest has an invalid commitment hash width",
        ));
    }
    let column_count = reader.read_len()?;
    if column_count > MAX_COLUMNS {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest has too many columns",
        ));
    }
    let mut column_log_sizes = Vec::with_capacity(column_count);
    for _ in 0..column_count {
        column_log_sizes.push(reader.read_u32()?);
    }
    validate_shape(&column_log_sizes, lifting_log_size)?;
    let root = reader.read_bytes(commitment_hash_bytes)?;
    let value_column_count = reader.read_len()?;
    if value_column_count != column_log_sizes.len() {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest has an invalid value-column count",
        ));
    }
    let mut value_columns = Vec::with_capacity(value_column_count);
    for &log_size in &column_log_sizes {
        let bytes = reader.read_u64()?;
        let digest = reader.read_array::<HASH_BYTES>()?;
        let block_count = reader.read_len()?;
        let expected_bytes = u64::try_from(layer_len(log_size)?.checked_mul(4).ok_or(
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value column size overflows",
            ),
        )?)
        .map_err(|_| {
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle value column size does not fit u64",
            )
        })?;
        if bytes != expected_bytes || block_count != value_block_count(expected_bytes)? {
            return Err(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle manifest has an invalid value-block layout",
            ));
        }
        let mut block_digests = Vec::with_capacity(block_count);
        for _ in 0..block_count {
            block_digests.push(reader.read_array::<HASH_BYTES>()?);
        }
        value_columns.push(ValueColumnMetadata { bytes, digest, block_digests });
    }
    let layer_count = reader.read_len()?;
    let mut layers = Vec::with_capacity(layer_count);
    for _ in 0..layer_count {
        layers.push(LayerMetadata {
            log_size: reader.read_u32()?,
            bytes: reader.read_u64()?,
            digest: reader.read_array::<HASH_BYTES>()?,
        });
    }
    if !reader.is_finished() {
        return Err(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest has trailing bytes",
        ));
    }
    Ok(TreeManifest {
        format_version,
        binding_digest,
        lifting_log_size,
        cap_log_size,
        codec_identifier,
        commitment_hash_bytes,
        column_log_sizes,
        root,
        value_columns,
        layers,
    })
}

fn write_len(bytes: &mut Vec<u8>, value: usize) -> Result<(), PersistentMerkleTreeError> {
    bytes.extend_from_slice(
        &u32::try_from(value)
            .map_err(|_| {
                PersistentMerkleTreeError::InvalidFormat("persistent lifted Merkle count overflows")
            })?
            .to_le_bytes(),
    );
    Ok(())
}

struct SliceReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> SliceReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], PersistentMerkleTreeError> {
        let end = self.offset.checked_add(N).ok_or(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest offset overflows",
        ))?;
        let value =
            self.bytes.get(self.offset..end).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle manifest is truncated",
            ))?;
        self.offset = end;
        value.try_into().map_err(|_| {
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle manifest is malformed",
            )
        })
    }

    fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, PersistentMerkleTreeError> {
        let end = self.offset.checked_add(len).ok_or(PersistentMerkleTreeError::InvalidFormat(
            "persistent lifted Merkle manifest offset overflows",
        ))?;
        let value =
            self.bytes.get(self.offset..end).ok_or(PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle manifest is truncated",
            ))?;
        self.offset = end;
        Ok(value.to_vec())
    }

    fn read_u32(&mut self) -> Result<u32, PersistentMerkleTreeError> {
        Ok(u32::from_le_bytes(self.read_array()?))
    }

    fn read_u64(&mut self) -> Result<u64, PersistentMerkleTreeError> {
        Ok(u64::from_le_bytes(self.read_array()?))
    }

    fn read_len(&mut self) -> Result<usize, PersistentMerkleTreeError> {
        usize::try_from(self.read_u32()?).map_err(|_| {
            PersistentMerkleTreeError::InvalidFormat(
                "persistent lifted Merkle count does not fit usize",
            )
        })
    }

    fn is_finished(&self) -> bool {
        self.offset == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::core::circle::CirclePoint;
    use crate::core::fields::m31::M31;
    use crate::core::fields::qm31::SecureField;
    use crate::core::poly::circle::CanonicCoset;
    use crate::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel;
    use crate::core::vcs_lifted::verifier::MerkleVerifierLifted;
    use crate::prover::backend::{Column, CpuBackend};
    use crate::prover::mempool::BaseColumnPool;
    use crate::prover::pcs::CommitmentTreeProver;
    use crate::prover::pcs::quotient_ops::{PagedLdeColumns, PagedLdeColumnsError};
    use crate::prover::poly::circle::{CircleCoefficients, PolyOps};
    use crate::prover::vcs_lifted::prover::MerkleProverLifted;

    const TEST_BINDING: &[u8] = b"stwo-persistent-lifted-merkle-tests/v1";

    fn temporary_root(name: &str) -> PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("persistent-lifted-merkle-tests");
        fs::create_dir_all(&base).unwrap();
        base.join(format!(
            "stwo-persistent-lifted-merkle-{name}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
        ))
    }

    #[test]
    fn persistent_tree_matches_existing_root_and_decommitment() {
        let columns = [
            (0..4).map(|value| M31::from_u32_unchecked(value * 3 + 1)).collect::<Vec<_>>(),
            (0..8).map(|value| M31::from_u32_unchecked(value * 5 + 2)).collect::<Vec<_>>(),
            (0..16).map(|value| M31::from_u32_unchecked(value * 7 + 3)).collect::<Vec<_>>(),
        ];
        let column_log_sizes = [2, 3, 4];
        let lifting_log_size = 6;
        let expected = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(
            columns.iter().collect(),
            lifting_log_size,
            0,
        );
        let root = temporary_root("parity");
        let result = (|| {
            let persisted = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &column_log_sizes,
                lifting_log_size,
                |column, row| Ok(columns[column][row]),
            )?;
            assert_eq!(persisted.root(), expected.root());
            let reopened = PersistentBlake2sMerkleTree::open_verified(
                &root,
                TEST_BINDING,
                expected.root(),
                &column_log_sizes,
                lifting_log_size,
            )?;
            let queries = [1, 7, 31, 7];
            let (expected_values, expected_decommitment) =
                expected.decommit(&queries, columns.iter().collect());
            let (actual_values, actual_decommitment) = reopened.decommit(&queries)?;
            assert_eq!(actual_values, expected_values);
            assert_eq!(
                actual_decommitment.decommitment.hash_witness,
                expected_decommitment.decommitment.hash_witness
            );
            assert_eq!(
                actual_decommitment.aux.all_node_values,
                expected_decommitment.aux.all_node_values
            );
            MerkleVerifierLifted::<Blake2sMerkleHasher>::new(
                reopened.root(),
                column_log_sizes.to_vec(),
                lifting_log_size,
            )
            .verify(&queries, actual_values, actual_decommitment.decommitment)
            .unwrap();
            assert!(matches!(
                PersistentBlake2sMerkleTree::open_verified(
                    &root,
                    b"different-public-pcs-binding",
                    expected.root(),
                    &column_log_sizes,
                    lifting_log_size,
                ),
                Err(PersistentMerkleTreeError::Integrity(_))
            ));
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn cap_v5_matches_v4_root_and_opening() {
        let columns = [
            (0..4).map(|value| M31::from_u32_unchecked(value * 3 + 1)).collect::<Vec<_>>(),
            (0..8).map(|value| M31::from_u32_unchecked(value * 5 + 2)).collect::<Vec<_>>(),
            (0..16).map(|value| M31::from_u32_unchecked(value * 7 + 3)).collect::<Vec<_>>(),
        ];
        let logs = [2, 3, 4];
        let lifting_log_size = 6;
        let cap_log_size = 3;
        let expected = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(
            columns.iter().collect(),
            lifting_log_size,
            0,
        );
        let legacy_root = temporary_root("legacy-v4-compatible");
        let cap_root = temporary_root("cap-v5-parity");
        let result = (|| {
            let legacy = PersistentBlake2sMerkleTree::write_from_rows(
                &legacy_root,
                TEST_BINDING,
                &logs,
                lifting_log_size,
                |column, row| Ok(columns[column][row]),
            )?;
            assert_eq!(legacy.root(), expected.root());
            let legacy_manifest = read_manifest(&legacy_root)?;
            assert_eq!(legacy_manifest.format_version, LEGACY_FORMAT_VERSION);
            assert_eq!(legacy_manifest.cap_log_size, lifting_log_size);

            let cap = PersistentBlake2sMerkleTree::write_from_rows_with_cap(
                &cap_root,
                TEST_BINDING,
                &logs,
                lifting_log_size,
                cap_log_size,
                PersistentMerkleStorageBudget {
                    max_working_bytes: 4 * 1024 * 1024,
                    max_ssd_bytes: 4 * 1024 * 1024,
                },
                |column, row| Ok(columns[column][row]),
            )?;
            assert_eq!(cap.root(), expected.root());
            let cap_manifest = read_manifest(&cap_root)?;
            assert_eq!(cap_manifest.format_version, FORMAT_VERSION);
            assert_eq!(cap_manifest.cap_log_size, cap_log_size);
            for log_size in 0..=cap_log_size {
                assert!(cap_root.join(layer_file_name(log_size)).is_file());
            }
            assert!(!cap_root.join(layer_file_name(cap_log_size + 1)).exists());

            let reopened = PersistentBlake2sMerkleTree::open_verified(
                &cap_root,
                TEST_BINDING,
                expected.root(),
                &logs,
                lifting_log_size,
            )?;
            let queries = [1, 7, 31, 7];
            let (expected_values, expected_opening) =
                expected.decommit(&queries, columns.iter().collect());
            let (actual_values, actual_opening) = reopened.decommit(&queries)?;
            assert_eq!(actual_values, expected_values);
            assert_eq!(
                actual_opening.decommitment.hash_witness,
                expected_opening.decommitment.hash_witness
            );
            assert_eq!(actual_opening.aux.all_node_values, expected_opening.aux.all_node_values);
            MerkleVerifierLifted::<Blake2sMerkleHasher>::new(
                reopened.root(),
                logs.to_vec(),
                lifting_log_size,
            )
            .verify(&queries, actual_values, actual_opening.decommitment)
            .unwrap();
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&legacy_root);
        let _ = fs::remove_dir_all(&cap_root);
        result.unwrap();
    }

    #[test]
    fn cap_v5_rejects_corrupt_value_and_retained_layer() {
        let columns = [
            (0..8).map(|value| M31::from_u32_unchecked(value * 3 + 1)).collect::<Vec<_>>(),
            (0..16).map(|value| M31::from_u32_unchecked(value * 5 + 2)).collect::<Vec<_>>(),
        ];
        let logs = [3, 4];
        let lifting_log_size = 5;
        let expected = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(
            columns.iter().collect(),
            lifting_log_size,
            0,
        );
        let value_root = temporary_root("cap-value-corruption");
        let layer_root = temporary_root("cap-layer-corruption");
        let build = |root: &Path| {
            PersistentBlake2sMerkleTree::write_from_rows_with_cap(
                root,
                TEST_BINDING,
                &logs,
                lifting_log_size,
                2,
                PersistentMerkleStorageBudget {
                    max_working_bytes: 4 * 1024 * 1024,
                    max_ssd_bytes: 4 * 1024 * 1024,
                },
                |column, row| Ok(columns[column][row]),
            )
        };
        let result = (|| {
            build(&value_root)?;
            let value_path = value_root.join(value_file_name(0));
            let mut bytes = fs::read(&value_path)?;
            bytes[0] ^= 1;
            fs::write(&value_path, bytes)?;
            assert!(
                PersistentBlake2sMerkleTree::open_verified(
                    &value_root,
                    TEST_BINDING,
                    expected.root(),
                    &logs,
                    lifting_log_size,
                )
                .is_err()
            );

            build(&layer_root)?;
            let layer_path = layer_root.join(layer_file_name(1));
            let mut bytes = fs::read(&layer_path)?;
            bytes[0] ^= 1;
            fs::write(&layer_path, bytes)?;
            assert!(
                PersistentBlake2sMerkleTree::open_verified(
                    &layer_root,
                    TEST_BINDING,
                    expected.root(),
                    &logs,
                    lifting_log_size,
                )
                .is_err()
            );
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&value_root);
        let _ = fs::remove_dir_all(&layer_root);
        result.unwrap();
    }

    #[test]
    fn external_cap_replays_only_opened_subtrees_and_fails_closed() {
        let log_size = 14;
        let cap_log_size = 10;
        let columns = (0..4)
            .map(|column| {
                (0..1usize << log_size)
                    .map(|row| M31::from_u32_unchecked((row as u32 * 17 + column * 101 + 1) % P))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let expected = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(
            columns.iter().collect(),
            log_size,
            0,
        );
        let root = temporary_root("external-cap-opened-subtrees");
        let result = (|| {
            let mut build_reads = 0usize;
            let cap = ExternalMerkleCap::<Blake2sPersistentMerkleCodec>::write(
                &root,
                TEST_BINDING,
                &[log_size; 4],
                log_size,
                cap_log_size,
                PersistentMerkleStorageBudget {
                    max_working_bytes: 4 * 1024 * 1024,
                    max_ssd_bytes: 4 * 1024 * 1024,
                },
                |row, output| {
                    build_reads += 1;
                    for (column, value) in output.iter_mut().enumerate() {
                        *value = columns[column][row];
                    }
                    Ok(())
                },
            )?;
            assert_eq!(build_reads, 1usize << log_size);
            assert_eq!(cap.root(), expected.root());

            let one_query = [7];
            let (_values, expected_opening) =
                expected.decommit(&one_query, columns.iter().collect());
            let mut reads = 0usize;
            let actual_opening = cap.decommit_with(&one_query, |row, output| {
                reads += 1;
                for (column, value) in output.iter_mut().enumerate() {
                    *value = columns[column][row];
                }
                Ok(())
            })?;
            assert_eq!(reads, 1usize << (log_size - cap_log_size));
            assert_eq!(
                actual_opening.decommitment.hash_witness,
                expected_opening.decommitment.hash_witness
            );
            assert_eq!(actual_opening.aux.all_node_values, expected_opening.aux.all_node_values);

            let four_queries = [7, 23, 39, 55];
            let mut reads = 0usize;
            cap.decommit_with(&four_queries, |row, output| {
                reads += 1;
                for (column, value) in output.iter_mut().enumerate() {
                    *value = columns[column][row];
                }
                Ok(())
            })?;
            assert_eq!(reads, 4 * (1usize << (log_size - cap_log_size)));

            assert!(
                cap.decommit_with(&one_query, |row, output| {
                    if row == one_query[0] {
                        return Err(PersistentMerkleTreeError::Integrity(
                            "injected source failure",
                        ));
                    }
                    for (column, value) in output.iter_mut().enumerate() {
                        *value = columns[column][row];
                    }
                    Ok(())
                })
                .is_err()
            );
            assert!(
                cap.decommit_with(&one_query, |row, output| {
                    for (column, value) in output.iter_mut().enumerate() {
                        *value = columns[column][row];
                    }
                    if row == one_query[0] {
                        output[0] += M31::from_u32_unchecked(1);
                    }
                    Ok(())
                })
                .is_err()
            );
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn external_full_cap_binds_only_the_queried_source_leaves() {
        let log_size = 4;
        let columns = (0..4)
            .map(|column| {
                (0..1usize << log_size)
                    .map(|row| M31::from_u32_unchecked(row as u32 * 13 + column * 71 + 1))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let root = temporary_root("external-full-cap-query-binding");
        let result = (|| {
            let cap = ExternalMerkleCap::<Blake2sPersistentMerkleCodec>::write(
                &root,
                TEST_BINDING,
                &[log_size; 4],
                log_size,
                log_size,
                PersistentMerkleStorageBudget {
                    max_working_bytes: 4 * 1024 * 1024,
                    max_ssd_bytes: 4 * 1024 * 1024,
                },
                |row, output| {
                    for (column, value) in output.iter_mut().enumerate() {
                        *value = columns[column][row];
                    }
                    Ok(())
                },
            )?;
            let queries = [1, 1, 7];
            let mut reads = 0usize;
            cap.decommit_with(&queries, |row, output| {
                reads += 1;
                for (column, value) in output.iter_mut().enumerate() {
                    *value = columns[column][row];
                }
                Ok(())
            })?;
            assert_eq!(reads, 2, "only distinct queried leaves are rebound");
            assert!(
                cap.decommit_with(&queries, |row, output| {
                    if row == 1 {
                        return Err(PersistentMerkleTreeError::Integrity(
                            "injected full-cap source failure",
                        ));
                    }
                    for (column, value) in output.iter_mut().enumerate() {
                        *value = columns[column][row];
                    }
                    Ok(())
                })
                .is_err()
            );
            assert!(
                cap.decommit_with(&queries, |row, output| {
                    for (column, value) in output.iter_mut().enumerate() {
                        *value = columns[column][row];
                    }
                    if row == 7 {
                        output[2] += M31::from_u32_unchecked(1);
                    }
                    Ok(())
                })
                .is_err()
            );
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn persistent_unsorted_columns_preserve_resident_hash_and_opening_order() {
        for column_log_sizes in [vec![4, 1], vec![4, 2, 3, 2, 4], vec![3, 3, 3]] {
            let columns = column_log_sizes
                .iter()
                .enumerate()
                .map(|(column, &log_size)| {
                    (0..1u32 << log_size)
                        .map(|row| M31::from_u32_unchecked(101 * column as u32 + 7 * row + 1))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let maximum_log = column_log_sizes.iter().copied().max().unwrap();
            for lifting_log_size in [maximum_log, maximum_log + 2] {
                let expected = MerkleProverLifted::<CpuBackend, Blake2sMerkleHasher>::commit(
                    columns.iter().collect(),
                    lifting_log_size,
                    0,
                );
                let root = temporary_root("unsorted-parity");
                let result = (|| {
                    let mut emitted = Vec::new();
                    let tree = PersistentBlake2sMerkleTree::write_from_rows(
                        &root,
                        TEST_BINDING,
                        &column_log_sizes,
                        lifting_log_size,
                        |column, row| {
                            emitted.push((column, row));
                            Ok(columns[column][row])
                        },
                    )?;
                    assert_eq!(tree.root(), expected.root());
                    assert_eq!(tree.column_log_sizes(), &column_log_sizes);
                    let expected_emission = columns
                        .iter()
                        .enumerate()
                        .flat_map(|(column, values)| {
                            (0..values.len()).map(move |row| (column, row))
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(emitted, expected_emission);
                    let reopened = PersistentBlake2sMerkleTree::open_verified(
                        &root,
                        TEST_BINDING,
                        expected.root(),
                        &column_log_sizes,
                        lifting_log_size,
                    )?;
                    let mut reader = reopened.open_value_reader()?;
                    for (column, expected_values) in columns.iter().enumerate() {
                        assert_eq!(
                            reader.read_page(column, 0..expected_values.len())?,
                            *expected_values
                        );
                    }
                    let queries = [(1usize << lifting_log_size) - 1, 0, 3, 1, 3];
                    let (expected_values, expected_opening) =
                        expected.decommit(&queries, columns.iter().collect());
                    let (actual_values, actual_opening) = reopened.decommit(&queries)?;
                    assert_eq!(actual_values, expected_values);
                    assert_eq!(
                        actual_opening.decommitment.hash_witness,
                        expected_opening.decommitment.hash_witness
                    );
                    assert_eq!(
                        actual_opening.aux.all_node_values,
                        expected_opening.aux.all_node_values
                    );
                    MerkleVerifierLifted::<Blake2sMerkleHasher>::new(
                        reopened.root(),
                        column_log_sizes.clone(),
                        lifting_log_size,
                    )
                    .verify(&queries, actual_values, actual_opening.decommitment)
                    .unwrap();
                    if column_log_sizes[0] != column_log_sizes[1] {
                        let mut wrong_order = column_log_sizes.clone();
                        wrong_order.swap(0, 1);
                        assert!(
                            PersistentBlake2sMerkleTree::open_verified(
                                &root,
                                TEST_BINDING,
                                expected.root(),
                                &wrong_order,
                                lifting_log_size,
                            )
                            .is_err()
                        );
                    }
                    Ok::<_, PersistentMerkleTreeError>(())
                })();
                let _ = fs::remove_dir_all(&root);
                result.unwrap();
            }
        }
    }

    #[test]
    fn persistent_tree_reader_returns_bounded_authenticated_pages() {
        let columns = [
            (0..4).map(M31::from_u32_unchecked).collect::<Vec<_>>(),
            (0..8).map(|value| M31::from_u32_unchecked(value + 17)).collect::<Vec<_>>(),
        ];
        let column_log_sizes = [2, 3];
        let lifting_log_size = 3;
        let root = temporary_root("pages");
        let result = (|| {
            let tree = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &column_log_sizes,
                lifting_log_size,
                |column, row| Ok(columns[column][row]),
            )?;
            let mut reader = tree.open_value_reader()?;
            assert_eq!(reader.read_page(1, 2..7)?, columns[1][2..7]);
            assert!(matches!(
                reader.read_page(1, 7..9),
                Err(PersistentMerkleTreeError::QueryOutOfRange)
            ));
            assert!(matches!(
                reader.read_page(1, 0..MAX_VALUE_PAGE_ROWS + 1),
                Err(PersistentMerkleTreeError::QueryOutOfRange)
            ));
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn persistent_tree_reader_rejects_a_different_pcs_tree_index() {
        let columns = [(0..4).map(M31::from_u32_unchecked).collect::<Vec<_>>()];
        let column_log_sizes = [2];
        let lifting_log_size = 2;
        let root = temporary_root("tree-index");
        let result = (|| {
            let tree = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &column_log_sizes,
                lifting_log_size,
                |column, row| Ok(columns[column][row]),
            )?;
            let mut reader = tree.open_value_reader_for_tree(2)?;
            assert_eq!(PagedLdeColumns::tree_index(&reader), 2);
            assert!(matches!(
                PagedLdeColumns::read_page(&mut reader, 0, 0, 0..4),
                Err(PagedLdeColumnsError::Layout(_))
            ));
            assert_eq!(PagedLdeColumns::read_page(&mut reader, 2, 0, 0..4).unwrap(), columns[0]);
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn persistent_tree_rejects_tampered_layer() {
        let columns = [
            (0..4).map(M31::from_u32_unchecked).collect::<Vec<_>>(),
            (0..8).map(|value| M31::from_u32_unchecked(value + 17)).collect::<Vec<_>>(),
        ];
        let column_log_sizes = [2, 3];
        let lifting_log_size = 3;
        let root = temporary_root("tamper");
        let result = (|| {
            let tree = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &column_log_sizes,
                lifting_log_size,
                |column, row| Ok(columns[column][row]),
            )?;
            let path = root.join(layer_file_name(lifting_log_size));
            let mut bytes = fs::read(&path)?;
            bytes[0] ^= 1;
            fs::write(path, bytes)?;
            assert!(matches!(
                PersistentBlake2sMerkleTree::open_verified(
                    &root,
                    TEST_BINDING,
                    tree.root(),
                    &column_log_sizes,
                    lifting_log_size,
                ),
                Err(PersistentMerkleTreeError::Integrity(_))
            ));
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn persistent_tree_rejects_tampered_values() {
        let columns = [
            (0..4).map(M31::from_u32_unchecked).collect::<Vec<_>>(),
            (0..8).map(|value| M31::from_u32_unchecked(value + 17)).collect::<Vec<_>>(),
        ];
        let column_log_sizes = [2, 3];
        let lifting_log_size = 3;
        let root = temporary_root("value-tamper");
        let result = (|| {
            let tree = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &column_log_sizes,
                lifting_log_size,
                |column, row| Ok(columns[column][row]),
            )?;
            let path = root.join(value_file_name(1));
            let mut bytes = fs::read(&path)?;
            bytes[0] ^= 1;
            fs::write(path, bytes)?;
            assert!(matches!(
                PersistentBlake2sMerkleTree::open_verified(
                    &root,
                    TEST_BINDING,
                    tree.root(),
                    &column_log_sizes,
                    lifting_log_size,
                ),
                Err(PersistentMerkleTreeError::Integrity(_))
            ));
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn persistent_tree_rejects_values_tampered_after_open() {
        let columns = [
            (0..4).map(M31::from_u32_unchecked).collect::<Vec<_>>(),
            (0..8).map(|value| M31::from_u32_unchecked(value + 17)).collect::<Vec<_>>(),
        ];
        let column_log_sizes = [2, 3];
        let lifting_log_size = 3;
        let root = temporary_root("post-open-value-tamper");
        let result = (|| {
            let tree = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &column_log_sizes,
                lifting_log_size,
                |column, row| Ok(columns[column][row]),
            )?;
            let opened = PersistentBlake2sMerkleTree::open_verified(
                &root,
                TEST_BINDING,
                tree.root(),
                &column_log_sizes,
                lifting_log_size,
            )?;
            let path = root.join(value_file_name(1));
            let mut bytes = fs::read(&path)?;
            bytes[0] ^= 1;
            fs::write(path, bytes)?;
            assert!(matches!(opened.decommit(&[0]), Err(PersistentMerkleTreeError::Integrity(_))));
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn persistent_tree_rejects_values_rebound_to_manifest_without_leaf_match() {
        let columns = [
            (0..4).map(M31::from_u32_unchecked).collect::<Vec<_>>(),
            (0..8).map(|value| M31::from_u32_unchecked(value + 17)).collect::<Vec<_>>(),
        ];
        let column_log_sizes = [2, 3];
        let lifting_log_size = 3;
        let root = temporary_root("rebound-value-tamper");
        let result = (|| {
            let tree = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &column_log_sizes,
                lifting_log_size,
                |column, row| Ok(columns[column][row]),
            )?;
            let path = root.join(value_file_name(1));
            let mut bytes = fs::read(&path)?;
            bytes[0] ^= 1;
            fs::write(&path, bytes)?;

            // Model a storage attacker that updates the value-file and all
            // cache-local value digests but cannot change the expected PCS
            // root. Reopen must reject because values no longer hash to the
            // persisted leaf layer.
            let mut manifest = read_manifest(&root)?;
            let (digest, block_digests) =
                value_digest(&path, LEGACY_FORMAT_VERSION, 1, column_log_sizes[1])?;
            manifest.value_columns[1].digest = digest;
            manifest.value_columns[1].block_digests = block_digests;
            fs::remove_file(root.join(MANIFEST_FILE_NAME))?;
            write_manifest(&root, &manifest)?;

            assert!(matches!(
                PersistentBlake2sMerkleTree::open_verified(
                    &root,
                    TEST_BINDING,
                    tree.root(),
                    &column_log_sizes,
                    lifting_log_size,
                ),
                Err(PersistentMerkleTreeError::Integrity(_))
            ));
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn persistent_tree_matches_existing_pcs_lde_commitment() {
        const LOG_BLOWUP_FACTOR: u32 = 2;
        const LIFTING_LOG_SIZE: u32 = 6;
        let twiddles = CpuBackend::precompute_twiddles(
            CanonicCoset::new(LIFTING_LOG_SIZE + LOG_BLOWUP_FACTOR).circle_domain().half_coset,
        );
        let polynomials = vec![
            CircleCoefficients::<CpuBackend>::new(
                (0..1 << 3).map(|value| M31::from_u32_unchecked(value * 5 + 3)).collect(),
            ),
            CircleCoefficients::<CpuBackend>::new(
                (0..1 << 4).map(|value| M31::from_u32_unchecked(value * 7 + 11)).collect(),
            ),
        ];
        let tree = CommitmentTreeProver::<CpuBackend, Blake2sMerkleChannel>::new(
            polynomials,
            LOG_BLOWUP_FACTOR,
            &twiddles,
            true,
            LIFTING_LOG_SIZE,
            &BaseColumnPool::new(),
        );
        let columns =
            tree.polynomials.iter().map(|poly| poly.evals.values.to_cpu()).collect::<Vec<_>>();
        let column_log_sizes =
            tree.polynomials.iter().map(|poly| poly.evals.domain.log_size()).collect::<Vec<_>>();
        let root = temporary_root("pcs-lde");
        let result = (|| {
            let persisted = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &column_log_sizes,
                LIFTING_LOG_SIZE,
                |column, row| Ok(columns[column][row]),
            )?;
            assert_eq!(persisted.root(), tree.commitment_root());
            let reopened = PersistentBlake2sMerkleTree::open_verified(
                &root,
                TEST_BINDING,
                tree.commitment_root(),
                &column_log_sizes,
                LIFTING_LOG_SIZE,
            )?;
            let queries = [0, 13, 47];
            let (expected_values, expected_decommitment) =
                tree.decommit(&queries).expect("in-memory PCS decommitment must succeed");
            let (actual_values, actual_decommitment) = reopened.decommit(&queries)?;
            assert_eq!(actual_values, expected_values);
            assert_eq!(
                actual_decommitment.decommitment.hash_witness,
                expected_decommitment.decommitment.hash_witness
            );
            assert_eq!(
                actual_decommitment.aux.all_node_values,
                expected_decommitment.aux.all_node_values
            );
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn persistent_tree_reader_matches_in_memory_barycentric_oods_evaluation() {
        const LOG_BLOWUP_FACTOR: u32 = 2;
        const LIFTING_LOG_SIZE: u32 = 6;
        let twiddles = CpuBackend::precompute_twiddles(
            CanonicCoset::new(LIFTING_LOG_SIZE + LOG_BLOWUP_FACTOR).circle_domain().half_coset,
        );
        let polynomials = vec![
            CircleCoefficients::<CpuBackend>::new(
                (0..1 << 3).map(|value| M31::from_u32_unchecked(value * 5 + 3)).collect(),
            ),
            CircleCoefficients::<CpuBackend>::new(
                (0..1 << 4).map(|value| M31::from_u32_unchecked(value * 7 + 11)).collect(),
            ),
        ];
        let tree = CommitmentTreeProver::<CpuBackend, Blake2sMerkleChannel>::new(
            polynomials,
            LOG_BLOWUP_FACTOR,
            &twiddles,
            true,
            LIFTING_LOG_SIZE,
            &BaseColumnPool::new(),
        );
        let column_log_sizes =
            tree.polynomials.iter().map(|poly| poly.evals.domain.log_size()).collect::<Vec<_>>();
        let root = temporary_root("paged-oods");
        let result = (|| {
            let persisted = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &column_log_sizes,
                LIFTING_LOG_SIZE,
                |column, row| Ok(tree.polynomials[column].evals.values.at(row)),
            )?;
            let mut reader = persisted.open_value_reader()?;
            let points = [
                CirclePoint::<SecureField>::get_point(123_457),
                CirclePoint::<SecureField>::get_point(987_653),
            ];
            for (column, polynomial) in tree.polynomials.iter().enumerate() {
                for point in points {
                    assert_eq!(
                        reader.barycentric_eval_at_point(column, point)?,
                        polynomial.eval_at_point(point, None),
                    );
                }
                let domain = polynomial.evals.domain;
                for row in [0, 1, domain.size() - 1] {
                    let point = domain
                        .at(bit_reverse_index(row, domain.log_size()))
                        .into_ef::<SecureField>();
                    assert!(matches!(
                        reader.barycentric_eval_at_point(column, point),
                        Err(PersistentMerkleTreeError::EvaluationPointInDomain)
                    ));
                }
            }
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn paged_oods_denominator_base_field_matches_secure_field_with_timings() {
        use std::hint::black_box;
        use std::time::Instant;

        let point = CirclePoint::<SecureField>::get_point(123_457);
        for log_size in [10, 14, 16] {
            let domain = CanonicCoset::new(log_size).circle_domain();
            let derivative_coset = Coset::new(CirclePointIndex::generator(), log_size);
            let start = Instant::now();
            let reference = (0..domain.size())
                .map(|row| {
                    let domain_point = domain
                        .at(bit_reverse_index(black_box(row), log_size))
                        .into_ef::<SecureField>();
                    let scale = domain_point.y
                        * SecureField::from(-2)
                        * coset_vanishing_derivative(derivative_coset, domain_point);
                    scale * point_vanishing(domain_point, black_box(point))
                })
                .collect::<Vec<_>>();
            let old_elapsed = start.elapsed();
            let start = Instant::now();
            let actual = (0..domain.size())
                .map(|row| {
                    barycentric_denominator(
                        domain.at(bit_reverse_index(black_box(row), log_size)),
                        derivative_coset,
                        black_box(point),
                    )
                })
                .collect::<Vec<_>>();
            let new_elapsed = start.elapsed();
            assert_eq!(actual, reference);
            eprintln!(
                "paged_oods_denominators log_size={log_size} rows={} secure_us={} base_us={}",
                domain.size(),
                old_elapsed.as_micros(),
                new_elapsed.as_micros()
            );
        }
    }

    #[test]
    fn shared_oods_weight_cache_uses_exact_keys_and_evicts_before_admission() {
        let point_a = CirclePoint::<SecureField>::get_point(123_457);
        let point_b = CirclePoint::<SecureField>::get_point(987_653);
        let point_c = CirclePoint::<SecureField>::get_point(456_781);
        let mut cache = OodsWeightCache::new(10 * 1024);
        assert_eq!(cache.weights(8, point_a).unwrap().unwrap().len(), 1 << 8);
        assert_eq!(cache.weights(8, point_b).unwrap().unwrap().len(), 1 << 8);
        assert_eq!(cache.misses(), 2);
        assert_eq!(cache.weights(8, point_a).unwrap().unwrap().len(), 1 << 8);
        assert_eq!(cache.hits(), 1);
        cache.weights(8, point_c).unwrap().unwrap();
        assert!(cache.entries.iter().any(|entry| entry.point == point_a));
        assert!(cache.entries.iter().any(|entry| entry.point == point_c));
        assert!(!cache.entries.iter().any(|entry| entry.point == point_b));
        assert_eq!(cache.weights(7, point_a).unwrap().unwrap().len(), 1 << 7);
        let before = cache.resident_bytes();
        assert!(cache.weights(14, point_a).unwrap().is_none());
        assert_eq!(cache.resident_bytes(), before);
        assert!(cache.resident_bytes() <= 10 * 1024);
        assert!(OodsWeightCache::new(0).weights(8, point_a).unwrap().is_none());
    }

    #[test]
    fn shared_oods_weights_match_uncached_readers_and_do_not_hide_value_corruption() {
        let logs = [3, 4];
        let columns = logs
            .iter()
            .enumerate()
            .map(|(column, &log)| {
                (0..1u32 << log)
                    .map(|row| M31::from_u32_unchecked(row * 7 + 31 * column as u32 + 1))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let root = temporary_root("shared-oods-weights");
        let result = (|| {
            let tree = PersistentBlake2sMerkleTree::write_from_rows(
                &root,
                TEST_BINDING,
                &logs,
                4,
                |column, row| Ok(columns[column][row]),
            )?;
            let cache = Arc::new(Mutex::new(OodsWeightCache::new(1024 * 1024)));
            let mut first = tree.open_value_reader_for_tree(0)?;
            let mut second = tree.open_value_reader_for_tree(2)?;
            first.set_shared_oods_weight_cache(Arc::clone(&cache));
            second.set_shared_oods_weight_cache(Arc::clone(&cache));
            let mut uncached = tree.open_value_reader()?;
            let point = CirclePoint::<SecureField>::get_point(123_457);
            let other_point = CirclePoint::<SecureField>::get_point(987_653);
            assert_eq!(
                first.barycentric_eval_at_point(0, point)?,
                uncached.barycentric_eval_at_point(0, point)?
            );
            assert_eq!(
                second.barycentric_eval_at_point(0, point)?,
                uncached.barycentric_eval_at_point(0, point)?
            );
            assert_eq!(cache.lock().unwrap().hits(), 1);
            assert_eq!(
                first.barycentric_eval_at_point(0, other_point)?,
                uncached.barycentric_eval_at_point(0, other_point)?
            );
            assert_eq!(
                second.barycentric_eval_at_point(1, point)?,
                uncached.barycentric_eval_at_point(1, point)?
            );
            assert_eq!(cache.lock().unwrap().misses(), 3);
            let mut bytes = fs::read(root.join(value_file_name(0)))?;
            bytes[0] ^= 1;
            fs::write(root.join(value_file_name(0)), bytes)?;
            assert!(matches!(
                second.barycentric_eval_at_point(0, point),
                Err(PersistentMerkleTreeError::Integrity(_))
            ));
            assert_eq!(cache.lock().unwrap().hits(), 2);
            Ok::<_, PersistentMerkleTreeError>(())
        })();
        let _ = fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn shared_oods_weight_cache_eight_column_benchmark_matches_uncached() {
        use std::time::Instant;
        for log_size in [14, 16] {
            let root = temporary_root("eight-column-oods");
            let logs = [log_size; 8];
            let result = (|| {
                let tree = PersistentBlake2sMerkleTree::write_from_rows(
                    &root,
                    TEST_BINDING,
                    &logs,
                    log_size,
                    |column, row| {
                        Ok(M31::from_u32_unchecked(row as u32 * 7 + column as u32 * 31 + 1))
                    },
                )?;
                let point = CirclePoint::<SecureField>::get_point(123_457);
                let mut uncached = tree.open_value_reader()?;
                let start = Instant::now();
                let expected = (0..8)
                    .map(|column| uncached.barycentric_eval_at_point(column, point))
                    .collect::<Result<Vec<_>, _>>()?;
                let uncached_elapsed = start.elapsed();
                let cache = Arc::new(Mutex::new(OodsWeightCache::new(2 * 1024 * 1024)));
                let mut readers = (0..3)
                    .map(|tree_index| {
                        let mut reader = tree.open_value_reader_for_tree(tree_index)?;
                        reader.set_shared_oods_weight_cache(Arc::clone(&cache));
                        Ok(reader)
                    })
                    .collect::<Result<Vec<_>, PersistentMerkleTreeError>>()?;
                let start = Instant::now();
                let actual = (0..8)
                    .map(|column| readers[column % 3].barycentric_eval_at_point(column, point))
                    .collect::<Result<Vec<_>, _>>()?;
                let cached_elapsed = start.elapsed();
                assert_eq!(actual, expected);
                let cache = cache.lock().unwrap();
                assert_eq!(cache.hits(), 7);
                assert_eq!(cache.misses(), 1);
                assert!(cache.resident_bytes() <= 2 * 1024 * 1024);
                eprintln!(
                    "paged_oods_eight_columns log_size={log_size} uncached_us={} cached_us={} \
                     resident_bytes={}",
                    uncached_elapsed.as_micros(),
                    cached_elapsed.as_micros(),
                    cache.resident_bytes()
                );
                Ok::<_, PersistentMerkleTreeError>(())
            })();
            let _ = fs::remove_dir_all(&root);
            result.unwrap();
        }
    }

    fn reference_full_formula_oods_weights(
        log_size: u32,
        point: CirclePoint<SecureField>,
    ) -> Vec<SecureField> {
        let coset = CanonicCoset::new(log_size);
        let domain = coset.circle_domain();
        let numerator = coset_vanishing(coset.coset, point);
        let derivative_coset = Coset::new(CirclePointIndex::generator(), log_size);
        let mut weights = Vec::with_capacity(domain.size());
        for start in (0..domain.size()).step_by(MAX_VALUE_PAGE_ROWS) {
            let end = (start + MAX_VALUE_PAGE_ROWS).min(domain.size());
            let denominators = (start..end)
                .map(|row| {
                    barycentric_denominator(
                        domain.at(bit_reverse_index(row, log_size)),
                        derivative_coset,
                        point,
                    )
                })
                .collect::<Vec<_>>();
            weights.extend(
                batch_inverse(&denominators).into_iter().map(|inverse| numerator * inverse),
            );
        }
        weights
    }

    #[test]
    fn paged_oods_constant_scale_weights_match_full_formula_and_resident_simd() {
        use std::time::Instant;

        use crate::prover::backend::simd::SimdBackend;
        use crate::prover::poly::BitReversedOrder;
        use crate::prover::poly::circle::CircleEvaluation;

        for log_size in [1, 2, 3, 4, 10, 14, 16] {
            let coset = CanonicCoset::new(log_size);
            for seed in [123_457, 987_653, 456_781] {
                let point = CirclePoint::<SecureField>::get_point(seed);
                let start = Instant::now();
                let expected = reference_full_formula_oods_weights(log_size, point);
                let reference_elapsed = start.elapsed();
                let start = Instant::now();
                let actual = build_oods_weights(log_size, point).unwrap();
                let paged_elapsed = start.elapsed();
                assert_eq!(actual, expected, "log_size={log_size}, seed={seed}");
                let resident = CircleEvaluation::<SimdBackend, BaseField, BitReversedOrder>::barycentric_weights(
                    coset, point,
                ).to_vec();
                assert_eq!(actual, resident, "resident log_size={log_size}, seed={seed}");
                let pages = OodsWeightPages::new(log_size, point).unwrap();
                if actual.len() > 4 {
                    assert_eq!(
                        pages.read(3..actual.len().min(17)).unwrap(),
                        actual[3..actual.len().min(17)]
                    );
                }
                if actual.len() > MAX_VALUE_PAGE_ROWS {
                    let start = MAX_VALUE_PAGE_ROWS - 1;
                    assert_eq!(pages.read(start..start + 8).unwrap(), actual[start..start + 8]);
                }
                if log_size >= 10 {
                    eprintln!(
                        "paged_oods_constant_scale log_size={log_size} point_seed={seed} \
                         full_formula_us={} reused_scale_us={}",
                        reference_elapsed.as_micros(),
                        paged_elapsed.as_micros()
                    );
                }
            }
            for row in [0, coset.circle_domain().size() - 1] {
                let point = coset.circle_domain().at(row).into_ef::<SecureField>();
                assert!(matches!(
                    OodsWeightPages::new(log_size, point),
                    Err(PersistentMerkleTreeError::EvaluationPointInDomain)
                ));
                assert!(matches!(
                    build_oods_weights(log_size, point),
                    Err(PersistentMerkleTreeError::EvaluationPointInDomain)
                ));
            }
        }
    }
}
