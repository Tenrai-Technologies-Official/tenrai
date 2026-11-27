//! Immutable on-disk storage for public circuit preprocessing.
//!
//! A cache entry contains only a finalized circuit's public preprocessed
//! columns and shape metadata.  It deliberately has no API for witness
//! values, assignment traces, or blinding material.  The caller supplies a
//! versioned binding which must name the relation, resource profile, and
//! backend parameters that selected the circuit.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use stwo::core::fields::m31::P;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

use super::{FlagColumn, PreProcessedTrace, PreprocessedCircuit, PreprocessedColumn};

const CACHE_MAGIC: [u8; 8] = *b"TRPPC001";
const CACHE_FORMAT_VERSION: u32 = 3;
const MANIFEST_FILE_NAME: &str = "manifest.bin";
const COLUMN_FILE_PREFIX: &str = "column-";
const COLUMN_FILE_SUFFIX: &str = ".bin";
const CACHE_BINDING_DOMAIN: &[u8] = b"TENRAI/TSP2/PREPROCESSED-CACHE-BINDING/V1";
const CACHE_COLUMN_DOMAIN: &[u8] = b"TENRAI/TSP2/PREPROCESSED-CACHE-COLUMN/V1";
const CACHE_MANIFEST_DOMAIN: &[u8] = b"TENRAI/TSP2/PREPROCESSED-CACHE-MANIFEST/V1";
const CACHE_DIGEST_BYTES: usize = 48;
const MAX_BINDING_BYTES: usize = 4096;
const MAX_COLUMN_ID_BYTES: usize = 4096;
const MAX_COLUMNS: usize = 1 << 16;
const IO_WORDS: usize = 16 * 1024;
static NEXT_TEMPORARY_CACHE_ID: AtomicU64 = AtomicU64::new(0);

fn persistent_cache_phase(class: &'static str) -> tracing::span::EnteredSpan {
    tracing::span!(tracing::Level::INFO, "persistent cache writer", class).entered()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ColumnEncoding {
    DenseM31Le = 1,
    FlagRangesLe = 2,
    /// A sequence of canonical M31 values split into raw, constant, and
    /// affine segments. The physical representation is cache-only; loading
    /// always expands the exact original value stream.
    SegmentedM31Le = 3,
}

impl ColumnEncoding {
    fn from_byte(value: u8) -> Result<Self, PersistentPreprocessedCacheError> {
        match value {
            1 => Ok(Self::DenseM31Le),
            2 => Ok(Self::FlagRangesLe),
            3 => Ok(Self::SegmentedM31Le),
            _ => Err(PersistentPreprocessedCacheError::InvalidFormat(
                "unknown preprocessed cache column encoding",
            )),
        }
    }
}

/// Public metadata for one immutable preprocessed column file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistentPreprocessedColumnMetadata {
    pub id: PreProcessedColumnId,
    pub len: usize,
    pub payload_bytes: u64,
    pub digest: [u8; CACHE_DIGEST_BYTES],
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CachedColumn {
    metadata: PersistentPreprocessedColumnMetadata,
    encoding: ColumnEncoding,
}

/// Public identity and layout of an immutable preprocessing cache entry.
///
/// `binding_digest` is derived from caller-provided public version material;
/// the material itself is intentionally not copied into the cache.  This
/// avoids accidentally persisting any caller data beyond an explicit public
/// circuit/profile binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistentPreprocessedCacheMetadata {
    pub format_version: u32,
    pub binding_digest: [u8; CACHE_DIGEST_BYTES],
    /// Trusted SHAKE256-384 digest of the complete manifest and all column
    /// commitments. Reopening a cache requires this value from a trusted
    /// circuit-profile source, rather than trusting a cache-local manifest.
    pub content_digest: [u8; CACHE_DIGEST_BYTES],
    /// Total wire count of the finalized static circuit.  This is part of
    /// the encoded manifest, so a cache cannot be used with an assignment
    /// for a distinct wire space even if its trace columns happen to match.
    pub n_vars: usize,
    pub first_permutation_row: usize,
    pub n_outputs: usize,
    pub trace_log_size: u32,
    pub columns: Vec<PersistentPreprocessedColumnMetadata>,
}

#[derive(Clone, Debug)]
struct CacheManifest {
    metadata: PersistentPreprocessedCacheMetadata,
    columns: Vec<CachedColumn>,
}

/// A verified immutable cache directory.  The cache exposes bounded column
/// reads for a future external-memory prover and can materialize the existing
/// in-memory representation for circuits that fit the current backend.
#[derive(Clone, Debug)]
pub struct PersistentPreprocessedCircuit {
    root: PathBuf,
    manifest: CacheManifest,
}

struct PendingCachedColumn {
    cached: CachedColumn,
    path: PathBuf,
    sync_file: Option<File>,
}

/// A bounded, integrity-checked reader for a completed cache column before
/// the containing cache directory is published. This is only used while
/// deriving another public static column; it never exposes witness data.
pub(super) struct PendingPreprocessedColumnReader {
    path: PathBuf,
    cached: CachedColumn,
    binding_digest: [u8; CACHE_DIGEST_BYTES],
}

impl PendingPreprocessedColumnReader {
    pub(super) fn visit_chunks(
        &self,
        visit: impl FnMut(usize, &[u32]),
    ) -> Result<(), PersistentPreprocessedCacheError> {
        let mut visit = visit;
        visit_column_chunks(&self.path, &self.cached, &self.binding_digest, &mut visit)
    }
}

const SEGMENT_RAW: u8 = 1;
const SEGMENT_CONSTANT: u8 = 2;
const SEGMENT_AFFINE: u8 = 3;
const SEGMENT_HEADER_BYTES: u64 = 9;
const SEGMENTED_WRITE_BUFFER_BYTES: usize = 1 << 20;

/// One not-yet-published M31 column with a compact sequence of lossless
/// segments. The cache writer never retains a complete column in memory.
struct OpenSegmentedM31Column {
    id: PreProcessedColumnId,
    path: PathBuf,
    len: usize,
    writer: BufWriter<File>,
    hasher: Shake256,
    buffer: Vec<u8>,
    buffered: usize,
    count: usize,
    raw_remaining: usize,
    payload_bytes: u64,
}

impl OpenSegmentedM31Column {
    fn new(
        binding_digest: &[u8; CACHE_DIGEST_BYTES],
        id: PreProcessedColumnId,
        len: usize,
        path: PathBuf,
    ) -> Result<Self, PersistentPreprocessedCacheError> {
        let file = OpenOptions::new().write(true).create_new(true).open(&path)?;
        Ok(Self {
            hasher: column_hasher(binding_digest, &id, ColumnEncoding::SegmentedM31Le, len),
            id,
            path,
            len,
            writer: BufWriter::with_capacity(SEGMENTED_WRITE_BUFFER_BYTES, file),
            buffer: vec![0_u8; IO_WORDS * 4],
            buffered: 0,
            count: 0,
            raw_remaining: 0,
            payload_bytes: 0,
        })
    }

    fn reserve_segment(
        &mut self,
        tag: u8,
        len: usize,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        if self.raw_remaining != 0 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has an unfinished raw segment",
            ));
        }
        // A caller may have filled the preceding raw segment exactly without
        // an explicit `finish_raw_segment` call. Flush it before emitting a
        // new segment header so the physical stream remains unambiguous.
        self.flush_raw_buffer()?;
        if len == 0 || self.count.checked_add(len).is_none_or(|count| count > self.len) {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has an invalid segment length",
            ));
        }
        let len = u64::try_from(len).map_err(|_| {
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache segment length does not fit u64",
            )
        })?;
        let mut header = [0_u8; SEGMENT_HEADER_BYTES as usize];
        header[0] = tag;
        header[1..].copy_from_slice(&len.to_le_bytes());
        self.writer.write_all(&header)?;
        self.hasher.update(&header);
        self.payload_bytes = self.payload_bytes.checked_add(SEGMENT_HEADER_BYTES).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache payload length overflows u64",
            ),
        )?;
        self.count += usize::try_from(len).expect("segment length was converted from usize");
        Ok(())
    }

    fn begin_raw_segment(&mut self, len: usize) -> Result<(), PersistentPreprocessedCacheError> {
        self.reserve_segment(SEGMENT_RAW, len)?;
        self.raw_remaining = len;
        Ok(())
    }

    fn push_raw(&mut self, value: u32) -> Result<(), PersistentPreprocessedCacheError> {
        if self.raw_remaining == 0 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache row is outside a raw segment",
            ));
        }
        if value >= P {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed column contains a non-M31 value",
            ));
        }
        self.buffer[4 * self.buffered..4 * self.buffered + 4].copy_from_slice(&value.to_le_bytes());
        self.buffered += 1;
        self.raw_remaining -= 1;
        if self.buffered == IO_WORDS {
            self.flush_raw_buffer()?;
        }
        Ok(())
    }

    fn finish_raw_segment(&mut self) -> Result<(), PersistentPreprocessedCacheError> {
        if self.raw_remaining != 0 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache raw segment has too few values",
            ));
        }
        self.flush_raw_buffer()
    }

    fn write_constant_segment(
        &mut self,
        value: u32,
        len: usize,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        if value >= P {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache constant segment has a non-M31 value",
            ));
        }
        self.reserve_segment(SEGMENT_CONSTANT, len)?;
        let bytes = value.to_le_bytes();
        self.writer.write_all(&bytes)?;
        self.hasher.update(&bytes);
        self.payload_bytes = self.payload_bytes.checked_add(bytes.len() as u64).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache payload length overflows u64",
            ),
        )?;
        Ok(())
    }

    fn write_affine_segment(
        &mut self,
        start: u32,
        step: i32,
        len: usize,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        if step == 0 {
            return self.write_constant_segment(start, len);
        }
        if start >= P {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache affine segment has a non-M31 start value",
            ));
        }
        let last_offset = i64::try_from(len.saturating_sub(1)).map_err(|_| {
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache affine segment length does not fit i64",
            )
        })?;
        let delta = i64::from(step).checked_mul(last_offset).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache affine segment overflows",
            ),
        )?;
        let last = i64::from(start).checked_add(delta).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache affine segment overflows",
            ),
        )?;
        if last < 0 || last >= i64::from(P) {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache affine segment leaves the M31 range",
            ));
        }
        self.reserve_segment(SEGMENT_AFFINE, len)?;
        let mut bytes = [0_u8; 8];
        bytes[..4].copy_from_slice(&start.to_le_bytes());
        bytes[4..].copy_from_slice(&step.to_le_bytes());
        self.writer.write_all(&bytes)?;
        self.hasher.update(&bytes);
        self.payload_bytes = self.payload_bytes.checked_add(bytes.len() as u64).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache payload length overflows u64",
            ),
        )?;
        Ok(())
    }

    fn flush_raw_buffer(&mut self) -> Result<(), PersistentPreprocessedCacheError> {
        if self.buffered == 0 {
            return Ok(());
        }
        let bytes = &self.buffer[..4 * self.buffered];
        self.writer.write_all(bytes)?;
        self.hasher.update(bytes);
        self.payload_bytes = self.payload_bytes.checked_add(bytes.len() as u64).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache payload length overflows u64",
            ),
        )?;
        self.buffered = 0;
        Ok(())
    }

    fn finish(mut self) -> Result<PendingCachedColumn, PersistentPreprocessedCacheError> {
        self.finish_raw_segment()?;
        if self.count != self.len {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has too few values",
            ));
        }
        let sync_file = {
            let _span = persistent_cache_phase("PersistentPreprocessSegmentedColumnFlush");
            self.writer.flush()?;
            self.writer.into_inner().map_err(|error| error.into_error())?
        };
        Ok(PendingCachedColumn {
            cached: CachedColumn {
                metadata: PersistentPreprocessedColumnMetadata {
                    id: self.id,
                    len: self.len,
                    payload_bytes: self.payload_bytes,
                    digest: finish_digest(self.hasher),
                },
                encoding: ColumnEncoding::SegmentedM31Le,
            },
            path: self.path,
            sync_file: Some(sync_file),
        })
    }
}

/// A bounded group of public M31 columns with common segment boundaries.
///
/// The group API is intentionally concrete so callers can stream a gate once
/// into all related columns, while compact affine sections are emitted without
/// materializing their individual rows.
pub(super) struct SegmentedM31ColumnGroupWriter {
    columns: Vec<OpenSegmentedM31Column>,
}

impl SegmentedM31ColumnGroupWriter {
    pub(super) fn begin_raw_segment(
        &mut self,
        len: usize,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        for column in &mut self.columns {
            column.begin_raw_segment(len)?;
        }
        Ok(())
    }

    pub(super) fn push_row(
        &mut self,
        values: &[u32],
    ) -> Result<(), PersistentPreprocessedCacheError> {
        if values.len() != self.columns.len() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache row has the wrong column count",
            ));
        }
        for (column, value) in self.columns.iter_mut().zip(values.iter().copied()) {
            column.push_raw(value)?;
        }
        Ok(())
    }

    pub(super) fn finish_raw_segment(&mut self) -> Result<(), PersistentPreprocessedCacheError> {
        for column in &mut self.columns {
            column.finish_raw_segment()?;
        }
        Ok(())
    }

    pub(super) fn write_affine_segment(
        &mut self,
        starts: &[u32],
        steps: &[i32],
        len: usize,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        if starts.len() != self.columns.len() || steps.len() != self.columns.len() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache affine segment has the wrong column count",
            ));
        }
        for ((column, start), step) in
            self.columns.iter_mut().zip(starts.iter().copied()).zip(steps.iter().copied())
        {
            column.write_affine_segment(start, step, len)?;
        }
        Ok(())
    }

    fn finish(self) -> Result<Vec<PendingCachedColumn>, PersistentPreprocessedCacheError> {
        self.columns.into_iter().map(OpenSegmentedM31Column::finish).collect()
    }
}

/// Atomic writer for public, static preprocessed columns.
///
/// It accepts one column at a time and keeps only bounded I/O buffers in
/// memory. The final order is the same stable size order used by
/// `PreProcessedTrace::sort_by_size`. An unfinished writer removes only its
/// own temporary directory.
pub(super) struct PersistentPreprocessedCacheWriter {
    destination: PathBuf,
    temporary: PathBuf,
    binding_digest: [u8; CACHE_DIGEST_BYTES],
    columns: Vec<PendingCachedColumn>,
    published: bool,
}

/// Failure to create, verify, or load a persistent preprocessing cache.
#[derive(Debug)]
pub enum PersistentPreprocessedCacheError {
    Io(io::Error),
    BindingMismatch,
    IntegrityMismatch { column: String },
    ColumnNotFound { column: String },
    RangeOutOfBounds { column: String, start: usize, end: usize },
    RangeTooLarge { requested: usize, maximum: usize },
    InvalidFormat(&'static str),
    InvalidColumnValue { column: String },
}

impl fmt::Display for PersistentPreprocessedCacheError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(formatter),
            Self::BindingMismatch => formatter
                .write_str("preprocessed cache binding does not match this circuit profile"),
            Self::IntegrityMismatch { column } => {
                write!(formatter, "preprocessed cache integrity check failed for column {column}")
            }
            Self::ColumnNotFound { column } => {
                write!(formatter, "preprocessed cache has no column named {column}")
            }
            Self::RangeOutOfBounds { column, start, end } => {
                write!(
                    formatter,
                    "preprocessed cache range {start}..{end} is outside column {column}"
                )
            }
            Self::RangeTooLarge { requested, maximum } => {
                write!(
                    formatter,
                    "preprocessed cache range has {requested} values, maximum is {maximum}"
                )
            }
            Self::InvalidFormat(reason) => {
                write!(formatter, "invalid preprocessed cache: {reason}")
            }
            Self::InvalidColumnValue { column } => {
                write!(formatter, "preprocessed cache contains a non-M31 value in column {column}")
            }
        }
    }
}

impl std::error::Error for PersistentPreprocessedCacheError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Failure while visiting a lockstep group of cache-backed public columns.
///
/// A visitor failure is kept distinct from cache verification failure so a
/// prover can discard its partially built private trace without treating a
/// local cache error as a valid witness result.
#[derive(Debug)]
pub enum PersistentPreprocessedGroupVisitError<E> {
    Cache(PersistentPreprocessedCacheError),
    Visitor(E),
}

impl<E: fmt::Display> fmt::Display for PersistentPreprocessedGroupVisitError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cache(error) => error.fmt(formatter),
            Self::Visitor(error) => error.fmt(formatter),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error
    for PersistentPreprocessedGroupVisitError<E>
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Cache(error) => Some(error),
            Self::Visitor(error) => Some(error),
        }
    }
}

impl<E> From<PersistentPreprocessedCacheError> for PersistentPreprocessedGroupVisitError<E> {
    fn from(error: PersistentPreprocessedCacheError) -> Self {
        Self::Cache(error)
    }
}

impl From<io::Error> for PersistentPreprocessedCacheError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl Drop for PersistentPreprocessedCacheWriter {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_dir_all(&self.temporary);
        }
    }
}

impl PersistentPreprocessedCacheWriter {
    /// Begins an atomic cache publication. The destination must not exist.
    pub(super) fn begin(
        destination: impl AsRef<Path>,
        binding: &[u8],
    ) -> Result<Self, PersistentPreprocessedCacheError> {
        validate_binding(binding)?;
        let destination = destination.as_ref().to_path_buf();
        if destination.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "preprocessed cache destination already exists",
            )
            .into());
        }
        let temporary = create_temporary_cache_directory(&destination)?;
        Ok(Self {
            destination,
            temporary,
            binding_digest: cache_binding_digest(binding),
            columns: Vec::new(),
            published: false,
        })
    }

    fn pending_column_path(&self, index: usize) -> PathBuf {
        self.temporary.join(format!(".pending-column-{index:06}.bin"))
    }

    fn require_new_column_id(
        &self,
        id: &PreProcessedColumnId,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        if id.id.is_empty() || id.id.len() > MAX_COLUMN_ID_BYTES {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed column ID is empty or exceeds the bounded cache format limit",
            ));
        }
        if self.columns.iter().any(|column| column.cached.metadata.id == *id) {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache contains duplicate column IDs",
            ));
        }
        Ok(())
    }

    /// Opens a completed, not-yet-published public column for one bounded
    /// integrity-checked replay. The returned reader is independent of the
    /// writer borrow, so a derived column can be written without materializing
    /// the source column in RAM.
    pub(super) fn pending_column_reader(
        &self,
        id: &PreProcessedColumnId,
    ) -> Result<PendingPreprocessedColumnReader, PersistentPreprocessedCacheError> {
        let column =
            self.columns.iter().find(|column| column.cached.metadata.id == *id).ok_or_else(
                || PersistentPreprocessedCacheError::ColumnNotFound { column: id.id.clone() },
            )?;
        Ok(PendingPreprocessedColumnReader {
            path: column.path.clone(),
            cached: column.cached.clone(),
            binding_digest: self.binding_digest,
        })
    }

    /// Streams one canonical dense M31 column without retaining its values.
    pub(super) fn write_dense_column(
        &mut self,
        id: PreProcessedColumnId,
        len: usize,
        values: impl IntoIterator<Item = u32>,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        self.write_dense_column_with(id, len, |push| {
            for value in values {
                push(value)?;
            }
            Ok(())
        })
    }

    /// Writes one dense column through a bounded streaming callback. The
    /// callback must emit exactly `len` canonical M31 values.
    pub(super) fn write_dense_column_with(
        &mut self,
        id: PreProcessedColumnId,
        len: usize,
        emit: impl FnOnce(
            &mut dyn FnMut(u32) -> Result<(), PersistentPreprocessedCacheError>,
        ) -> Result<(), PersistentPreprocessedCacheError>,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        self.require_new_column_id(&id)?;
        validate_column_len(len)?;
        let path = self.pending_column_path(self.columns.len());
        let file = OpenOptions::new().write(true).create_new(true).open(&path)?;
        let mut writer = BufWriter::new(file);
        let mut hasher = column_hasher(&self.binding_digest, &id, ColumnEncoding::DenseM31Le, len);
        let mut buffer = vec![0_u8; IO_WORDS * 4];
        let mut buffered = 0_usize;
        let mut count = 0_usize;
        let mut push = |value: u32| -> Result<(), PersistentPreprocessedCacheError> {
            if count == len {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "dense preprocessed cache column has too many values",
                ));
            }
            if value >= P {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "preprocessed column contains a non-M31 value",
                ));
            }
            buffer[4 * buffered..4 * buffered + 4].copy_from_slice(&value.to_le_bytes());
            buffered += 1;
            count += 1;
            if buffered == IO_WORDS {
                writer.write_all(&buffer)?;
                hasher.update(&buffer);
                buffered = 0;
            }
            Ok(())
        };
        {
            let _span = persistent_cache_phase("PersistentPreprocessDenseColumnEmitAndWrite");
            emit(&mut push)?;
            drop(push);
            if count != len {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "dense preprocessed cache column has too few values",
                ));
            }
            let bytes = &buffer[..4 * buffered];
            writer.write_all(bytes)?;
            hasher.update(bytes);
        }
        let sync_file = {
            let _span = persistent_cache_phase("PersistentPreprocessDenseColumnFlush");
            writer.flush()?;
            writer.into_inner().map_err(|error| error.into_error())?
        };
        self.columns.push(PendingCachedColumn {
            cached: CachedColumn {
                metadata: PersistentPreprocessedColumnMetadata {
                    id,
                    len,
                    payload_bytes: checked_dense_payload_bytes(len)?,
                    digest: finish_digest(hasher),
                },
                encoding: ColumnEncoding::DenseM31Le,
            },
            path,
            sync_file: Some(sync_file),
        });
        Ok(())
    }

    /// Streams a small group of related M31 columns in the compact segmented
    /// representation. Every segment expands to the same canonical M31
    /// values that a dense column would contain.
    pub(super) fn write_segmented_m31_column_group(
        &mut self,
        columns: &[(PreProcessedColumnId, usize)],
        emit: impl FnOnce(
            &mut SegmentedM31ColumnGroupWriter,
        ) -> Result<(), PersistentPreprocessedCacheError>,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        if columns.is_empty() || self.columns.len() + columns.len() > MAX_COLUMNS {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache manifest has an invalid column count",
            ));
        }
        for (index, (id, len)) in columns.iter().enumerate() {
            self.require_new_column_id(id)?;
            validate_column_len(*len)?;
            if columns[..index].iter().any(|(previous, _)| previous == id) {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "preprocessed cache contains duplicate column IDs",
                ));
            }
        }
        let offset = self.columns.len();
        let mut group = SegmentedM31ColumnGroupWriter {
            columns: columns
                .iter()
                .enumerate()
                .map(|(index, (id, len))| {
                    OpenSegmentedM31Column::new(
                        &self.binding_digest,
                        id.clone(),
                        *len,
                        self.pending_column_path(offset + index),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?,
        };
        {
            let _span = persistent_cache_phase("PersistentPreprocessSegmentedColumnEmitAndWrite");
            emit(&mut group)?;
        }
        self.columns.extend(group.finish()?);
        Ok(())
    }

    /// Streams a canonical sparse representation of a deterministic flag
    /// column. Adjacent one-ranges must already be merged.
    pub(super) fn write_flag_column(
        &mut self,
        id: PreProcessedColumnId,
        len: usize,
        ranges: impl IntoIterator<Item = Range<usize>>,
    ) -> Result<(), PersistentPreprocessedCacheError> {
        self.require_new_column_id(&id)?;
        validate_column_len(len)?;
        let path = self.pending_column_path(self.columns.len());
        let file = OpenOptions::new().write(true).create_new(true).open(&path)?;
        let mut writer = BufWriter::new(file);
        let mut hasher =
            column_hasher(&self.binding_digest, &id, ColumnEncoding::FlagRangesLe, len);
        let mut payload_bytes = 0_u64;
        let mut previous_end = None;
        {
            let _span = persistent_cache_phase("PersistentPreprocessFlagColumnEmitAndWrite");
            for range in ranges {
                if range.start >= range.end
                    || range.end > len
                    || previous_end.is_some_and(|end| range.start <= end)
                {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "flag ranges are not canonical",
                    ));
                }
                previous_end = Some(range.end);
                let start = u64::try_from(range.start).map_err(|_| {
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "flag-range start does not fit the cache format",
                    )
                })?;
                let end = u64::try_from(range.end).map_err(|_| {
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "flag-range end does not fit the cache format",
                    )
                })?;
                let mut bytes = [0_u8; 16];
                bytes[..8].copy_from_slice(&start.to_le_bytes());
                bytes[8..].copy_from_slice(&end.to_le_bytes());
                writer.write_all(&bytes)?;
                hasher.update(&bytes);
                payload_bytes = payload_bytes.checked_add(16).ok_or(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "flag-range payload length overflows u64",
                    ),
                )?;
            }
        }
        let sync_file = {
            let _span = persistent_cache_phase("PersistentPreprocessFlagColumnFlush");
            writer.flush()?;
            writer.into_inner().map_err(|error| error.into_error())?
        };
        self.columns.push(PendingCachedColumn {
            cached: CachedColumn {
                metadata: PersistentPreprocessedColumnMetadata {
                    id,
                    len,
                    payload_bytes,
                    digest: finish_digest(hasher),
                },
                encoding: ColumnEncoding::FlagRangesLe,
            },
            path,
            sync_file: Some(sync_file),
        });
        Ok(())
    }

    /// Publishes completed columns after deriving the canonical trace order
    /// and a manifest bound to the static circuit shape.
    pub(super) fn finish(
        mut self,
        n_vars: usize,
        first_permutation_row: usize,
        n_outputs: usize,
    ) -> Result<PersistentPreprocessedCircuit, PersistentPreprocessedCacheError> {
        if n_vars == 0 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache circuit has zero wires",
            ));
        }
        if self.columns.is_empty() || self.columns.len() > MAX_COLUMNS {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache manifest has an invalid column count",
            ));
        }
        {
            let _span = persistent_cache_phase("PersistentPreprocessWriterPayloadSync");
            for column in &mut self.columns {
                column
                    .sync_file
                    .take()
                    .expect("each completed cache column retains its file until publication")
                    .sync_all()?;
            }
        }
        // `sort_by_key` is stable: equal-sized columns preserve the exact
        // insertion order used by `PreProcessedTrace::sort_by_size`.
        {
            let _span = persistent_cache_phase("PersistentPreprocessWriterOrderAndRename");
            self.columns.sort_by_key(|column| column.cached.metadata.len);
            for (index, column) in self.columns.iter_mut().enumerate() {
                let target = self.temporary.join(column_file_name(index));
                fs::rename(&column.path, &target)?;
                column.path = target;
            }
        }
        let trace_log_size = self
            .columns
            .iter()
            .map(|column| column.cached.metadata.len.ilog2())
            .max()
            .expect("nonempty preprocessed cache columns were checked");
        let metadata = PersistentPreprocessedCacheMetadata {
            format_version: CACHE_FORMAT_VERSION,
            binding_digest: self.binding_digest,
            content_digest: [0; CACHE_DIGEST_BYTES],
            n_vars,
            first_permutation_row,
            n_outputs,
            trace_log_size,
            columns: self.columns.iter().map(|column| column.cached.metadata.clone()).collect(),
        };
        let mut manifest = CacheManifest {
            metadata,
            columns: self.columns.iter().map(|column| column.cached.clone()).collect(),
        };
        {
            let _span = persistent_cache_phase("PersistentPreprocessWriterManifest");
            write_manifest(&self.temporary, &mut manifest)?;
        }
        {
            let _span = persistent_cache_phase("PersistentPreprocessWriterIntegrityVerify");
            PersistentPreprocessedCircuit {
                root: self.temporary.clone(),
                manifest: manifest.clone(),
            }
            .verify()?;
        }
        {
            let _span = persistent_cache_phase("PersistentPreprocessWriterPublish");
            fs::rename(&self.temporary, &self.destination)?;
        }
        self.published = true;
        Ok(PersistentPreprocessedCircuit { root: self.destination.clone(), manifest })
    }
}

impl PreprocessedCircuit {
    /// Stores this public static preprocessing in a new immutable directory.
    ///
    /// The cache is written in a sibling temporary directory, each payload is
    /// flushed and checksummed, and the completed directory is atomically
    /// published with a rename.  The destination must not already exist;
    /// callers must explicitly open and verify an existing cache rather than
    /// replacing it in place.
    ///
    /// `binding` must contain only public, versioned circuit-selection data.
    /// It is committed through `binding_digest`; reopening additionally
    /// requires the resulting trusted `content_digest`. No witness,
    /// assignment, or blinding value can enter this API.
    pub fn persist_static_preprocessing(
        &self,
        destination: impl AsRef<Path>,
        binding: &[u8],
    ) -> Result<PersistentPreprocessedCircuit, PersistentPreprocessedCacheError> {
        let mut writer = PersistentPreprocessedCacheWriter::begin(destination, binding)?;
        for (id, column) in self.preprocessed_trace.columns.iter() {
            match column {
                PreprocessedColumn::Dense(values) => {
                    writer.write_dense_column(id.clone(), values.len(), values.iter().copied())?;
                }
                PreprocessedColumn::Flag(flag) => {
                    writer.write_flag_column(id.clone(), flag.len, flag.ones.iter().cloned())?;
                }
            }
        }
        writer.finish(self.n_vars, self.first_permutation_row, self.n_outputs)
    }
}

impl PersistentPreprocessedCircuit {
    /// The largest logical range returned by [`Self::read_verified_column_range`].
    /// The backing payload is still fully checked before the caller gets a
    /// value, so this bounds RAM rather than weakening integrity verification.
    pub const MAX_VERIFIED_COLUMN_RANGE_VALUES: usize = IO_WORDS;

    /// Opens and fully verifies an immutable cache before it may be used.
    pub fn open_verified(
        root: impl AsRef<Path>,
        binding: &[u8],
        expected_content_digest: &[u8; CACHE_DIGEST_BYTES],
    ) -> Result<Self, PersistentPreprocessedCacheError> {
        validate_binding(binding)?;
        let root = root.as_ref().to_path_buf();
        let manifest = read_manifest(&root)?;
        if manifest.metadata.binding_digest != cache_binding_digest(binding) {
            return Err(PersistentPreprocessedCacheError::BindingMismatch);
        }
        if &manifest.metadata.content_digest != expected_content_digest {
            return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
                column: "manifest".to_owned(),
            });
        }
        let cache = Self { root, manifest };
        cache.verify()?;
        Ok(cache)
    }

    pub fn metadata(&self) -> &PersistentPreprocessedCacheMetadata {
        &self.manifest.metadata
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Reads one bounded logical range from a public preprocessed column.
    ///
    /// Each call scans and validates the complete physical payload through one
    /// file handle, then returns only after its manifest-bound digest matches.
    /// Consequently a caller never receives a range from an unchecked or
    /// partially checked payload, and the returned allocation is capped at
    /// [`Self::MAX_VERIFIED_COLUMN_RANGE_VALUES`] M31 values.
    ///
    /// This is deliberately a sequential, O(column length) primitive.  It is
    /// suitable for a bounded streaming producer, but it is not an
    /// authenticated random-access PCS interface: a future out-of-core PCS
    /// still needs persisted chunk commitments for transcript-selected FRI
    /// queries.
    pub fn read_verified_column_range(
        &self,
        id: &PreProcessedColumnId,
        range: Range<usize>,
    ) -> Result<Vec<u32>, PersistentPreprocessedCacheError> {
        let Some((index, cached)) =
            self.manifest.columns.iter().enumerate().find(|(_, cached)| cached.metadata.id == *id)
        else {
            return Err(PersistentPreprocessedCacheError::ColumnNotFound { column: id.id.clone() });
        };
        if range.start > range.end || range.end > cached.metadata.len {
            return Err(PersistentPreprocessedCacheError::RangeOutOfBounds {
                column: id.id.clone(),
                start: range.start,
                end: range.end,
            });
        }
        let requested = range.end - range.start;
        if requested > Self::MAX_VERIFIED_COLUMN_RANGE_VALUES {
            return Err(PersistentPreprocessedCacheError::RangeTooLarge {
                requested,
                maximum: Self::MAX_VERIFIED_COLUMN_RANGE_VALUES,
            });
        }
        read_column_range(
            &self.column_path(index),
            cached,
            &self.manifest.metadata.binding_digest,
            range,
        )
    }

    /// Visits a complete public preprocessing column in bounded logical
    /// chunks. The cache payload is re-hashed while it is decoded and the
    /// method returns successfully only after its manifest-bound digest has
    /// matched.
    ///
    /// Chunks are provisional until this method returns `Ok(())`: callers
    /// must not admit a generated trace or proof until then. This permits a
    /// bounded producer to fill a temporary trace while preserving the same
    /// fail-closed integrity boundary as [`Self::load_in_memory`], without
    /// materializing the static column itself.
    pub fn visit_verified_column_chunks(
        &self,
        id: &PreProcessedColumnId,
        mut visit: impl FnMut(usize, &[u32]),
    ) -> Result<(), PersistentPreprocessedCacheError> {
        let Some((index, cached)) =
            self.manifest.columns.iter().enumerate().find(|(_, cached)| cached.metadata.id == *id)
        else {
            return Err(PersistentPreprocessedCacheError::ColumnNotFound { column: id.id.clone() });
        };
        visit_column_chunks(
            &self.column_path(index),
            cached,
            &self.manifest.metadata.binding_digest,
            &mut visit,
        )
    }

    /// Visits a related group of segmented public M31 columns in lockstep.
    ///
    /// The cache writer emits Eq and QM31 address columns through a shared
    /// segmented-group writer. This reader preserves that structure: every
    /// member must have the same length, segment tag, and segment length, and
    /// the callback sees equal-length slices at one canonical offset. Each
    /// member is decoded and re-hashed independently, while the group retains
    /// only one bounded value buffer per member.
    ///
    /// Callback values are provisional until this method returns `Ok(())`.
    /// In particular, callers must discard any derived trace if a late
    /// payload digest or a visitor error fails. This makes source integrity a
    /// precondition of admission to the commitment path rather than a best
    /// effort check after a proof has been emitted.
    pub fn try_visit_verified_segmented_m31_group<const N: usize, E>(
        &self,
        ids: [&PreProcessedColumnId; N],
        mut visit: impl FnMut(usize, [&[u32]; N]) -> Result<(), E>,
    ) -> Result<(), PersistentPreprocessedGroupVisitError<E>> {
        if N == 0 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 group must contain at least one column",
            )
            .into());
        }
        for left in 0..N {
            if ids[..left].iter().any(|id| *id == ids[left]) {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 group contains duplicate column IDs",
                )
                .into());
            }
        }

        let mut expected_len = None;
        let mut readers = Vec::with_capacity(N);
        for id in ids {
            let Some((index, cached)) = self
                .manifest
                .columns
                .iter()
                .enumerate()
                .find(|(_, cached)| cached.metadata.id == *id)
            else {
                return Err(PersistentPreprocessedCacheError::ColumnNotFound {
                    column: id.id.clone(),
                }
                .into());
            };
            if cached.encoding != ColumnEncoding::SegmentedM31Le {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 group contains a non-segmented column",
                )
                .into());
            }
            if let Some(expected_len) = expected_len {
                if cached.metadata.len != expected_len {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 group columns have different logical lengths",
                    )
                    .into());
                }
            } else {
                expected_len = Some(cached.metadata.len);
            }
            readers.push(SegmentedM31GroupColumnReader::open(
                self.column_path(index),
                &cached.metadata,
                &self.manifest.metadata.binding_digest,
            )?);
        }
        let mut readers: [SegmentedM31GroupColumnReader<'_>; N] =
            readers.try_into().map_err(|_| {
                PersistentPreprocessedGroupVisitError::Cache(
                    PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 group reader count does not match its IDs",
                    ),
                )
            })?;
        visit_segmented_m31_group_chunks(&mut readers, &mut visit)
    }

    /// Visits a related group of dense public M31 columns in lockstep.
    ///
    /// This is intentionally separate from
    /// [`Self::try_visit_verified_segmented_m31_group`]: a caller must state
    /// which physical representation its fixed component uses. Every member
    /// must be dense, have the same logical length, and is re-hashed before
    /// this method succeeds. The callback sees bounded, equal-length slices
    /// at canonical offsets; its values remain provisional until every member
    /// digest has been checked.
    pub fn try_visit_verified_dense_m31_group<const N: usize, E>(
        &self,
        ids: [&PreProcessedColumnId; N],
        mut visit: impl FnMut(usize, [&[u32]; N]) -> Result<(), E>,
    ) -> Result<(), PersistentPreprocessedGroupVisitError<E>> {
        if N == 0 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "dense M31 group must contain at least one column",
            )
            .into());
        }
        for left in 0..N {
            if ids[..left].iter().any(|id| *id == ids[left]) {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "dense M31 group contains duplicate column IDs",
                )
                .into());
            }
        }

        let mut expected_len = None;
        let mut readers = Vec::with_capacity(N);
        for id in ids {
            let Some((index, cached)) = self
                .manifest
                .columns
                .iter()
                .enumerate()
                .find(|(_, cached)| cached.metadata.id == *id)
            else {
                return Err(PersistentPreprocessedCacheError::ColumnNotFound {
                    column: id.id.clone(),
                }
                .into());
            };
            if cached.encoding != ColumnEncoding::DenseM31Le {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "dense M31 group contains a non-dense column",
                )
                .into());
            }
            if let Some(expected_len) = expected_len {
                if cached.metadata.len != expected_len {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "dense M31 group columns have different logical lengths",
                    )
                    .into());
                }
            } else {
                expected_len = Some(cached.metadata.len);
            }
            readers.push(DenseM31GroupColumnReader::open(
                self.column_path(index),
                &cached.metadata,
                &self.manifest.metadata.binding_digest,
            )?);
        }
        let mut readers: [DenseM31GroupColumnReader<'_>; N] = readers.try_into().map_err(|_| {
            PersistentPreprocessedGroupVisitError::Cache(
                PersistentPreprocessedCacheError::InvalidFormat(
                    "dense M31 group reader count does not match its IDs",
                ),
            )
        })?;
        visit_dense_m31_group_chunks(&mut readers, &mut visit)
    }

    /// Rechecks every immutable payload's length, canonical encoding, and
    /// digest.  Callers that retain a cache across an untrusted local-storage
    /// boundary can invoke this again before use.
    pub fn verify(&self) -> Result<(), PersistentPreprocessedCacheError> {
        if manifest_content_digest(&self.manifest)? != self.manifest.metadata.content_digest {
            return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
                column: "manifest".to_owned(),
            });
        }
        for (index, column) in self.manifest.columns.iter().enumerate() {
            verify_column(&self.root, index, column, &self.manifest.metadata.binding_digest)?;
        }
        Ok(())
    }

    /// Materializes the existing in-memory backend representation without
    /// rebuilding the static circuit topology or preprocessing columns.
    /// This preserves the current backend API. A future external-memory prover
    /// needs authenticated chunk commitments; this cache intentionally does
    /// not expose unchecked range reads as a substitute for that protocol.
    pub fn load_in_memory(&self) -> Result<PreprocessedCircuit, PersistentPreprocessedCacheError> {
        self.verify()?;
        let mut columns = OrderedHashMap::default();
        for (index, cached) in self.manifest.columns.iter().enumerate() {
            let column = read_column(
                &self.column_path(index),
                cached,
                &self.manifest.metadata.binding_digest,
            )?;
            assert!(
                columns.insert(cached.metadata.id.clone(), column).is_none(),
                "cache manifest was already checked for duplicate column IDs"
            );
        }
        let trace = PreProcessedTrace { columns };
        if trace.trace_log_size() != self.manifest.metadata.trace_log_size {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "cache trace log size does not match the stored columns",
            ));
        }
        Ok(PreprocessedCircuit {
            preprocessed_trace: Arc::new(trace),
            n_vars: self.manifest.metadata.n_vars,
            first_permutation_row: self.manifest.metadata.first_permutation_row,
            n_outputs: self.manifest.metadata.n_outputs,
        })
    }

    /// Loads only the selected in-memory subset of a verified static trace.
    ///
    /// This is intended for a warm prover whose omitted columns are replayed
    /// through separately qualified bounded readers. It never treats the
    /// returned subset as a complete [`PreprocessedCircuit`]: callers must
    /// retain the manifest metadata for the full trace layout and use the
    /// persistent source for every excluded column.
    ///
    /// All payloads are still verified before any subset is returned. The
    /// memory reduction therefore does not relax the cache integrity boundary.
    pub fn load_in_memory_except(
        &self,
        excluded: &[PreProcessedColumnId],
    ) -> Result<Arc<PreProcessedTrace>, PersistentPreprocessedCacheError> {
        let mut excluded_ids = HashSet::with_capacity(excluded.len());
        for id in excluded {
            if !excluded_ids.insert(id) {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "the in-memory cache exclusion list contains a duplicate column ID",
                ));
            }
            if !self.manifest.columns.iter().any(|column| column.metadata.id == *id) {
                return Err(PersistentPreprocessedCacheError::ColumnNotFound {
                    column: id.id.clone(),
                });
            }
        }

        self.verify()?;
        let mut columns = OrderedHashMap::default();
        for (index, cached) in self.manifest.columns.iter().enumerate() {
            if excluded_ids.contains(&cached.metadata.id) {
                continue;
            }
            let column = read_column(
                &self.column_path(index),
                cached,
                &self.manifest.metadata.binding_digest,
            )?;
            assert!(
                columns.insert(cached.metadata.id.clone(), column).is_none(),
                "cache manifest was already checked for duplicate column IDs"
            );
        }
        if columns.is_empty() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "the in-memory cache exclusion list removes every preprocessed column",
            ));
        }
        Ok(Arc::new(PreProcessedTrace { columns }))
    }

    fn column_path(&self, index: usize) -> PathBuf {
        self.root.join(column_file_name(index))
    }
}

fn validate_binding(binding: &[u8]) -> Result<(), PersistentPreprocessedCacheError> {
    if binding.is_empty() || binding.len() > MAX_BINDING_BYTES {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "cache binding is empty or exceeds the bounded format limit",
        ));
    }
    Ok(())
}

fn cache_binding_digest(binding: &[u8]) -> [u8; CACHE_DIGEST_BYTES] {
    let mut hasher = Shake256::default();
    hasher.update(CACHE_BINDING_DOMAIN);
    hasher.update(&(binding.len() as u64).to_le_bytes());
    hasher.update(binding);
    finish_digest(hasher)
}

fn create_temporary_cache_directory(
    destination: &Path,
) -> Result<PathBuf, PersistentPreprocessedCacheError> {
    let parent = destination.parent().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
        "cache destination has no parent directory",
    ))?;
    let name = destination.file_name().ok_or(PersistentPreprocessedCacheError::InvalidFormat(
        "cache destination has no final directory name",
    ))?;
    fs::create_dir_all(parent)?;
    let name = name.to_string_lossy();
    for _ in 0..128 {
        let counter = NEXT_TEMPORARY_CACHE_ID.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{name}.partial-{}-{counter}", std::process::id()));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not reserve a unique temporary preprocessed-cache directory",
    )
    .into())
}

fn column_file_name(index: usize) -> String {
    format!("{COLUMN_FILE_PREFIX}{index:06}{COLUMN_FILE_SUFFIX}")
}

fn checked_dense_payload_bytes(len: usize) -> Result<u64, PersistentPreprocessedCacheError> {
    u64::try_from(len).ok().and_then(|len| len.checked_mul(4)).ok_or(
        PersistentPreprocessedCacheError::InvalidFormat(
            "dense column payload length overflows u64",
        ),
    )
}

fn validate_column_len(len: usize) -> Result<(), PersistentPreprocessedCacheError> {
    if len == 0 || !len.is_power_of_two() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache column length is not a nonzero power of two",
        ));
    }
    Ok(())
}

fn column_hasher(
    binding_digest: &[u8; CACHE_DIGEST_BYTES],
    id: &PreProcessedColumnId,
    encoding: ColumnEncoding,
    len: usize,
) -> Shake256 {
    let mut hasher = Shake256::default();
    hasher.update(CACHE_COLUMN_DOMAIN);
    hasher.update(&CACHE_FORMAT_VERSION.to_le_bytes());
    hasher.update(binding_digest);
    hasher.update(&(id.id.len() as u64).to_le_bytes());
    hasher.update(id.id.as_bytes());
    hasher.update(&[encoding as u8]);
    hasher.update(&(len as u64).to_le_bytes());
    hasher
}

fn write_manifest(
    root: &Path,
    manifest: &mut CacheManifest,
) -> Result<(), PersistentPreprocessedCacheError> {
    let path = root.join(MANIFEST_FILE_NAME);
    let file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let mut writer = BufWriter::new(file);
    let bytes = encode_manifest(manifest)?;
    manifest.metadata.content_digest = bytes[bytes.len() - CACHE_DIGEST_BYTES..]
        .try_into()
        .expect("manifest has a fixed-size digest suffix");
    writer.write_all(&bytes)?;
    writer.flush()?;
    writer.into_inner().map_err(|error| error.into_error())?.sync_all()?;
    Ok(())
}

fn encode_manifest(manifest: &CacheManifest) -> Result<Vec<u8>, PersistentPreprocessedCacheError> {
    if manifest.columns.is_empty() || manifest.columns.len() > MAX_COLUMNS {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache manifest has an invalid column count",
        ));
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&CACHE_MAGIC);
    bytes.extend_from_slice(&CACHE_FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&manifest.metadata.binding_digest);
    write_u64_to_vec(&mut bytes, manifest.metadata.n_vars)?;
    write_u64_to_vec(&mut bytes, manifest.metadata.first_permutation_row)?;
    write_u64_to_vec(&mut bytes, manifest.metadata.n_outputs)?;
    bytes.extend_from_slice(&manifest.metadata.trace_log_size.to_le_bytes());
    bytes.extend_from_slice(&(manifest.columns.len() as u32).to_le_bytes());
    for column in &manifest.columns {
        let id = column.metadata.id.id.as_bytes();
        if id.is_empty() || id.len() > MAX_COLUMN_ID_BYTES {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache manifest has an invalid column ID",
            ));
        }
        bytes.extend_from_slice(&(id.len() as u32).to_le_bytes());
        bytes.extend_from_slice(id);
        bytes.push(column.encoding as u8);
        write_u64_to_vec(&mut bytes, column.metadata.len)?;
        bytes.extend_from_slice(&column.metadata.payload_bytes.to_le_bytes());
        bytes.extend_from_slice(&column.metadata.digest);
    }
    let digest = manifest_digest(&bytes);
    bytes.extend_from_slice(&digest);
    Ok(bytes)
}

fn write_u64_to_vec(
    destination: &mut Vec<u8>,
    value: usize,
) -> Result<(), PersistentPreprocessedCacheError> {
    let value = u64::try_from(value).map_err(|_| {
        PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache value does not fit canonical u64 encoding",
        )
    })?;
    destination.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn manifest_digest(bytes: &[u8]) -> [u8; CACHE_DIGEST_BYTES] {
    let mut hasher = Shake256::default();
    hasher.update(CACHE_MANIFEST_DOMAIN);
    hasher.update(bytes);
    finish_digest(hasher)
}

fn finish_digest(state: Shake256) -> [u8; CACHE_DIGEST_BYTES] {
    let mut digest = [0; CACHE_DIGEST_BYTES];
    state.finalize_xof().read(&mut digest);
    digest
}

fn manifest_content_digest(
    manifest: &CacheManifest,
) -> Result<[u8; CACHE_DIGEST_BYTES], PersistentPreprocessedCacheError> {
    let bytes = encode_manifest(manifest)?;
    Ok(bytes[bytes.len() - CACHE_DIGEST_BYTES..]
        .try_into()
        .expect("manifest has a fixed-size digest suffix"))
}

fn read_manifest(root: &Path) -> Result<CacheManifest, PersistentPreprocessedCacheError> {
    let bytes = fs::read(root.join(MANIFEST_FILE_NAME))?;
    if bytes.len()
        < CACHE_MAGIC.len() + 4 + CACHE_DIGEST_BYTES + 8 + 8 + 8 + 4 + 4 + CACHE_DIGEST_BYTES
    {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache manifest is truncated",
        ));
    }
    let split = bytes.len() - CACHE_DIGEST_BYTES;
    if manifest_digest(&bytes[..split]) != bytes[split..] {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache manifest digest does not match",
        ));
    }
    let mut reader = ManifestReader::new(&bytes[..split]);
    if reader.read_exact_array::<8>()? != CACHE_MAGIC {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache magic does not match",
        ));
    }
    if reader.read_u32()? != CACHE_FORMAT_VERSION {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache format version is not supported",
        ));
    }
    let binding_digest = reader.read_exact_array::<CACHE_DIGEST_BYTES>()?;
    let n_vars = reader.read_usize()?;
    if n_vars == 0 {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache circuit has zero wires",
        ));
    }
    let first_permutation_row = reader.read_usize()?;
    let n_outputs = reader.read_usize()?;
    let trace_log_size = reader.read_u32()?;
    let count = usize::try_from(reader.read_u32()?).map_err(|_| {
        PersistentPreprocessedCacheError::InvalidFormat("preprocessed cache column count overflows")
    })?;
    if count == 0 || count > MAX_COLUMNS {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache column count is out of range",
        ));
    }
    let mut columns = Vec::with_capacity(count);
    for _ in 0..count {
        let id_len = usize::try_from(reader.read_u32()?).map_err(|_| {
            PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache ID length overflows",
            )
        })?;
        if id_len == 0 || id_len > MAX_COLUMN_ID_BYTES {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache column ID length is out of range",
            ));
        }
        let id_bytes = reader.read_bytes(id_len)?;
        let id = String::from_utf8(id_bytes.to_vec()).map_err(|_| {
            PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache column ID is not UTF-8",
            )
        })?;
        let encoding = ColumnEncoding::from_byte(reader.read_u8()?)?;
        let len = reader.read_usize()?;
        if len == 0 || !len.is_power_of_two() {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache column length is not a nonzero power of two",
            ));
        }
        let payload_bytes = reader.read_u64()?;
        let digest = reader.read_exact_array::<CACHE_DIGEST_BYTES>()?;
        match encoding {
            ColumnEncoding::DenseM31Le if payload_bytes != checked_dense_payload_bytes(len)? => {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "dense preprocessed cache column has an invalid payload length",
                ));
            }
            ColumnEncoding::SegmentedM31Le if payload_bytes < SEGMENT_HEADER_BYTES + 4 => {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 cache column payload is too short",
                ));
            }
            _ => {}
        }
        columns.push(CachedColumn {
            metadata: PersistentPreprocessedColumnMetadata {
                id: PreProcessedColumnId { id },
                len,
                payload_bytes,
                digest,
            },
            encoding,
        });
    }
    if !reader.is_empty() {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache manifest has trailing bytes",
        ));
    }
    let ids = columns.iter().map(|column| &column.metadata.id.id).collect::<Vec<_>>();
    let mut unique = ids.clone();
    unique.sort_unstable();
    if unique.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache manifest contains duplicate IDs",
        ));
    }
    let metadata = PersistentPreprocessedCacheMetadata {
        format_version: CACHE_FORMAT_VERSION,
        binding_digest,
        content_digest: bytes[split..].try_into().expect("manifest has a fixed-size digest suffix"),
        n_vars,
        first_permutation_row,
        n_outputs,
        trace_log_size,
        columns: columns.iter().map(|column| column.metadata.clone()).collect(),
    };
    let actual_trace_log_size = columns
        .iter()
        .map(|column| column.metadata.len.ilog2())
        .max()
        .expect("manifest column count was checked nonzero");
    if trace_log_size != actual_trace_log_size {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "preprocessed cache trace size does not match the stored columns",
        ));
    }
    Ok(CacheManifest { metadata, columns })
}

fn verify_column(
    root: &Path,
    index: usize,
    column: &CachedColumn,
    binding_digest: &[u8; CACHE_DIGEST_BYTES],
) -> Result<(), PersistentPreprocessedCacheError> {
    let path = root.join(column_file_name(index));
    let metadata = &column.metadata;
    let file_len = fs::metadata(&path)?.len();
    if file_len != metadata.payload_bytes {
        return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
            column: metadata.id.id.clone(),
        });
    }
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = column_hasher(binding_digest, &metadata.id, column.encoding, metadata.len);
    match column.encoding {
        ColumnEncoding::DenseM31Le => {
            let mut remaining = metadata.len;
            let mut buffer = vec![0_u8; IO_WORDS * 4];
            while remaining > 0 {
                let words = remaining.min(IO_WORDS);
                let bytes = &mut buffer[..words * 4];
                reader.read_exact(bytes)?;
                validate_dense_bytes(bytes, &metadata.id.id)?;
                hasher.update(bytes);
                remaining -= words;
            }
        }
        ColumnEncoding::FlagRangesLe => {
            verify_flag_payload(&mut reader, metadata, &mut hasher)?;
        }
        ColumnEncoding::SegmentedM31Le => {
            read_segmented_m31_values(&mut reader, metadata, &mut hasher, None)?;
        }
    }
    if finish_digest(hasher) != metadata.digest {
        return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
            column: metadata.id.id.clone(),
        });
    }
    Ok(())
}

fn read_column(
    path: &Path,
    cached: &CachedColumn,
    binding_digest: &[u8; CACHE_DIGEST_BYTES],
) -> Result<PreprocessedColumn, PersistentPreprocessedCacheError> {
    let metadata = &cached.metadata;
    let file_len = fs::metadata(path)?.len();
    if file_len != metadata.payload_bytes {
        return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
            column: metadata.id.id.clone(),
        });
    }
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = column_hasher(binding_digest, &metadata.id, cached.encoding, metadata.len);
    let column = match cached.encoding {
        ColumnEncoding::DenseM31Le => {
            let mut values = Vec::with_capacity(metadata.len);
            let mut remaining = metadata.len;
            let mut buffer = vec![0_u8; IO_WORDS * 4];
            while remaining > 0 {
                let words = remaining.min(IO_WORDS);
                let bytes = &mut buffer[..words * 4];
                reader.read_exact(bytes)?;
                validate_dense_bytes(bytes, &metadata.id.id)?;
                hasher.update(bytes);
                values.extend(
                    bytes
                        .chunks_exact(4)
                        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())),
                );
                remaining -= words;
            }
            PreprocessedColumn::Dense(values)
        }
        ColumnEncoding::FlagRangesLe => {
            let ranges = read_and_hash_flag_ranges(&mut reader, metadata, &mut hasher)?;
            PreprocessedColumn::Flag(FlagColumn {
                len: metadata.len,
                ones: ranges,
                dense: Default::default(),
            })
        }
        ColumnEncoding::SegmentedM31Le => {
            let mut values = Vec::with_capacity(metadata.len);
            read_segmented_m31_values(&mut reader, metadata, &mut hasher, Some(&mut values))?;
            PreprocessedColumn::Dense(values)
        }
    };
    if finish_digest(hasher) != metadata.digest {
        return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
            column: metadata.id.id.clone(),
        });
    }
    Ok(column)
}

/// Reads a bounded logical range while hashing and validating the complete
/// physical payload through the same file handle.  The caller receives no
/// values unless the entire payload matches its manifest-bound digest.
fn read_column_range(
    path: &Path,
    cached: &CachedColumn,
    binding_digest: &[u8; CACHE_DIGEST_BYTES],
    range: Range<usize>,
) -> Result<Vec<u32>, PersistentPreprocessedCacheError> {
    let metadata = &cached.metadata;
    let file_len = fs::metadata(path)?.len();
    if file_len != metadata.payload_bytes {
        return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
            column: metadata.id.id.clone(),
        });
    }
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = column_hasher(binding_digest, &metadata.id, cached.encoding, metadata.len);
    let mut values = vec![0; range.end - range.start];
    match cached.encoding {
        ColumnEncoding::DenseM31Le => {
            read_dense_m31_range_values(&mut reader, metadata, &mut hasher, &range, &mut values)?;
        }
        ColumnEncoding::FlagRangesLe => {
            read_flag_range_values(&mut reader, metadata, &mut hasher, &range, &mut values)?;
        }
        ColumnEncoding::SegmentedM31Le => {
            read_segmented_m31_range_values(
                &mut reader,
                metadata,
                &mut hasher,
                &range,
                &mut values,
            )?;
        }
    }
    if finish_digest(hasher) != metadata.digest {
        return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
            column: metadata.id.id.clone(),
        });
    }
    Ok(values)
}

/// Decodes one complete public column while keeping at most `IO_WORDS` M31
/// values in the decoder. The visitor is deliberately internal to the cache
/// API: it cannot select an unchecked random-access range or bypass the
/// manifest-bound digest check at the end of the stream.
fn visit_column_chunks(
    path: &Path,
    cached: &CachedColumn,
    binding_digest: &[u8; CACHE_DIGEST_BYTES],
    visit: &mut impl FnMut(usize, &[u32]),
) -> Result<(), PersistentPreprocessedCacheError> {
    let metadata = &cached.metadata;
    if fs::metadata(path)?.len() != metadata.payload_bytes {
        return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
            column: metadata.id.id.clone(),
        });
    }
    let mut reader = BufReader::new(File::open(path)?);
    let mut hasher = column_hasher(binding_digest, &metadata.id, cached.encoding, metadata.len);
    match cached.encoding {
        ColumnEncoding::DenseM31Le => {
            let mut buffer = vec![0_u8; IO_WORDS * 4];
            let mut values = Vec::with_capacity(IO_WORDS);
            let mut offset = 0;
            while offset < metadata.len {
                let words = (metadata.len - offset).min(IO_WORDS);
                let bytes = &mut buffer[..words * 4];
                reader.read_exact(bytes)?;
                hasher.update(bytes);
                validate_dense_bytes(bytes, &metadata.id.id)?;
                values.clear();
                values.extend(
                    bytes
                        .chunks_exact(4)
                        .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())),
                );
                visit(offset, &values);
                offset += words;
            }
        }
        ColumnEncoding::FlagRangesLe => {
            visit_flag_range_chunks(&mut reader, metadata, &mut hasher, visit)?;
        }
        ColumnEncoding::SegmentedM31Le => {
            visit_segmented_m31_chunks(&mut reader, metadata, &mut hasher, visit)?;
        }
    }
    if finish_digest(hasher) != metadata.digest {
        return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
            column: metadata.id.id.clone(),
        });
    }
    Ok(())
}

fn visit_flag_range_chunks(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
    visit: &mut impl FnMut(usize, &[u32]),
) -> Result<(), PersistentPreprocessedCacheError> {
    let mut remaining_ranges = flag_range_count(metadata)?;
    let mut prior_end = None;
    let mut pending = None;
    let mut values = vec![0; IO_WORDS];
    let mut offset = 0;

    while offset < metadata.len {
        let words = (metadata.len - offset).min(IO_WORDS);
        let end = offset.checked_add(words).expect("bounded cache column offset overflow");
        let chunk = &mut values[..words];
        chunk.fill(0);

        loop {
            if pending.is_none() && remaining_ranges != 0 {
                pending = Some(read_next_flag_range(reader, metadata, hasher, &mut prior_end)?);
                remaining_ranges -= 1;
            }
            let Some(range) = pending.as_ref() else {
                break;
            };
            if range.start >= end {
                break;
            }
            let start = range.start.max(offset);
            let range_end = range.end.min(end);
            if start < range_end {
                chunk[start - offset..range_end - offset].fill(1);
            }
            if range.end <= end {
                pending = None;
            } else {
                break;
            }
        }
        visit(offset, chunk);
        offset = end;
    }

    if pending.is_some() || remaining_ranges != 0 {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "flag preprocessed cache ranges exceed the logical column length",
        ));
    }
    Ok(())
}

/// A bounded lockstep reader for one dense member of a public M31 column
/// group. Unlike the segmented reader below, dense columns have no physical
/// boundaries to coordinate: fixed-size logical chunks are canonical.
struct DenseM31GroupColumnReader<'a> {
    reader: BufReader<File>,
    metadata: &'a PersistentPreprocessedColumnMetadata,
    hasher: Shake256,
    logical_remaining: usize,
    bytes: Vec<u8>,
    values: Vec<u32>,
}

impl<'a> DenseM31GroupColumnReader<'a> {
    fn open(
        path: PathBuf,
        metadata: &'a PersistentPreprocessedColumnMetadata,
        binding_digest: &[u8; CACHE_DIGEST_BYTES],
    ) -> Result<Self, PersistentPreprocessedCacheError> {
        if fs::metadata(&path)?.len() != metadata.payload_bytes {
            return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
                column: metadata.id.id.clone(),
            });
        }
        Ok(Self {
            reader: BufReader::new(File::open(path)?),
            metadata,
            hasher: column_hasher(
                binding_digest,
                &metadata.id,
                ColumnEncoding::DenseM31Le,
                metadata.len,
            ),
            logical_remaining: metadata.len,
            bytes: vec![0; IO_WORDS * 4],
            values: Vec::with_capacity(IO_WORDS),
        })
    }

    fn read_chunk(&mut self, len: usize) -> Result<(), PersistentPreprocessedCacheError> {
        if len == 0 || len > IO_WORDS || len > self.logical_remaining {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "dense M31 cache group has an invalid chunk length",
            ));
        }
        let bytes = &mut self.bytes[..len * 4];
        self.reader.read_exact(bytes)?;
        self.hasher.update(bytes);
        validate_dense_bytes(bytes, &self.metadata.id.id)?;
        self.values.clear();
        self.values.extend(
            bytes.chunks_exact(4).map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())),
        );
        self.logical_remaining -= len;
        Ok(())
    }

    fn finish(&mut self) -> Result<(), PersistentPreprocessedCacheError> {
        if self.logical_remaining != 0 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "dense M31 cache group has missing values",
            ));
        }
        let hasher = std::mem::take(&mut self.hasher);
        if finish_digest(hasher) != self.metadata.digest {
            return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
                column: self.metadata.id.id.clone(),
            });
        }
        Ok(())
    }
}

fn visit_dense_m31_group_chunks<const N: usize, E>(
    readers: &mut [DenseM31GroupColumnReader<'_>; N],
    visit: &mut impl FnMut(usize, [&[u32]; N]) -> Result<(), E>,
) -> Result<(), PersistentPreprocessedGroupVisitError<E>> {
    let len = readers.first().expect("dense M31 group was checked to be nonempty").metadata.len;
    let mut offset = 0;
    while offset < len {
        let chunk_len = (len - offset).min(IO_WORDS);
        for reader in readers.iter_mut() {
            reader.read_chunk(chunk_len).map_err(PersistentPreprocessedGroupVisitError::Cache)?;
        }
        let values = std::array::from_fn(|index| readers[index].values.as_slice());
        visit(offset, values).map_err(PersistentPreprocessedGroupVisitError::Visitor)?;
        offset += chunk_len;
    }
    for reader in readers.iter_mut() {
        reader.finish().map_err(PersistentPreprocessedGroupVisitError::Cache)?;
    }
    Ok(())
}

struct SegmentedM31GroupColumnReader<'a> {
    reader: BufReader<File>,
    metadata: &'a PersistentPreprocessedColumnMetadata,
    hasher: Shake256,
    payload_remaining: u64,
    logical_remaining: usize,
    bytes: Vec<u8>,
    values: Vec<u32>,
}

impl<'a> SegmentedM31GroupColumnReader<'a> {
    fn open(
        path: PathBuf,
        metadata: &'a PersistentPreprocessedColumnMetadata,
        binding_digest: &[u8; CACHE_DIGEST_BYTES],
    ) -> Result<Self, PersistentPreprocessedCacheError> {
        if fs::metadata(&path)?.len() != metadata.payload_bytes {
            return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
                column: metadata.id.id.clone(),
            });
        }
        Ok(Self {
            reader: BufReader::new(File::open(path)?),
            metadata,
            hasher: column_hasher(
                binding_digest,
                &metadata.id,
                ColumnEncoding::SegmentedM31Le,
                metadata.len,
            ),
            payload_remaining: metadata.payload_bytes,
            logical_remaining: metadata.len,
            bytes: vec![0; IO_WORDS * 4],
            values: Vec::with_capacity(IO_WORDS),
        })
    }

    fn read_segment_header(&mut self) -> Result<(u8, usize), PersistentPreprocessedCacheError> {
        if self.payload_remaining < SEGMENT_HEADER_BYTES {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has a truncated segment header",
            ));
        }
        let mut header = [0_u8; SEGMENT_HEADER_BYTES as usize];
        self.reader.read_exact(&mut header)?;
        self.hasher.update(&header);
        self.payload_remaining -= SEGMENT_HEADER_BYTES;
        let tag = header[0];
        let len =
            usize::try_from(u64::from_le_bytes(header[1..].try_into().unwrap())).map_err(|_| {
                PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 cache segment length does not fit the local address space",
                )
            })?;
        if len == 0 || len > self.logical_remaining {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has an invalid segment length",
            ));
        }
        Ok((tag, len))
    }

    fn ensure_raw_segment(&self, len: usize) -> Result<(), PersistentPreprocessedCacheError> {
        if checked_dense_payload_bytes(len)? > self.payload_remaining {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache raw segment is truncated",
            ));
        }
        Ok(())
    }

    fn read_raw_chunk(&mut self, len: usize) -> Result<(), PersistentPreprocessedCacheError> {
        let payload = checked_dense_payload_bytes(len)?;
        if payload > self.payload_remaining {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache raw segment is truncated",
            ));
        }
        let bytes = &mut self.bytes[..len * 4];
        self.reader.read_exact(bytes)?;
        self.hasher.update(bytes);
        validate_dense_bytes(bytes, &self.metadata.id.id)?;
        self.payload_remaining -= payload;
        self.values.clear();
        self.values.extend(
            bytes.chunks_exact(4).map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())),
        );
        Ok(())
    }

    fn read_constant(&mut self) -> Result<u32, PersistentPreprocessedCacheError> {
        if self.payload_remaining < 4 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache constant segment is truncated",
            ));
        }
        let mut bytes = [0_u8; 4];
        self.reader.read_exact(&mut bytes)?;
        self.hasher.update(&bytes);
        self.payload_remaining -= 4;
        let value = u32::from_le_bytes(bytes);
        validate_m31_value(value, &self.metadata.id.id)?;
        Ok(value)
    }

    fn read_affine(&mut self, len: usize) -> Result<(u32, i32), PersistentPreprocessedCacheError> {
        if self.payload_remaining < 8 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache affine segment is truncated",
            ));
        }
        let mut bytes = [0_u8; 8];
        self.reader.read_exact(&mut bytes)?;
        self.hasher.update(&bytes);
        self.payload_remaining -= 8;
        let start = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let step = i32::from_le_bytes(bytes[4..].try_into().unwrap());
        validate_affine_m31_segment(start, step, len, &self.metadata.id.id)?;
        Ok((start, step))
    }

    fn fill_repeated(&mut self, len: usize, value: u32) {
        self.values.clear();
        self.values.resize(len, value);
    }

    fn fill_affine(&mut self, start: u32, step: i32, offset: usize, len: usize) {
        self.values.clear();
        self.values.extend((0..len).map(|chunk_offset| {
            let value = i64::from(start)
                + i64::from(step)
                    * i64::try_from(offset + chunk_offset)
                        .expect("offset is bounded by a validated segment");
            u32::try_from(value).expect("validated M31 affine value")
        }));
    }

    fn finish_segment(&mut self, len: usize) -> Result<(), PersistentPreprocessedCacheError> {
        self.logical_remaining = self.logical_remaining.checked_sub(len).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache segment exceeds its logical column length",
            ),
        )?;
        Ok(())
    }

    fn finish(&mut self) -> Result<(), PersistentPreprocessedCacheError> {
        if self.payload_remaining != 0 || self.logical_remaining != 0 {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has trailing or missing values",
            ));
        }
        let hasher = std::mem::take(&mut self.hasher);
        if finish_digest(hasher) != self.metadata.digest {
            return Err(PersistentPreprocessedCacheError::IntegrityMismatch {
                column: self.metadata.id.id.clone(),
            });
        }
        Ok(())
    }
}

fn visit_segmented_m31_group_chunks<const N: usize, E>(
    readers: &mut [SegmentedM31GroupColumnReader<'_>; N],
    visit: &mut impl FnMut(usize, [&[u32]; N]) -> Result<(), E>,
) -> Result<(), PersistentPreprocessedGroupVisitError<E>> {
    let len = readers.first().expect("segmented M31 group was checked to be nonempty").metadata.len;
    let mut logical_offset = 0;
    while logical_offset < len {
        let mut tags = [0_u8; N];
        let mut segment_len = None;
        for (index, reader) in readers.iter_mut().enumerate() {
            let (tag, column_segment_len) = reader
                .read_segment_header()
                .map_err(PersistentPreprocessedGroupVisitError::Cache)?;
            if let Some(expected_len) = segment_len {
                if column_segment_len != expected_len {
                    return Err(PersistentPreprocessedGroupVisitError::Cache(
                        PersistentPreprocessedCacheError::InvalidFormat(
                            "segmented M31 group columns do not share segment boundaries",
                        ),
                    ));
                }
            } else {
                segment_len = Some(column_segment_len);
            }
            tags[index] = tag;
        }
        let segment_len = segment_len.expect("group is nonempty");
        let mut constants = [None; N];
        let mut affine = [None; N];

        for (index, reader) in readers.iter_mut().enumerate() {
            match tags[index] {
                SEGMENT_RAW => {
                    reader
                        .ensure_raw_segment(segment_len)
                        .map_err(PersistentPreprocessedGroupVisitError::Cache)?;
                }
                SEGMENT_CONSTANT => {
                    constants[index] = Some(
                        reader
                            .read_constant()
                            .map_err(PersistentPreprocessedGroupVisitError::Cache)?,
                    );
                }
                SEGMENT_AFFINE => {
                    affine[index] = Some(
                        reader
                            .read_affine(segment_len)
                            .map_err(PersistentPreprocessedGroupVisitError::Cache)?,
                    );
                }
                _ => {
                    return Err(PersistentPreprocessedGroupVisitError::Cache(
                        PersistentPreprocessedCacheError::InvalidFormat(
                            "segmented M31 cache group has an unknown segment tag",
                        ),
                    ));
                }
            }
        }

        let mut segment_offset = 0;
        while segment_offset < segment_len {
            let chunk_len = (segment_len - segment_offset).min(IO_WORDS);
            for index in 0..N {
                match tags[index] {
                    SEGMENT_RAW => readers[index]
                        .read_raw_chunk(chunk_len)
                        .map_err(PersistentPreprocessedGroupVisitError::Cache)?,
                    SEGMENT_CONSTANT => readers[index].fill_repeated(
                        chunk_len,
                        constants[index]
                            .expect("constant value was read before visiting the group"),
                    ),
                    SEGMENT_AFFINE => {
                        let (start, step) = affine[index]
                            .expect("affine parameters were read before visiting the group");
                        readers[index].fill_affine(start, step, segment_offset, chunk_len);
                    }
                    _ => unreachable!("segment tags were validated before visiting the group"),
                }
            }
            let values = std::array::from_fn(|index| readers[index].values.as_slice());
            visit(logical_offset + segment_offset, values)
                .map_err(PersistentPreprocessedGroupVisitError::Visitor)?;
            segment_offset += chunk_len;
        }
        for reader in readers.iter_mut() {
            reader
                .finish_segment(segment_len)
                .map_err(PersistentPreprocessedGroupVisitError::Cache)?;
        }
        logical_offset += segment_len;
    }
    for reader in readers.iter_mut() {
        reader.finish().map_err(PersistentPreprocessedGroupVisitError::Cache)?;
    }
    Ok(())
}

fn visit_segmented_m31_chunks(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
    visit: &mut impl FnMut(usize, &[u32]),
) -> Result<(), PersistentPreprocessedCacheError> {
    let mut payload_remaining = metadata.payload_bytes;
    let mut logical_remaining = metadata.len;
    let mut logical_offset = 0;
    let mut bytes_buffer = vec![0_u8; IO_WORDS * 4];
    let mut values = Vec::with_capacity(IO_WORDS);

    while payload_remaining != 0 {
        if payload_remaining < SEGMENT_HEADER_BYTES {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has a truncated segment header",
            ));
        }
        let mut header = [0_u8; SEGMENT_HEADER_BYTES as usize];
        reader.read_exact(&mut header)?;
        hasher.update(&header);
        payload_remaining -= SEGMENT_HEADER_BYTES;
        let tag = header[0];
        let segment_len = usize::try_from(u64::from_le_bytes(header[1..].try_into().unwrap()))
            .map_err(|_| {
                PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 cache segment length does not fit the local address space",
                )
            })?;
        if segment_len == 0 || segment_len > logical_remaining {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has an invalid segment length",
            ));
        }

        match tag {
            SEGMENT_RAW => {
                let payload = checked_dense_payload_bytes(segment_len)?;
                if payload > payload_remaining {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 cache raw segment is truncated",
                    ));
                }
                let mut remaining = segment_len;
                let mut segment_offset = 0;
                while remaining != 0 {
                    let words = remaining.min(IO_WORDS);
                    let bytes = &mut bytes_buffer[..words * 4];
                    reader.read_exact(bytes)?;
                    hasher.update(bytes);
                    validate_dense_bytes(bytes, &metadata.id.id)?;
                    values.clear();
                    values.extend(
                        bytes
                            .chunks_exact(4)
                            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())),
                    );
                    visit(logical_offset + segment_offset, &values);
                    segment_offset += words;
                    remaining -= words;
                }
                payload_remaining -= payload;
            }
            SEGMENT_CONSTANT => {
                if payload_remaining < 4 {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 cache constant segment is truncated",
                    ));
                }
                let mut bytes = [0_u8; 4];
                reader.read_exact(&mut bytes)?;
                hasher.update(&bytes);
                payload_remaining -= 4;
                let value = u32::from_le_bytes(bytes);
                validate_m31_value(value, &metadata.id.id)?;
                visit_repeated_chunked(logical_offset, segment_len, value, visit, &mut values);
            }
            SEGMENT_AFFINE => {
                if payload_remaining < 8 {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 cache affine segment is truncated",
                    ));
                }
                let mut bytes = [0_u8; 8];
                reader.read_exact(&mut bytes)?;
                hasher.update(&bytes);
                payload_remaining -= 8;
                let start = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                let step = i32::from_le_bytes(bytes[4..].try_into().unwrap());
                validate_affine_m31_segment(start, step, segment_len, &metadata.id.id)?;
                let mut segment_offset = 0;
                while segment_offset < segment_len {
                    let words = (segment_len - segment_offset).min(IO_WORDS);
                    values.clear();
                    values.extend((0..words).map(|chunk_offset| {
                        let offset = segment_offset + chunk_offset;
                        let value = i64::from(start)
                            + i64::from(step)
                                * i64::try_from(offset)
                                    .expect("offset is bounded by a validated segment");
                        u32::try_from(value).expect("validated M31 affine value")
                    }));
                    visit(logical_offset + segment_offset, &values);
                    segment_offset += words;
                }
            }
            _ => {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 cache column has an unknown segment tag",
                ));
            }
        }
        logical_offset += segment_len;
        logical_remaining -= segment_len;
    }
    if logical_remaining != 0 {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "segmented M31 cache column has too few values",
        ));
    }
    Ok(())
}

fn visit_repeated_chunked(
    offset: usize,
    len: usize,
    value: u32,
    visit: &mut impl FnMut(usize, &[u32]),
    values: &mut Vec<u32>,
) {
    let mut consumed = 0;
    while consumed < len {
        let words = (len - consumed).min(IO_WORDS);
        values.clear();
        values.resize(words, value);
        visit(offset + consumed, values);
        consumed += words;
    }
}

fn read_dense_m31_range_values(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
    range: &Range<usize>,
    values: &mut [u32],
) -> Result<(), PersistentPreprocessedCacheError> {
    let mut remaining = metadata.len;
    let mut logical_offset: usize = 0;
    let mut buffer = vec![0_u8; IO_WORDS * 4];
    while remaining != 0 {
        let words = remaining.min(IO_WORDS);
        let bytes = &mut buffer[..words * 4];
        reader.read_exact(bytes)?;
        hasher.update(bytes);
        validate_dense_bytes(bytes, &metadata.id.id)?;
        for (offset, bytes) in bytes.chunks_exact(4).enumerate() {
            write_range_value(
                values,
                range,
                logical_offset + offset,
                u32::from_le_bytes(bytes.try_into().unwrap()),
            );
        }
        logical_offset += words;
        remaining -= words;
    }
    Ok(())
}

fn read_flag_range_values(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
    range: &Range<usize>,
    values: &mut [u32],
) -> Result<(), PersistentPreprocessedCacheError> {
    let count = flag_range_count(metadata)?;
    let mut prior_end = None;
    for _ in 0..count {
        let source_range = read_next_flag_range(reader, metadata, hasher, &mut prior_end)?;
        let overlap_start = source_range.start.max(range.start);
        let overlap_end = source_range.end.min(range.end);
        if overlap_start < overlap_end {
            values[overlap_start - range.start..overlap_end - range.start].fill(1);
        }
    }
    Ok(())
}

fn read_segmented_m31_range_values(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
    range: &Range<usize>,
    values: &mut [u32],
) -> Result<(), PersistentPreprocessedCacheError> {
    let mut payload_remaining = metadata.payload_bytes;
    let mut logical_remaining = metadata.len;
    let mut logical_offset: usize = 0;
    let mut buffer = vec![0_u8; IO_WORDS * 4];

    while payload_remaining != 0 {
        if payload_remaining < SEGMENT_HEADER_BYTES {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has a truncated segment header",
            ));
        }
        let mut header = [0_u8; SEGMENT_HEADER_BYTES as usize];
        reader.read_exact(&mut header)?;
        hasher.update(&header);
        payload_remaining -= SEGMENT_HEADER_BYTES;

        let tag = header[0];
        let segment_len = usize::try_from(u64::from_le_bytes(header[1..].try_into().unwrap()))
            .map_err(|_| {
                PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 cache segment length does not fit the local address space",
                )
            })?;
        if segment_len == 0 || segment_len > logical_remaining {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has an invalid segment length",
            ));
        }
        let segment_end = logical_offset.checked_add(segment_len).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache logical offset overflows",
            ),
        )?;

        match tag {
            SEGMENT_RAW => {
                let payload = checked_dense_payload_bytes(segment_len)?;
                if payload > payload_remaining {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 cache raw segment is truncated",
                    ));
                }
                let mut remaining = segment_len;
                let mut segment_offset = 0;
                while remaining != 0 {
                    let words = remaining.min(IO_WORDS);
                    let bytes = &mut buffer[..words * 4];
                    reader.read_exact(bytes)?;
                    hasher.update(bytes);
                    validate_dense_bytes(bytes, &metadata.id.id)?;
                    for (offset, bytes) in bytes.chunks_exact(4).enumerate() {
                        write_range_value(
                            values,
                            range,
                            logical_offset + segment_offset + offset,
                            u32::from_le_bytes(bytes.try_into().unwrap()),
                        );
                    }
                    segment_offset += words;
                    remaining -= words;
                }
                payload_remaining -= payload;
            }
            SEGMENT_CONSTANT => {
                if payload_remaining < 4 {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 cache constant segment is truncated",
                    ));
                }
                let mut bytes = [0_u8; 4];
                reader.read_exact(&mut bytes)?;
                hasher.update(&bytes);
                payload_remaining -= 4;
                let value = u32::from_le_bytes(bytes);
                validate_m31_value(value, &metadata.id.id)?;
                write_range_constant(values, range, logical_offset, segment_end, value);
            }
            SEGMENT_AFFINE => {
                if payload_remaining < 8 {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 cache affine segment is truncated",
                    ));
                }
                let mut bytes = [0_u8; 8];
                reader.read_exact(&mut bytes)?;
                hasher.update(&bytes);
                payload_remaining -= 8;
                let start = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                let step = i32::from_le_bytes(bytes[4..].try_into().unwrap());
                validate_affine_m31_segment(start, step, segment_len, &metadata.id.id)?;
                let overlap_start = logical_offset.max(range.start);
                let overlap_end = segment_end.min(range.end);
                for logical_index in overlap_start..overlap_end {
                    let offset = logical_index - logical_offset;
                    let value = i64::from(start)
                        + i64::from(step)
                            * i64::try_from(offset)
                                .expect("offset is bounded by a validated segment");
                    write_range_value(
                        values,
                        range,
                        logical_index,
                        u32::try_from(value).expect("validated M31 affine value"),
                    );
                }
            }
            _ => {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 cache column has an unknown segment tag",
                ));
            }
        }
        logical_offset = segment_end;
        logical_remaining -= segment_len;
    }

    if logical_remaining != 0 {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "segmented M31 cache column has too few values",
        ));
    }
    Ok(())
}

fn write_range_value(values: &mut [u32], range: &Range<usize>, logical_index: usize, value: u32) {
    if let Some(index) =
        logical_index.checked_sub(range.start).filter(|index| *index < values.len())
    {
        values[index] = value;
    }
}

fn write_range_constant(
    values: &mut [u32],
    range: &Range<usize>,
    segment_start: usize,
    segment_end: usize,
    value: u32,
) {
    let start = segment_start.max(range.start);
    let end = segment_end.min(range.end);
    if start < end {
        values[start - range.start..end - range.start].fill(value);
    }
}

/// Parses one compact M31 payload. `values == None` validates the complete
/// physical representation without materializing the logical column; callers
/// that need the backend's current in-memory trace pass an output vector.
fn read_segmented_m31_values(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
    mut values: Option<&mut Vec<u32>>,
) -> Result<(), PersistentPreprocessedCacheError> {
    let mut payload_remaining = metadata.payload_bytes;
    let mut logical_remaining = metadata.len;
    let mut buffer = vec![0_u8; IO_WORDS * 4];

    while payload_remaining != 0 {
        if payload_remaining < SEGMENT_HEADER_BYTES {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has a truncated segment header",
            ));
        }
        let mut header = [0_u8; SEGMENT_HEADER_BYTES as usize];
        reader.read_exact(&mut header)?;
        hasher.update(&header);
        payload_remaining -= SEGMENT_HEADER_BYTES;

        let tag = header[0];
        let segment_len = usize::try_from(u64::from_le_bytes(header[1..].try_into().unwrap()))
            .map_err(|_| {
                PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 cache segment length does not fit the local address space",
                )
            })?;
        if segment_len == 0 || segment_len > logical_remaining {
            return Err(PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache column has an invalid segment length",
            ));
        }

        match tag {
            SEGMENT_RAW => {
                let payload = checked_dense_payload_bytes(segment_len)?;
                if payload > payload_remaining {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 cache raw segment is truncated",
                    ));
                }
                let mut remaining = segment_len;
                while remaining != 0 {
                    let words = remaining.min(IO_WORDS);
                    let bytes = &mut buffer[..words * 4];
                    reader.read_exact(bytes)?;
                    hasher.update(bytes);
                    validate_dense_bytes(bytes, &metadata.id.id)?;
                    if let Some(values) = values.as_mut() {
                        values.extend(
                            bytes
                                .chunks_exact(4)
                                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap())),
                        );
                    }
                    remaining -= words;
                }
                payload_remaining -= payload;
            }
            SEGMENT_CONSTANT => {
                if payload_remaining < 4 {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 cache constant segment is truncated",
                    ));
                }
                let mut bytes = [0_u8; 4];
                reader.read_exact(&mut bytes)?;
                hasher.update(&bytes);
                payload_remaining -= 4;
                let value = u32::from_le_bytes(bytes);
                validate_m31_value(value, &metadata.id.id)?;
                if let Some(values) = values.as_mut() {
                    values.resize(
                        values.len().checked_add(segment_len).ok_or(
                            PersistentPreprocessedCacheError::InvalidFormat(
                                "segmented M31 cache column length overflows local address space",
                            ),
                        )?,
                        value,
                    );
                }
            }
            SEGMENT_AFFINE => {
                if payload_remaining < 8 {
                    return Err(PersistentPreprocessedCacheError::InvalidFormat(
                        "segmented M31 cache affine segment is truncated",
                    ));
                }
                let mut bytes = [0_u8; 8];
                reader.read_exact(&mut bytes)?;
                hasher.update(&bytes);
                payload_remaining -= 8;
                let start = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                let step = i32::from_le_bytes(bytes[4..].try_into().unwrap());
                validate_affine_m31_segment(start, step, segment_len, &metadata.id.id)?;
                if let Some(values) = values.as_mut() {
                    for offset in 0..segment_len {
                        let value = i64::from(start)
                            + i64::from(step)
                                * i64::try_from(offset)
                                    .expect("offset is bounded by a validated segment");
                        values.push(u32::try_from(value).expect("validated M31 affine value"));
                    }
                }
            }
            _ => {
                return Err(PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 cache column has an unknown segment tag",
                ));
            }
        }
        logical_remaining -= segment_len;
    }

    if logical_remaining != 0 {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "segmented M31 cache column has too few values",
        ));
    }
    Ok(())
}

fn validate_affine_m31_segment(
    start: u32,
    step: i32,
    len: usize,
    column: &str,
) -> Result<(), PersistentPreprocessedCacheError> {
    validate_m31_value(start, column)?;
    let last_offset = i64::try_from(len.saturating_sub(1)).map_err(|_| {
        PersistentPreprocessedCacheError::InvalidFormat(
            "segmented M31 cache affine segment length does not fit i64",
        )
    })?;
    let last = i64::from(start)
        .checked_add(i64::from(step).checked_mul(last_offset).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "segmented M31 cache affine segment overflows",
            ),
        )?)
        .ok_or(PersistentPreprocessedCacheError::InvalidFormat(
            "segmented M31 cache affine segment overflows",
        ))?;
    if last < 0 || last >= i64::from(P) {
        return Err(PersistentPreprocessedCacheError::InvalidColumnValue {
            column: column.to_owned(),
        });
    }
    Ok(())
}

fn validate_m31_value(value: u32, column: &str) -> Result<(), PersistentPreprocessedCacheError> {
    if value >= P {
        return Err(PersistentPreprocessedCacheError::InvalidColumnValue {
            column: column.to_owned(),
        });
    }
    Ok(())
}

fn validate_dense_bytes(
    bytes: &[u8],
    column: &str,
) -> Result<(), PersistentPreprocessedCacheError> {
    for bytes in bytes.chunks_exact(4) {
        if u32::from_le_bytes(bytes.try_into().unwrap()) >= P {
            return Err(PersistentPreprocessedCacheError::InvalidColumnValue {
                column: column.to_owned(),
            });
        }
    }
    Ok(())
}

fn verify_flag_payload(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
) -> Result<(), PersistentPreprocessedCacheError> {
    let _ = read_flag_ranges_impl(reader, metadata, hasher, false)?;
    Ok(())
}

fn read_and_hash_flag_ranges(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
) -> Result<Vec<Range<usize>>, PersistentPreprocessedCacheError> {
    read_flag_ranges_impl(reader, metadata, hasher, true).map(|ranges| ranges.unwrap())
}

fn flag_range_count(
    metadata: &PersistentPreprocessedColumnMetadata,
) -> Result<usize, PersistentPreprocessedCacheError> {
    if metadata.payload_bytes % 16 != 0 {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "flag preprocessed cache column has a non-range payload size",
        ));
    }
    usize::try_from(metadata.payload_bytes / 16).map_err(|_| {
        PersistentPreprocessedCacheError::InvalidFormat(
            "flag preprocessed cache range count overflows",
        )
    })
}

fn read_next_flag_range(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
    prior_end: &mut Option<usize>,
) -> Result<Range<usize>, PersistentPreprocessedCacheError> {
    let mut bytes = [0_u8; 16];
    reader.read_exact(&mut bytes)?;
    hasher.update(&bytes);
    let start =
        usize::try_from(u64::from_le_bytes(bytes[..8].try_into().unwrap())).map_err(|_| {
            PersistentPreprocessedCacheError::InvalidFormat(
                "flag preprocessed cache range start overflows",
            )
        })?;
    let end =
        usize::try_from(u64::from_le_bytes(bytes[8..].try_into().unwrap())).map_err(|_| {
            PersistentPreprocessedCacheError::InvalidFormat(
                "flag preprocessed cache range end overflows",
            )
        })?;
    if start >= end || end > metadata.len || prior_end.is_some_and(|prior_end| start <= prior_end) {
        return Err(PersistentPreprocessedCacheError::InvalidFormat(
            "flag preprocessed cache ranges are not ordered and disjoint",
        ));
    }
    *prior_end = Some(end);
    Ok(start..end)
}

fn read_flag_ranges_impl(
    reader: &mut BufReader<File>,
    metadata: &PersistentPreprocessedColumnMetadata,
    hasher: &mut Shake256,
    collect: bool,
) -> Result<Option<Vec<Range<usize>>>, PersistentPreprocessedCacheError> {
    let count = flag_range_count(metadata)?;
    let mut ranges = collect.then(|| Vec::with_capacity(count));
    let mut prior_end = None;
    for _ in 0..count {
        let range = read_next_flag_range(reader, metadata, hasher, &mut prior_end)?;
        if let Some(ranges) = &mut ranges {
            ranges.push(range);
        }
    }
    Ok(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segmented_m31_group_expands_the_exact_original_values() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("cache");
        let binding = b"test/segmented-m31-cache/v1";
        let ids = [
            (PreProcessedColumnId { id: "left".to_owned() }, 64),
            (PreProcessedColumnId { id: "right".to_owned() }, 64),
        ];

        let mut writer = PersistentPreprocessedCacheWriter::begin(&destination, binding).unwrap();
        writer
            .write_segmented_m31_column_group(&ids, |group| {
                group.begin_raw_segment(3)?;
                group.push_row(&[7, 17])?;
                group.push_row(&[8, 19])?;
                group.push_row(&[9, 21])?;
                group.write_affine_segment(&[0, 23], &[0, 2], 61)
            })
            .unwrap();
        let cache = writer.finish(64, 0, 0).unwrap();

        let left = cache.metadata().columns.iter().find(|column| column.id.id == "left").unwrap();
        assert!(left.payload_bytes < checked_dense_payload_bytes(left.len).unwrap());

        let reopened = PersistentPreprocessedCircuit::open_verified(
            &destination,
            binding,
            &cache.metadata().content_digest,
        )
        .unwrap();
        let mut left_streamed = Vec::new();
        let mut right_streamed = Vec::new();
        let mut next_offset = 0;
        reopened
            .try_visit_verified_segmented_m31_group(
                [&ids[0].0, &ids[1].0],
                |offset, columns| -> Result<(), std::convert::Infallible> {
                    assert_eq!(offset, next_offset);
                    assert_eq!(columns[0].len(), columns[1].len());
                    assert!(columns[0].len() <= IO_WORDS);
                    left_streamed.extend_from_slice(columns[0]);
                    right_streamed.extend_from_slice(columns[1]);
                    next_offset += columns[0].len();
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(next_offset, 64);
        assert_eq!(&left_streamed[..3], &[7, 8, 9]);
        assert!(left_streamed[3..].iter().all(|value| *value == 0));
        assert_eq!(&right_streamed[..3], &[17, 19, 21]);
        assert_eq!(right_streamed[3], 23);
        assert_eq!(right_streamed[63], 143);

        let loaded = reopened.load_in_memory().unwrap();
        let left =
            loaded.preprocessed_trace.get_column(&PreProcessedColumnId { id: "left".to_owned() });
        let right =
            loaded.preprocessed_trace.get_column(&PreProcessedColumnId { id: "right".to_owned() });
        assert_eq!(left.len(), 64);
        assert_eq!(&left[..3], &[7, 8, 9]);
        assert!(left[3..].iter().all(|value| *value == 0));
        assert_eq!(&right[..3], &[17, 19, 21]);
        assert_eq!(right[3], 23);
        assert_eq!(right[63], 143);

        let payload = destination.join("column-000000.bin");
        let mut bytes = std::fs::read(&payload).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(payload, bytes).unwrap();
        assert!(matches!(
            PersistentPreprocessedCircuit::open_verified(
                &destination,
                binding,
                &cache.metadata().content_digest,
            ),
            Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn verified_segmented_group_rechecks_each_member_before_success() {
        for modified_index in 0..2 {
            let directory = tempfile::tempdir().unwrap();
            let destination = directory.path().join("cache");
            let binding = b"test/verified-segmented-group-cache/v1";
            let ids = [
                (PreProcessedColumnId { id: "left".to_owned() }, 8),
                (PreProcessedColumnId { id: "right".to_owned() }, 8),
            ];
            let mut writer =
                PersistentPreprocessedCacheWriter::begin(&destination, binding).unwrap();
            writer
                .write_segmented_m31_column_group(&ids, |group| {
                    group.begin_raw_segment(4)?;
                    group.push_row(&[7, 17])?;
                    group.push_row(&[8, 18])?;
                    group.push_row(&[9, 19])?;
                    group.push_row(&[10, 20])?;
                    group.write_affine_segment(&[0, 23], &[0, 2], 4)
                })
                .unwrap();
            let cache = writer.finish(8, 0, 0).unwrap();
            let reopened = PersistentPreprocessedCircuit::open_verified(
                &destination,
                binding,
                &cache.metadata().content_digest,
            )
            .unwrap();

            // The first raw value remains canonical and all segment metadata
            // remains valid, so only the member digest can reject it.
            let path = destination.join(column_file_name(modified_index));
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[SEGMENT_HEADER_BYTES as usize] ^= 1;
            std::fs::write(path, bytes).unwrap();

            let mut provisional_callbacks = 0;
            let error = reopened
                .try_visit_verified_segmented_m31_group(
                    [&ids[0].0, &ids[1].0],
                    |_, _| -> Result<(), std::convert::Infallible> {
                        provisional_callbacks += 1;
                        Ok(())
                    },
                )
                .unwrap_err();
            assert!(provisional_callbacks != 0);
            assert!(
                matches!(
                    error,
                    PersistentPreprocessedGroupVisitError::Cache(
                        PersistentPreprocessedCacheError::IntegrityMismatch { .. }
                    )
                ),
                "unexpected error for a late group-member mutation: {error:?}"
            );
        }
    }

    #[test]
    fn verified_segmented_group_preserves_chunk_offsets_and_visitor_failures() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("cache");
        let binding = b"test/verified-segmented-group-chunks/v1";
        let len = 2 * IO_WORDS;
        let raw_len = IO_WORDS + 16;
        let ids = [
            (PreProcessedColumnId { id: "left".to_owned() }, len),
            (PreProcessedColumnId { id: "right".to_owned() }, len),
        ];
        let mut writer = PersistentPreprocessedCacheWriter::begin(&destination, binding).unwrap();
        writer
            .write_segmented_m31_column_group(&ids, |group| {
                group.begin_raw_segment(raw_len)?;
                for row in 0..raw_len {
                    let row = u32::try_from(row).unwrap();
                    group.push_row(&[row, row + 19])?;
                }
                group.write_affine_segment(&[20_000, 40_000], &[1, -1], len - raw_len)
            })
            .unwrap();
        let cache = writer.finish(len, 0, 0).unwrap();
        let reopened = PersistentPreprocessedCircuit::open_verified(
            &destination,
            binding,
            &cache.metadata().content_digest,
        )
        .unwrap();

        let mut chunks = Vec::new();
        reopened
            .try_visit_verified_segmented_m31_group(
                [&ids[0].0, &ids[1].0],
                |offset, columns| -> Result<(), std::convert::Infallible> {
                    assert_eq!(columns[0].len(), columns[1].len());
                    assert!(columns[0].len() <= IO_WORDS);
                    chunks.push((offset, columns[0].len()));
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(chunks, vec![(0, IO_WORDS), (IO_WORDS, 16), (IO_WORDS + 16, IO_WORDS - 16)]);

        let error = reopened
            .try_visit_verified_segmented_m31_group(
                [&ids[0].0, &ids[1].0],
                |_, _| -> Result<(), &'static str> { Err("stop") },
            )
            .unwrap_err();
        assert!(matches!(error, PersistentPreprocessedGroupVisitError::Visitor("stop")));
    }

    #[test]
    fn verified_segmented_group_rejects_mismatched_headers_before_callback() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("cache");
        let binding = b"test/verified-segmented-group-headers/v1";
        let ids = [
            (PreProcessedColumnId { id: "left".to_owned() }, 8),
            (PreProcessedColumnId { id: "right".to_owned() }, 8),
        ];
        let mut writer = PersistentPreprocessedCacheWriter::begin(&destination, binding).unwrap();
        writer
            .write_segmented_m31_column_group(&ids, |group| {
                group.begin_raw_segment(4)?;
                for row in 0..4 {
                    group.push_row(&[row, row + 19])?;
                }
                group.write_affine_segment(&[17, 23], &[1, -1], 4)
            })
            .unwrap();
        let cache = writer.finish(8, 0, 0).unwrap();
        let reopened = PersistentPreprocessedCircuit::open_verified(
            &destination,
            binding,
            &cache.metadata().content_digest,
        )
        .unwrap();

        let path = destination.join(column_file_name(1));
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[1] ^= 1;
        std::fs::write(path, bytes).unwrap();

        let mut callbacks = 0;
        let error = reopened
            .try_visit_verified_segmented_m31_group(
                [&ids[0].0, &ids[1].0],
                |_, _| -> Result<(), std::convert::Infallible> {
                    callbacks += 1;
                    Ok(())
                },
            )
            .unwrap_err();
        assert_eq!(callbacks, 0);
        assert!(matches!(
            error,
            PersistentPreprocessedGroupVisitError::Cache(
                PersistentPreprocessedCacheError::InvalidFormat(
                    "segmented M31 group columns do not share segment boundaries"
                )
            )
        ));
    }

    #[test]
    fn verified_bounded_ranges_match_loaded_columns_and_recheck_the_payload() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("cache");
        let binding = b"test/verified-range-cache/v1";
        let dense = PreProcessedColumnId { id: "dense".to_owned() };
        let flags = PreProcessedColumnId { id: "flags".to_owned() };
        let segmented = PreProcessedColumnId { id: "segmented".to_owned() };

        let mut writer = PersistentPreprocessedCacheWriter::begin(&destination, binding).unwrap();
        writer
            .write_dense_column(dense.clone(), 1 << 15, (0..(1 << 15)).map(|value| value * 3))
            .unwrap();
        writer.write_flag_column(flags.clone(), 64, [2..7, 12..19, 48..64]).unwrap();
        writer
            .write_segmented_m31_column_group(&[(segmented.clone(), 64)], |group| {
                group.begin_raw_segment(3)?;
                group.push_row(&[19])?;
                group.push_row(&[23])?;
                group.push_row(&[29])?;
                group.write_affine_segment(&[91], &[-1], 61)
            })
            .unwrap();
        let cache = writer.finish(1 << 15, 0, 0).unwrap();
        let expected_digest = cache.metadata().content_digest;
        drop(cache);

        let reopened =
            PersistentPreprocessedCircuit::open_verified(&destination, binding, &expected_digest)
                .unwrap();
        let loaded = reopened.load_in_memory().unwrap();
        for id in [&dense, &flags, &segmented] {
            let expected = loaded.preprocessed_trace.get_column(id);
            let mut streamed = Vec::new();
            let mut next_offset = 0;
            reopened
                .visit_verified_column_chunks(id, |offset, values| {
                    assert_eq!(offset, next_offset, "stream has a gap for {}", id.id);
                    streamed.extend_from_slice(values);
                    next_offset += values.len();
                })
                .unwrap();
            assert_eq!(next_offset, expected.len(), "stream length mismatch for {}", id.id);
            assert_eq!(streamed.as_slice(), &expected[..], "stream mismatch for {}", id.id);
            for range in [0..0, 0..1, 1..4, 15..31, 47..64] {
                let actual = reopened.read_verified_column_range(id, range.clone()).unwrap();
                assert_eq!(
                    actual.as_slice(),
                    &expected[range.clone()],
                    "range mismatch for {} at {:?}",
                    id.id,
                    range
                );
            }
        }

        assert!(matches!(
            reopened.read_verified_column_range(&flags, 63..65),
            Err(PersistentPreprocessedCacheError::RangeOutOfBounds { .. })
        ));
        assert!(matches!(
            reopened.read_verified_column_range(
                &dense,
                0..PersistentPreprocessedCircuit::MAX_VERIFIED_COLUMN_RANGE_VALUES + 1,
            ),
            Err(PersistentPreprocessedCacheError::RangeTooLarge { .. })
        ));
        assert!(matches!(
            reopened.read_verified_column_range(
                &PreProcessedColumnId { id: "absent".to_owned() },
                0..1,
            ),
            Err(PersistentPreprocessedCacheError::ColumnNotFound { .. })
        ));

        let dense_index =
            reopened.metadata().columns.iter().position(|column| column.id == dense).unwrap();
        let dense_path = destination.join(column_file_name(dense_index));
        let mut bytes = std::fs::read(&dense_path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(dense_path, bytes).unwrap();
        assert!(matches!(
            reopened.read_verified_column_range(&dense, 0..1),
            Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
        ));
        assert!(matches!(
            reopened.visit_verified_column_chunks(&dense, |_, _| {}),
            Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn verified_chunk_visitor_streams_many_sparse_flag_ranges() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("cache");
        let binding = b"test/verified-flag-chunk-cache/v1";
        let flags = PreProcessedColumnId { id: "flags".to_owned() };
        let len = 4 * IO_WORDS;

        let mut writer = PersistentPreprocessedCacheWriter::begin(&destination, binding).unwrap();
        writer
            .write_flag_column(
                flags.clone(),
                len,
                (0..len).step_by(4).map(|offset| offset..offset + 1),
            )
            .unwrap();
        let cache = writer.finish(len, 0, 0).unwrap();
        let reopened = PersistentPreprocessedCircuit::open_verified(
            &destination,
            binding,
            &cache.metadata().content_digest,
        )
        .unwrap();

        let mut streamed = Vec::with_capacity(len);
        let mut next_offset = 0;
        reopened
            .visit_verified_column_chunks(&flags, |offset, values| {
                assert_eq!(offset, next_offset);
                assert!(values.len() <= IO_WORDS);
                streamed.extend_from_slice(values);
                next_offset += values.len();
            })
            .unwrap();
        assert_eq!(next_offset, len);
        assert_eq!(streamed, (0..len).map(|offset| u32::from(offset % 4 == 0)).collect::<Vec<_>>());

        // Keep the ranges structurally valid while changing a value after
        // the first decoded chunk. The stream must fail its final digest
        // check rather than treating the modified payload as authenticated.
        let path = destination.join("column-000000.bin");
        let mut bytes = std::fs::read(&path).unwrap();
        let changed_range = IO_WORDS / 4 + 1;
        let end_offset = 8 + 16 * changed_range + 8;
        bytes[end_offset..end_offset + 8]
            .copy_from_slice(&u64::try_from(4 * changed_range + 2).unwrap().to_le_bytes());
        std::fs::write(path, bytes).unwrap();
        assert!(matches!(
            reopened.visit_verified_column_chunks(&flags, |_, _| {}),
            Err(PersistentPreprocessedCacheError::IntegrityMismatch { .. })
        ));
    }
}

struct ManifestReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> ManifestReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], PersistentPreprocessedCacheError> {
        let end = self.position.checked_add(len).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache manifest offset overflows",
            ),
        )?;
        let bytes = self.bytes.get(self.position..end).ok_or(
            PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache manifest is truncated",
            ),
        )?;
        self.position = end;
        Ok(bytes)
    }

    fn read_exact_array<const N: usize>(
        &mut self,
    ) -> Result<[u8; N], PersistentPreprocessedCacheError> {
        Ok(self.read_bytes(N)?.try_into().unwrap())
    }

    fn read_u8(&mut self) -> Result<u8, PersistentPreprocessedCacheError> {
        Ok(self.read_exact_array::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32, PersistentPreprocessedCacheError> {
        Ok(u32::from_le_bytes(self.read_exact_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, PersistentPreprocessedCacheError> {
        Ok(u64::from_le_bytes(self.read_exact_array::<8>()?))
    }

    fn read_usize(&mut self) -> Result<usize, PersistentPreprocessedCacheError> {
        usize::try_from(self.read_u64()?).map_err(|_| {
            PersistentPreprocessedCacheError::InvalidFormat(
                "preprocessed cache integer does not fit the local address space",
            )
        })
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}
