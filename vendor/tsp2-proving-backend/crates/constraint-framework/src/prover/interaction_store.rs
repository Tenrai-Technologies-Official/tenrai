//! Transaction-private, bounded on-disk storage for secure interaction columns.
//!
//! This is deliberately separate from persistent preprocessing: its columns
//! are witness-derived and must never be published or reused as public circuit
//! data. The caller supplies the destination directory explicitly; this module
//! never selects an operating-system temporary directory or another drive.
//!
//! The store is groundwork for an out-of-core interaction path. It does not
//! alter LogUp generation, PCS commitments, transcript handling, or proof
//! encoding.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use stwo::core::fields::m31::{M31, P};
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::vcs::blake2_hash::Blake2sHasher;

const STORE_MAGIC: [u8; 8] = *b"TSPIST01";
const COLUMN_MAGIC: [u8; 8] = *b"TSPISC01";
const STORE_FORMAT_VERSION: u32 = 1;
const MANIFEST_FILE_NAME: &str = "manifest.bin";
const COLUMN_FILE_PREFIX: &str = "column-";
const COLUMN_FILE_SUFFIX: &str = ".bin";
const CONTEXT_DOMAIN: &[u8] = b"TENRAI/TSP2/PRIVATE-INTERACTION-CONTEXT/V1";
const PAGE_DOMAIN: &[u8] = b"TENRAI/TSP2/PRIVATE-INTERACTION-PAGE/V1";
const COLUMN_DOMAIN: &[u8] = b"TENRAI/TSP2/PRIVATE-INTERACTION-COLUMN/V1";
const MANIFEST_DOMAIN: &[u8] = b"TENRAI/TSP2/PRIVATE-INTERACTION-MANIFEST/V1";
const DIGEST_BYTES: usize = 32;
pub(super) const COLUMN_HEADER_BYTES: u64 = 8 + 4 + DIGEST_BYTES as u64 + 8 + 8 + 8 + 8;
pub(super) const PAGE_HEADER_BYTES: u64 = 4 + DIGEST_BYTES as u64;
const SECURE_FIELD_BYTES: usize = SECURE_EXTENSION_DEGREE * 4;
const MAX_COLUMNS: usize = 1 << 16;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
static NEXT_TEMPORARY_STORE_ID: AtomicU64 = AtomicU64::new(0);

/// Default number of [`SecureField`] values in one disk page.
///
/// A page is 256 KiB of field coordinates before its small integrity header.
pub const DEFAULT_INTERACTION_STORE_PAGE_VALUES: usize = 1 << 14;

/// Largest permitted page in the interaction store.
///
/// This caps transient serialization and read allocations to 1 MiB of field
/// coordinates per page.
pub const MAX_INTERACTION_STORE_PAGE_VALUES: usize = 1 << 16;

/// Maximum number of columns that one callback may write simultaneously.
pub const MAX_INTERACTION_STORE_COLUMN_GROUP: usize = 16;

/// Opaque transaction/proof context selected by the caller.
///
/// The raw value is never written to disk. The store contains only its
/// domain-separated digest, so callers should provide a non-secret context
/// digest that uniquely selects the relation, layout, and proof attempt.
pub type TransactionInteractionStoreContext = [u8; DIGEST_BYTES];

/// Fixed layout of a transaction-private interaction store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionInteractionStoreLayout {
    /// Number of secure-field rows in every column.
    pub row_count: usize,
    /// Number of columns, written in ascending column order.
    pub column_count: usize,
    /// Number of values in each bounded page, except the final short page.
    pub page_values: usize,
}

impl TransactionInteractionStoreLayout {
    /// Exact logical file bytes for the fixed columns and published manifest.
    pub fn encoded_size_bytes(self) -> Result<u64, TransactionInteractionStoreError> {
        validate_layout(self)?;
        let pages = page_count(self)? as u64;
        let payload = (self.row_count as u64).checked_mul(SECURE_FIELD_BYTES as u64);
        let columns = payload
            .and_then(|bytes| bytes.checked_add(pages.checked_mul(PAGE_HEADER_BYTES)?))
            .and_then(|bytes| bytes.checked_add(COLUMN_HEADER_BYTES))
            .and_then(|bytes| bytes.checked_mul(self.column_count as u64));
        columns.and_then(|bytes| bytes.checked_add(96 + 44 * self.column_count as u64)).ok_or(
            TransactionInteractionStoreError::InvalidLayout(
                "interaction store encoded byte count overflows u64",
            ),
        )
    }
}

/// Non-secret metadata returned for a verified transaction-private store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionInteractionStoreMetadata {
    pub format_version: u32,
    pub row_count: usize,
    pub column_count: usize,
    pub page_values: usize,
    /// Digest of the caller-supplied context, not the raw context bytes.
    pub context_digest: [u8; DIGEST_BYTES],
    /// Digest of the exact manifest and ordered page roots.
    pub content_digest: [u8; DIGEST_BYTES],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ColumnMetadata {
    page_count: usize,
    digest: [u8; DIGEST_BYTES],
}

#[derive(Clone, Debug)]
struct StoreManifest {
    metadata: TransactionInteractionStoreMetadata,
    columns: Vec<ColumnMetadata>,
}

/// Failure to create, open, verify, or read a private interaction store.
///
/// Errors intentionally carry no interaction values, witness material, or
/// caller context bytes.
#[derive(Debug)]
pub enum TransactionInteractionStoreError {
    Io(io::Error),
    RootAlreadyExists,
    ContextMismatch,
    ContentDigestMismatch,
    ColumnOrder { expected: usize, actual: usize },
    ColumnNotFound { column: usize },
    ColumnNotSealed { column: usize, sealed_columns: usize },
    PageNotFound { column: usize, page: usize },
    InvalidLayout(&'static str),
    InvalidFormat(&'static str),
    PageLength { column: usize, page: usize, expected: usize, actual: usize },
    IncompleteColumn { column: usize, written: usize, expected: usize },
    IncompleteStore { written_columns: usize, expected_columns: usize },
    IntegrityMismatch { column: Option<usize>, page: Option<usize> },
    NonCanonicalField { column: usize, row: usize, coordinate: usize },
}

impl fmt::Display for TransactionInteractionStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(formatter),
            Self::RootAlreadyExists => formatter.write_str("interaction store root already exists"),
            Self::ContextMismatch => {
                formatter.write_str("interaction store context does not match the requested proof")
            }
            Self::ContentDigestMismatch => formatter
                .write_str("interaction store content digest does not match the trusted root"),
            Self::ColumnOrder { expected, actual } => {
                write!(formatter, "interaction column order is {actual}, expected {expected}")
            }
            Self::ColumnNotFound { column } => {
                write!(formatter, "interaction store has no column {column}")
            }
            Self::ColumnNotSealed { column, sealed_columns } => write!(
                formatter,
                "interaction store column {column} is not sealed; {sealed_columns} columns are \
                 sealed"
            ),
            Self::PageNotFound { column, page } => {
                write!(formatter, "interaction store has no page {page} in column {column}")
            }
            Self::InvalidLayout(reason) => {
                write!(formatter, "invalid interaction store layout: {reason}")
            }
            Self::InvalidFormat(reason) => {
                write!(formatter, "invalid interaction store format: {reason}")
            }
            Self::PageLength { column, page, expected, actual } => write!(
                formatter,
                "interaction store column {column} page {page} has {actual} values, expected \
                 {expected}"
            ),
            Self::IncompleteColumn { column, written, expected } => write!(
                formatter,
                "interaction store column {column} has {written} rows, expected {expected}"
            ),
            Self::IncompleteStore { written_columns, expected_columns } => write!(
                formatter,
                "interaction store has {written_columns} completed columns, expected \
                 {expected_columns}"
            ),
            Self::IntegrityMismatch { column, page } => match (column, page) {
                (Some(column), Some(page)) => {
                    write!(
                        formatter,
                        "interaction store integrity check failed for column {column} page {page}"
                    )
                }
                (Some(column), None) => {
                    write!(
                        formatter,
                        "interaction store integrity check failed for column {column}"
                    )
                }
                (None, None) => {
                    formatter.write_str("interaction store manifest integrity check failed")
                }
                (None, Some(_)) => formatter.write_str("interaction store integrity check failed"),
            },
            Self::NonCanonicalField { column, row, coordinate } => write!(
                formatter,
                "interaction store column {column} row {row} has a non-canonical M31 coordinate \
                 {coordinate}"
            ),
        }
    }
}

impl std::error::Error for TransactionInteractionStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for TransactionInteractionStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A verified, transaction-private interaction store.
///
/// The handle intentionally has no public-cache API and no way to materialize
/// every column at once. [`Self::read_page`] returns one integrity-checked,
/// layout-bounded page at a time. Call [`Self::remove`] after the proof
/// attempt; this data is witness-derived and is not a reusable cache.
#[must_use = "transaction-private interaction stores must be removed after the proof attempt"]
pub struct TransactionPrivateInteractionStore {
    root: PathBuf,
    manifest: StoreManifest,
}

/// Atomic writer for a transaction-private interaction store.
///
/// An unfinished writer deletes only its own sibling temporary directory on
/// drop. It never deletes or replaces an existing destination root.
pub struct TransactionPrivateInteractionStoreWriter {
    destination: PathBuf,
    temporary: PathBuf,
    layout: TransactionInteractionStoreLayout,
    context_digest: [u8; DIGEST_BYTES],
    columns: Vec<ColumnMetadata>,
    published: bool,
}

/// A completed, integrity-verified interaction column owned by an active
/// transaction-private writer.
///
/// The reader can outlive individual writer calls so a later interaction
/// column may consume an earlier one page by page. It never exposes a column
/// that has not first been fully written and verified.
pub struct TransactionPrivateSealedInteractionColumn {
    path: PathBuf,
    layout: TransactionInteractionStoreLayout,
    context_digest: [u8; DIGEST_BYTES],
    column: usize,
    page_count: usize,
}

/// Bounded, sequential writer for one secure interaction column.
pub struct TransactionPrivateInteractionColumnWriter {
    writer: BufWriter<File>,
    layout: TransactionInteractionStoreLayout,
    context_digest: [u8; DIGEST_BYTES],
    column: usize,
    next_row: usize,
    next_page: usize,
    hasher: Blake2sHasher,
}

struct PendingColumnGroup {
    created_paths: Vec<PathBuf>,
    sealed: bool,
}

impl Drop for PendingColumnGroup {
    fn drop(&mut self) {
        if !self.sealed {
            for path in &self.created_paths {
                let _ = fs::remove_file(path);
            }
        }
    }
}

impl Drop for TransactionPrivateInteractionStoreWriter {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_dir_all(&self.temporary);
        }
    }
}

impl TransactionPrivateInteractionStoreWriter {
    /// Digest of the proof-attempt context bound to every stored page.
    pub const fn context_digest(&self) -> [u8; DIGEST_BYTES] {
        self.context_digest
    }

    /// Starts a new private store at an explicit caller-selected root.
    ///
    /// `context` must select the proof attempt and fixed relation layout. The
    /// raw context is not persisted. The destination must not already exist.
    pub fn begin(
        destination: impl AsRef<Path>,
        context: TransactionInteractionStoreContext,
        layout: TransactionInteractionStoreLayout,
    ) -> Result<Self, TransactionInteractionStoreError> {
        Self::begin_with_context_digest(destination, context_digest(&context), layout)
    }

    /// Starts private scratch storage bound to the same proof attempt.
    pub fn begin_for_same_context(
        destination: impl AsRef<Path>,
        reference: &Self,
        layout: TransactionInteractionStoreLayout,
    ) -> Result<Self, TransactionInteractionStoreError> {
        Self::begin_with_context_digest(destination, reference.context_digest, layout)
    }

    fn begin_with_context_digest(
        destination: impl AsRef<Path>,
        context_digest: [u8; DIGEST_BYTES],
        layout: TransactionInteractionStoreLayout,
    ) -> Result<Self, TransactionInteractionStoreError> {
        validate_layout(layout)?;
        let destination = destination.as_ref().to_path_buf();
        if destination.exists() {
            return Err(TransactionInteractionStoreError::RootAlreadyExists);
        }
        let temporary = create_temporary_store_directory(&destination)?;
        Ok(Self {
            destination,
            temporary,
            layout,
            context_digest,
            columns: Vec::with_capacity(layout.column_count),
            published: false,
        })
    }

    /// Writes exactly one column in deterministic ascending column order.
    ///
    /// The callback must write complete pages in row order. On callback or I/O
    /// failure the incomplete column is removed; dropping the writer removes
    /// the remaining unpublished private store.
    pub fn write_column(
        &mut self,
        column: usize,
        emit: impl FnOnce(
            &mut TransactionPrivateInteractionColumnWriter,
        ) -> Result<(), TransactionInteractionStoreError>,
    ) -> Result<(), TransactionInteractionStoreError> {
        let expected = self.columns.len();
        if expected >= self.layout.column_count {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "interaction store has more columns than its fixed layout",
            ));
        }
        if column != expected {
            return Err(TransactionInteractionStoreError::ColumnOrder { expected, actual: column });
        }
        self.write_column_group::<1>(|writers| emit(&mut writers[0]))
    }

    /// Writes the next `N` columns in one bounded callback.
    ///
    /// Columns may receive interleaved pages. The complete group is sealed
    /// only after every column finishes and passes integrity verification.
    /// Failure removes only files created by this call; earlier sealed
    /// columns remain available and the same group may be retried.
    pub fn write_column_group<const N: usize>(
        &mut self,
        emit: impl FnOnce(
            &mut [TransactionPrivateInteractionColumnWriter; N],
        ) -> Result<(), TransactionInteractionStoreError>,
    ) -> Result<(), TransactionInteractionStoreError> {
        if N == 0 || N > MAX_INTERACTION_STORE_COLUMN_GROUP {
            return Err(TransactionInteractionStoreError::InvalidLayout(
                "column group size is outside the bounded supported range",
            ));
        }
        let first = self.columns.len();
        let end = first.checked_add(N).ok_or(TransactionInteractionStoreError::InvalidLayout(
            "column group size overflows usize",
        ))?;
        if end > self.layout.column_count {
            return Err(TransactionInteractionStoreError::InvalidLayout(
                "column group exceeds the remaining store columns",
            ));
        }
        let mut pending =
            PendingColumnGroup { created_paths: Vec::with_capacity(N), sealed: false };
        let mut writers = Vec::with_capacity(N);
        for column in first..end {
            let path = self.temporary.join(column_file_name(column));
            let writer = TransactionPrivateInteractionColumnWriter::new(
                &path,
                self.layout,
                self.context_digest,
                column,
            )?;
            pending.created_paths.push(path);
            writers.push(writer);
        }
        let mut writers: [TransactionPrivateInteractionColumnWriter; N] =
            writers.try_into().map_err(|_| {
                TransactionInteractionStoreError::InvalidFormat("column group length mismatch")
            })?;
        emit(&mut writers)?;
        let mut metadata = Vec::with_capacity(N);
        for writer in writers {
            metadata.push(writer.finish()?);
        }
        for (offset, metadata) in metadata.iter().copied().enumerate() {
            verify_column_file(
                &pending.created_paths[offset],
                self.context_digest,
                self.layout,
                first + offset,
                metadata,
            )?;
        }
        self.columns.extend(metadata);
        pending.sealed = true;
        Ok(())
    }

    /// Opens one completed column while this writer is still assembling later
    /// columns. The column is read pagewise and each page is rechecked before
    /// it is returned.
    pub fn sealed_column(
        &self,
        column: usize,
    ) -> Result<TransactionPrivateSealedInteractionColumn, TransactionInteractionStoreError> {
        let metadata =
            self.columns.get(column).ok_or(TransactionInteractionStoreError::ColumnNotSealed {
                column,
                sealed_columns: self.columns.len(),
            })?;
        Ok(TransactionPrivateSealedInteractionColumn {
            path: self.temporary.join(column_file_name(column)),
            layout: self.layout,
            context_digest: self.context_digest,
            column,
            page_count: metadata.page_count,
        })
    }

    /// Verifies and atomically publishes the completed private store.
    pub fn finish(
        mut self,
    ) -> Result<TransactionPrivateInteractionStore, TransactionInteractionStoreError> {
        if self.columns.len() != self.layout.column_count {
            return Err(TransactionInteractionStoreError::IncompleteStore {
                written_columns: self.columns.len(),
                expected_columns: self.layout.column_count,
            });
        }
        let mut manifest = StoreManifest {
            metadata: TransactionInteractionStoreMetadata {
                format_version: STORE_FORMAT_VERSION,
                row_count: self.layout.row_count,
                column_count: self.layout.column_count,
                page_values: self.layout.page_values,
                context_digest: self.context_digest,
                content_digest: [0; DIGEST_BYTES],
            },
            columns: self.columns.clone(),
        };
        write_manifest(&self.temporary, &mut manifest)?;
        let verified = verify_store_root(
            &self.temporary,
            self.context_digest,
            manifest.metadata.content_digest,
        )?;
        fs::rename(&self.temporary, &self.destination)?;
        self.published = true;
        Ok(TransactionPrivateInteractionStore {
            root: self.destination.clone(),
            manifest: verified.manifest,
        })
    }
}

impl TransactionPrivateInteractionColumnWriter {
    fn new(
        path: &Path,
        layout: TransactionInteractionStoreLayout,
        context_digest: [u8; DIGEST_BYTES],
        column: usize,
    ) -> Result<Self, TransactionInteractionStoreError> {
        let file = OpenOptions::new().write(true).create_new(true).open(path)?;
        let mut writer = BufWriter::new(file);
        if let Err(error) = write_column_header(&mut writer, context_digest, layout, column) {
            drop(writer);
            let _ = fs::remove_file(path);
            return Err(error);
        }
        Ok(Self {
            writer,
            layout,
            context_digest,
            column,
            next_row: 0,
            next_page: 0,
            hasher: column_hasher(context_digest, layout, column),
        })
    }

    /// Writes the next complete page. Non-final pages must have exactly
    /// `layout.page_values` values; the final page has the exact remainder.
    pub fn write_page(
        &mut self,
        values: &[SecureField],
    ) -> Result<(), TransactionInteractionStoreError> {
        let remaining = self.layout.row_count.checked_sub(self.next_row).ok_or(
            TransactionInteractionStoreError::InvalidFormat(
                "interaction column row count overflowed while writing",
            ),
        )?;
        let expected = remaining.min(self.layout.page_values);
        if values.len() != expected {
            return Err(TransactionInteractionStoreError::PageLength {
                column: self.column,
                page: self.next_page,
                expected,
                actual: values.len(),
            });
        }
        let mut payload = vec![0_u8; checked_page_payload_bytes(values.len())?];
        for (row_offset, value) in values.iter().copied().enumerate() {
            for (coordinate, value) in value.to_m31_array().into_iter().enumerate() {
                if value.0 >= P {
                    return Err(TransactionInteractionStoreError::NonCanonicalField {
                        column: self.column,
                        row: self.next_row + row_offset,
                        coordinate,
                    });
                }
                let offset = (row_offset * SECURE_EXTENSION_DEGREE + coordinate) * 4;
                payload[offset..offset + 4].copy_from_slice(&value.0.to_le_bytes());
            }
        }
        let digest =
            page_digest(self.context_digest, self.column, self.next_page, values.len(), &payload);
        self.writer.write_all(&(values.len() as u32).to_le_bytes())?;
        self.writer.write_all(&digest)?;
        self.writer.write_all(&payload)?;
        self.hasher.update(&digest);
        self.next_row = self.next_row.checked_add(values.len()).ok_or(
            TransactionInteractionStoreError::InvalidFormat(
                "interaction column row count overflows usize",
            ),
        )?;
        self.next_page = self.next_page.checked_add(1).ok_or(
            TransactionInteractionStoreError::InvalidFormat(
                "interaction column page count overflows usize",
            ),
        )?;
        Ok(())
    }

    fn finish(mut self) -> Result<ColumnMetadata, TransactionInteractionStoreError> {
        if self.next_row != self.layout.row_count {
            return Err(TransactionInteractionStoreError::IncompleteColumn {
                column: self.column,
                written: self.next_row,
                expected: self.layout.row_count,
            });
        }
        let expected_pages = page_count(self.layout)?;
        if self.next_page != expected_pages {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "interaction column page count does not match its layout",
            ));
        }
        self.writer.flush()?;
        self.writer
            .into_inner()
            .map_err(|error| TransactionInteractionStoreError::Io(error.into_error()))?
            .sync_all()?;
        Ok(ColumnMetadata { page_count: expected_pages, digest: finish_digest(self.hasher) })
    }
}

impl TransactionPrivateSealedInteractionColumn {
    /// Digest of the proof-attempt context bound to this column.
    pub const fn context_digest(&self) -> [u8; DIGEST_BYTES] {
        self.context_digest
    }

    pub const fn column(&self) -> usize {
        self.column
    }

    pub const fn page_count(&self) -> usize {
        self.page_count
    }

    /// Reads one complete, integrity-checked page from the sealed column.
    pub fn read_page(
        &self,
        page: usize,
    ) -> Result<Vec<SecureField>, TransactionInteractionStoreError> {
        if page >= self.page_count {
            return Err(TransactionInteractionStoreError::PageNotFound {
                column: self.column,
                page,
            });
        }
        read_verified_page(&self.path, self.context_digest, self.layout, self.column, page)
    }
}

impl TransactionPrivateInteractionStore {
    /// Whether this verified store belongs to the caller's proof attempt.
    pub fn is_bound_to_context(&self, context: TransactionInteractionStoreContext) -> bool {
        self.manifest.metadata.context_digest == context_digest(&context)
    }

    /// Opens a previously published private store only after checking its
    /// caller-provided context and a trusted content digest retained by the
    /// transaction owner. A cache-local manifest is never trusted by itself.
    pub fn open_verified(
        root: impl AsRef<Path>,
        context: TransactionInteractionStoreContext,
        expected_content_digest: [u8; DIGEST_BYTES],
    ) -> Result<Self, TransactionInteractionStoreError> {
        let root = root.as_ref().to_path_buf();
        let verified = verify_store_root(&root, context_digest(&context), expected_content_digest)?;
        Ok(Self { root, manifest: verified.manifest })
    }

    pub fn metadata(&self) -> &TransactionInteractionStoreMetadata {
        &self.manifest.metadata
    }

    pub fn page_count(&self, column: usize) -> Result<usize, TransactionInteractionStoreError> {
        self.manifest
            .columns
            .get(column)
            .map(|metadata| metadata.page_count)
            .ok_or(TransactionInteractionStoreError::ColumnNotFound { column })
    }

    /// Reads one complete, integrity-checked bounded page.
    ///
    /// A page is verified before any values are returned. This does not yet
    /// connect the stored values to LogUp or a PCS transcript.
    pub fn read_page(
        &self,
        column: usize,
        page: usize,
    ) -> Result<Vec<SecureField>, TransactionInteractionStoreError> {
        let metadata = self
            .manifest
            .columns
            .get(column)
            .ok_or(TransactionInteractionStoreError::ColumnNotFound { column })?;
        if page >= metadata.page_count {
            return Err(TransactionInteractionStoreError::PageNotFound { column, page });
        }
        let layout = TransactionInteractionStoreLayout {
            row_count: self.manifest.metadata.row_count,
            column_count: self.manifest.metadata.column_count,
            page_values: self.manifest.metadata.page_values,
        };
        read_verified_page(
            &self.root.join(column_file_name(column)),
            self.manifest.metadata.context_digest,
            layout,
            column,
            page,
        )
    }

    /// Removes the transaction-private witness store after the proof attempt.
    ///
    /// The caller-selected root must still be protected against unrelated
    /// local readers while the proof is running.
    pub fn remove(self) -> Result<(), TransactionInteractionStoreError> {
        fs::remove_dir_all(&self.root)?;
        Ok(())
    }
}

struct VerifiedStore {
    manifest: StoreManifest,
}

fn verify_store_root(
    root: &Path,
    expected_context_digest: [u8; DIGEST_BYTES],
    expected_content_digest: [u8; DIGEST_BYTES],
) -> Result<VerifiedStore, TransactionInteractionStoreError> {
    let manifest = read_manifest(root)?;
    if manifest.metadata.context_digest != expected_context_digest {
        return Err(TransactionInteractionStoreError::ContextMismatch);
    }
    if manifest.metadata.content_digest != expected_content_digest {
        return Err(TransactionInteractionStoreError::ContentDigestMismatch);
    }
    validate_store_directory(root, manifest.metadata.column_count)?;
    let layout = TransactionInteractionStoreLayout {
        row_count: manifest.metadata.row_count,
        column_count: manifest.metadata.column_count,
        page_values: manifest.metadata.page_values,
    };
    for (column, metadata) in manifest.columns.iter().copied().enumerate() {
        verify_column_file(
            &root.join(column_file_name(column)),
            manifest.metadata.context_digest,
            layout,
            column,
            metadata,
        )?;
    }
    Ok(VerifiedStore { manifest })
}

fn validate_store_directory(
    root: &Path,
    column_count: usize,
) -> Result<(), TransactionInteractionStoreError> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "interaction store root contains a non-file entry",
            ));
        }
        let name = entry.file_name();
        let name = name.to_str().ok_or(TransactionInteractionStoreError::InvalidFormat(
            "interaction store root contains a non-UTF-8 file name",
        ))?;
        if name == MANIFEST_FILE_NAME {
            continue;
        }
        let Some(index) = parse_column_file_name(name) else {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "interaction store root contains an unknown file",
            ));
        };
        if index >= column_count {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "interaction store root contains an unlisted column",
            ));
        }
    }
    Ok(())
}

fn verify_column_file(
    path: &Path,
    context_digest: [u8; DIGEST_BYTES],
    layout: TransactionInteractionStoreLayout,
    column: usize,
    expected: ColumnMetadata,
) -> Result<(), TransactionInteractionStoreError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    read_column_header(&mut reader, context_digest, layout, column)?;
    let expected_pages = page_count(layout)?;
    if expected.page_count != expected_pages {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction store manifest has an invalid page count",
        ));
    }
    let mut hasher = column_hasher(context_digest, layout, column);
    let mut next_row = 0_usize;
    for page in 0..expected_pages {
        let actual_len = read_u32(&mut reader)? as usize;
        let expected_len = (layout.row_count - next_row).min(layout.page_values);
        if actual_len != expected_len {
            return Err(TransactionInteractionStoreError::PageLength {
                column,
                page,
                expected: expected_len,
                actual: actual_len,
            });
        }
        let digest = read_digest(&mut reader)?;
        let mut payload = vec![0_u8; checked_page_payload_bytes(actual_len)?];
        reader.read_exact(&mut payload)?;
        let actual_digest = page_digest(context_digest, column, page, actual_len, &payload);
        if digest != actual_digest {
            return Err(TransactionInteractionStoreError::IntegrityMismatch {
                column: Some(column),
                page: Some(page),
            });
        }
        validate_secure_payload(&payload, column, next_row)?;
        hasher.update(&digest);
        next_row += actual_len;
    }
    let mut extra = [0_u8; 1];
    if reader.read(&mut extra)? != 0 {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction column has trailing bytes",
        ));
    }
    if next_row != layout.row_count || finish_digest(hasher) != expected.digest {
        return Err(TransactionInteractionStoreError::IntegrityMismatch {
            column: Some(column),
            page: None,
        });
    }
    Ok(())
}

fn read_verified_page(
    path: &Path,
    context_digest: [u8; DIGEST_BYTES],
    layout: TransactionInteractionStoreLayout,
    column: usize,
    page: usize,
) -> Result<Vec<SecureField>, TransactionInteractionStoreError> {
    let mut file = File::open(path)?;
    let first_row = page.checked_mul(layout.page_values).ok_or(
        TransactionInteractionStoreError::InvalidFormat(
            "interaction page row offset overflows usize",
        ),
    )?;
    let expected_len = layout
        .row_count
        .checked_sub(first_row)
        .ok_or(TransactionInteractionStoreError::InvalidFormat(
            "interaction page begins outside its column",
        ))?
        .min(layout.page_values);
    file.seek(SeekFrom::Start(page_file_offset(layout, page)?))?;
    let len = read_u32(&mut file)? as usize;
    if len != expected_len {
        return Err(TransactionInteractionStoreError::IntegrityMismatch {
            column: Some(column),
            page: Some(page),
        });
    }
    let digest = read_digest(&mut file)?;
    let mut payload = vec![0_u8; checked_page_payload_bytes(len)?];
    file.read_exact(&mut payload)?;
    if page_digest(context_digest, column, page, len, &payload) != digest {
        return Err(TransactionInteractionStoreError::IntegrityMismatch {
            column: Some(column),
            page: Some(page),
        });
    }
    decode_secure_payload(&payload, column, first_row)
}

fn page_file_offset(
    layout: TransactionInteractionStoreLayout,
    page: usize,
) -> Result<u64, TransactionInteractionStoreError> {
    let full_page_bytes =
        u64::try_from(checked_page_payload_bytes(layout.page_values)?).map_err(|_| {
            TransactionInteractionStoreError::InvalidFormat(
                "interaction page payload length does not fit u64",
            )
        })?;
    let encoded_page_bytes = PAGE_HEADER_BYTES.checked_add(full_page_bytes).ok_or(
        TransactionInteractionStoreError::InvalidFormat(
            "interaction encoded page length overflows u64",
        ),
    )?;
    let preceding_pages = u64::try_from(page).map_err(|_| {
        TransactionInteractionStoreError::InvalidFormat("interaction page index does not fit u64")
    })?;
    COLUMN_HEADER_BYTES
        .checked_add(preceding_pages.checked_mul(encoded_page_bytes).ok_or(
            TransactionInteractionStoreError::InvalidFormat(
                "interaction page offset overflows u64",
            ),
        )?)
        .ok_or(TransactionInteractionStoreError::InvalidFormat(
            "interaction page offset overflows u64",
        ))
}

fn write_column_header(
    writer: &mut BufWriter<File>,
    context_digest: [u8; DIGEST_BYTES],
    layout: TransactionInteractionStoreLayout,
    column: usize,
) -> Result<(), TransactionInteractionStoreError> {
    writer.write_all(&COLUMN_MAGIC)?;
    writer.write_all(&STORE_FORMAT_VERSION.to_le_bytes())?;
    writer.write_all(&context_digest)?;
    write_u64(writer, column)?;
    write_u64(writer, layout.row_count)?;
    write_u64(writer, layout.page_values)?;
    write_u64(writer, page_count(layout)?)?;
    Ok(())
}

fn read_column_header(
    reader: &mut BufReader<File>,
    context_digest: [u8; DIGEST_BYTES],
    layout: TransactionInteractionStoreLayout,
    column: usize,
) -> Result<(), TransactionInteractionStoreError> {
    let mut magic = [0_u8; STORE_MAGIC.len()];
    reader.read_exact(&mut magic)?;
    if magic != COLUMN_MAGIC || read_u32(reader)? != STORE_FORMAT_VERSION {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction column has an unsupported header",
        ));
    }
    if read_digest(reader)? != context_digest {
        return Err(TransactionInteractionStoreError::ContextMismatch);
    }
    if read_usize_u64(reader)? != column
        || read_usize_u64(reader)? != layout.row_count
        || read_usize_u64(reader)? != layout.page_values
        || read_usize_u64(reader)? != page_count(layout)?
    {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction column header does not match its manifest",
        ));
    }
    if reader.stream_position()? != COLUMN_HEADER_BYTES {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction column header has an invalid encoded size",
        ));
    }
    Ok(())
}

fn write_manifest(
    root: &Path,
    manifest: &mut StoreManifest,
) -> Result<(), TransactionInteractionStoreError> {
    let bytes = encode_manifest(manifest)?;
    manifest.metadata.content_digest = bytes[bytes.len() - DIGEST_BYTES..]
        .try_into()
        .expect("interaction manifest has a fixed digest suffix");
    let file =
        OpenOptions::new().write(true).create_new(true).open(root.join(MANIFEST_FILE_NAME))?;
    let mut writer = BufWriter::new(file);
    writer.write_all(&bytes)?;
    writer.flush()?;
    writer
        .into_inner()
        .map_err(|error| TransactionInteractionStoreError::Io(error.into_error()))?
        .sync_all()?;
    Ok(())
}

fn encode_manifest(manifest: &StoreManifest) -> Result<Vec<u8>, TransactionInteractionStoreError> {
    validate_layout(TransactionInteractionStoreLayout {
        row_count: manifest.metadata.row_count,
        column_count: manifest.metadata.column_count,
        page_values: manifest.metadata.page_values,
    })?;
    if manifest.columns.len() != manifest.metadata.column_count {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction manifest column count does not match its layout",
        ));
    }
    let mut bytes = Vec::with_capacity(96 + manifest.columns.len() * 44);
    bytes.extend_from_slice(&STORE_MAGIC);
    bytes.extend_from_slice(&STORE_FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&manifest.metadata.context_digest);
    push_u64(&mut bytes, manifest.metadata.row_count)?;
    bytes.extend_from_slice(&(manifest.metadata.column_count as u32).to_le_bytes());
    push_u64(&mut bytes, manifest.metadata.page_values)?;
    for (column, metadata) in manifest.columns.iter().enumerate() {
        bytes.extend_from_slice(&(column as u32).to_le_bytes());
        push_u64(&mut bytes, metadata.page_count)?;
        bytes.extend_from_slice(&metadata.digest);
    }
    bytes.extend_from_slice(&manifest_digest(&bytes));
    Ok(bytes)
}

fn read_manifest(root: &Path) -> Result<StoreManifest, TransactionInteractionStoreError> {
    let path = root.join(MANIFEST_FILE_NAME);
    let file = File::open(path)?;
    let byte_len = file.metadata()?.len();
    if byte_len > MAX_MANIFEST_BYTES {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction manifest exceeds its bounded format size",
        ));
    }
    let mut reader = BufReader::new(file);
    let mut bytes = Vec::with_capacity(usize::try_from(byte_len).map_err(|_| {
        TransactionInteractionStoreError::InvalidFormat(
            "interaction manifest size does not fit usize",
        )
    })?);
    reader.read_to_end(&mut bytes)?;
    if bytes.len() < 8 + 4 + DIGEST_BYTES + 8 + 4 + 8 + DIGEST_BYTES {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction manifest is truncated",
        ));
    }
    let content_start = bytes.len() - DIGEST_BYTES;
    let expected_digest: [u8; DIGEST_BYTES] = bytes[content_start..]
        .try_into()
        .expect("interaction manifest digest suffix has a fixed length");
    if manifest_digest(&bytes[..content_start]) != expected_digest {
        return Err(TransactionInteractionStoreError::IntegrityMismatch {
            column: None,
            page: None,
        });
    }
    let mut cursor = ManifestCursor::new(&bytes[..content_start]);
    if cursor.take_array::<8>()? != STORE_MAGIC || cursor.read_u32()? != STORE_FORMAT_VERSION {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction manifest has an unsupported header",
        ));
    }
    let context_digest = cursor.take_array::<DIGEST_BYTES>()?;
    let row_count = cursor.read_usize_u64()?;
    let column_count = cursor.read_u32()? as usize;
    let page_values = cursor.read_usize_u64()?;
    let layout = TransactionInteractionStoreLayout { row_count, column_count, page_values };
    validate_layout(layout)?;
    let mut columns = Vec::with_capacity(column_count);
    for column in 0..column_count {
        if cursor.read_u32()? as usize != column {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "interaction manifest column order is not canonical",
            ));
        }
        let recorded_page_count = cursor.read_usize_u64()?;
        if recorded_page_count != page_count(layout)? {
            return Err(TransactionInteractionStoreError::InvalidFormat(
                "interaction manifest column page count is invalid",
            ));
        }
        columns.push(ColumnMetadata {
            page_count: recorded_page_count,
            digest: cursor.take_array::<DIGEST_BYTES>()?,
        });
    }
    if !cursor.is_empty() {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction manifest has trailing bytes",
        ));
    }
    Ok(StoreManifest {
        metadata: TransactionInteractionStoreMetadata {
            format_version: STORE_FORMAT_VERSION,
            row_count,
            column_count,
            page_values,
            context_digest,
            content_digest: expected_digest,
        },
        columns,
    })
}

fn validate_layout(
    layout: TransactionInteractionStoreLayout,
) -> Result<(), TransactionInteractionStoreError> {
    if layout.row_count == 0 {
        return Err(TransactionInteractionStoreError::InvalidLayout("row count must be nonzero"));
    }
    if layout.column_count == 0 || layout.column_count > MAX_COLUMNS {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "column count is outside the supported range",
        ));
    }
    if layout.page_values == 0 || layout.page_values > MAX_INTERACTION_STORE_PAGE_VALUES {
        return Err(TransactionInteractionStoreError::InvalidLayout(
            "page size is outside the bounded supported range",
        ));
    }
    checked_page_payload_bytes(layout.page_values)?;
    Ok(())
}

fn page_count(
    layout: TransactionInteractionStoreLayout,
) -> Result<usize, TransactionInteractionStoreError> {
    layout
        .row_count
        .checked_sub(1)
        .and_then(|last| last.checked_div(layout.page_values))
        .and_then(|pages_before_last| pages_before_last.checked_add(1))
        .ok_or(TransactionInteractionStoreError::InvalidLayout(
            "page count overflows the supported range",
        ))
}

fn checked_page_payload_bytes(len: usize) -> Result<usize, TransactionInteractionStoreError> {
    len.checked_mul(SECURE_FIELD_BYTES).ok_or(TransactionInteractionStoreError::InvalidLayout(
        "secure interaction page size overflows usize",
    ))
}

fn create_temporary_store_directory(
    destination: &Path,
) -> Result<PathBuf, TransactionInteractionStoreError> {
    let parent = destination.parent().ok_or(TransactionInteractionStoreError::InvalidLayout(
        "interaction store root has no parent directory",
    ))?;
    let name = destination.file_name().ok_or(TransactionInteractionStoreError::InvalidLayout(
        "interaction store root has no final directory name",
    ))?;
    fs::create_dir_all(parent)?;
    let name = name.to_string_lossy();
    for _ in 0..128 {
        let counter = NEXT_TEMPORARY_STORE_ID.fetch_add(1, Ordering::Relaxed);
        let temporary = parent
            .join(format!(".{name}.private-interactions.partial-{}-{counter}", std::process::id()));
        match fs::create_dir(&temporary) {
            Ok(()) => return Ok(temporary),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(TransactionInteractionStoreError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not reserve a unique interaction store temporary directory",
    )))
}

fn column_file_name(column: usize) -> String {
    format!("{COLUMN_FILE_PREFIX}{column:06}{COLUMN_FILE_SUFFIX}")
}

fn parse_column_file_name(name: &str) -> Option<usize> {
    let number = name.strip_prefix(COLUMN_FILE_PREFIX)?.strip_suffix(COLUMN_FILE_SUFFIX)?;
    if number.len() != 6 || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

fn context_digest(context: &TransactionInteractionStoreContext) -> [u8; DIGEST_BYTES] {
    let mut hasher = Blake2sHasher::new();
    hasher.update(CONTEXT_DOMAIN);
    hasher.update(&STORE_FORMAT_VERSION.to_le_bytes());
    hasher.update(context);
    finish_digest(hasher)
}

fn page_digest(
    context_digest: [u8; DIGEST_BYTES],
    column: usize,
    page: usize,
    len: usize,
    payload: &[u8],
) -> [u8; DIGEST_BYTES] {
    let mut hasher = Blake2sHasher::new();
    hasher.update(PAGE_DOMAIN);
    hasher.update(&STORE_FORMAT_VERSION.to_le_bytes());
    hasher.update(&context_digest);
    hasher.update(&(column as u64).to_le_bytes());
    hasher.update(&(page as u64).to_le_bytes());
    hasher.update(&(len as u64).to_le_bytes());
    hasher.update(payload);
    finish_digest(hasher)
}

fn column_hasher(
    context_digest: [u8; DIGEST_BYTES],
    layout: TransactionInteractionStoreLayout,
    column: usize,
) -> Blake2sHasher {
    let mut hasher = Blake2sHasher::new();
    hasher.update(COLUMN_DOMAIN);
    hasher.update(&STORE_FORMAT_VERSION.to_le_bytes());
    hasher.update(&context_digest);
    hasher.update(&(column as u64).to_le_bytes());
    hasher.update(&(layout.row_count as u64).to_le_bytes());
    hasher.update(&(layout.page_values as u64).to_le_bytes());
    hasher
        .update(&(page_count(layout).expect("validated interaction layout") as u64).to_le_bytes());
    hasher
}

fn manifest_digest(bytes: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut hasher = Blake2sHasher::new();
    hasher.update(MANIFEST_DOMAIN);
    hasher.update(bytes);
    finish_digest(hasher)
}

fn finish_digest(hasher: Blake2sHasher) -> [u8; DIGEST_BYTES] {
    hasher.finalize().0
}

fn validate_secure_payload(
    payload: &[u8],
    column: usize,
    first_row: usize,
) -> Result<(), TransactionInteractionStoreError> {
    if payload.len() % SECURE_FIELD_BYTES != 0 {
        return Err(TransactionInteractionStoreError::InvalidFormat(
            "interaction page payload does not contain whole secure fields",
        ));
    }
    for (index, chunk) in payload.chunks_exact(4).enumerate() {
        let value = u32::from_le_bytes(chunk.try_into().expect("four-byte chunks are exact"));
        if value >= P {
            return Err(TransactionInteractionStoreError::NonCanonicalField {
                column,
                row: first_row + index / SECURE_EXTENSION_DEGREE,
                coordinate: index % SECURE_EXTENSION_DEGREE,
            });
        }
    }
    Ok(())
}

fn decode_secure_payload(
    payload: &[u8],
    column: usize,
    first_row: usize,
) -> Result<Vec<SecureField>, TransactionInteractionStoreError> {
    validate_secure_payload(payload, column, first_row)?;
    Ok(payload
        .chunks_exact(SECURE_FIELD_BYTES)
        .map(|field| {
            let coordinates = core::array::from_fn(|coordinate| {
                let offset = coordinate * 4;
                M31::from_u32_unchecked(u32::from_le_bytes(
                    field[offset..offset + 4]
                        .try_into()
                        .expect("secure-field coordinates are four bytes"),
                ))
            });
            SecureField::from_m31_array(coordinates)
        })
        .collect())
}

fn read_u32(reader: &mut impl Read) -> Result<u32, TransactionInteractionStoreError> {
    let mut bytes = [0_u8; 4];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_digest(
    reader: &mut impl Read,
) -> Result<[u8; DIGEST_BYTES], TransactionInteractionStoreError> {
    let mut digest = [0_u8; DIGEST_BYTES];
    reader.read_exact(&mut digest)?;
    Ok(digest)
}

fn read_usize_u64(reader: &mut impl Read) -> Result<usize, TransactionInteractionStoreError> {
    let mut bytes = [0_u8; 8];
    reader.read_exact(&mut bytes)?;
    usize::try_from(u64::from_le_bytes(bytes)).map_err(|_| {
        TransactionInteractionStoreError::InvalidFormat(
            "interaction store integer does not fit this platform",
        )
    })
}

fn write_u64(
    writer: &mut BufWriter<File>,
    value: usize,
) -> Result<(), TransactionInteractionStoreError> {
    let value = u64::try_from(value).map_err(|_| {
        TransactionInteractionStoreError::InvalidFormat(
            "interaction store integer does not fit the on-disk format",
        )
    })?;
    writer.write_all(&value.to_le_bytes())?;
    Ok(())
}

fn push_u64(
    destination: &mut Vec<u8>,
    value: usize,
) -> Result<(), TransactionInteractionStoreError> {
    let value = u64::try_from(value).map_err(|_| {
        TransactionInteractionStoreError::InvalidFormat(
            "interaction store integer does not fit the on-disk format",
        )
    })?;
    destination.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

struct ManifestCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> ManifestCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], TransactionInteractionStoreError> {
        let end =
            self.position.checked_add(N).ok_or(TransactionInteractionStoreError::InvalidFormat(
                "interaction manifest cursor overflows",
            ))?;
        let bytes = self.bytes.get(self.position..end).ok_or(
            TransactionInteractionStoreError::InvalidFormat("interaction manifest is truncated"),
        )?;
        self.position = end;
        Ok(bytes.try_into().expect("slice length was checked"))
    }

    fn read_u32(&mut self) -> Result<u32, TransactionInteractionStoreError> {
        Ok(u32::from_le_bytes(self.take_array::<4>()?))
    }

    fn read_usize_u64(&mut self) -> Result<usize, TransactionInteractionStoreError> {
        usize::try_from(u64::from_le_bytes(self.take_array::<8>()?)).map_err(|_| {
            TransactionInteractionStoreError::InvalidFormat(
                "interaction manifest integer does not fit this platform",
            )
        })
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::sync::atomic::{AtomicU64, Ordering};

    use stwo::core::fields::m31::M31;
    use stwo::core::fields::qm31::SecureField;

    use super::{
        COLUMN_HEADER_BYTES, DEFAULT_INTERACTION_STORE_PAGE_VALUES,
        MAX_INTERACTION_STORE_COLUMN_GROUP, PAGE_HEADER_BYTES, TransactionInteractionStoreContext,
        TransactionInteractionStoreError, TransactionInteractionStoreLayout,
        TransactionPrivateInteractionStore, TransactionPrivateInteractionStoreWriter,
        column_file_name,
    };

    static NEXT_TEST_ROOT_ID: AtomicU64 = AtomicU64::new(0);

    struct TestRoot(std::path::PathBuf);

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_root(label: &str) -> TestRoot {
        let parent = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("interaction-store-tests");
        fs::create_dir_all(&parent).unwrap();
        let id = NEXT_TEST_ROOT_ID.fetch_add(1, Ordering::Relaxed);
        TestRoot(parent.join(format!("{label}-{}-{id}", std::process::id())))
    }

    fn values(column: u32, rows: usize) -> Vec<SecureField> {
        (0..rows)
            .map(|row| {
                let row = row as u32;
                SecureField::from_m31_array([
                    M31::from_u32_unchecked(column * 1_000 + row),
                    M31::from_u32_unchecked(column * 2_000 + row + 1),
                    M31::from_u32_unchecked(column * 3_000 + row + 2),
                    M31::from_u32_unchecked(column * 4_000 + row + 3),
                ])
            })
            .collect()
    }

    fn write_values(
        writer: &mut TransactionPrivateInteractionStoreWriter,
        column: usize,
        values: &[SecureField],
        page_values: usize,
    ) -> Result<(), TransactionInteractionStoreError> {
        writer.write_column(column, |column_writer| {
            for page in values.chunks(page_values) {
                column_writer.write_page(page)?;
            }
            Ok(())
        })
    }

    #[test]
    fn private_secure_field_pages_round_trip_and_fail_closed_on_corruption() {
        let root = test_root("round-trip");
        let context: TransactionInteractionStoreContext = [0x5a; 32];
        let layout =
            TransactionInteractionStoreLayout { row_count: 11, column_count: 2, page_values: 4 };
        let first = values(1, layout.row_count);
        let second = values(2, layout.row_count);
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, context, layout).unwrap();
        write_values(&mut writer, 0, &first, layout.page_values).unwrap();
        write_values(&mut writer, 1, &second, layout.page_values).unwrap();
        let store = writer.finish().unwrap();
        let metadata = *store.metadata();
        assert_eq!(store.page_count(0).unwrap(), 3);
        assert_eq!(store.read_page(0, 0).unwrap(), first[..4]);
        assert_eq!(store.read_page(0, 1).unwrap(), first[4..8]);
        assert_eq!(store.read_page(1, 2).unwrap(), second[8..]);
        drop(store);

        let reopened = TransactionPrivateInteractionStore::open_verified(
            &root.0,
            context,
            metadata.content_digest,
        )
        .unwrap();
        assert_eq!(reopened.read_page(1, 0).unwrap(), second[..4]);
        drop(reopened);

        let path = root.0.join(column_file_name(0));
        let offset = COLUMN_HEADER_BYTES + PAGE_HEADER_BYTES + 5;
        let mut file = fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut byte = [0_u8; 1];
        file.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x80;
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&byte).unwrap();
        file.sync_all().unwrap();

        assert!(matches!(
            TransactionPrivateInteractionStore::open_verified(
                &root.0,
                context,
                metadata.content_digest,
            ),
            Err(TransactionInteractionStoreError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn simultaneous_column_group_matches_sequential_store_bytes_and_digest() {
        let sequential_root = test_root("sequential-group-reference");
        let group_root = test_root("simultaneous-group");
        let context = [0x61; 32];
        let layout =
            TransactionInteractionStoreLayout { row_count: 7, column_count: 4, page_values: 3 };
        let columns: [_; 4] =
            std::array::from_fn(|column| values(column as u32 + 1, layout.row_count));
        let mut sequential =
            TransactionPrivateInteractionStoreWriter::begin(&sequential_root.0, context, layout)
                .unwrap();
        for (column, values) in columns.iter().enumerate() {
            write_values(&mut sequential, column, values, layout.page_values).unwrap();
        }
        let sequential = sequential.finish().unwrap();

        let mut grouped =
            TransactionPrivateInteractionStoreWriter::begin(&group_root.0, context, layout)
                .unwrap();
        grouped
            .write_column_group::<3>(|writers| {
                for row in (0..layout.row_count).step_by(layout.page_values) {
                    let end = (row + layout.page_values).min(layout.row_count);
                    for (column, writer) in writers.iter_mut().enumerate() {
                        writer.write_page(&columns[column][row..end])?;
                    }
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(grouped.columns.len(), 3);
        for column in 0..3 {
            let sealed = grouped.sealed_column(column).unwrap();
            assert_eq!(sealed.column(), column);
            assert_eq!(sealed.read_page(2).unwrap(), columns[column][6..]);
        }
        assert!(matches!(
            grouped.sealed_column(3),
            Err(TransactionInteractionStoreError::ColumnNotSealed { column: 3, sealed_columns: 3 })
        ));
        write_values(&mut grouped, 3, &columns[3], layout.page_values).unwrap();
        let grouped = grouped.finish().unwrap();
        assert_eq!(sequential.metadata(), grouped.metadata());
        assert_eq!(
            fs::read(sequential_root.0.join(super::MANIFEST_FILE_NAME)).unwrap(),
            fs::read(group_root.0.join(super::MANIFEST_FILE_NAME)).unwrap(),
        );
        for column in 0..layout.column_count {
            assert_eq!(
                fs::read(sequential_root.0.join(column_file_name(column))).unwrap(),
                fs::read(group_root.0.join(column_file_name(column))).unwrap(),
            );
        }
        sequential.remove().unwrap();
        grouped.remove().unwrap();
    }

    #[test]
    fn failed_groups_are_not_sealed_and_retry_preserves_previous_columns() {
        let root = test_root("group-retry");
        let context = [0x62; 32];
        let layout =
            TransactionInteractionStoreLayout { row_count: 5, column_count: 4, page_values: 2 };
        let columns: [_; 4] =
            std::array::from_fn(|column| values(column as u32 + 1, layout.row_count));
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, context, layout).unwrap();
        write_values(&mut writer, 0, &columns[0], layout.page_values).unwrap();
        let prior = writer.sealed_column(0).unwrap();

        assert!(matches!(
            writer.write_column_group::<2>(|writers| {
                assert_eq!(prior.read_page(0).unwrap(), columns[0][..2]);
                for page in columns[1].chunks(layout.page_values) {
                    writers[0].write_page(page)?;
                }
                writers[1].write_page(&columns[2][..2])?;
                Err(TransactionInteractionStoreError::InvalidFormat("mid-group test failure"))
            }),
            Err(TransactionInteractionStoreError::InvalidFormat("mid-group test failure"))
        ));

        assert!(matches!(
            writer.write_column_group::<2>(|writers| {
                for page in columns[1].chunks(layout.page_values) {
                    writers[0].write_page(page)?;
                }
                writers[1].write_page(&columns[2][..2])?;
                Ok(())
            }),
            Err(TransactionInteractionStoreError::IncompleteColumn {
                column: 2,
                written: 2,
                expected: 5
            })
        ));
        for column in [1, 2] {
            assert!(!writer.temporary.join(column_file_name(column)).exists());
            assert!(matches!(
                writer.sealed_column(column),
                Err(TransactionInteractionStoreError::ColumnNotSealed { sealed_columns: 1, .. })
            ));
        }
        assert_eq!(writer.columns.len(), 1);
        assert_eq!(prior.read_page(2).unwrap(), columns[0][4..]);

        writer
            .write_column_group::<2>(|writers| {
                for row in (0..layout.row_count).step_by(layout.page_values) {
                    let end = (row + layout.page_values).min(layout.row_count);
                    writers[0].write_page(&columns[1][row..end])?;
                    writers[1].write_page(&columns[2][row..end])?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(writer.columns.len(), 3);
        assert_eq!(writer.sealed_column(1).unwrap().read_page(0).unwrap(), columns[1][..2]);
        assert_eq!(writer.sealed_column(2).unwrap().read_page(0).unwrap(), columns[2][..2]);
        write_values(&mut writer, 3, &columns[3], layout.page_values).unwrap();
        writer.finish().unwrap().remove().unwrap();
    }

    #[test]
    fn group_integrity_failure_keeps_the_entire_group_unsealed() {
        let root = test_root("group-integrity");
        let context = [0x63; 32];
        let layout =
            TransactionInteractionStoreLayout { row_count: 2, column_count: 3, page_values: 2 };
        let first = values(1, layout.row_count);
        let second = values(2, layout.row_count);
        let third = values(3, layout.row_count);
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, context, layout).unwrap();
        write_values(&mut writer, 0, &first, layout.page_values).unwrap();
        let damaged_path = writer.temporary.join(column_file_name(2));
        assert!(matches!(
            writer.write_column_group::<2>(|writers| {
                writers[0].write_page(&second)?;
                writers[1].write_page(&third)?;
                writers[1].writer.flush()?;
                let mut file = fs::OpenOptions::new().read(true).write(true).open(&damaged_path)?;
                let offset = COLUMN_HEADER_BYTES + PAGE_HEADER_BYTES;
                file.seek(SeekFrom::Start(offset))?;
                let mut byte = [0_u8; 1];
                file.read_exact(&mut byte)?;
                byte[0] ^= 1;
                file.seek(SeekFrom::Start(offset))?;
                file.write_all(&byte)?;
                file.sync_all()?;
                Ok(())
            }),
            Err(TransactionInteractionStoreError::IntegrityMismatch { column: Some(2), .. })
        ));
        assert_eq!(writer.columns.len(), 1);
        for column in [1, 2] {
            assert!(!writer.temporary.join(column_file_name(column)).exists());
            assert!(writer.sealed_column(column).is_err());
        }
        assert_eq!(writer.sealed_column(0).unwrap().read_page(0).unwrap(), first);
    }

    #[test]
    fn column_groups_enforce_fixed_limits_before_creating_files() {
        let root = test_root("group-limit");
        let layout = TransactionInteractionStoreLayout {
            row_count: 1,
            column_count: MAX_INTERACTION_STORE_COLUMN_GROUP + 1,
            page_values: 1,
        };
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, [0x64; 32], layout).unwrap();
        let mut called = false;
        assert!(matches!(
            writer.write_column_group::<0>(|_| {
                called = true;
                Ok(())
            }),
            Err(TransactionInteractionStoreError::InvalidLayout(_))
        ));
        assert!(matches!(
            writer.write_column_group::<17>(|_| {
                called = true;
                Ok(())
            }),
            Err(TransactionInteractionStoreError::InvalidLayout(_))
        ));
        assert!(!called);
        assert_eq!(fs::read_dir(&writer.temporary).unwrap().count(), 0);
        writer
            .write_column_group::<16>(|writers| {
                for (column, writer) in writers.iter_mut().enumerate() {
                    writer.write_page(&values(column as u32, 1))?;
                }
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            writer.write_column_group::<2>(|_| {
                called = true;
                Ok(())
            }),
            Err(TransactionInteractionStoreError::InvalidLayout(_))
        ));
        assert!(!called);
        write_values(&mut writer, 16, &values(16, 1), layout.page_values).unwrap();
        writer.finish().unwrap().remove().unwrap();
    }

    #[test]
    fn group_creation_failure_removes_only_newly_created_files() {
        let root = test_root("group-existing-file");
        let layout =
            TransactionInteractionStoreLayout { row_count: 1, column_count: 3, page_values: 1 };
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, [0x65; 32], layout).unwrap();
        let prior = values(1, 1);
        write_values(&mut writer, 0, &prior, 1).unwrap();
        let existing = writer.temporary.join(column_file_name(2));
        fs::write(&existing, b"existing file must survive a failed create_new").unwrap();
        assert!(matches!(
            writer.write_column_group::<2>(|_| {
                panic!("a failed group creation must not call the emitter");
            }),
            Err(TransactionInteractionStoreError::Io(_))
        ));
        assert_eq!(fs::read(&existing).unwrap(), b"existing file must survive a failed create_new");
        assert!(!writer.temporary.join(column_file_name(1)).exists());
        assert_eq!(writer.columns.len(), 1);
        assert_eq!(writer.sealed_column(0).unwrap().read_page(0).unwrap(), prior);
    }

    #[test]
    fn unfinished_private_store_removes_only_its_own_temporary_root() {
        let root = test_root("cleanup");
        let context: TransactionInteractionStoreContext = [0x33; 32];
        let layout = TransactionInteractionStoreLayout {
            row_count: 1,
            column_count: 1,
            page_values: DEFAULT_INTERACTION_STORE_PAGE_VALUES,
        };
        let writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, context, layout).unwrap();
        drop(writer);
        assert!(!root.0.exists());
        let parent = root.0.parent().unwrap();
        let name = root.0.file_name().unwrap().to_string_lossy();
        let prefix = format!(".{name}.private-interactions.partial-");
        assert!(
            fs::read_dir(parent).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(&prefix))
        );
    }

    #[test]
    fn sealed_column_is_readable_before_publish_while_later_columns_are_written() {
        let root = test_root("sealed-column");
        let context: TransactionInteractionStoreContext = [0x71; 32];
        let layout =
            TransactionInteractionStoreLayout { row_count: 5, column_count: 2, page_values: 2 };
        let first = values(1, layout.row_count);
        let second = values(2, layout.row_count);
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, context, layout).unwrap();

        write_values(&mut writer, 0, &first, layout.page_values).unwrap();
        let sealed = writer.sealed_column(0).unwrap();
        assert_eq!(sealed.column(), 0);
        assert_eq!(sealed.page_count(), 3);
        assert_eq!(sealed.read_page(0).unwrap(), first[..2]);

        write_values(&mut writer, 1, &second, layout.page_values).unwrap();
        assert_eq!(sealed.read_page(1).unwrap(), first[2..4]);
        assert_eq!(sealed.read_page(2).unwrap(), first[4..]);

        let store = writer.finish().unwrap();
        store.remove().unwrap();
    }

    #[test]
    fn unsealed_or_failed_columns_are_not_exposed() {
        let root = test_root("unsealed-column");
        let context: TransactionInteractionStoreContext = [0x72; 32];
        let layout =
            TransactionInteractionStoreLayout { row_count: 2, column_count: 1, page_values: 2 };
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, context, layout).unwrap();

        assert!(matches!(
            writer.sealed_column(0),
            Err(TransactionInteractionStoreError::ColumnNotSealed { column: 0, sealed_columns: 0 })
        ));
        assert!(matches!(
            writer.write_column(0, |_column_writer| {
                Err(TransactionInteractionStoreError::InvalidFormat("test failure"))
            }),
            Err(TransactionInteractionStoreError::InvalidFormat("test failure"))
        ));
        assert!(!writer.temporary.join(column_file_name(0)).exists());
        assert!(matches!(
            writer.sealed_column(0),
            Err(TransactionInteractionStoreError::ColumnNotSealed { column: 0, sealed_columns: 0 })
        ));
    }

    #[test]
    fn sealed_column_rechecks_page_integrity_after_sealing() {
        let root = test_root("sealed-corruption");
        let context: TransactionInteractionStoreContext = [0x73; 32];
        let layout =
            TransactionInteractionStoreLayout { row_count: 2, column_count: 1, page_values: 2 };
        let values = values(1, layout.row_count);
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, context, layout).unwrap();
        write_values(&mut writer, 0, &values, layout.page_values).unwrap();
        let sealed = writer.sealed_column(0).unwrap();

        let path = writer.temporary.join(column_file_name(0));
        let offset = COLUMN_HEADER_BYTES + PAGE_HEADER_BYTES + 5;
        let mut file = fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut byte = [0_u8; 1];
        file.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x80;
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&byte).unwrap();
        file.sync_all().unwrap();

        assert!(matches!(
            sealed.read_page(0),
            Err(TransactionInteractionStoreError::IntegrityMismatch {
                column: Some(0),
                page: Some(0),
            })
        ));
    }

    #[test]
    fn completed_private_store_requires_explicit_removal() {
        let root = test_root("completed-cleanup");
        let context: TransactionInteractionStoreContext = [0x17; 32];
        let layout =
            TransactionInteractionStoreLayout { row_count: 2, column_count: 1, page_values: 2 };
        let values = values(1, layout.row_count);
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(&root.0, context, layout).unwrap();
        write_values(&mut writer, 0, &values, layout.page_values).unwrap();
        let store = writer.finish().unwrap();

        assert!(root.0.exists());
        store.remove().unwrap();
        assert!(!root.0.exists());
    }
}
