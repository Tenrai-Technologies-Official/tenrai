use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use num_traits::Zero;
use stwo::core::fields::qm31::SecureField;
use stwo::prover::fri::paged::PagedSecureSource;
use stwo::prover::{CommitmentTreeStorageError, CompositionPageStorage};
use stwo_constraint_framework::{
    TransactionInteractionStoreError, TransactionInteractionStoreLayout,
    TransactionPrivateInteractionStore, TransactionPrivateInteractionStoreWriter,
};

const PAGE_ROWS: usize = 1 << 14;

#[derive(Default)]
struct StorageUsage {
    live: u64,
    peak: u64,
}

/// Live-file accounting shared by the composition accumulator and FRI layers.
#[derive(Clone)]
pub(crate) struct PrivateProofPageStorage {
    root: PathBuf,
    context: [u8; 32],
    usage: Arc<Mutex<StorageUsage>>,
    maximum_bytes: u64,
    next_id: Arc<std::sync::atomic::AtomicU64>,
}

pub(crate) struct StorageLease {
    usage: Arc<Mutex<StorageUsage>>,
    bytes: u64,
    release: bool,
}

impl Drop for StorageLease {
    fn drop(&mut self) {
        if self.release {
            if let Ok(mut usage) = self.usage.lock() {
                usage.live = usage.live.checked_sub(self.bytes).expect("reserved private bytes");
            }
        }
    }
}

pub(crate) struct PrivateProofPageSource {
    store: Option<TransactionPrivateInteractionStore>,
    lease: StorageLease,
}

impl Drop for PrivateProofPageSource {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            if let Err(error) = store.remove() {
                // Keep failed cleanup charged for the rest of this proof attempt.
                self.lease.release = false;
                tracing::warn!(%error, "Private proof page cleanup failed");
            }
        }
    }
}

impl PrivateProofPageStorage {
    pub(crate) fn new(
        root: impl AsRef<Path>,
        context: [u8; 32],
        maximum_bytes: u64,
    ) -> Result<Self, CommitmentTreeStorageError> {
        std::fs::create_dir(root.as_ref()).map_err(storage_error)?;
        Ok(Self {
            root: root.as_ref().to_owned(),
            context,
            maximum_bytes,
            usage: Arc::new(Mutex::new(StorageUsage::default())),
            next_id: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        })
    }

    pub(crate) fn storage_bound(log_size: u32) -> Result<u64, CommitmentTreeStorageError> {
        if !(1..=30).contains(&log_size) {
            return Err(storage_error("private proof layer log is out of range"));
        }
        layout(log_size, PAGE_ROWS).encoded_size_bytes().map_err(storage_error)
    }

    pub(crate) fn peak_bytes(&self) -> Result<u64, CommitmentTreeStorageError> {
        self.usage.lock().map(|usage| usage.peak).map_err(storage_error)
    }

    pub(crate) fn live_bytes(&self) -> Result<u64, CommitmentTreeStorageError> {
        self.usage.lock().map(|usage| usage.live).map_err(storage_error)
    }

    pub(crate) fn reserve(&self, bytes: u64) -> Result<StorageLease, CommitmentTreeStorageError> {
        let mut usage = self.usage.lock().map_err(storage_error)?;
        let live = usage
            .live
            .checked_add(bytes)
            .ok_or_else(|| storage_error("private proof storage accounting overflows"))?;
        if live > self.maximum_bytes {
            return Err(storage_error("private proof pages exceed the SSD budget"));
        }
        usage.live = live;
        usage.peak = usage.peak.max(live);
        Ok(StorageLease { usage: Arc::clone(&self.usage), bytes, release: true })
    }

    pub(crate) fn write_source(
        &mut self,
        log_size: u32,
        page_rows: usize,
        fill: &mut dyn FnMut(usize, &mut [SecureField]) -> Result<(), CommitmentTreeStorageError>,
    ) -> Result<PrivateProofPageSource, CommitmentTreeStorageError> {
        if !(1..=30).contains(&log_size) || page_rows == 0 || page_rows > PAGE_ROWS {
            return Err(storage_error("invalid private proof page shape"));
        }
        let layout = layout(log_size, PAGE_ROWS);
        let bytes = layout.encoded_size_bytes().map_err(storage_error)?;
        let lease = self.reserve(bytes)?;
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let destination = self.root.join(format!("secure-{id}"));
        let mut writer =
            TransactionPrivateInteractionStoreWriter::begin(destination, self.context, layout)
                .map_err(storage_error)?;
        writer
            .write_column(0, |column| {
                let mut page = vec![SecureField::zero(); PAGE_ROWS.min(layout.row_count)];
                for start in (0..layout.row_count).step_by(PAGE_ROWS) {
                    let count = (layout.row_count - start).min(PAGE_ROWS);
                    for (part, output) in page[..count].chunks_mut(page_rows).enumerate() {
                        fill(start + part * page_rows, output).map_err(|error| {
                            TransactionInteractionStoreError::Io(std::io::Error::other(
                                error.to_string(),
                            ))
                        })?;
                    }
                    column.write_page(&page[..count])?;
                }
                Ok(())
            })
            .map_err(storage_error)?;
        let store = writer.finish().map_err(storage_error)?;
        Ok(PrivateProofPageSource { store: Some(store), lease })
    }
}

impl PagedSecureSource for PrivateProofPageSource {
    fn log_size(&self) -> u32 {
        self.store.as_ref().expect("live private store").metadata().row_count.ilog2()
    }

    fn read_qm31_page(
        &mut self,
        start: usize,
        values: &mut [SecureField],
    ) -> Result<(), CommitmentTreeStorageError> {
        let store = self.store.as_ref().expect("live private store");
        let metadata = store.metadata();
        let end = start
            .checked_add(values.len())
            .ok_or_else(|| storage_error("private proof page range overflows"))?;
        if values.len() > PAGE_ROWS || end > metadata.row_count {
            return Err(storage_error("private proof page range exceeds its layout"));
        }
        // Publish a complete read only after every touched physical page is verified.
        let mut staged = Vec::with_capacity(values.len());
        let mut offset = start;
        while offset < end {
            let page = store.read_page(0, offset / metadata.page_values).map_err(storage_error)?;
            let within = offset % metadata.page_values;
            let count = (end - offset).min(page.len() - within);
            staged.extend_from_slice(&page[within..within + count]);
            offset += count;
        }
        values.copy_from_slice(&staged);
        Ok(())
    }
}

impl CompositionPageStorage for PrivateProofPageStorage {
    fn max_page_rows(&self) -> usize {
        PAGE_ROWS
    }
    fn layer_storage_bound(&self, log_size: u32) -> Result<u64, CommitmentTreeStorageError> {
        Self::storage_bound(log_size)
    }
    fn write_layer(
        &mut self,
        log_size: u32,
        page_rows: usize,
        fill: &mut dyn FnMut(usize, &mut [SecureField]) -> Result<(), CommitmentTreeStorageError>,
    ) -> Result<Box<dyn PagedSecureSource>, CommitmentTreeStorageError> {
        self.write_source(log_size, page_rows, fill).map(|source| Box::new(source) as _)
    }
}

fn layout(log_size: u32, page_rows: usize) -> TransactionInteractionStoreLayout {
    TransactionInteractionStoreLayout {
        row_count: 1usize << log_size,
        column_count: 1,
        page_values: page_rows,
    }
}

fn storage_error(error: impl std::fmt::Display) -> CommitmentTreeStorageError {
    CommitmentTreeStorageError::new(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_composition_pages_reclaim_live_budget_and_fail_closed() {
        let root =
            tempfile::tempdir_in(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")).unwrap();
        let one = PrivateProofPageStorage::storage_bound(5).unwrap();
        let mut storage =
            PrivateProofPageStorage::new(root.path().join("pages"), [37; 32], one * 2).unwrap();
        let mut source = storage
            .write_source(5, PAGE_ROWS, &mut |start, page| {
                for (row, value) in page.iter_mut().enumerate() {
                    *value = SecureField::from((start + row) as u32);
                }
                Ok(())
            })
            .unwrap();
        let second = storage
            .write_source(5, PAGE_ROWS, &mut |_, page| {
                page.fill(SecureField::zero());
                Ok(())
            })
            .unwrap();
        assert!(storage.write_source(5, PAGE_ROWS, &mut |_, _| Ok(())).is_err());
        drop(second);
        assert_eq!(storage.live_bytes().unwrap(), one);
        let mut output = vec![SecureField::zero(); 13];
        source.read_qm31_page(3, &mut output).unwrap();
        assert_eq!(output, (3..16).map(SecureField::from).collect::<Vec<_>>());
        assert!(
            storage
                .write_source(5, PAGE_ROWS, &mut |_, _| Err(storage_error(
                    "injected write failure"
                )))
                .is_err()
        );
        assert_eq!(storage.live_bytes().unwrap(), one);
        let file = storage.root.join("secure-0").join("column-000000.bin");
        let mut bytes = std::fs::read(&file).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(file, bytes).unwrap();
        let sentinel = vec![SecureField::from(91); 13];
        output.copy_from_slice(&sentinel);
        assert!(source.read_qm31_page(3, &mut output).is_err());
        assert_eq!(output, sentinel);
        drop(source);
        assert_eq!(storage.live_bytes().unwrap(), 0);
        assert_eq!(std::fs::read_dir(&storage.root).unwrap().count(), 0);
    }
}
