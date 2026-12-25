use std::sync::{Arc, Mutex, OnceLock};
use thiserror::Error;

const PROCESS_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MINIMUM_HEADROOM_BYTES: u64 = 256 * 1024 * 1024;
const RECORD_ALLOCATION_BYTES: u64 = 256;
const DESCRIPTOR_ALLOCATION_BYTES: u64 = 512;

#[derive(Debug, Error)]
pub enum BootstrapMetadataAdmissionError {
    #[error("bootstrap metadata memory budget is busy")]
    Busy,
    #[error("bootstrap metadata reservation size overflowed")]
    Overflow,
    #[error("bootstrap metadata memory budget lock is poisoned")]
    Poisoned,
    #[error("bootstrap metadata memory headroom cannot be measured: {0}")]
    Headroom(std::io::Error),
}

impl BootstrapMetadataAdmissionError {
    pub fn is_busy_in(error: &(dyn std::error::Error + 'static)) -> bool {
        let mut current = Some(error);
        for _ in 0..32 {
            let Some(error) = current else {
                return false;
            };
            if matches!(error.downcast_ref::<Self>(), Some(Self::Busy)) {
                return true;
            }
            // io::Error may omit its immediate custom payload from Error::source().
            // Inspect that typed payload before walking the ordinary source chain.
            current = error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .map(|inner| inner as &(dyn std::error::Error + 'static))
                .or_else(|| error.source());
        }
        false
    }
}

#[derive(Debug)]
struct PhysicalBudget {
    maximum: u64,
    used: Mutex<u64>,
}

/// Ownership follows physical metadata buffers, including cancellation and shared packages.
#[derive(Debug)]
pub struct BootstrapMetadataReservation {
    budget: Arc<PhysicalBudget>,
    bytes: u64,
}

impl BootstrapMetadataReservation {
    /// Reserves before an allocation, without queuing callers or blocking for memory.
    pub fn try_reserve(bytes: u64) -> Result<Self, BootstrapMetadataAdmissionError> {
        static BUDGET: OnceLock<Arc<PhysicalBudget>> = OnceLock::new();
        let budget = Arc::clone(BUDGET.get_or_init(|| {
            Arc::new(PhysicalBudget {
                maximum: PROCESS_BYTES,
                used: Mutex::new(0),
            })
        }));
        Self::reserve_with(budget, bytes, || {
            tenrai_platform::available_memory_bytes()
                .map_err(BootstrapMetadataAdmissionError::Headroom)
        })
    }

    fn reserve_with(
        budget: Arc<PhysicalBudget>,
        bytes: u64,
        available: impl FnOnce() -> Result<u64, BootstrapMetadataAdmissionError>,
    ) -> Result<Self, BootstrapMetadataAdmissionError> {
        budget.reserve(bytes, available)?;
        Ok(Self { budget, bytes })
    }

    #[cfg(test)]
    fn reserve_from(
        budget: Arc<PhysicalBudget>,
        bytes: u64,
        available: u64,
    ) -> Result<Self, BootstrapMetadataAdmissionError> {
        Self::reserve_with(budget, bytes, || Ok(available))
    }

    /// Follows the buffers this reservation covers. A refused growth keeps the old size.
    pub fn resize(&mut self, bytes: u64) -> Result<(), BootstrapMetadataAdmissionError> {
        if bytes > self.bytes {
            self.budget.reserve(bytes - self.bytes, || {
                tenrai_platform::available_memory_bytes()
                    .map_err(BootstrapMetadataAdmissionError::Headroom)
            })?;
        } else {
            self.budget.release(self.bytes - bytes);
        }
        self.bytes = bytes;
        Ok(())
    }

    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    #[cfg(test)]
    pub(crate) fn for_test(maximum: u64) -> Self {
        Self {
            budget: Arc::new(PhysicalBudget {
                maximum,
                used: Mutex::new(0),
            }),
            bytes: 0,
        }
    }
}

impl Drop for BootstrapMetadataReservation {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

impl PhysicalBudget {
    fn reserve(
        &self,
        bytes: u64,
        available: impl FnOnce() -> Result<u64, BootstrapMetadataAdmissionError>,
    ) -> Result<(), BootstrapMetadataAdmissionError> {
        let mut used = self
            .used
            .lock()
            .map_err(|_| BootstrapMetadataAdmissionError::Poisoned)?;
        let next = used
            .checked_add(bytes)
            .ok_or(BootstrapMetadataAdmissionError::Overflow)?;
        let required = next
            .checked_add(MINIMUM_HEADROOM_BYTES)
            .ok_or(BootstrapMetadataAdmissionError::Overflow)?;
        if next > self.maximum {
            return Err(BootstrapMetadataAdmissionError::Busy);
        }
        // Include all outstanding physical ownership, including requests that have not
        // allocated yet. The fresh OS probe is serialized with this counter update.
        if required > available()? {
            return Err(BootstrapMetadataAdmissionError::Busy);
        }
        *used = next;
        Ok(())
    }
    fn release(&self, bytes: u64) {
        // Unwinding must release ownership even if a prior panic poisoned the counter lock.
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *used = used.saturating_sub(bytes);
    }
}

pub(super) fn raw_bytes(
    manifest: u64,
    continuation: u64,
) -> Result<u64, BootstrapMetadataAdmissionError> {
    manifest
        .checked_add(continuation)
        .ok_or(BootstrapMetadataAdmissionError::Overflow)
}

pub(super) fn decoded_bytes(
    manifest: &[u8],
    continuation: &[u8],
    maximum_records: u32,
) -> Result<u64, BootstrapMetadataAdmissionError> {
    let raw = raw_bytes(manifest.len() as u64, continuation.len() as u64)?;
    let records = continuation
        .get(2..6)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_be_bytes)
        .unwrap_or(0)
        .min(maximum_records)
        .min(u32::try_from(continuation.len().saturating_sub(6) / 11).unwrap_or(u32::MAX));
    // The byte limit independently bounds payload copies; record/descriptor allowances cover
    // Vec growth, keys, allocator rounding and the staging lookup sets on 32- and 64-bit hosts.
    let descriptors =
        (manifest.len() as u64).div_ceil(tenrai_traidag::SEGMENT_DESCRIPTOR_BYTES as u64);
    raw.checked_mul(2)
        .and_then(|bytes| {
            bytes.checked_add(u64::from(records).checked_mul(RECORD_ALLOCATION_BYTES)?)
        })
        .and_then(|bytes| bytes.checked_add(descriptors.checked_mul(DESCRIPTOR_ALLOCATION_BYTES)?))
        .ok_or(BootstrapMetadataAdmissionError::Overflow)
}

pub(super) fn manifest_bytes(segments: usize) -> Result<u64, BootstrapMetadataAdmissionError> {
    (segments as u64)
        .checked_mul(DESCRIPTOR_ALLOCATION_BYTES * 2)
        .and_then(|bytes| bytes.checked_add(1024 * 1024))
        .ok_or(BootstrapMetadataAdmissionError::Overflow)
}

pub(super) fn reserve_files(
    root: &std::path::Path,
    manifest: &str,
    continuation: &str,
    maximum_continuation: u64,
    frame_overhead: u64,
) -> Result<BootstrapMetadataReservation, super::BootstrapBundlePackageError> {
    let length = |name: &str, maximum: u64| -> Result<u64, super::BootstrapBundlePackageError> {
        let found = std::fs::symlink_metadata(root.join(name))?;
        if found.file_type().is_symlink() || !found.is_file() {
            return Err(super::BootstrapBundlePackageError::NonRegularFile);
        }
        if found.len()
            > maximum
                .checked_add(frame_overhead)
                .ok_or(BootstrapMetadataAdmissionError::Overflow)?
        {
            return Err(super::BootstrapBundlePackageError::ArtifactByteLimit);
        }
        Ok(found.len())
    };
    let manifest = length(
        manifest,
        tenrai_traidag::MAX_STATE_SNAPSHOT_MANIFEST_BYTES as u64,
    )?;
    let maximum = if frame_overhead > 0 {
        super::blob::masked_size(maximum_continuation)? - frame_overhead
    } else {
        maximum_continuation
    };
    let continuation = crate::ContinuationBlob::memory_budget(length(continuation, maximum)?);
    let bytes = raw_bytes(manifest, continuation)?;
    let bytes = if frame_overhead == 0 {
        bytes
    } else {
        bytes
            .checked_mul(2)
            .ok_or(BootstrapMetadataAdmissionError::Overflow)?
    };
    Ok(BootstrapMetadataReservation::try_reserve(bytes)?)
}
pub(super) fn reserve_manifest_file(
    root: &std::path::Path,
    name: &str,
    frame_overhead: u64,
) -> Result<BootstrapMetadataReservation, super::BootstrapBundlePackageError> {
    let found = std::fs::symlink_metadata(root.join(name))?;
    if found.file_type().is_symlink() || !found.is_file() {
        return Err(super::BootstrapBundlePackageError::NonRegularFile);
    }
    let maximum = (tenrai_traidag::MAX_STATE_SNAPSHOT_MANIFEST_BYTES as u64)
        .checked_add(frame_overhead)
        .ok_or(BootstrapMetadataAdmissionError::Overflow)?;
    if found.len() > maximum {
        return Err(super::BootstrapBundlePackageError::ArtifactByteLimit);
    }
    let descriptors = found
        .len()
        .div_ceil(tenrai_traidag::SEGMENT_DESCRIPTOR_BYTES as u64);
    let bytes = manifest_bytes(descriptors as usize)?
        .checked_add(
            found
                .len()
                .checked_mul(2)
                .ok_or(BootstrapMetadataAdmissionError::Overflow)?,
        )
        .ok_or(BootstrapMetadataAdmissionError::Overflow)?;
    Ok(BootstrapMetadataReservation::try_reserve(bytes)?)
}
pub(super) fn reserve_encoding(
    manifest: &tenrai_traidag::StateSnapshotManifest,
    continuation: &tenrai_traidag::BootstrapContinuation,
) -> Result<BootstrapMetadataReservation, BootstrapMetadataAdmissionError> {
    let manifest_bytes = (manifest.segments().len() as u64)
        .checked_mul(tenrai_traidag::SEGMENT_DESCRIPTOR_BYTES as u64)
        .and_then(|bytes| {
            bytes.checked_add(tenrai_traidag::STATE_SNAPSHOT_MANIFEST_HEADER_BYTES as u64)
        })
        .ok_or(BootstrapMetadataAdmissionError::Overflow)?;
    let bytes = raw_bytes(
        manifest_bytes,
        crate::ContinuationBlob::memory_budget(continuation.encoded_bytes()),
    )?
    .checked_mul(3)
    .ok_or(BootstrapMetadataAdmissionError::Overflow)?;
    BootstrapMetadataReservation::try_reserve(bytes)
}
#[cfg(test)]
#[path = "metadata_admission/tests.rs"]
mod tests;
