//! Creation-lineage binding of the private-note log. A retained note carries enough opaque, locally
//! derived data to prove which authenticated TSP-2 state created it.

use super::{Tsp2AdmissionAnchorContext, Tsp2SuiteBinding};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Version of the fixed local TSP-2 creation-lineage grammar.
pub(crate) const TSP2_CREATION_LINEAGE_VERSION: u16 = 1;
/// Width of one canonical TSP-2 creation-lineage value.
pub(crate) const TSP2_CREATION_LINEAGE_BYTES: usize = 2 + 8 + 48 + 48;

/// Domain for the digest of one complete locally authenticated TSP-2 anchor.
pub(crate) const TSP2_CREATION_ANCHOR_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CREATION_ANCHOR_V1";
/// Domain for the opaque creation-lineage commitment retained by each note.
pub(crate) const TSP2_CREATION_LINEAGE_DOMAIN: &[u8] = b"TRAI_TSP2_V4_CREATION_LINEAGE_V1";

/// Bind a note's origin to its finalized admission head, TSP-2 extension root
/// and creation suite. Retain the height to reconstruct the anchor locally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2CreationLineage {
    admission_anchor_height: u64,
    admission_anchor_digest: Hash384,
    suite_binding_digest: Hash384,
}

impl Tsp2CreationLineage {
    /// Derives the only lineage accepted for an already locally authenticated relation context. The
    /// full finalized head is committed instead of retaining it once per note.
    pub(crate) fn from_admission_context(
        context: Tsp2AdmissionAnchorContext,
        suite_binding: Tsp2SuiteBinding,
    ) -> Self {
        let anchor = context.anchor();
        let head = anchor.head().encode();
        Self {
            admission_anchor_height: anchor.height(),
            admission_anchor_digest: sha384_domain_hash(
                TSP2_CREATION_ANCHOR_DOMAIN,
                &[
                    &TSP2_CREATION_LINEAGE_VERSION.to_be_bytes(),
                    &head,
                    anchor.private_state_root().as_bytes(),
                ],
            ),
            suite_binding_digest: suite_binding.digest(),
        }
    }

    /// Reconstructs an opaque lineage from retained local bytes.
    pub(crate) fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2CreationLineageError> {
        let bytes: &[u8; TSP2_CREATION_LINEAGE_BYTES] = bytes
            .try_into()
            .map_err(|_| Tsp2CreationLineageError::WrongLength)?;
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != TSP2_CREATION_LINEAGE_VERSION {
            return Err(Tsp2CreationLineageError::UnsupportedVersion { version });
        }
        let lineage = Self {
            admission_anchor_height: u64::from_be_bytes(
                bytes[2..10]
                    .try_into()
                    .expect("fixed creation-lineage height"),
            ),
            admission_anchor_digest: Hash384(
                bytes[10..58]
                    .try_into()
                    .expect("fixed creation-lineage anchor digest"),
            ),
            suite_binding_digest: Hash384(
                bytes[58..]
                    .try_into()
                    .expect("fixed creation-lineage suite digest"),
            ),
        };
        lineage.validate()?;
        Ok(lineage)
    }

    /// Returns the fixed retained local representation.
    pub(crate) fn canonical_bytes(self) -> [u8; TSP2_CREATION_LINEAGE_BYTES] {
        let mut bytes = [0; TSP2_CREATION_LINEAGE_BYTES];
        bytes[..2].copy_from_slice(&TSP2_CREATION_LINEAGE_VERSION.to_be_bytes());
        bytes[2..10].copy_from_slice(&self.admission_anchor_height.to_be_bytes());
        bytes[10..58].copy_from_slice(self.admission_anchor_digest.as_bytes());
        bytes[58..].copy_from_slice(self.suite_binding_digest.as_bytes());
        bytes
    }

    /// Commits the complete retained lineage under a separate domain before it
    /// enters a note-tree leaf. This hides the historical location from any
    /// public statement while making substitution change the root.
    pub(crate) fn commitment(self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TSP2_CREATION_LINEAGE_DOMAIN, &[&bytes])
    }

    pub(crate) const fn admission_anchor_height(self) -> u64 {
        self.admission_anchor_height
    }

    fn validate(self) -> Result<(), Tsp2CreationLineageError> {
        if self.admission_anchor_digest == Hash384::ZERO {
            return Err(Tsp2CreationLineageError::ZeroAdmissionAnchorDigest);
        }
        if self.suite_binding_digest == Hash384::ZERO {
            return Err(Tsp2CreationLineageError::ZeroSuiteBindingDigest);
        }
        Ok(())
    }
}

/// Deterministic structurally valid lineage for unit fixtures.
#[cfg(test)]
pub(crate) fn tsp2_test_creation_lineage(marker: u8) -> Tsp2CreationLineage {
    let anchor_marker = marker.wrapping_add(1).max(1);
    let suite_marker = marker.wrapping_add(2).max(1);
    let mut bytes = [0; TSP2_CREATION_LINEAGE_BYTES];
    bytes[..2].copy_from_slice(&TSP2_CREATION_LINEAGE_VERSION.to_be_bytes());
    bytes[2..10].copy_from_slice(&u64::from(marker).to_be_bytes());
    bytes[10..58].fill(anchor_marker);
    bytes[58..].fill(suite_marker);
    Tsp2CreationLineage::from_canonical_bytes(&bytes)
        .expect("test lineage uses a structurally valid canonical layout")
}

/// Failures while parsing or rechecking a TSP-2 lineage value.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub(crate) enum Tsp2CreationLineageError {
    #[error("TSP-2 creation lineage has the wrong length")]
    WrongLength,
    #[error("unsupported TSP-2 creation-lineage version {version}")]
    UnsupportedVersion { version: u16 },
    #[error("TSP-2 creation lineage has a zero admission-anchor digest")]
    ZeroAdmissionAnchorDigest,
    #[error("TSP-2 creation lineage has a zero suite-binding digest")]
    ZeroSuiteBindingDigest,
}

#[cfg(test)]
mod tests;
