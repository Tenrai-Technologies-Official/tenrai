use std::sync::OnceLock;

use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Canonical format version for the private-note state extension.
pub const TSP2_STATE_EXTENSION_FORMAT_VERSION: u16 = 4;

/// Domain for a version-4 TSP-2 extension root.
pub const TSP2_STATE_EXTENSION_ROOT_DOMAIN: &[u8] = b"TRAI_TSP2_STATE_EXTENSION_ROOT_V4";

/// Domain for the fixed TSP-2 extension layout descriptor.
pub const TSP2_STATE_EXTENSION_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_STATE_EXTENSION_DESCRIPTOR_V4";

/// Canonical descriptor for the TSP-2 extension tree.
///
/// `private_note_log_state_root` authenticates the one append-only private note tree together with
/// its contiguous capsule-recovery segment manifest.
pub const TSP2_STATE_EXTENSION_DESCRIPTOR: &[u8] = b"TSP2-STATE-EXTENSION-DESCRIPTOR\x00\
descriptor_version:u16be=4\x00\
extension_format:u16be=4\x00\
root_domain:TRAI_TSP2_STATE_EXTENSION_ROOT_V4\x00\
children:private_note_log_state_root:hash384,permanent_nullifier_root:hash384,inbox_root:hash384,recipient_registry_bundle_root:hash384,compute_root:hash384\x00\
private_note_log_state_root:binds_append_only_note_tree+cursor+contiguous_capsule_segment_manifest\x00\
recipient_registry_bundle_root:binds_keyed_owner_uniqueness_index_plus_fixed_depth_recipient_record_log\x00\
spends:permanent_nullifiers_only;no_public_source_slot_or_generation_or_delta\x00\
canonical_bytes:u16be+5*hash384=242\x00";

/// Fixed-width encoding: version plus five 384-bit child roots.
pub const TSP2_STATE_EXTENSION_BYTES: usize = 2 + (5 * 48);

/// Returns the stable fingerprint of the TSP-2 extension tree contract.
pub fn tsp2_state_extension_descriptor_digest() -> Hash384 {
    static DIGEST: OnceLock<Hash384> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        sha384_domain_hash(
            TSP2_STATE_EXTENSION_DESCRIPTOR_DOMAIN,
            &[TSP2_STATE_EXTENSION_DESCRIPTOR],
        )
    })
}

/// Structural failure while decoding a version-4 TSP-2 extension.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Tsp2StateExtensionError {
    #[error("TSP-2 state extension has the wrong length")]
    WrongLength,
    #[error("unsupported TSP-2 state extension format version {received}")]
    UnsupportedFormatVersion { received: u16 },
    #[error("TSP-2 private-note-log state root must not be zero")]
    ZeroPrivateNoteLogStateRoot,
    #[error("TSP-2 permanent nullifier root must not be zero")]
    ZeroPermanentNullifierRoot,
    #[error("TSP-2 confidential inbox root must not be zero")]
    ZeroInboxRoot,
    #[error("TSP-2 recipient registry bundle root must not be zero")]
    ZeroRecipientRegistryBundleRoot,
    #[error("TSP-2 compute child root must not be zero")]
    ZeroComputeRoot,
}

/// Canonical children of the private-note TSP-2 extension root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2StateExtension {
    format_version: u16,
    private_note_log_state_root: Hash384,
    permanent_nullifier_root: Hash384,
    inbox_root: Hash384,
    recipient_registry_bundle_root: Hash384,
    compute_root: Hash384,
}

impl Tsp2StateExtension {
    pub fn new(
        format_version: u16,
        private_note_log_state_root: Hash384,
        permanent_nullifier_root: Hash384,
        inbox_root: Hash384,
        recipient_registry_bundle_root: Hash384,
        compute_root: Hash384,
    ) -> Result<Self, Tsp2StateExtensionError> {
        if format_version != TSP2_STATE_EXTENSION_FORMAT_VERSION {
            return Err(Tsp2StateExtensionError::UnsupportedFormatVersion {
                received: format_version,
            });
        }
        if private_note_log_state_root == Hash384::ZERO {
            return Err(Tsp2StateExtensionError::ZeroPrivateNoteLogStateRoot);
        }
        if permanent_nullifier_root == Hash384::ZERO {
            return Err(Tsp2StateExtensionError::ZeroPermanentNullifierRoot);
        }
        if inbox_root == Hash384::ZERO {
            return Err(Tsp2StateExtensionError::ZeroInboxRoot);
        }
        if recipient_registry_bundle_root == Hash384::ZERO {
            return Err(Tsp2StateExtensionError::ZeroRecipientRegistryBundleRoot);
        }
        if compute_root == Hash384::ZERO {
            return Err(Tsp2StateExtensionError::ZeroComputeRoot);
        }

        Ok(Self {
            format_version,
            private_note_log_state_root,
            permanent_nullifier_root,
            inbox_root,
            recipient_registry_bundle_root,
            compute_root,
        })
    }

    /// Returns the append-only note and recovery-log state commitment.
    pub const fn private_note_log_state_root(&self) -> Hash384 {
        self.private_note_log_state_root
    }

    pub const fn permanent_nullifier_root(&self) -> Hash384 {
        self.permanent_nullifier_root
    }

    pub const fn inbox_root(&self) -> Hash384 {
        self.inbox_root
    }

    pub const fn recipient_registry_bundle_root(&self) -> Hash384 {
        self.recipient_registry_bundle_root
    }

    pub const fn compute_root(&self) -> Hash384 {
        self.compute_root
    }

    /// Decodes the fixed-width TSP-2 representation.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, Tsp2StateExtensionError> {
        if bytes.len() != TSP2_STATE_EXTENSION_BYTES {
            return Err(Tsp2StateExtensionError::WrongLength);
        }
        let format_version = u16::from_be_bytes([bytes[0], bytes[1]]);
        let private_note_log_state_root = Hash384(copy_hash(&bytes[2..50]));
        let permanent_nullifier_root = Hash384(copy_hash(&bytes[50..98]));
        let inbox_root = Hash384(copy_hash(&bytes[98..146]));
        let recipient_registry_bundle_root = Hash384(copy_hash(&bytes[146..194]));
        let compute_root = Hash384(copy_hash(&bytes[194..242]));
        Self::new(
            format_version,
            private_note_log_state_root,
            permanent_nullifier_root,
            inbox_root,
            recipient_registry_bundle_root,
            compute_root,
        )
    }

    /// Encodes the extension children in their consensus order.
    pub fn canonical_bytes(&self) -> [u8; TSP2_STATE_EXTENSION_BYTES] {
        let mut bytes = [0; TSP2_STATE_EXTENSION_BYTES];
        bytes[..2].copy_from_slice(&self.format_version.to_be_bytes());
        bytes[2..50].copy_from_slice(self.private_note_log_state_root.as_bytes());
        bytes[50..98].copy_from_slice(self.permanent_nullifier_root.as_bytes());
        bytes[98..146].copy_from_slice(self.inbox_root.as_bytes());
        bytes[146..194].copy_from_slice(self.recipient_registry_bundle_root.as_bytes());
        bytes[194..242].copy_from_slice(self.compute_root.as_bytes());
        bytes
    }

    /// Commits the version and all TSP-2 children under their distinct domain.
    pub fn root(&self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TSP2_STATE_EXTENSION_ROOT_DOMAIN, &[&bytes])
    }
}

fn copy_hash(bytes: &[u8]) -> [u8; 48] {
    let mut hash = [0; 48];
    hash.copy_from_slice(bytes);
    hash
}

#[cfg(test)]
mod tests;
