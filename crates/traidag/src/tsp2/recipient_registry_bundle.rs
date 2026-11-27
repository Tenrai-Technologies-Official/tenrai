//! The two-tier recipient registry. The keyed Patricia index enforces one immutable record per
//! owner, the append-only record log is the membership source of the relation. A registration
//! advances both as one update, and the TSP-2 extension binds their domain-separated bundle root.

use std::sync::OnceLock;

use super::Tsp2AdmissionAnchorContextError;
#[cfg(test)]
use super::Tsp2RecipientRecordLog;
use super::{
    Tsp2RecipientRecord, Tsp2RecipientRecordLogError, Tsp2RecipientRecordLogState,
    Tsp2RecipientRegistry, Tsp2RecipientRegistryError,
};
#[cfg(test)]
use super::{
    Tsp2RecipientRecordLogMembershipWitness, Tsp2RecipientRegistryMemoryNodeStore,
    Tsp2RecipientRegistryNodeReader,
};
use sha3::{
    Shake128,
    digest::{ExtendableOutput, Update, XofReader},
};
use tenrai_auth::ML_KEM768_PUBLIC_KEY_BYTES;
#[cfg(test)]
use tenrai_primitives::SpendLock;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Version of the TSP-2 two-tier registry grammar.
pub(crate) const TSP2_RECIPIENT_REGISTRY_BUNDLE_VERSION: u16 = 1;
/// Version of the compact TSP-2 two-tier registry state grammar.
pub(crate) const TSP2_RECIPIENT_REGISTRY_BUNDLE_STATE_VERSION: u16 = 1;
/// Domain for the fixed two-tier registry descriptor.
pub(crate) const TSP2_RECIPIENT_REGISTRY_BUNDLE_DESCRIPTOR_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_REGISTRY_V4_DESCRIPTOR_V1";
/// Domain for the root that binds the uniqueness index and record log.
pub(crate) const TSP2_RECIPIENT_REGISTRY_BUNDLE_DOMAIN: &[u8] =
    b"TRAI_TSP2_RECIPIENT_REGISTRY_V4_BUNDLE_V1";

/// TSP-2 recipient-registry contract.
pub(crate) const TSP2_RECIPIENT_REGISTRY_BUNDLE_DESCRIPTOR: &[u8] =
    b"TSP2-RECIPIENT-REGISTRY-V4-DESCRIPTOR\x00\
descriptor_version:u16be=1\x00\
index:keyed_patricia_owner_lock_to_recipient_record_v1\x00\
index_role:registration_absence_and_exactly_once_immutable_owner_record\x00\
record_log:append_only_fixed_depth_64_recipient_record_log_v4\x00\
record_log_role:only_zk_recipient_membership_source\x00\
record_log_leaf:record_index+owner_lock41+recipient_record_v1\x00\
transition:authorized_registration_updates_index_and_record_log_atomically\x00\
registration_mlkem768:canonical_key+all_9_transposed_matrix_entries_have_256_fips_samplentt_coefficients_in_5_shake128_blocks\x00\
samplentt:rho=last32_key_bytes+shake128(rho||row_u8||column_u8)+rate168+prefix840+parse_3_bytes_as_two_le12_candidates+accept_lt3329_in_order\x00\
bundle_root:version+descriptor_digest+index_root+record_log_state_commitment\x00\
state:version:u16be+descriptor_digest:hash384+index_root:hash384+recipient_record_log_state\x00\
finality:only_complete_locally_finalized_v4_extension_may_select_bundle_root\x00\
activation:rules_with_private_transfers\x00";

const STATE_HEADER_BYTES: usize = 2 + 48 + 48;
const ML_KEM_RHO_BYTES: usize = 32;
const ML_KEM_MATRIX_SIZE: u8 = 3;
const ML_KEM_SAMPLE_COUNT: usize = 256;
const ML_KEM_MODULUS: u16 = 3329;
const SAMPLE_NTT_PREFIX_BYTES: usize = 5 * 168;
const _: () = assert!(SAMPLE_NTT_PREFIX_BYTES.is_multiple_of(3));
/// Byte width of the compact two-tier registry state.
pub(crate) const TSP2_RECIPIENT_REGISTRY_BUNDLE_STATE_BYTES: usize =
    STATE_HEADER_BYTES + super::recipient_record_log::TSP2_RECIPIENT_RECORD_LOG_STATE_BYTES;

/// Returns the immutable fingerprint of the TSP-2 two-tier registry grammar.
pub(crate) fn tsp2_recipient_registry_bundle_descriptor_digest() -> Hash384 {
    static DIGEST: OnceLock<Hash384> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        sha384_domain_hash(
            TSP2_RECIPIENT_REGISTRY_BUNDLE_DESCRIPTOR_DOMAIN,
            &[TSP2_RECIPIENT_REGISTRY_BUNDLE_DESCRIPTOR],
        )
    })
}

/// Compact TSP-2 registry state bound into a TSP-2 extension child.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2RecipientRegistryBundleState {
    index_root: Hash384,
    record_log_state: Tsp2RecipientRecordLogState,
}

impl Tsp2RecipientRegistryBundleState {
    pub(crate) fn empty() -> Self {
        Self {
            index_root: Tsp2RecipientRegistry::empty().root(),
            record_log_state: Tsp2RecipientRecordLogState::empty(),
        }
    }

    pub(crate) fn from_parts(
        index_root: Hash384,
        record_log_state: Tsp2RecipientRecordLogState,
    ) -> Result<Self, Tsp2RecipientRegistryBundleError> {
        let state = Self {
            index_root,
            record_log_state,
        };
        state.validate()?;
        Ok(state)
    }

    /// Decodes the fixed state grammar used by a durable TSP-2 adapter.
    ///
    /// The parser owns all lengths and nested descriptor checks, so a caller
    /// cannot supply a look-alike log state or a truncated child commitment.
    pub(crate) fn from_canonical_bytes(
        bytes: &[u8],
    ) -> Result<Self, Tsp2RecipientRegistryBundleError> {
        if bytes.len() != TSP2_RECIPIENT_REGISTRY_BUNDLE_STATE_BYTES {
            return Err(Tsp2RecipientRegistryBundleError::CanonicalStateWrongLength);
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != TSP2_RECIPIENT_REGISTRY_BUNDLE_STATE_VERSION {
            return Err(
                Tsp2RecipientRegistryBundleError::UnsupportedCanonicalStateVersion {
                    received: version,
                },
            );
        }
        if Hash384(copy_hash(&bytes[2..50])) != tsp2_recipient_registry_bundle_descriptor_digest() {
            return Err(Tsp2RecipientRegistryBundleError::CanonicalStateDescriptorMismatch);
        }
        Self::from_parts(
            Hash384(copy_hash(&bytes[50..STATE_HEADER_BYTES])),
            Tsp2RecipientRecordLogState::from_canonical_bytes(&bytes[STATE_HEADER_BYTES..])?,
        )
    }

    /// Encodes the complete TSP-2 registry state with the nested canonical log state.
    pub(crate) fn canonical_bytes(&self) -> [u8; TSP2_RECIPIENT_REGISTRY_BUNDLE_STATE_BYTES] {
        let mut bytes = [0; TSP2_RECIPIENT_REGISTRY_BUNDLE_STATE_BYTES];
        bytes[..2].copy_from_slice(&TSP2_RECIPIENT_REGISTRY_BUNDLE_STATE_VERSION.to_be_bytes());
        bytes[2..50].copy_from_slice(tsp2_recipient_registry_bundle_descriptor_digest().as_bytes());
        bytes[50..STATE_HEADER_BYTES].copy_from_slice(self.index_root.as_bytes());
        bytes[STATE_HEADER_BYTES..].copy_from_slice(&self.record_log_state.canonical_bytes());
        bytes
    }

    pub(crate) const fn index_root(&self) -> Hash384 {
        self.index_root
    }

    pub(crate) const fn record_log_state(&self) -> &Tsp2RecipientRecordLogState {
        &self.record_log_state
    }

    pub(crate) fn validate(&self) -> Result<(), Tsp2RecipientRegistryBundleError> {
        if self.index_root == Hash384::ZERO {
            return Err(Tsp2RecipientRegistryBundleError::ZeroIndexRoot);
        }
        self.record_log_state.validate()?;
        Ok(())
    }

    /// Returns the sole TSP-2 recipient-registry root committed by the extension.
    pub(crate) fn root(&self) -> Hash384 {
        sha384_domain_hash(
            TSP2_RECIPIENT_REGISTRY_BUNDLE_DOMAIN,
            &[
                &TSP2_RECIPIENT_REGISTRY_BUNDLE_VERSION.to_be_bytes(),
                tsp2_recipient_registry_bundle_descriptor_digest().as_bytes(),
                self.index_root().as_bytes(),
                self.record_log_state.state_commitment().as_bytes(),
            ],
        )
    }
}

fn copy_hash(bytes: &[u8]) -> [u8; 48] {
    let mut hash = [0; 48];
    hash.copy_from_slice(bytes);
    hash
}

/// Whether the fixed prefix contains the first 256 FIPS SampleNTT values.
/// A value at least q is skipped; exhausting the prefix fails closed.
fn sample_ntt_prefix_sufficient(prefix: &[u8; SAMPLE_NTT_PREFIX_BYTES]) -> bool {
    let mut accepted = 0;
    for triple in prefix.as_chunks::<3>().0 {
        let first = u16::from(triple[0]) | (u16::from(triple[1] & 0x0f) << 8);
        let second = u16::from(triple[1] >> 4) | (u16::from(triple[2]) << 4);
        for candidate in [first, second] {
            if candidate < ML_KEM_MODULUS {
                accepted += 1;
                if accepted == ML_KEM_SAMPLE_COUNT {
                    return true;
                }
            }
        }
    }
    false
}

/// Fixed SHAKE128 prefix for the transposed matrix entry `rho || row || column`.
fn matrix_xof_prefix(
    rho: &[u8; ML_KEM_RHO_BYTES],
    row: u8,
    column: u8,
) -> [u8; SAMPLE_NTT_PREFIX_BYTES] {
    let mut shake = Shake128::default();
    shake.update(rho);
    shake.update(&[row, column]);
    let mut prefix = [0; SAMPLE_NTT_PREFIX_BYTES];
    shake.finalize_xof().read(&mut prefix);
    prefix
}

fn matrix_prefixes_sufficient(
    rho: &[u8; ML_KEM_RHO_BYTES],
    mut prefix_for: impl FnMut(&[u8; ML_KEM_RHO_BYTES], u8, u8) -> [u8; SAMPLE_NTT_PREFIX_BYTES],
) -> bool {
    for row in 0..ML_KEM_MATRIX_SIZE {
        for column in 0..ML_KEM_MATRIX_SIZE {
            if !sample_ntt_prefix_sufficient(&prefix_for(rho, row, column)) {
                return false;
            }
        }
    }
    true
}

/// TSP-2 imposes this bounded-proof eligibility rule only on recipient registration.
/// The public key is already FIPS-validated by `Tsp2RecipientRecord`; this does
/// not change key encoding or the SampleNTT values for any accepted record.
pub(crate) fn ensure_recipient_sampler_eligible(
    record: &Tsp2RecipientRecord,
) -> Result<(), Tsp2RecipientRegistryBundleError> {
    let key = record.ml_kem_public_key();
    let rho: &[u8; ML_KEM_RHO_BYTES] = key[ML_KEM768_PUBLIC_KEY_BYTES - ML_KEM_RHO_BYTES..]
        .try_into()
        .expect("ML-KEM-768 has a fixed-width public key and rho");
    if !matrix_prefixes_sufficient(rho, matrix_xof_prefix) {
        return Err(Tsp2RecipientRegistryBundleError::MlKemSamplerPrefixInsufficient);
    }
    Ok(())
}

#[cfg(test)]
impl Default for Tsp2RecipientRegistryBundleState {
    fn default() -> Self {
        Self::empty()
    }
}

/// Sparse local model of the two-tier TSP-2 registry.
///
/// The compact [`Tsp2RecipientRegistryBundleState`] is the persistent consensus surface.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(test)]
pub(crate) struct Tsp2RecipientRegistryBundle {
    index: Tsp2RecipientRegistry,
    record_log: Tsp2RecipientRecordLog,
}

#[cfg(test)]
impl Tsp2RecipientRegistryBundle {
    pub(crate) fn empty() -> Self {
        Self {
            index: Tsp2RecipientRegistry::empty(),
            record_log: Tsp2RecipientRecordLog::empty(),
        }
    }

    pub(crate) fn state(&self) -> Tsp2RecipientRegistryBundleState {
        Tsp2RecipientRegistryBundleState {
            index_root: self.index.root(),
            record_log_state: self.record_log.state().clone(),
        }
    }

    pub(crate) fn root(&self) -> Hash384 {
        self.state().root()
    }

    /// Reads the authoritative keyed registration index. This lookup is for
    /// publication/duplicate handling only; private spend membership always
    /// comes from [`Self::membership_witness`].
    pub(crate) fn get<R: Tsp2RecipientRegistryNodeReader>(
        &self,
        reader: &R,
        owner: SpendLock,
    ) -> Result<Option<Tsp2RecipientRecord>, Tsp2RecipientRegistryBundleError> {
        Ok(self.index.get(reader, owner)?)
    }

    /// Stages exactly one registration after its caller has verified the owner's authorization
    /// against the complete registration transaction. This state helper does not verify signatures
    /// or authorization itself. The same owner and record are applied to the uniqueness index and
    /// the append-only log; neither child may advance by itself. A certified execution path must
    /// perform authorization before calling this helper.
    pub(crate) fn stage_registration<R: Tsp2RecipientRegistryNodeReader>(
        &self,
        reader: &R,
        owner: SpendLock,
        record: Tsp2RecipientRecord,
    ) -> Result<Tsp2RecipientRegistryBundleUpdate, Tsp2RecipientRegistryBundleError> {
        ensure_recipient_sampler_eligible(&record)?;
        let index_update = self.index.insert(reader, owner, record.clone())?;
        let mut successor_log = self.record_log.clone();
        successor_log.append(owner, record.clone())?;
        let successor_index = self.index.apply(&index_update)?;
        let successor = Self {
            index: successor_index,
            record_log: successor_log.clone(),
        };
        Ok(Tsp2RecipientRegistryBundleUpdate {
            base_root: self.root(),
            owner,
            record,
            index_update,
            successor_log,
            successor_root: successor.root(),
        })
    }

    /// Applies an update only if both child transitions recreate the staged successor bundle. This
    /// prevents a valid Patricia update from being paired with an unrelated record-log root, or
    /// vice versa.
    pub(crate) fn apply(
        &self,
        update: &Tsp2RecipientRegistryBundleUpdate,
    ) -> Result<Self, Tsp2RecipientRegistryBundleError> {
        if update.base_root != self.root() {
            return Err(Tsp2RecipientRegistryBundleError::StaleUpdate);
        }
        ensure_recipient_sampler_eligible(&update.record)?;
        let index = self.index.apply(&update.index_update)?;
        let mut expected_log = self.record_log.clone();
        expected_log.append(update.owner, update.record.clone())?;
        if expected_log != update.successor_log {
            return Err(Tsp2RecipientRegistryBundleError::AtomicLogMismatch);
        }
        let successor = Self {
            index,
            record_log: expected_log,
        };
        if successor.root() != update.successor_root {
            return Err(Tsp2RecipientRegistryBundleError::SuccessorBundleMismatch);
        }
        Ok(successor)
    }

    /// Applies the keyed index to the local node store only after both child transitions have been
    /// recreated.
    pub(crate) fn apply_to_memory_store(
        &self,
        store: &mut Tsp2RecipientRegistryMemoryNodeStore,
        update: &Tsp2RecipientRegistryBundleUpdate,
    ) -> Result<Self, Tsp2RecipientRegistryBundleError> {
        let successor = self.apply(update)?;
        let stored_index = self
            .index
            .apply_to_memory_store(store, &update.index_update)?;
        if stored_index != successor.index {
            return Err(Tsp2RecipientRegistryBundleError::StoredIndexMismatch);
        }
        Ok(successor)
    }

    pub(crate) fn membership_witness(
        &self,
        record_index: u64,
    ) -> Result<Tsp2RecipientRecordLogMembershipWitness, Tsp2RecipientRegistryBundleError> {
        Ok(self.record_log.membership_witness(record_index)?)
    }
}

#[cfg(test)]
impl Default for Tsp2RecipientRegistryBundle {
    fn default() -> Self {
        Self::empty()
    }
}

/// One root-bound atomic registration update for the two-tier TSP-2 registry.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg(test)]
pub(crate) struct Tsp2RecipientRegistryBundleUpdate {
    base_root: Hash384,
    owner: SpendLock,
    record: Tsp2RecipientRecord,
    index_update: super::recipient_registry::Tsp2RecipientRegistryUpdate,
    successor_log: Tsp2RecipientRecordLog,
    successor_root: Hash384,
}

#[cfg(test)]
impl Tsp2RecipientRegistryBundleUpdate {
    pub(crate) const fn base_root(&self) -> Hash384 {
        self.base_root
    }

    pub(crate) const fn successor_root(&self) -> Hash384 {
        self.successor_root
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2RecipientRegistryBundleError {
    #[error("TSP-2 recipient-registry state has the wrong canonical length")]
    CanonicalStateWrongLength,
    #[error("unsupported TSP-2 recipient-registry state version {received}")]
    UnsupportedCanonicalStateVersion { received: u16 },
    #[error("TSP-2 recipient-registry state has another descriptor")]
    CanonicalStateDescriptorMismatch,
    #[error("TSP-2 recipient-registry index root must not be zero")]
    ZeroIndexRoot,
    #[error("TSP-2 recipient-registry update has another base bundle root")]
    StaleUpdate,
    #[error("TSP-2 recipient-registry update does not atomically append its record log")]
    AtomicLogMismatch,
    #[error("TSP-2 recipient-registry update has another successor bundle root")]
    SuccessorBundleMismatch,
    #[error("TSP-2 recipient-registry memory store produced another index root")]
    StoredIndexMismatch,
    #[error("TSP-2 recipient ML-KEM key exceeds the bounded SampleNTT proof profile")]
    MlKemSamplerPrefixInsufficient,
    #[error(transparent)]
    Registry(#[from] Tsp2RecipientRegistryError),
    #[error(transparent)]
    RecordLog(#[from] Tsp2RecipientRecordLogError),
    #[error(transparent)]
    Admission(#[from] Tsp2AdmissionAnchorContextError),
}

#[cfg(test)]
mod tests;
