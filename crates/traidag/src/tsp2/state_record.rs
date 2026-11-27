//! Finalized-state metadata of the note model: the compact note tree and its capsule-recovery
//! manifest, no membership paths, proofs or wallet secrets. A pruned node may discard old capsule
//! segments and then reports that history as unavailable instead of inferring zero value.

use super::{
    TSP2_PRIVATE_NOTE_LOG_STATE_BYTES, TSP2_STATE_EXTENSION_BYTES, Tsp2PrivateNoteLogError,
    Tsp2PrivateNoteLogState, Tsp2StateExtension, Tsp2StateExtensionError,
    tsp2_state_extension_descriptor_digest,
};
use crate::{CanonicalDecodeError, Decoder, Encoder, FinalizedHead, StateCommitment};
use tenrai_primitives::Hash384;
use thiserror::Error;

/// Version of the durable TSP-2 private-state record.
pub const TSP2_STATE_RECORD_VERSION: u16 = 4;
/// Fixed length of one durable TSP-2 private-state record.
pub const TSP2_STATE_RECORD_BYTES: usize =
    2 + 2 + (5 * 48) + 8 + TSP2_STATE_EXTENSION_BYTES + TSP2_PRIVATE_NOTE_LOG_STATE_BYTES;

/// Compact TSP-2 metadata bound to one locally verified finalized state.
///
/// This is a storage foundation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2StateRecord {
    chain_id: Hash384,
    rules_hash: Hash384,
    protocol_version: u16,
    height: u64,
    cut_id: Hash384,
    state_root: Hash384,
    extension_descriptor_digest: Hash384,
    extension: Tsp2StateExtension,
    private_note_log_state: Tsp2PrivateNoteLogState,
}

/// Decoding only proves that a byte string uses the canonical local layout. Call
/// [`Self::authenticate_against_finalized_state`] before using the contained metadata as state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Tsp2UntrustedStateRecord(Tsp2StateRecord);

/// Failures while decoding or binding TSP-2 private-state metadata.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2StateRecordError {
    #[error("TSP-2 state record has the wrong length")]
    WrongLength,
    #[error("unsupported TSP-2 state record version {0}")]
    UnsupportedVersion(u16),
    #[error("TSP-2 state record has a zero chain ID")]
    ZeroChainId,
    #[error("TSP-2 state record has a zero rules hash")]
    ZeroRulesHash,
    #[error("TSP-2 state record has a zero protocol version")]
    ZeroProtocolVersion,
    #[error("TSP-2 state record has a zero cut ID")]
    ZeroCutId,
    #[error("TSP-2 state record has a zero state root")]
    ZeroStateRoot,
    #[error("TSP-2 state record uses another extension descriptor")]
    ExtensionDescriptorMismatch,
    #[error("TSP-2 private-note-log state does not match its extension")]
    PrivateNoteLogStateRootMismatch,
    #[error("TSP-2 finalized head and state use different protocol versions")]
    ProtocolVersionMismatch,
    #[error("TSP-2 state record protocol version does not match the finalized head")]
    RecordProtocolVersionMismatch,
    #[error("TSP-2 state record chain ID does not match the finalized head")]
    ChainIdMismatch,
    #[error("TSP-2 finalized head and state use different heights")]
    FinalizedHeightMismatch,
    #[error("TSP-2 finalized head and state use different parameter hashes")]
    ParamsHashMismatch,
    #[error("TSP-2 state record rules hash does not match the finalized head")]
    RulesHashMismatch,
    #[error("TSP-2 finalized head does not commit to the supplied state")]
    FinalizedStateRootMismatch,
    #[error("TSP-2 state record cut ID does not match the finalized head")]
    CutIdMismatch,
    #[error("TSP-2 state record height does not match the finalized state")]
    HeightMismatch,
    #[error("TSP-2 state record root does not match the finalized state")]
    StateRootMismatch,
    #[error("TSP-2 state extension does not match the finalized compute root")]
    ComputeRootMismatch,
    #[error(transparent)]
    Extension(#[from] Tsp2StateExtensionError),
    #[error(transparent)]
    PrivateNoteLog(#[from] Tsp2PrivateNoteLogError),
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

#[derive(Clone, Copy)]
struct Tsp2RecordIdentity {
    chain_id: Hash384,
    rules_hash: Hash384,
    protocol_version: u16,
    height: u64,
    cut_id: Hash384,
    state_root: Hash384,
}

impl Tsp2StateRecord {
    fn new(
        identity: Tsp2RecordIdentity,
        extension: Tsp2StateExtension,
        private_note_log_state: Tsp2PrivateNoteLogState,
    ) -> Result<Self, Tsp2StateRecordError> {
        Self::new_with_descriptor(
            identity,
            tsp2_state_extension_descriptor_digest(),
            extension,
            private_note_log_state,
        )
    }

    fn new_with_descriptor(
        identity: Tsp2RecordIdentity,
        extension_descriptor_digest: Hash384,
        extension: Tsp2StateExtension,
        private_note_log_state: Tsp2PrivateNoteLogState,
    ) -> Result<Self, Tsp2StateRecordError> {
        let Tsp2RecordIdentity {
            chain_id,
            rules_hash,
            protocol_version,
            height,
            cut_id,
            state_root,
        } = identity;
        if chain_id == Hash384::ZERO {
            return Err(Tsp2StateRecordError::ZeroChainId);
        }
        if rules_hash == Hash384::ZERO {
            return Err(Tsp2StateRecordError::ZeroRulesHash);
        }
        if protocol_version == 0 {
            return Err(Tsp2StateRecordError::ZeroProtocolVersion);
        }
        if cut_id == Hash384::ZERO {
            return Err(Tsp2StateRecordError::ZeroCutId);
        }
        if state_root == Hash384::ZERO {
            return Err(Tsp2StateRecordError::ZeroStateRoot);
        }
        if extension_descriptor_digest != tsp2_state_extension_descriptor_digest() {
            return Err(Tsp2StateRecordError::ExtensionDescriptorMismatch);
        }
        if private_note_log_state.state_commitment() != extension.private_note_log_state_root() {
            return Err(Tsp2StateRecordError::PrivateNoteLogStateRootMismatch);
        }

        Ok(Self {
            chain_id,
            rules_hash,
            protocol_version,
            height,
            cut_id,
            state_root,
            extension_descriptor_digest,
            extension,
            private_note_log_state,
        })
    }

    /// Builds metadata only after local finality has authenticated its outer state.
    pub fn for_finalized_state(
        head: FinalizedHead,
        state: &StateCommitment,
        extension: Tsp2StateExtension,
        private_note_log_state: Tsp2PrivateNoteLogState,
    ) -> Result<Self, Tsp2StateRecordError> {
        let record = Self::new(
            Tsp2RecordIdentity {
                chain_id: head.chain_id(),
                rules_hash: head.params_hash(),
                protocol_version: state.protocol_version(),
                height: state.height(),
                cut_id: head.cut_id(),
                state_root: state.root(),
            },
            extension,
            private_note_log_state,
        )?;
        record.validate_against_finalized_state(head, state)?;
        Ok(record)
    }

    /// Decodes TSP-2 metadata only when it binds to this locally authenticated head.
    ///
    /// Raw TSP-2 record bytes are decoded through [`Tsp2UntrustedStateRecord`]; a structurally
    /// self-consistent record from another chain or finalized state is not trusted here.
    pub fn decode_for_finalized_state(
        bytes: &[u8],
        head: FinalizedHead,
        state: &StateCommitment,
    ) -> Result<Self, Tsp2StateRecordError> {
        Tsp2UntrustedStateRecord::from_bytes(bytes)?
            .authenticate_against_finalized_state(head, state)
    }

    /// Requires this metadata to agree with the authenticated finalized state.
    pub fn validate_against_finalized_state(
        &self,
        head: FinalizedHead,
        state: &StateCommitment,
    ) -> Result<(), Tsp2StateRecordError> {
        if self.chain_id != head.chain_id() {
            return Err(Tsp2StateRecordError::ChainIdMismatch);
        }
        if head.protocol_version() != state.protocol_version() {
            return Err(Tsp2StateRecordError::ProtocolVersionMismatch);
        }
        if self.protocol_version != head.protocol_version() {
            return Err(Tsp2StateRecordError::RecordProtocolVersionMismatch);
        }
        if head.height() != state.height() {
            return Err(Tsp2StateRecordError::FinalizedHeightMismatch);
        }
        if head.params_hash() != state.params_hash() {
            return Err(Tsp2StateRecordError::ParamsHashMismatch);
        }
        if self.rules_hash != head.params_hash() {
            return Err(Tsp2StateRecordError::RulesHashMismatch);
        }
        if head.state_root() != state.root() {
            return Err(Tsp2StateRecordError::FinalizedStateRootMismatch);
        }
        if self.cut_id != head.cut_id() {
            return Err(Tsp2StateRecordError::CutIdMismatch);
        }
        if self.height != state.height() {
            return Err(Tsp2StateRecordError::HeightMismatch);
        }
        if self.state_root != state.root() {
            return Err(Tsp2StateRecordError::StateRootMismatch);
        }
        if self.extension.root() != state.compute_root() {
            return Err(Tsp2StateRecordError::ComputeRootMismatch);
        }
        Ok(())
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub const fn rules_hash(&self) -> Hash384 {
        self.rules_hash
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn cut_id(&self) -> Hash384 {
        self.cut_id
    }

    pub const fn state_root(&self) -> Hash384 {
        self.state_root
    }

    #[cfg(test)]
    pub const fn extension_descriptor_digest(&self) -> Hash384 {
        self.extension_descriptor_digest
    }

    pub const fn extension(&self) -> Tsp2StateExtension {
        self.extension
    }

    /// Returns the coupled append-only note-tree and recovery-log state.
    pub const fn private_note_log_state(&self) -> &Tsp2PrivateNoteLogState {
        &self.private_note_log_state
    }

    /// Encodes the fixed-width TSP-2 metadata record.
    pub fn canonical_bytes(&self) -> [u8; TSP2_STATE_RECORD_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u16(TSP2_STATE_RECORD_VERSION);
        encoder.u16(self.protocol_version);
        encoder.hash384(self.chain_id);
        encoder.hash384(self.rules_hash);
        encoder.u64(self.height);
        encoder.hash384(self.cut_id);
        encoder.hash384(self.state_root);
        encoder.hash384(self.extension_descriptor_digest);
        encoder.bytes(&self.extension.canonical_bytes());
        encoder.bytes(&self.private_note_log_state.canonical_bytes());
        encoder
            .finish()
            .try_into()
            .expect("fixed TSP-2 state-record length")
    }
}

impl Tsp2UntrustedStateRecord {
    /// Decodes and structurally validates the TSP-2 metadata layout.
    ///
    /// Bind it to the local finalized head with [`Self::authenticate_against_finalized_state`]
    /// before accepting it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Tsp2StateRecordError> {
        if bytes.len() != TSP2_STATE_RECORD_BYTES {
            return Err(Tsp2StateRecordError::WrongLength);
        }
        let mut decoder = Decoder::new(bytes);
        let version = decoder.u16()?;
        if version != TSP2_STATE_RECORD_VERSION {
            return Err(Tsp2StateRecordError::UnsupportedVersion(version));
        }
        let protocol_version = decoder.u16()?;
        let chain_id = decoder.hash384()?;
        let rules_hash = decoder.hash384()?;
        let height = decoder.u64()?;
        let cut_id = decoder.hash384()?;
        let state_root = decoder.hash384()?;
        let extension_descriptor_digest = decoder.hash384()?;
        let extension =
            Tsp2StateExtension::from_canonical_bytes(decoder.bytes(TSP2_STATE_EXTENSION_BYTES)?)?;
        let private_note_log_state = Tsp2PrivateNoteLogState::from_canonical_bytes(
            decoder.bytes(TSP2_PRIVATE_NOTE_LOG_STATE_BYTES)?,
        )?;
        decoder.ensure_finished()?;
        Ok(Self(Tsp2StateRecord::new_with_descriptor(
            Tsp2RecordIdentity {
                chain_id,
                rules_hash,
                protocol_version,
                height,
                cut_id,
                state_root,
            },
            extension_descriptor_digest,
            extension,
            private_note_log_state,
        )?))
    }

    /// Authenticates decoded metadata against the locally verified state.
    ///
    /// Consuming the untrusted wrapper prevents accidentally retaining a structurally valid but
    /// unbound record as authenticated metadata.
    pub fn authenticate_against_finalized_state(
        self,
        head: FinalizedHead,
        state: &StateCommitment,
    ) -> Result<Tsp2StateRecord, Tsp2StateRecordError> {
        self.0.validate_against_finalized_state(head, state)?;
        Ok(self.0)
    }
}

#[cfg(test)]
mod tests;
