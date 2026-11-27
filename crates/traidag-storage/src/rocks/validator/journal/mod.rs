use super::{SignerSafetyStoreError, StoreError, TraiDagStore, schema};
use rocksdb::{Direction, IteratorMode, WriteBatch};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    HandoffDescriptor, PROPOSAL_BODY_BYTES, ProposalBody, RoundContext, VOTE_BODY_BYTES, VoteBody,
    VotePhase,
};
use thiserror::Error;

mod outbound;
mod votes;
use outbound::*;

pub const MAX_VALIDATOR_OUTBOX_MESSAGES: usize = 1_024;
pub const MAX_VALIDATOR_OUTBOX_PAGE: usize = 128;
pub const MAX_VALIDATOR_OUTBOX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_VALIDATOR_OUTBOUND_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

const PROPOSAL_INTENT_VERSION: u8 = 1;
const PROPOSAL_INTENT_BYTES: usize = 1 + PROPOSAL_BODY_BYTES;
const PROPOSAL_SLOT_KEY_BYTES: usize = 4 + 48 + 2 + 48 + 8 + 8;
const HANDOFF_VOTE_SLOT_PREFIX: u8 = b'V';
const HANDOFF_VOTE_INTENT_VERSION: u8 = 1;
const HANDOFF_VOTE_INTENT_BYTES: usize = 1 + VOTE_BODY_BYTES;
// Key fingerprint, chain ID and target height form one safety slot.
const HANDOFF_SIGNER_SLOT_KEY_BYTES: usize = 1 + 48 + 48 + 8;

const OUTBOX_STATE_KEY: [u8; 1] = [0];
const OUTBOX_RECORD_PREFIX: u8 = 1;
const OUTBOX_INDEX_PREFIX: u8 = 2;
const OUTBOX_STATE_VERSION: u8 = 1;
const OUTBOX_STATE_BYTES: usize = 1 + 8 + 2 + 4;
const OUTBOX_RECORD_VERSION: u8 = 1;
const OUTBOX_RECORD_HEADER_BYTES: usize = 1 + 1 + 48 + 8 + 8 + 48 + 4;
const OUTBOX_RECORD_KEY_BYTES: usize = 1 + 8;
const OUTBOX_INDEX_KEY_BYTES: usize = 1 + 48;
const PROPOSAL_OUTBOX_ID_DOMAIN: &[u8] = b"TRAI_VALIDATOR_PROPOSAL_OUTBOX_V1";
const VOTE_OUTBOX_ID_DOMAIN: &[u8] = b"TRAI_VALIDATOR_VOTE_OUTBOX_V1";
const CERTIFICATE_OUTBOX_ID_DOMAIN: &[u8] = b"TRAI_VALIDATOR_CERTIFICATE_OUTBOX_V1";
const HANDOFF_VOTE_OUTBOX_ID_DOMAIN: &[u8] = b"TRAI_VALIDATOR_HANDOFF_VOTE_OUTBOX_V1";
const HANDOFF_CERTIFICATE_OUTBOX_ID_DOMAIN: &[u8] = b"TRAI_VALIDATOR_HANDOFF_CERTIFICATE_OUTBOX_V1";

/// Classifies a complete public consensus envelope retained for retransmission.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum ValidatorOutboundClass {
    Proposal = 1,
    Vote = 2,
    Certificate = 3,
    HandoffVote = 5,
    HandoffCertificate = 6,
}

/// Identifies one proposer slot without naming its candidate.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ProposalIntentSlot {
    protocol_version: u16,
    validator_set_id: Hash384,
    height: u64,
    view: u64,
}

/// A complete public consensus envelope. Signing keys never belong in this record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatorOutboundMessage {
    class: ValidatorOutboundClass,
    chain_id: Hash384,
    target_height: u64,
    target_view: u64,
    dedup_id: Hash384,
    payload: Vec<u8>,
}

/// One retained message in durable send order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatorOutboxEntry {
    sequence: u64,
    message: ValidatorOutboundMessage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OutboxState {
    next_sequence: u64,
    pending: u16,
    pending_bytes: u32,
}

#[derive(Debug, Error)]
pub enum ValidatorJournalError {
    #[error("validator journal lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error(transparent)]
    SignerSafety(#[from] SignerSafetyStoreError),
    #[error("validator journal entry targets another chain")]
    WrongChain,
    #[error("local proposer already reserved this proposal slot for another body")]
    ProposalEquivocation,
    #[error("local proposer has no reservation for this proposal slot")]
    ProposalIntentMissing,
    #[error("stored proposal intent is malformed")]
    MalformedProposalIntent,
    #[error("stored proposal intent uses an unsupported version")]
    UnknownProposalIntent,
    #[error("stored prepared proposal is malformed")]
    MalformedPreparedProposal,
    #[error("stored prepared proposal uses an unsupported version")]
    UnknownPreparedProposal,
    #[error("prepared proposal envelope is invalid: {0}")]
    PreparedProposalEnvelope(tenrai_traidag::ProposalEnvelopeError),
    #[error("a prepared proposal slot already retains another envelope")]
    PreparedProposalConflict,
    #[error("prepared proposal retention exceeds its fixed capacity")]
    PreparedProposalLimit,
    #[error("prepared proposal clear limit is outside the supported range")]
    PreparedProposalClearLimit,
    #[error("handoff signer identity must not be zero")]
    ZeroHandoffSigner,
    #[error("local signer already reserved this handoff vote slot for another body")]
    HandoffVoteEquivocation,
    #[error("local signer has no reservation for this handoff vote body")]
    HandoffVoteIntentMissing,
    #[error("stored handoff vote intent is malformed")]
    MalformedHandoffVoteIntent,
    #[error("stored handoff vote intent uses an unsupported version")]
    UnknownHandoffVoteIntent,
    #[error("a handoff vote must use the handoff vote phase")]
    HandoffVotePhase,
    #[error(transparent)]
    HandoffDescriptor(#[from] tenrai_traidag::HandoffDescriptorError),
    #[error("validator outbound payload is empty")]
    EmptyOutboundPayload,
    #[error("validator outbound deduplication ID must not be zero")]
    ZeroOutboundMessageId,
    #[error("validator outbound payload exceeds its fixed byte limit")]
    OutboundPayloadLimit,
    #[error("validator outbound class is unknown")]
    UnknownOutboundClass,
    #[error("validator outbound class does not match its local signing action")]
    OutboundClassMismatch,
    #[error("validator outbound height or view does not match its local signing action")]
    OutboundContextMismatch,
    #[error("validator outbound deduplication ID does not match its local signing action")]
    OutboundIdMismatch,
    #[error("validator outbox state is malformed")]
    MalformedOutboxState,
    #[error("validator outbox is missing its durable state record")]
    MissingOutboxState,
    #[error("validator outbox record key is malformed")]
    MalformedOutboxKey,
    #[error("validator outbox record is malformed")]
    MalformedOutboxRecord,
    #[error("validator outbox record uses an unsupported version")]
    UnknownOutboxRecord,
    #[error("validator outbox index key is malformed")]
    MalformedOutboxIndexKey,
    #[error("validator outbox index value is malformed")]
    MalformedOutboxIndexValue,
    #[error("validator outbox record is missing its message index")]
    MissingOutboxIndex,
    #[error("validator outbox index does not match its record")]
    OutboxIndexMismatch,
    #[error("validator outbox contains duplicate message IDs")]
    DuplicateOutboxMessage,
    #[error("validator outbox count does not match its records")]
    OutboxCountMismatch,
    #[error("validator outbox exceeds its fixed record capacity")]
    OutboxOverflow,
    #[error("validator outbox exceeds its fixed byte budget")]
    OutboxByteLimit,
    #[error("validator outbox is full")]
    OutboxFull,
    #[error("validator outbox sequence space is exhausted")]
    SequenceExhausted,
    #[error("validator outbox page limit must be between one and {MAX_VALIDATOR_OUTBOX_PAGE}")]
    PageLimit,
    #[error("validator outbox prune limit must be between one and {MAX_VALIDATOR_OUTBOX_PAGE}")]
    PruneLimit,
}

impl ValidatorOutboundClass {
    fn from_byte(value: u8) -> Result<Self, ValidatorJournalError> {
        match value {
            1 => Ok(Self::Proposal),
            2 => Ok(Self::Vote),
            3 => Ok(Self::Certificate),
            5 => Ok(Self::HandoffVote),
            6 => Ok(Self::HandoffCertificate),
            _ => Err(ValidatorJournalError::UnknownOutboundClass),
        }
    }
}

impl ProposalIntentSlot {
    pub const fn new(
        protocol_version: u16,
        validator_set_id: Hash384,
        height: u64,
        view: u64,
    ) -> Self {
        Self {
            protocol_version,
            validator_set_id,
            height,
            view,
        }
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn validator_set_id(self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn height(self) -> u64 {
        self.height
    }

    pub const fn view(self) -> u64 {
        self.view
    }
}

pub fn validator_proposal_outbound_id(proposer_index: u32, body: ProposalBody) -> Hash384 {
    let index = proposer_index.to_be_bytes();
    let body = body.encode();
    sha384_domain_hash(PROPOSAL_OUTBOX_ID_DOMAIN, &[&index, &body])
}

pub fn validator_vote_outbound_id(signer_index: u32, body: VoteBody) -> Hash384 {
    let index = signer_index.to_be_bytes();
    let body = body.encode();
    sha384_domain_hash(VOTE_OUTBOX_ID_DOMAIN, &[&index, &body])
}

pub fn validator_certificate_outbound_id(body: VoteBody) -> Hash384 {
    let body = body.encode();
    sha384_domain_hash(CERTIFICATE_OUTBOX_ID_DOMAIN, &[&body])
}

pub fn validator_handoff_vote_outbound_id(signer_index: u32, body: VoteBody) -> Hash384 {
    let index = signer_index.to_be_bytes();
    let body = body.encode();
    sha384_domain_hash(HANDOFF_VOTE_OUTBOX_ID_DOMAIN, &[&index, &body])
}

pub fn validator_handoff_certificate_outbound_id(descriptor: HandoffDescriptor) -> Hash384 {
    let descriptor = descriptor.encode();
    sha384_domain_hash(HANDOFF_CERTIFICATE_OUTBOX_ID_DOMAIN, &[&descriptor])
}

impl ValidatorOutboundMessage {
    pub fn new(
        class: ValidatorOutboundClass,
        chain_id: Hash384,
        target_height: u64,
        target_view: u64,
        dedup_id: Hash384,
        payload: Vec<u8>,
    ) -> Result<Self, ValidatorJournalError> {
        if payload.is_empty() {
            return Err(ValidatorJournalError::EmptyOutboundPayload);
        }
        if payload.len() > MAX_VALIDATOR_OUTBOUND_PAYLOAD_BYTES {
            return Err(ValidatorJournalError::OutboundPayloadLimit);
        }
        if dedup_id == Hash384::ZERO {
            return Err(ValidatorJournalError::ZeroOutboundMessageId);
        }
        Ok(Self {
            class,
            chain_id,
            target_height,
            target_view,
            dedup_id,
            payload,
        })
    }

    pub const fn class(&self) -> ValidatorOutboundClass {
        self.class
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub const fn target_height(&self) -> u64 {
        self.target_height
    }

    pub const fn target_view(&self) -> u64 {
        self.target_view
    }

    pub const fn dedup_id(&self) -> Hash384 {
        self.dedup_id
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    fn encode_record(&self) -> Vec<u8> {
        let mut record = Vec::with_capacity(OUTBOX_RECORD_HEADER_BYTES + self.payload.len());
        record.push(OUTBOX_RECORD_VERSION);
        record.push(self.class as u8);
        record.extend_from_slice(self.chain_id.as_bytes());
        record.extend_from_slice(&self.target_height.to_be_bytes());
        record.extend_from_slice(&self.target_view.to_be_bytes());
        record.extend_from_slice(self.dedup_id.as_bytes());
        record.extend_from_slice(
            &u32::try_from(self.payload.len())
                .expect("bounded outbound payload fits u32")
                .to_be_bytes(),
        );
        record.extend_from_slice(&self.payload);
        record
    }

    fn decode_record(bytes: &[u8]) -> Result<Self, ValidatorJournalError> {
        if bytes.len() < OUTBOX_RECORD_HEADER_BYTES {
            return Err(ValidatorJournalError::MalformedOutboxRecord);
        }
        if bytes[0] != OUTBOX_RECORD_VERSION {
            return Err(ValidatorJournalError::UnknownOutboxRecord);
        }
        let class = ValidatorOutboundClass::from_byte(bytes[1])?;
        let chain_id = Hash384(bytes[2..50].try_into().expect("fixed outbox record header"));
        let target_height = u64::from_be_bytes(
            bytes[50..58]
                .try_into()
                .expect("fixed outbox record header"),
        );
        let target_view = u64::from_be_bytes(
            bytes[58..66]
                .try_into()
                .expect("fixed outbox record header"),
        );
        let dedup_id = Hash384(
            bytes[66..114]
                .try_into()
                .expect("fixed outbox record header"),
        );
        let payload_len = u32::from_be_bytes(
            bytes[114..OUTBOX_RECORD_HEADER_BYTES]
                .try_into()
                .expect("fixed outbox record header"),
        );
        let payload_len = usize::try_from(payload_len).expect("u32 always fits usize");
        if payload_len > MAX_VALIDATOR_OUTBOUND_PAYLOAD_BYTES
            || bytes.len() != OUTBOX_RECORD_HEADER_BYTES + payload_len
        {
            return Err(ValidatorJournalError::MalformedOutboxRecord);
        }
        Self::new(
            class,
            chain_id,
            target_height,
            target_view,
            dedup_id,
            bytes[OUTBOX_RECORD_HEADER_BYTES..].to_vec(),
        )
    }
}

impl ValidatorOutboxEntry {
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub const fn message(&self) -> &ValidatorOutboundMessage {
        &self.message
    }

    pub fn into_message(self) -> ValidatorOutboundMessage {
        self.message
    }
}

impl OutboxState {
    const fn empty() -> Self {
        Self {
            next_sequence: 0,
            pending: 0,
            pending_bytes: 0,
        }
    }

    fn encode(self) -> [u8; OUTBOX_STATE_BYTES] {
        let mut bytes = [0; OUTBOX_STATE_BYTES];
        bytes[0] = OUTBOX_STATE_VERSION;
        bytes[1..9].copy_from_slice(&self.next_sequence.to_be_bytes());
        bytes[9..11].copy_from_slice(&self.pending.to_be_bytes());
        bytes[11..].copy_from_slice(&self.pending_bytes.to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, ValidatorJournalError> {
        let bytes: &[u8; OUTBOX_STATE_BYTES] = bytes
            .try_into()
            .map_err(|_| ValidatorJournalError::MalformedOutboxState)?;
        if bytes[0] != OUTBOX_STATE_VERSION {
            return Err(ValidatorJournalError::MalformedOutboxState);
        }
        let pending = u16::from_be_bytes(bytes[9..11].try_into().expect("fixed outbox state"));
        if usize::from(pending) > MAX_VALIDATOR_OUTBOX_MESSAGES {
            return Err(ValidatorJournalError::OutboxOverflow);
        }
        let pending_bytes = u32::from_be_bytes(bytes[11..].try_into().expect("fixed outbox state"));
        if usize::try_from(pending_bytes).expect("u32 always fits usize")
            > MAX_VALIDATOR_OUTBOX_BYTES
        {
            return Err(ValidatorJournalError::OutboxByteLimit);
        }
        Ok(Self {
            next_sequence: u64::from_be_bytes(bytes[1..9].try_into().expect("fixed outbox state")),
            pending,
            pending_bytes,
        })
    }
}
