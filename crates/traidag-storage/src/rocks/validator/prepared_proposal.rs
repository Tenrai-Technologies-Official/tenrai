use super::{TraiDagStore, ValidatorJournalError, schema};
use rocksdb::{IteratorMode, WriteBatch};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{ProposalBody, ProposalEnvelope, ProposalEnvelopeLimits};

pub const MAX_VALIDATOR_PREPARED_PROPOSALS: usize = 64;

const PREPARED_PROPOSAL_RECORD_VERSION: u8 = 1;
const PREPARED_PROPOSAL_KEY_BYTES: usize = 48 + 2 + 48 + 8 + 8;
const PREPARED_PROPOSAL_RECORD_HEADER_BYTES: usize = 1 + 48 + 2 + 48 + 8 + 8 + 48 + 4;
const PREPARED_PROPOSAL_DIGEST_DOMAIN: &[u8] = b"TRAI_VALIDATOR_PREPARED_PROPOSAL_V1";

/// Identifies one prepared proposal slot without naming its candidate.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PreparedProposalSlot {
    protocol_version: u16,
    validator_set_id: Hash384,
    height: u64,
    view: u64,
}

struct StoredPreparedProposal {
    key: [u8; PREPARED_PROPOSAL_KEY_BYTES],
    slot: PreparedProposalSlot,
    envelope: ProposalEnvelope,
}

impl PreparedProposalSlot {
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

    pub const fn from_body(body: ProposalBody) -> Self {
        Self::new(
            body.protocol_version(),
            body.validator_set_id(),
            body.height(),
            body.view(),
        )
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

impl TraiDagStore {
    /// Retains a fully validated proposal until its height is finalized.
    pub fn record_prepared_proposal(
        &self,
        envelope: &ProposalEnvelope,
        limits: ProposalEnvelopeLimits,
    ) -> Result<(), ValidatorJournalError> {
        let body = envelope.proposal().body();
        if body.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }

        let encoded = envelope
            .encode()
            .map_err(ValidatorJournalError::PreparedProposalEnvelope)?;
        let decoded = ProposalEnvelope::from_bytes(&encoded, limits)
            .map_err(ValidatorJournalError::PreparedProposalEnvelope)?;
        if decoded != *envelope {
            return Err(ValidatorJournalError::MalformedPreparedProposal);
        }

        let slot = PreparedProposalSlot::from_body(body);
        let key = prepared_proposal_key(self.identity.chain_id(), slot);
        let record = prepared_proposal_record(self.identity.chain_id(), slot, &encoded)?;
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_VALIDATOR_PREPARED_PROPOSAL)?;

        if let Some(existing) = self.db.get_cf(&column, key)? {
            let existing =
                decode_prepared_proposal(self.identity.chain_id(), key, &existing, limits)?;
            return (existing.envelope == *envelope)
                .then_some(())
                .ok_or(ValidatorJournalError::PreparedProposalConflict);
        }

        if self.load_prepared_proposals(&column, limits)?.len() >= MAX_VALIDATOR_PREPARED_PROPOSALS
        {
            return Err(ValidatorJournalError::PreparedProposalLimit);
        }

        let mut batch = WriteBatch::default();
        batch.put_cf(&column, key, record);
        self.write_logged(batch)?;
        Ok(())
    }

    /// Loads the validated envelope retained for a restart of this slot.
    pub fn prepared_proposal(
        &self,
        slot: PreparedProposalSlot,
        limits: ProposalEnvelopeLimits,
    ) -> Result<Option<ProposalEnvelope>, ValidatorJournalError> {
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_VALIDATOR_PREPARED_PROPOSAL)?;
        let key = prepared_proposal_key(self.identity.chain_id(), slot);
        let Some(record) = self.db.get_cf(&column, key)? else {
            return Ok(None);
        };
        Ok(Some(
            decode_prepared_proposal(self.identity.chain_id(), key, &record, limits)?.envelope,
        ))
    }

    /// Removes all prepared proposals for a finalized height in one write.
    pub fn clear_prepared_proposals_for_height(
        &self,
        height: u64,
        maximum_records: usize,
        limits: ProposalEnvelopeLimits,
    ) -> Result<usize, ValidatorJournalError> {
        if maximum_records == 0 || maximum_records > MAX_VALIDATOR_PREPARED_PROPOSALS {
            return Err(ValidatorJournalError::PreparedProposalClearLimit);
        }

        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_VALIDATOR_PREPARED_PROPOSAL)?;
        let prepared = self.load_prepared_proposals(&column, limits)?;
        let selected: Vec<_> = prepared
            .into_iter()
            .filter(|entry| entry.slot.height() == height)
            .collect();
        if selected.len() > maximum_records {
            return Err(ValidatorJournalError::PreparedProposalClearLimit);
        }
        if selected.is_empty() {
            return Ok(0);
        }

        let mut batch = WriteBatch::default();
        for entry in &selected {
            batch.delete_cf(&column, entry.key);
        }
        self.write_logged(batch)?;
        Ok(selected.len())
    }

    /// Removes obsolete prepared proposals from an unfinished finality height.
    pub fn prune_prepared_proposals_before_view(
        &self,
        height: u64,
        exclusive_view: u64,
        keep_view: Option<u64>,
        maximum_records: usize,
        limits: ProposalEnvelopeLimits,
    ) -> Result<usize, ValidatorJournalError> {
        if maximum_records == 0 || maximum_records > MAX_VALIDATOR_PREPARED_PROPOSALS {
            return Err(ValidatorJournalError::PreparedProposalClearLimit);
        }

        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_VALIDATOR_PREPARED_PROPOSAL)?;
        let selected: Vec<_> = self
            .load_prepared_proposals(&column, limits)?
            .into_iter()
            .filter(|entry| {
                entry.slot.height() == height
                    && entry.slot.view() < exclusive_view
                    && Some(entry.slot.view()) != keep_view
            })
            .take(maximum_records)
            .collect();
        if selected.is_empty() {
            return Ok(0);
        }

        let mut batch = WriteBatch::default();
        for entry in &selected {
            batch.delete_cf(&column, entry.key);
        }
        self.write_logged(batch)?;
        Ok(selected.len())
    }

    fn load_prepared_proposals(
        &self,
        column: &std::sync::Arc<rocksdb::BoundColumnFamily<'_>>,
        limits: ProposalEnvelopeLimits,
    ) -> Result<Vec<StoredPreparedProposal>, ValidatorJournalError> {
        let mut entries = Vec::new();
        for item in self.db.iterator_cf(column, IteratorMode::Start) {
            let (key, value) = item?;
            let key: [u8; PREPARED_PROPOSAL_KEY_BYTES] = key
                .as_ref()
                .try_into()
                .map_err(|_| ValidatorJournalError::MalformedPreparedProposal)?;
            entries.push(decode_prepared_proposal(
                self.identity.chain_id(),
                key,
                &value,
                limits,
            )?);
            if entries.len() > MAX_VALIDATOR_PREPARED_PROPOSALS {
                return Err(ValidatorJournalError::PreparedProposalLimit);
            }
        }
        Ok(entries)
    }
}

fn prepared_proposal_key(
    chain_id: Hash384,
    slot: PreparedProposalSlot,
) -> [u8; PREPARED_PROPOSAL_KEY_BYTES] {
    let mut key = [0; PREPARED_PROPOSAL_KEY_BYTES];
    let mut offset = 0;
    write(&mut key, &mut offset, chain_id.as_bytes());
    write(
        &mut key,
        &mut offset,
        &slot.protocol_version().to_be_bytes(),
    );
    write(&mut key, &mut offset, slot.validator_set_id().as_bytes());
    write(&mut key, &mut offset, &slot.height().to_be_bytes());
    write(&mut key, &mut offset, &slot.view().to_be_bytes());
    debug_assert_eq!(offset, PREPARED_PROPOSAL_KEY_BYTES);
    key
}

fn prepared_proposal_record(
    chain_id: Hash384,
    slot: PreparedProposalSlot,
    encoded: &[u8],
) -> Result<Vec<u8>, ValidatorJournalError> {
    let digest = prepared_proposal_digest(encoded);
    let capacity = PREPARED_PROPOSAL_RECORD_HEADER_BYTES
        .checked_add(encoded.len())
        .ok_or(ValidatorJournalError::PreparedProposalEnvelope(
            tenrai_traidag::ProposalEnvelopeError::EnvelopeLimit,
        ))?;
    let encoded_len = u32::try_from(encoded.len()).map_err(|_| {
        ValidatorJournalError::PreparedProposalEnvelope(
            tenrai_traidag::ProposalEnvelopeError::EnvelopeLimit,
        )
    })?;
    let mut record = Vec::new();
    record.try_reserve_exact(capacity).map_err(|_| {
        ValidatorJournalError::PreparedProposalEnvelope(
            tenrai_traidag::ProposalEnvelopeError::EnvelopeLimit,
        )
    })?;
    record.push(PREPARED_PROPOSAL_RECORD_VERSION);
    record.extend_from_slice(chain_id.as_bytes());
    record.extend_from_slice(&slot.protocol_version().to_be_bytes());
    record.extend_from_slice(slot.validator_set_id().as_bytes());
    record.extend_from_slice(&slot.height().to_be_bytes());
    record.extend_from_slice(&slot.view().to_be_bytes());
    record.extend_from_slice(digest.as_bytes());
    record.extend_from_slice(&encoded_len.to_be_bytes());
    record.extend_from_slice(encoded);
    Ok(record)
}

fn decode_prepared_proposal(
    expected_chain_id: Hash384,
    key: [u8; PREPARED_PROPOSAL_KEY_BYTES],
    bytes: &[u8],
    limits: ProposalEnvelopeLimits,
) -> Result<StoredPreparedProposal, ValidatorJournalError> {
    if bytes.len() < PREPARED_PROPOSAL_RECORD_HEADER_BYTES {
        return Err(ValidatorJournalError::MalformedPreparedProposal);
    }
    if bytes[0] != PREPARED_PROPOSAL_RECORD_VERSION {
        return Err(ValidatorJournalError::UnknownPreparedProposal);
    }

    let chain_id = Hash384(
        bytes[1..49]
            .try_into()
            .expect("fixed prepared proposal header"),
    );
    let protocol_version = u16::from_be_bytes(
        bytes[49..51]
            .try_into()
            .expect("fixed prepared proposal header"),
    );
    let validator_set_id = Hash384(
        bytes[51..99]
            .try_into()
            .expect("fixed prepared proposal header"),
    );
    let height = u64::from_be_bytes(
        bytes[99..107]
            .try_into()
            .expect("fixed prepared proposal header"),
    );
    let view = u64::from_be_bytes(
        bytes[107..115]
            .try_into()
            .expect("fixed prepared proposal header"),
    );
    let digest = Hash384(
        bytes[115..163]
            .try_into()
            .expect("fixed prepared proposal header"),
    );
    let encoded_len = u32::from_be_bytes(
        bytes[163..PREPARED_PROPOSAL_RECORD_HEADER_BYTES]
            .try_into()
            .expect("fixed prepared proposal header"),
    );
    let encoded_len = usize::try_from(encoded_len).expect("u32 always fits usize");
    let record_len = PREPARED_PROPOSAL_RECORD_HEADER_BYTES
        .checked_add(encoded_len)
        .ok_or(ValidatorJournalError::MalformedPreparedProposal)?;
    if encoded_len
        > limits
            .max_encoded_bytes()
            .map_err(ValidatorJournalError::PreparedProposalEnvelope)?
        || bytes.len() != record_len
    {
        return Err(ValidatorJournalError::MalformedPreparedProposal);
    }

    let slot = PreparedProposalSlot::new(protocol_version, validator_set_id, height, view);
    if chain_id != expected_chain_id || key != prepared_proposal_key(chain_id, slot) {
        return Err(ValidatorJournalError::MalformedPreparedProposal);
    }
    let encoded = &bytes[PREPARED_PROPOSAL_RECORD_HEADER_BYTES..];
    if digest != prepared_proposal_digest(encoded) {
        return Err(ValidatorJournalError::MalformedPreparedProposal);
    }
    let envelope = ProposalEnvelope::from_bytes(encoded, limits)
        .map_err(|_| ValidatorJournalError::MalformedPreparedProposal)?;
    let body = envelope.proposal().body();
    if body.chain_id() != chain_id || PreparedProposalSlot::from_body(body) != slot {
        return Err(ValidatorJournalError::MalformedPreparedProposal);
    }
    if envelope
        .encode()
        .map_err(ValidatorJournalError::PreparedProposalEnvelope)?
        != encoded
    {
        return Err(ValidatorJournalError::MalformedPreparedProposal);
    }
    Ok(StoredPreparedProposal {
        key,
        slot,
        envelope,
    })
}

fn prepared_proposal_digest(encoded: &[u8]) -> Hash384 {
    sha384_domain_hash(PREPARED_PROPOSAL_DIGEST_DOMAIN, &[encoded])
}

fn write(target: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let end = offset
        .checked_add(bytes.len())
        .expect("fixed prepared-proposal key length");
    target[*offset..end].copy_from_slice(bytes);
    *offset = end;
}
