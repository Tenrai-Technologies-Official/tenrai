use super::*;

impl TraiDagStore {
    pub(super) fn require_outbound_context(
        &self,
        class: ValidatorOutboundClass,
        height: u64,
        view: u64,
        dedup_id: Hash384,
        message: &ValidatorOutboundMessage,
    ) -> Result<(), ValidatorJournalError> {
        if message.class() != class {
            return Err(ValidatorJournalError::OutboundClassMismatch);
        }
        if message.target_height() != height || message.target_view() != view {
            return Err(ValidatorJournalError::OutboundContextMismatch);
        }
        if message.dedup_id() != dedup_id {
            return Err(ValidatorJournalError::OutboundIdMismatch);
        }
        Ok(())
    }

    pub(super) fn stage_proposal_body_reservation(
        &self,
        batch: &mut WriteBatch,
        proposer_index: u32,
        body: ProposalBody,
    ) -> Result<bool, ValidatorJournalError> {
        if body.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }
        let column = self.cf(schema::CF_PROPOSER_SAFETY)?;
        let key = proposal_slot_key(proposer_index, body);
        match self.db.get_cf(&column, key)? {
            None => {
                batch.put_cf(&column, key, proposal_intent_record(body));
                Ok(true)
            }
            Some(bytes) if decode_proposal_intent(&bytes)? == body => Ok(false),
            Some(_) => Err(ValidatorJournalError::ProposalEquivocation),
        }
    }

    pub(super) fn stage_handoff_vote_reservation(
        &self,
        batch: &mut WriteBatch,
        signer_id: Hash384,
        body: VoteBody,
    ) -> Result<bool, ValidatorJournalError> {
        if body.phase() != VotePhase::Handoff {
            return Err(ValidatorJournalError::HandoffVotePhase);
        }
        if body.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let key = handoff_signer_slot_key(
            HANDOFF_VOTE_SLOT_PREFIX,
            signer_id,
            body.chain_id(),
            body.height(),
        )?;
        match self.db.get_cf(&column, key)? {
            None => {
                batch.put_cf(&column, key, handoff_vote_intent_record(body));
                Ok(true)
            }
            Some(bytes) if decode_handoff_vote_intent(&bytes)? == body => Ok(false),
            Some(_) => Err(ValidatorJournalError::HandoffVoteEquivocation),
        }
    }

    pub(super) fn require_proposal_body_reservation(
        &self,
        proposer_index: u32,
        body: ProposalBody,
    ) -> Result<(), ValidatorJournalError> {
        if body.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }
        let column = self.cf(schema::CF_PROPOSER_SAFETY)?;
        match self
            .db
            .get_cf(&column, proposal_slot_key(proposer_index, body))?
        {
            Some(bytes) if decode_proposal_intent(&bytes)? == body => Ok(()),
            Some(_) => Err(ValidatorJournalError::ProposalEquivocation),
            None => Err(ValidatorJournalError::ProposalIntentMissing),
        }
    }

    pub(super) fn require_handoff_vote_reservation(
        &self,
        signer_id: Hash384,
        body: VoteBody,
    ) -> Result<(), ValidatorJournalError> {
        if body.phase() != VotePhase::Handoff {
            return Err(ValidatorJournalError::HandoffVotePhase);
        }
        if body.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let key = handoff_signer_slot_key(
            HANDOFF_VOTE_SLOT_PREFIX,
            signer_id,
            body.chain_id(),
            body.height(),
        )?;
        match self.db.get_cf(&column, key)? {
            Some(bytes) if decode_handoff_vote_intent(&bytes)? == body => Ok(()),
            Some(_) => Err(ValidatorJournalError::HandoffVoteEquivocation),
            None => Err(ValidatorJournalError::HandoffVoteIntentMissing),
        }
    }

    pub(super) fn stage_validator_outbound(
        &self,
        batch: &mut WriteBatch,
        message: ValidatorOutboundMessage,
        capacity: usize,
    ) -> Result<(ValidatorOutboxEntry, bool), ValidatorJournalError> {
        if message.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }
        let column = self.cf(schema::CF_VALIDATOR_OUTBOX)?;
        let entries = self.load_outbox(&column)?;
        let message_id = message.dedup_id();
        if let Some(existing) = entries
            .into_iter()
            .find(|entry| entry.message.dedup_id() == message_id)
        {
            return Ok((existing, false));
        }

        let state = self.read_outbox_state(&column)?;
        if usize::from(state.pending) >= capacity {
            return Err(ValidatorJournalError::OutboxFull);
        }
        let record = message.encode_record();
        let record_bytes = u32::try_from(record.len()).expect("outbox record fits u32");
        let pending_bytes = state
            .pending_bytes
            .checked_add(record_bytes)
            .ok_or(ValidatorJournalError::OutboxByteLimit)?;
        if usize::try_from(pending_bytes).expect("u32 always fits usize")
            > MAX_VALIDATOR_OUTBOX_BYTES
        {
            return Err(ValidatorJournalError::OutboxByteLimit);
        }
        let next_sequence = state
            .next_sequence
            .checked_add(1)
            .ok_or(ValidatorJournalError::SequenceExhausted)?;
        let updated = OutboxState {
            next_sequence,
            pending: state.pending + 1,
            pending_bytes,
        };
        let entry = ValidatorOutboxEntry {
            sequence: state.next_sequence,
            message,
        };
        batch.put_cf(&column, outbox_record_key(entry.sequence), record);
        batch.put_cf(
            &column,
            outbox_index_key(message_id),
            entry.sequence.to_be_bytes(),
        );
        batch.put_cf(&column, OUTBOX_STATE_KEY, updated.encode());
        Ok((entry, true))
    }

    pub(super) fn read_outbox_state(
        &self,
        column: &std::sync::Arc<rocksdb::BoundColumnFamily<'_>>,
    ) -> Result<OutboxState, ValidatorJournalError> {
        match self.db.get_cf(column, OUTBOX_STATE_KEY)? {
            Some(bytes) => OutboxState::decode(&bytes),
            None if self
                .db
                .iterator_cf(column, IteratorMode::Start)
                .next()
                .is_none() =>
            {
                Ok(OutboxState::empty())
            }
            None => Err(ValidatorJournalError::MissingOutboxState),
        }
    }

    pub(super) fn load_outbox(
        &self,
        column: &std::sync::Arc<rocksdb::BoundColumnFamily<'_>>,
    ) -> Result<Vec<ValidatorOutboxEntry>, ValidatorJournalError> {
        let state = self.read_outbox_state(column)?;
        let prefix = [OUTBOX_RECORD_PREFIX];
        let mut entries = Vec::with_capacity(usize::from(state.pending));
        let mut message_ids = BTreeSet::new();
        let mut stored_bytes = 0_u32;
        for item in self
            .db
            .iterator_cf(column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = item?;
            if !key.starts_with(&prefix) {
                break;
            }
            let sequence = outbox_sequence_from_key(&key)?;
            let message = ValidatorOutboundMessage::decode_record(&value)?;
            stored_bytes = stored_bytes
                .checked_add(u32::try_from(value.len()).expect("outbox record fits u32"))
                .ok_or(ValidatorJournalError::OutboxByteLimit)?;
            if usize::try_from(stored_bytes).expect("u32 always fits usize")
                > MAX_VALIDATOR_OUTBOX_BYTES
            {
                return Err(ValidatorJournalError::OutboxByteLimit);
            }
            let message_id = message.dedup_id();
            if !message_ids.insert(message_id) {
                return Err(ValidatorJournalError::DuplicateOutboxMessage);
            }
            let index = self
                .db
                .get_cf(column, outbox_index_key(message_id))?
                .ok_or(ValidatorJournalError::MissingOutboxIndex)?;
            if outbox_sequence_from_index(&index)? != sequence {
                return Err(ValidatorJournalError::OutboxIndexMismatch);
            }
            entries.push(ValidatorOutboxEntry { sequence, message });
            if entries.len() > MAX_VALIDATOR_OUTBOX_MESSAGES {
                return Err(ValidatorJournalError::OutboxOverflow);
            }
        }
        if entries.len() != usize::from(state.pending) || stored_bytes != state.pending_bytes {
            return Err(ValidatorJournalError::OutboxCountMismatch);
        }

        let mut indexes = BTreeMap::new();
        let prefix = [OUTBOX_INDEX_PREFIX];
        for item in self
            .db
            .iterator_cf(column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = item?;
            if !key.starts_with(&prefix) {
                break;
            }
            let message_id = outbox_message_id_from_index_key(&key)?;
            let sequence = outbox_sequence_from_index(&value)?;
            if indexes.insert(message_id, sequence).is_some() {
                return Err(ValidatorJournalError::OutboxIndexMismatch);
            }
            if indexes.len() > MAX_VALIDATOR_OUTBOX_MESSAGES {
                return Err(ValidatorJournalError::OutboxOverflow);
            }
        }
        if indexes.len() != entries.len()
            || entries
                .iter()
                .any(|entry| indexes.get(&entry.message.dedup_id()) != Some(&entry.sequence))
        {
            return Err(ValidatorJournalError::OutboxIndexMismatch);
        }
        Ok(entries)
    }
}

pub(super) fn proposal_slot_key(
    proposer_index: u32,
    body: ProposalBody,
) -> [u8; PROPOSAL_SLOT_KEY_BYTES] {
    proposal_slot_key_from_parts(
        proposer_index,
        body.chain_id(),
        body.protocol_version(),
        body.validator_set_id(),
        body.height(),
        body.view(),
    )
}

pub(super) fn proposal_intent_prefix(
    proposer_index: u32,
    context: RoundContext,
    validator_set_id: Hash384,
) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(PROPOSAL_SLOT_KEY_BYTES - 8);
    prefix.extend_from_slice(&proposer_index.to_be_bytes());
    prefix.extend_from_slice(context.chain_id().as_bytes());
    prefix.extend_from_slice(&context.protocol_version().to_be_bytes());
    prefix.extend_from_slice(validator_set_id.as_bytes());
    prefix.extend_from_slice(&context.height().to_be_bytes());
    prefix
}

fn handoff_signer_slot_key(
    prefix: u8,
    signer_id: Hash384,
    chain_id: Hash384,
    height: u64,
) -> Result<[u8; HANDOFF_SIGNER_SLOT_KEY_BYTES], ValidatorJournalError> {
    if signer_id == Hash384::ZERO {
        return Err(ValidatorJournalError::ZeroHandoffSigner);
    }
    let mut key = [0; HANDOFF_SIGNER_SLOT_KEY_BYTES];
    let mut offset = 0;
    write(&mut key, &mut offset, &[prefix]);
    write(&mut key, &mut offset, signer_id.as_bytes());
    write(&mut key, &mut offset, chain_id.as_bytes());
    write(&mut key, &mut offset, &height.to_be_bytes());
    debug_assert_eq!(offset, HANDOFF_SIGNER_SLOT_KEY_BYTES);
    Ok(key)
}

pub(super) fn proposal_slot_key_from_parts(
    proposer_index: u32,
    chain_id: Hash384,
    protocol_version: u16,
    validator_set_id: Hash384,
    height: u64,
    view: u64,
) -> [u8; PROPOSAL_SLOT_KEY_BYTES] {
    let mut key = [0; PROPOSAL_SLOT_KEY_BYTES];
    let mut offset = 0;
    write(&mut key, &mut offset, &proposer_index.to_be_bytes());
    write(&mut key, &mut offset, chain_id.as_bytes());
    write(&mut key, &mut offset, &protocol_version.to_be_bytes());
    write(&mut key, &mut offset, validator_set_id.as_bytes());
    write(&mut key, &mut offset, &height.to_be_bytes());
    write(&mut key, &mut offset, &view.to_be_bytes());
    debug_assert_eq!(offset, PROPOSAL_SLOT_KEY_BYTES);
    key
}

fn proposal_intent_record(body: ProposalBody) -> [u8; PROPOSAL_INTENT_BYTES] {
    let mut bytes = [0; PROPOSAL_INTENT_BYTES];
    bytes[0] = PROPOSAL_INTENT_VERSION;
    bytes[1..].copy_from_slice(&body.encode());
    bytes
}

pub(super) fn decode_proposal_intent(bytes: &[u8]) -> Result<ProposalBody, ValidatorJournalError> {
    if bytes.len() != PROPOSAL_INTENT_BYTES {
        return Err(ValidatorJournalError::MalformedProposalIntent);
    }
    if bytes[0] != PROPOSAL_INTENT_VERSION {
        return Err(ValidatorJournalError::UnknownProposalIntent);
    }
    ProposalBody::from_bytes(&bytes[1..])
        .map_err(|_| ValidatorJournalError::MalformedProposalIntent)
}

fn handoff_vote_intent_record(body: VoteBody) -> [u8; HANDOFF_VOTE_INTENT_BYTES] {
    let mut bytes = [0; HANDOFF_VOTE_INTENT_BYTES];
    bytes[0] = HANDOFF_VOTE_INTENT_VERSION;
    bytes[1..].copy_from_slice(&body.encode());
    bytes
}

fn decode_handoff_vote_intent(bytes: &[u8]) -> Result<VoteBody, ValidatorJournalError> {
    if bytes.len() != HANDOFF_VOTE_INTENT_BYTES {
        return Err(ValidatorJournalError::MalformedHandoffVoteIntent);
    }
    if bytes[0] != HANDOFF_VOTE_INTENT_VERSION {
        return Err(ValidatorJournalError::UnknownHandoffVoteIntent);
    }
    let body = VoteBody::from_bytes(&bytes[1..])
        .map_err(|_| ValidatorJournalError::MalformedHandoffVoteIntent)?;
    if body.phase() != VotePhase::Handoff || body.encode().as_slice() != &bytes[1..] {
        return Err(ValidatorJournalError::MalformedHandoffVoteIntent);
    }
    Ok(body)
}

pub(super) fn outbox_record_key(sequence: u64) -> [u8; OUTBOX_RECORD_KEY_BYTES] {
    let mut key = [0; OUTBOX_RECORD_KEY_BYTES];
    key[0] = OUTBOX_RECORD_PREFIX;
    key[1..].copy_from_slice(&sequence.to_be_bytes());
    key
}

pub(super) fn outbox_index_key(message_id: Hash384) -> [u8; OUTBOX_INDEX_KEY_BYTES] {
    let mut key = [0; OUTBOX_INDEX_KEY_BYTES];
    key[0] = OUTBOX_INDEX_PREFIX;
    key[1..].copy_from_slice(message_id.as_bytes());
    key
}

fn outbox_sequence_from_key(key: &[u8]) -> Result<u64, ValidatorJournalError> {
    let key: &[u8; OUTBOX_RECORD_KEY_BYTES] = key
        .try_into()
        .map_err(|_| ValidatorJournalError::MalformedOutboxKey)?;
    if key[0] != OUTBOX_RECORD_PREFIX {
        return Err(ValidatorJournalError::MalformedOutboxKey);
    }
    Ok(u64::from_be_bytes(
        key[1..].try_into().expect("fixed outbox record key"),
    ))
}

fn outbox_message_id_from_index_key(key: &[u8]) -> Result<Hash384, ValidatorJournalError> {
    let key: &[u8; OUTBOX_INDEX_KEY_BYTES] = key
        .try_into()
        .map_err(|_| ValidatorJournalError::MalformedOutboxIndexKey)?;
    if key[0] != OUTBOX_INDEX_PREFIX {
        return Err(ValidatorJournalError::MalformedOutboxIndexKey);
    }
    Ok(Hash384(
        key[1..].try_into().expect("fixed outbox index key"),
    ))
}

fn outbox_sequence_from_index(bytes: &[u8]) -> Result<u64, ValidatorJournalError> {
    let bytes: [u8; 8] = bytes
        .try_into()
        .map_err(|_| ValidatorJournalError::MalformedOutboxIndexValue)?;
    Ok(u64::from_be_bytes(bytes))
}

pub(super) fn write(target: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let end = offset
        .checked_add(bytes.len())
        .expect("fixed validator-journal key length");
    target[*offset..end].copy_from_slice(bytes);
    *offset = end;
}
