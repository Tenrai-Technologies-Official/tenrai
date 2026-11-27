use super::*;

impl TraiDagStore {
    /// Reserves one proposer slot before a proposal is signed.
    pub fn reserve_proposal_body(
        &self,
        proposer_index: u32,
        body: ProposalBody,
    ) -> Result<(), ValidatorJournalError> {
        if body.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }

        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let mut batch = WriteBatch::default();
        if self.stage_proposal_body_reservation(&mut batch, proposer_index, body)? {
            self.write_logged(batch)?;
        }
        Ok(())
    }

    /// Reserves one stable handoff-vote slot before a vote is signed.
    pub fn reserve_handoff_vote(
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

        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let mut batch = WriteBatch::default();
        if self.stage_handoff_vote_reservation(&mut batch, signer_id, body)? {
            self.write_logged(batch)?;
        }
        Ok(())
    }

    /// Loads a reserved proposal body for deterministic restart recovery.
    pub fn proposal_intent(
        &self,
        proposer_index: u32,
        slot: ProposalIntentSlot,
    ) -> Result<Option<ProposalBody>, ValidatorJournalError> {
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_PROPOSER_SAFETY)?;
        let key = proposal_slot_key_from_parts(
            proposer_index,
            self.identity.chain_id(),
            slot.protocol_version,
            slot.validator_set_id,
            slot.height,
            slot.view,
        );
        let Some(bytes) = self.db.get_cf(&column, key)? else {
            return Ok(None);
        };
        let body = decode_proposal_intent(&bytes)?;
        if body.chain_id() != self.identity.chain_id()
            || body.protocol_version() != slot.protocol_version
            || body.validator_set_id() != slot.validator_set_id
            || body.height() != slot.height
            || body.view() != slot.view
        {
            return Err(ValidatorJournalError::MalformedProposalIntent);
        }
        Ok(Some(body))
    }

    /// Prunes proposal reservations that predate a durable view checkpoint.
    pub fn prune_proposal_intents_before_view(
        &self,
        proposer_index: u32,
        context: RoundContext,
        validator_set_id: Hash384,
        exclusive_view: u64,
        maximum_records: usize,
    ) -> Result<usize, ValidatorJournalError> {
        if maximum_records == 0 || maximum_records > MAX_VALIDATOR_OUTBOX_PAGE {
            return Err(ValidatorJournalError::PruneLimit);
        }
        if context.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_PROPOSER_SAFETY)?;
        let prefix = proposal_intent_prefix(proposer_index, context, validator_set_id);
        let mut selected = Vec::new();
        for item in self
            .db
            .iterator_cf(&column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = item?;
            if !key.starts_with(&prefix) {
                break;
            }
            let key: [u8; PROPOSAL_SLOT_KEY_BYTES] = key
                .as_ref()
                .try_into()
                .map_err(|_| ValidatorJournalError::MalformedProposalIntent)?;
            let body = decode_proposal_intent(&value)?;
            if body.chain_id() != context.chain_id()
                || body.protocol_version() != context.protocol_version()
                || body.validator_set_id() != validator_set_id
                || body.height() != context.height()
            {
                return Err(ValidatorJournalError::MalformedProposalIntent);
            }
            if body.view() >= exclusive_view {
                break;
            }
            selected.push(key);
            if selected.len() >= maximum_records {
                break;
            }
        }
        if selected.is_empty() {
            return Ok(0);
        }
        let mut batch = WriteBatch::default();
        for key in &selected {
            batch.delete_cf(&column, key);
        }
        self.write_logged(batch)?;
        Ok(selected.len())
    }

    /// Removes proposer reservations once their cut is durably finalized.
    pub fn clear_proposal_intents_for_round(
        &self,
        proposer_index: u32,
        context: RoundContext,
        validator_set_id: Hash384,
        maximum_records: usize,
    ) -> Result<usize, ValidatorJournalError> {
        self.prune_proposal_intents_before_view(
            proposer_index,
            context,
            validator_set_id,
            u64::MAX,
            maximum_records,
        )
    }

    /// Stores an already-signed proposal envelope after its body was reserved.
    pub fn record_local_proposal(
        &self,
        proposer_index: u32,
        body: ProposalBody,
        message: ValidatorOutboundMessage,
    ) -> Result<ValidatorOutboxEntry, ValidatorJournalError> {
        self.record_local_proposal_with_capacity(
            proposer_index,
            body,
            message,
            MAX_VALIDATOR_OUTBOX_MESSAGES,
        )
    }

    /// Stores an already-signed vote envelope after its body was reserved.
    pub fn record_local_vote(
        &self,
        signer_index: u32,
        body: VoteBody,
        message: ValidatorOutboundMessage,
    ) -> Result<ValidatorOutboxEntry, ValidatorJournalError> {
        self.record_local_vote_with_capacity(
            signer_index,
            body,
            message,
            MAX_VALIDATOR_OUTBOX_MESSAGES,
        )
    }

    /// Stores a signed handoff vote only after its signer reservation is durable.
    pub fn record_local_handoff_vote(
        &self,
        signer_id: Hash384,
        signer_index: u32,
        body: VoteBody,
        message: ValidatorOutboundMessage,
    ) -> Result<ValidatorOutboxEntry, ValidatorJournalError> {
        if body.phase() != VotePhase::Handoff {
            return Err(ValidatorJournalError::HandoffVotePhase);
        }
        self.require_outbound_context(
            ValidatorOutboundClass::HandoffVote,
            body.height(),
            body.view(),
            validator_handoff_vote_outbound_id(signer_index, body),
            &message,
        )?;
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let mut batch = WriteBatch::default();
        self.require_handoff_vote_reservation(signer_id, body)?;
        let (entry, queued) =
            self.stage_validator_outbound(&mut batch, message, MAX_VALIDATOR_OUTBOX_MESSAGES)?;
        if queued {
            self.write_logged(batch)?;
        }
        Ok(entry)
    }

    /// Retains a complete certified envelope until finality makes it obsolete.
    pub fn record_certified_outbound(
        &self,
        body: VoteBody,
        message: ValidatorOutboundMessage,
    ) -> Result<ValidatorOutboxEntry, ValidatorJournalError> {
        if body.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }
        self.require_outbound_context(
            ValidatorOutboundClass::Certificate,
            body.height(),
            body.view(),
            validator_certificate_outbound_id(body),
            &message,
        )?;
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let mut batch = WriteBatch::default();
        let (entry, wrote) =
            self.stage_validator_outbound(&mut batch, message, MAX_VALIDATOR_OUTBOX_MESSAGES)?;
        if wrote {
            self.write_logged(batch)?;
        }
        Ok(entry)
    }

    /// Retains a validated handoff certificate until the activation cut is final.
    pub fn record_handoff_certificate(
        &self,
        descriptor: HandoffDescriptor,
        message: ValidatorOutboundMessage,
    ) -> Result<ValidatorOutboxEntry, ValidatorJournalError> {
        if descriptor.chain_id() != self.identity.chain_id() {
            return Err(ValidatorJournalError::WrongChain);
        }
        self.require_outbound_context(
            ValidatorOutboundClass::HandoffCertificate,
            descriptor.first_incoming_height()?,
            0,
            validator_handoff_certificate_outbound_id(descriptor),
            &message,
        )?;
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let mut batch = WriteBatch::default();
        let (entry, wrote) =
            self.stage_validator_outbound(&mut batch, message, MAX_VALIDATOR_OUTBOX_MESSAGES)?;
        if wrote {
            self.write_logged(batch)?;
        }
        Ok(entry)
    }

    /// Returns retained messages in durable send order.
    pub fn validator_outbox(
        &self,
        limit: usize,
    ) -> Result<Vec<ValidatorOutboxEntry>, ValidatorJournalError> {
        if limit == 0 || limit > MAX_VALIDATOR_OUTBOX_PAGE {
            return Err(ValidatorJournalError::PageLimit);
        }
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_VALIDATOR_OUTBOX)?;
        Ok(self.load_outbox(&column)?.into_iter().take(limit).collect())
    }

    /// Returns retained messages for one target cut height.
    pub fn validator_outbound_for_height(
        &self,
        height: u64,
        limit: usize,
    ) -> Result<Vec<ValidatorOutboxEntry>, ValidatorJournalError> {
        if limit == 0 || limit > MAX_VALIDATOR_OUTBOX_PAGE {
            return Err(ValidatorJournalError::PageLimit);
        }
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_VALIDATOR_OUTBOX)?;
        Ok(self
            .load_outbox(&column)?
            .into_iter()
            .filter(|entry| entry.message.target_height == height)
            .take(limit)
            .collect())
    }

    /// Returns every retained message for one target cut height.
    pub fn validator_outbound_for_height_all(
        &self,
        height: u64,
    ) -> Result<Vec<ValidatorOutboxEntry>, ValidatorJournalError> {
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_VALIDATOR_OUTBOX)?;
        Ok(self
            .load_outbox(&column)?
            .into_iter()
            .filter(|entry| entry.message.target_height == height)
            .collect())
    }

    /// Removes messages that target cuts strictly older than durable finality.
    pub fn prune_validator_outbound_before(
        &self,
        exclusive_height: u64,
        maximum_records: usize,
    ) -> Result<usize, ValidatorJournalError> {
        if maximum_records == 0 || maximum_records > MAX_VALIDATOR_OUTBOX_PAGE {
            return Err(ValidatorJournalError::PruneLimit);
        }
        if exclusive_height == 0 {
            return Ok(0);
        }
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_VALIDATOR_OUTBOX)?;
        let selected: Vec<_> = self
            .load_outbox(&column)?
            .into_iter()
            .filter(|entry| entry.message.target_height < exclusive_height)
            .take(maximum_records)
            .collect();
        if selected.is_empty() {
            return Ok(0);
        }

        let state = self.read_outbox_state(&column)?;
        let pending = state
            .pending
            .checked_sub(u16::try_from(selected.len()).expect("outbox prune page fits u16"))
            .ok_or(ValidatorJournalError::OutboxCountMismatch)?;
        let removed_bytes = selected.iter().try_fold(0_u32, |total, entry| {
            let bytes =
                u32::try_from(entry.message.encode_record().len()).expect("outbox record fits u32");
            total
                .checked_add(bytes)
                .ok_or(ValidatorJournalError::OutboxByteLimit)
        })?;
        let pending_bytes = state
            .pending_bytes
            .checked_sub(removed_bytes)
            .ok_or(ValidatorJournalError::OutboxCountMismatch)?;
        let next = OutboxState {
            next_sequence: state.next_sequence,
            pending,
            pending_bytes,
        };
        let mut batch = WriteBatch::default();
        for entry in &selected {
            batch.delete_cf(&column, outbox_record_key(entry.sequence));
            batch.delete_cf(&column, outbox_index_key(entry.message.dedup_id()));
        }
        batch.put_cf(&column, OUTBOX_STATE_KEY, next.encode());
        self.write_logged(batch)?;
        Ok(selected.len())
    }

    /// Removes obsolete retransmission records from an unfinished finality height.
    pub fn prune_validator_outbound_before_view(
        &self,
        height: u64,
        exclusive_view: u64,
        maximum_records: usize,
    ) -> Result<usize, ValidatorJournalError> {
        if maximum_records == 0 || maximum_records > MAX_VALIDATOR_OUTBOX_PAGE {
            return Err(ValidatorJournalError::PruneLimit);
        }
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let column = self.cf(schema::CF_VALIDATOR_OUTBOX)?;
        let selected: Vec<_> = self
            .load_outbox(&column)?
            .into_iter()
            .filter(|entry| {
                entry.message.target_height == height
                    && entry.message.target_view < exclusive_view
                    && matches!(
                        entry.message.class,
                        ValidatorOutboundClass::Proposal | ValidatorOutboundClass::Vote
                    )
            })
            .take(maximum_records)
            .collect();
        if selected.is_empty() {
            return Ok(0);
        }

        let state = self.read_outbox_state(&column)?;
        let pending = state
            .pending
            .checked_sub(u16::try_from(selected.len()).expect("outbox prune page fits u16"))
            .ok_or(ValidatorJournalError::OutboxCountMismatch)?;
        let removed_bytes = selected.iter().try_fold(0_u32, |total, entry| {
            let bytes =
                u32::try_from(entry.message.encode_record().len()).expect("outbox record fits u32");
            total
                .checked_add(bytes)
                .ok_or(ValidatorJournalError::OutboxByteLimit)
        })?;
        let pending_bytes = state
            .pending_bytes
            .checked_sub(removed_bytes)
            .ok_or(ValidatorJournalError::OutboxCountMismatch)?;
        let next = OutboxState {
            next_sequence: state.next_sequence,
            pending,
            pending_bytes,
        };
        let mut batch = WriteBatch::default();
        for entry in &selected {
            batch.delete_cf(&column, outbox_record_key(entry.sequence));
            batch.delete_cf(&column, outbox_index_key(entry.message.dedup_id()));
        }
        batch.put_cf(&column, OUTBOX_STATE_KEY, next.encode());
        self.write_logged(batch)?;
        Ok(selected.len())
    }

    fn record_local_proposal_with_capacity(
        &self,
        proposer_index: u32,
        body: ProposalBody,
        message: ValidatorOutboundMessage,
        capacity: usize,
    ) -> Result<ValidatorOutboxEntry, ValidatorJournalError> {
        self.require_outbound_context(
            ValidatorOutboundClass::Proposal,
            body.height(),
            body.view(),
            validator_proposal_outbound_id(proposer_index, body),
            &message,
        )?;
        debug_assert!((1..=MAX_VALIDATOR_OUTBOX_MESSAGES).contains(&capacity));
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let mut batch = WriteBatch::default();
        self.require_proposal_body_reservation(proposer_index, body)?;
        let (entry, queued) = self.stage_validator_outbound(&mut batch, message, capacity)?;
        if queued {
            self.write_logged(batch)?;
        }
        Ok(entry)
    }

    fn record_local_vote_with_capacity(
        &self,
        signer_index: u32,
        body: VoteBody,
        message: ValidatorOutboundMessage,
        capacity: usize,
    ) -> Result<ValidatorOutboxEntry, ValidatorJournalError> {
        self.require_outbound_context(
            ValidatorOutboundClass::Vote,
            body.height(),
            body.view(),
            validator_vote_outbound_id(signer_index, body),
            &message,
        )?;
        debug_assert!((1..=MAX_VALIDATOR_OUTBOX_MESSAGES).contains(&capacity));
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorJournalError::LockPoisoned)?;
        let mut batch = WriteBatch::default();
        self.require_vote_body_reservation(signer_index, body)?;
        let (entry, queued) = self.stage_validator_outbound(&mut batch, message, capacity)?;
        if queued {
            self.write_logged(batch)?;
        }
        Ok(entry)
    }
}
