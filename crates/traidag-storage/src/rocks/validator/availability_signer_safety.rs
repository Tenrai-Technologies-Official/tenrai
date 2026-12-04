use super::{
    StoreError, TraiDagStore,
    availability_proposal_safety::{
        AVAILABILITY_PROPOSAL_SLOT_KEY_KIND, AvailabilityProposalIntentSlot,
        availability_proposal_journal_target, decode_proposal_slot_key, proposal_slot_key,
    },
    schema,
};
use rocksdb::{Direction, IteratorMode, WriteBatch};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AVAILABILITY_VOTE_BODY_BYTES, AvailabilityOutcome, AvailabilityOutcomeContext,
    AvailabilityVoteBody, AvailabilityVotePhase, RoundContext, RoundRecoveryState, RuleSetId,
};
use thiserror::Error;

const RECORD_VERSION: u8 = 1;
const RECORD_BYTES: usize = 1 + 48 + AVAILABILITY_VOTE_BODY_BYTES;
const SLOT_KEY_TARGET_BYTES: usize = 8;
const SLOT_KEY_KIND_OFFSET: usize = SLOT_KEY_TARGET_BYTES;
const SLOT_KEY_BYTES: usize = 8 + 1 + 4 + 48 + 2 + 48 + 48 + 8 + 48 + 48 + 48 + 8 + 1;
const AVAILABILITY_VOTE_SLOT_KEY_KIND: u8 = b'V';
pub(super) const AVAILABILITY_SIGNER_SAFETY_LAYOUT_META_KEY: &[u8] =
    b"availability_signer_safety_key_layout";
// V2 adds closed-view tombstones. V1 readers must not ignore them and recreate retired slots.
const AVAILABILITY_SIGNER_SAFETY_LAYOUT_VERSION: &[u8] = &[2];
pub(super) const VIEW_FLOOR_KEY_PREFIX: &[u8] = b"TRAI_AVAILABILITY_VIEW_FLOOR_V1";
const VIEW_FLOOR_VERSION: u8 = 1;

/// Maximum records removed by one availability signer-safety retention pass.
pub const MAX_AVAILABILITY_SIGNER_SAFETY_PRUNE_RECORDS: usize = 1_024;

/// Identifies one local availability-vote slot without its outcome.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AvailabilityVoteIntentSlot {
    protocol_version: u16,
    params_hash: Hash384,
    validator_set_id: Hash384,
    predecessor_height: u64,
    predecessor_cut_id: Hash384,
    predecessor_state_root: Hash384,
    predecessor_availability_queue_root: Hash384,
    target_height: u64,
    view: u64,
    phase: AvailabilityVotePhase,
}

#[derive(Debug, Error)]
pub enum AvailabilitySignerSafetyStoreError {
    #[error("availability signer-safety journal lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error("availability signer-safety entry targets another chain")]
    WrongChain,
    #[error("availability signer-safety entry does not follow the rules of its target height")]
    WrongParameters,
    #[error("availability vote does not bind the supplied outcome")]
    OutcomeMismatch,
    #[error("stored availability signer-safety record is malformed")]
    MalformedRecord,
    #[error("stored availability signer-safety record uses an unsupported version")]
    UnknownRecord,
    #[error("availability signer-safety journal uses an unsupported key layout")]
    UnsupportedJournalLayout,
    #[error("local signer already reserved this availability vote slot for another outcome")]
    Equivocation,
    #[error("availability proposal payload exceeds its fixed byte limit")]
    ProposalPayloadLimit,
    #[error("stored availability proposal intent is malformed")]
    MalformedProposalIntent,
    #[error("stored availability proposal intent uses an unsupported version")]
    UnknownProposalIntent,
    #[error("local proposer already reserved this availability proposal slot for another payload")]
    ProposalEquivocation,
    #[error("availability signing slot precedes the durable view floor")]
    StaleView,
    #[error("availability view floor does not match the durable round recovery checkpoint")]
    InvalidViewFloor,
    #[error("stored availability view floor is malformed")]
    MalformedViewFloor,
    #[error(transparent)]
    Recovery(#[from] super::SignerSafetyStoreError),
}

#[derive(Clone, Copy)]
pub struct AvailabilityViewRetention {
    pub rules: RuleSetId,
    pub context: AvailabilityOutcomeContext,
    pub exclusive_view: u64,
    pub maximum_records: usize,
}

impl AvailabilityViewRetention {
    pub(in crate::rocks) fn round_context(
        self,
        store: &TraiDagStore,
    ) -> Result<RoundContext, AvailabilitySignerSafetyStoreError> {
        let context = self.context;
        if context.chain_id() != store.identity.chain_id() {
            return Err(AvailabilitySignerSafetyStoreError::WrongChain);
        }
        if context.protocol_version() != self.rules.protocol_version
            || context.params_hash() != self.rules.params_hash
        {
            return Err(AvailabilitySignerSafetyStoreError::WrongParameters);
        }
        if context.predecessor_height().checked_add(1) != Some(context.target_height()) {
            return Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor);
        }
        Ok(RoundContext::new(
            context.chain_id(),
            context.protocol_version(),
            context.target_height(),
        ))
    }
}

impl AvailabilityVoteIntentSlot {
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        protocol_version: u16,
        params_hash: Hash384,
        validator_set_id: Hash384,
        predecessor_height: u64,
        predecessor_cut_id: Hash384,
        predecessor_state_root: Hash384,
        predecessor_availability_queue_root: Hash384,
        target_height: u64,
        view: u64,
        phase: AvailabilityVotePhase,
    ) -> Self {
        Self {
            protocol_version,
            params_hash,
            validator_set_id,
            predecessor_height,
            predecessor_cut_id,
            predecessor_state_root,
            predecessor_availability_queue_root,
            target_height,
            view,
            phase,
        }
    }

    pub fn from_outcome(
        outcome: &AvailabilityOutcome,
        body: AvailabilityVoteBody,
    ) -> Result<Self, AvailabilitySignerSafetyStoreError> {
        let context = outcome.context();
        if body.chain_id() != context.chain_id()
            || body.protocol_version() != context.protocol_version()
            || body.params_hash() != context.params_hash()
            || body.validator_set_id() != context.validator_set_id()
            || body.predecessor_height() != context.predecessor_height()
            || body.predecessor_cut_id() != context.predecessor_cut_id()
            || body.predecessor_state_root() != context.predecessor_state_root()
            || body.target_height() != context.target_height()
            || body.outcome_id() != outcome.id()
        {
            return Err(AvailabilitySignerSafetyStoreError::OutcomeMismatch);
        }
        Ok(Self::new(
            body.protocol_version(),
            body.params_hash(),
            body.validator_set_id(),
            body.predecessor_height(),
            body.predecessor_cut_id(),
            body.predecessor_state_root(),
            context.predecessor_availability_queue_root(),
            body.target_height(),
            body.view(),
            body.phase(),
        ))
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn params_hash(self) -> Hash384 {
        self.params_hash
    }

    pub const fn validator_set_id(self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn predecessor_height(self) -> u64 {
        self.predecessor_height
    }

    pub const fn predecessor_cut_id(self) -> Hash384 {
        self.predecessor_cut_id
    }

    pub const fn predecessor_state_root(self) -> Hash384 {
        self.predecessor_state_root
    }

    pub const fn predecessor_availability_queue_root(self) -> Hash384 {
        self.predecessor_availability_queue_root
    }

    pub const fn target_height(self) -> u64 {
        self.target_height
    }

    pub const fn view(self) -> u64 {
        self.view
    }

    pub const fn phase(self) -> AvailabilityVotePhase {
        self.phase
    }

    fn context(self, chain_id: Hash384) -> AvailabilityOutcomeContext {
        AvailabilityOutcomeContext::new(
            chain_id,
            self.protocol_version,
            self.params_hash,
            self.predecessor_height,
            self.predecessor_cut_id,
            self.predecessor_state_root,
            self.predecessor_availability_queue_root,
            self.validator_set_id,
            self.target_height,
        )
    }
}

impl TraiDagStore {
    /// Reserves one availability vote before the local signer is used. `rules` are those of the
    /// vote's target height.
    pub fn reserve_availability_vote(
        &self,
        rules: RuleSetId,
        signer_index: u32,
        outcome: &AvailabilityOutcome,
        body: AvailabilityVoteBody,
    ) -> Result<(), AvailabilitySignerSafetyStoreError> {
        let slot = AvailabilityVoteIntentSlot::from_outcome(outcome, body)?;
        self.require_availability_vote_identity(rules, body)?;
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| AvailabilitySignerSafetyStoreError::LockPoisoned)?;
        let needs_layout_marker = availability_signer_safety_layout_marker_needed(self)?;
        let closed =
            availability_view_is_closed(self, signer_index, outcome.context(), slot.view())?;
        let column = self.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY)?;
        let key = slot_key(signer_index, body.chain_id(), slot);
        match self.db.get_cf(&column, key)? {
            None => {
                if closed {
                    return Err(AvailabilitySignerSafetyStoreError::StaleView);
                }
                let mut batch = WriteBatch::default();
                if needs_layout_marker {
                    add_availability_signer_safety_layout_marker(self, &mut batch)?;
                }
                batch.put_cf(&column, key, record(slot, body));
                self.write_logged(batch)?;
                Ok(())
            }
            Some(bytes) => {
                let (stored_slot, stored_body) = decode_record(&bytes)?;
                if stored_slot != slot {
                    return Err(AvailabilitySignerSafetyStoreError::MalformedRecord);
                }
                (stored_body == body)
                    .then_some(())
                    .ok_or(AvailabilitySignerSafetyStoreError::Equivocation)
            }
        }
    }

    /// Loads the exact body reserved for a local availability-vote slot.
    pub fn availability_vote_intent(
        &self,
        rules: RuleSetId,
        signer_index: u32,
        slot: AvailabilityVoteIntentSlot,
    ) -> Result<Option<AvailabilityVoteBody>, AvailabilitySignerSafetyStoreError> {
        if slot.protocol_version != rules.protocol_version || slot.params_hash != rules.params_hash
        {
            return Err(AvailabilitySignerSafetyStoreError::WrongParameters);
        }
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| AvailabilitySignerSafetyStoreError::LockPoisoned)?;
        let _ = availability_signer_safety_layout_marker_needed(self)?;
        let closed = availability_view_is_closed(
            self,
            signer_index,
            slot.context(self.identity.chain_id()),
            slot.view(),
        )?;
        let column = self.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY)?;
        let key = slot_key(signer_index, self.identity.chain_id(), slot);
        let Some(bytes) = self.db.get_cf(&column, key)? else {
            if closed {
                return Err(AvailabilitySignerSafetyStoreError::StaleView);
            }
            return Ok(None);
        };
        let (stored_slot, body) = decode_record(&bytes)?;
        self.require_availability_vote_identity(rules, body)?;
        if stored_slot != slot {
            return Err(AvailabilitySignerSafetyStoreError::MalformedRecord);
        }
        Ok(Some(body))
    }

    /// Sync the signing floor and delete old intents in one batch after persisting
    /// the round checkpoint. Keep exact reservations and locked or valid views.
    pub fn prune_availability_intents_before_view(
        &self,
        rules: RuleSetId,
        signer_index: u32,
        context: AvailabilityOutcomeContext,
        exclusive_view: u64,
        maximum_records: usize,
    ) -> Result<usize, AvailabilitySignerSafetyStoreError> {
        if maximum_records == 0 {
            return Ok(0);
        }
        let retention = AvailabilityViewRetention {
            rules,
            context,
            exclusive_view,
            maximum_records,
        };
        let round_context = retention.round_context(self)?;
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| AvailabilitySignerSafetyStoreError::LockPoisoned)?;
        let recovery = self
            .round_recovery(signer_index, round_context)?
            .ok_or(AvailabilitySignerSafetyStoreError::InvalidViewFloor)?;
        let mut batch = WriteBatch::default();
        let count =
            self.stage_availability_view_floor(&mut batch, signer_index, &recovery, retention)?;
        if batch.is_empty() {
            // A previous failed write may have left these bytes visible.
            self.sync_logged()?;
        } else {
            self.write_sync(batch)?;
        }
        Ok(count)
    }

    // Both callers hold the availability journal lock.
    pub(in crate::rocks) fn stage_availability_view_floor(
        &self,
        batch: &mut WriteBatch,
        signer_index: u32,
        recovery: &RoundRecoveryState,
        retention: AvailabilityViewRetention,
    ) -> Result<usize, AvailabilitySignerSafetyStoreError> {
        let AvailabilityViewRetention {
            context,
            exclusive_view,
            maximum_records,
            ..
        } = retention;
        let maximum_records = maximum_records.min(MAX_AVAILABILITY_SIGNER_SAFETY_PRUNE_RECORDS);
        if maximum_records == 0 {
            return Ok(0);
        }
        if recovery.validator_set_id() != context.validator_set_id()
            || exclusive_view > recovery.view()
        {
            return Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor);
        }
        let previous_floor = availability_view_floor(self, signer_index)?;
        if let Some(previous) = previous_floor
            && (previous.target_height() > context.target_height()
                || (previous.target_height() == context.target_height()
                    && (previous.context() != context || previous.view() > exclusive_view)))
        {
            return Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor);
        }
        let needs_layout_marker = availability_signer_safety_layout_marker_needed(self)?;
        let keep = [
            recovery.locked().map(|value| value.view()),
            recovery.valid().map(|value| value.view()),
        ];
        let column = self.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY)?;
        let mut selected = Vec::new();
        for kind in [
            AVAILABILITY_PROPOSAL_SLOT_KEY_KIND,
            AVAILABILITY_VOTE_SLOT_KEY_KIND,
        ] {
            let mut prefix = proposal_slot_key(
                signer_index,
                AvailabilityProposalIntentSlot::from_context(context, 0),
            )
            .to_vec();
            prefix.truncate(prefix.len() - 8);
            prefix[SLOT_KEY_KIND_OFFSET] = kind;
            for entry in self
                .db
                .iterator_cf(&column, IteratorMode::From(&prefix, Direction::Forward))
            {
                let (key, value) = entry?;
                if !key.starts_with(&prefix) {
                    break;
                }
                // Check the complete key and record before trusting its ordered view field.
                if availability_signer_safety_journal_target(self, &key, &value)?
                    != context.target_height()
                {
                    return Err(AvailabilitySignerSafetyStoreError::MalformedRecord);
                }
                let view_bytes = key
                    .get(prefix.len()..prefix.len() + 8)
                    .ok_or(AvailabilitySignerSafetyStoreError::MalformedRecord)?;
                let view = u64::from_be_bytes(
                    view_bytes
                        .try_into()
                        .map_err(|_| AvailabilitySignerSafetyStoreError::MalformedRecord)?,
                );
                if view >= exclusive_view {
                    break;
                }
                if !keep.contains(&Some(view)) {
                    selected.push(key);
                }
                if selected.len() == maximum_records {
                    break;
                }
            }
            if selected.len() == maximum_records {
                break;
            }
        }
        let floor = AvailabilityProposalIntentSlot::from_context(context, exclusive_view);
        if !needs_layout_marker && selected.is_empty() && previous_floor == Some(floor) {
            return Ok(0);
        }

        if needs_layout_marker {
            add_availability_signer_safety_layout_marker(self, batch)?;
        }
        let mut floor_record = vec![VIEW_FLOOR_VERSION];
        floor_record.extend_from_slice(&proposal_slot_key(signer_index, floor));
        batch.put_cf(
            &self.cf(schema::CF_META)?,
            view_floor_key(self, signer_index),
            floor_record,
        );
        for key in &selected {
            batch.delete_cf(&column, key);
        }
        Ok(selected.len())
    }

    /// Prunes targets through `finalized_target` and before `retain_from` in one batch.
    pub fn prune_availability_signer_safety(
        &self,
        finalized_target: u64,
        retain_from: u64,
    ) -> Result<usize, AvailabilitySignerSafetyStoreError> {
        let exclusive_target = retain_from.min(finalized_target.saturating_add(1));
        if exclusive_target == 0 {
            return Ok(0);
        }

        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| AvailabilitySignerSafetyStoreError::LockPoisoned)?;
        let _ = availability_signer_safety_layout_marker_needed(self)?;
        let column = self.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY)?;
        let mut selected = Vec::new();
        for item in self.db.iterator_cf(&column, IteratorMode::Start) {
            let (key, value) = item?;
            let target = availability_signer_safety_key_target(&key)?;
            if target >= exclusive_target {
                break;
            }
            if availability_signer_safety_journal_target(self, &key, &value)? != target {
                return Err(AvailabilitySignerSafetyStoreError::MalformedRecord);
            }
            selected.push(key);
            if selected.len() == MAX_AVAILABILITY_SIGNER_SAFETY_PRUNE_RECORDS {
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

    fn require_availability_vote_identity(
        &self,
        rules: RuleSetId,
        body: AvailabilityVoteBody,
    ) -> Result<(), AvailabilitySignerSafetyStoreError> {
        if body.chain_id() != self.identity.chain_id() {
            return Err(AvailabilitySignerSafetyStoreError::WrongChain);
        }
        if body.protocol_version() != rules.protocol_version
            || body.params_hash() != rules.params_hash
        {
            return Err(AvailabilitySignerSafetyStoreError::WrongParameters);
        }
        Ok(())
    }
}

fn view_floor_key(store: &TraiDagStore, signer_index: u32) -> Vec<u8> {
    let mut key = VIEW_FLOOR_KEY_PREFIX.to_vec();
    key.extend_from_slice(&signer_index.to_be_bytes());
    key.extend_from_slice(store.identity.chain_id().as_bytes());
    key
}

fn availability_view_floor(
    store: &TraiDagStore,
    signer_index: u32,
) -> Result<Option<AvailabilityProposalIntentSlot>, AvailabilitySignerSafetyStoreError> {
    let metadata = store.cf(schema::CF_META)?;
    let Some(bytes) = store
        .db
        .get_cf(&metadata, view_floor_key(store, signer_index))?
    else {
        return Ok(None);
    };
    if bytes.first().copied() != Some(VIEW_FLOOR_VERSION) {
        return Err(AvailabilitySignerSafetyStoreError::MalformedViewFloor);
    }
    let (stored_signer, floor) = decode_proposal_slot_key(&bytes[1..])
        .map_err(|_| AvailabilitySignerSafetyStoreError::MalformedViewFloor)?;
    if stored_signer != signer_index
        || floor.chain_id() != store.identity.chain_id()
        || floor.predecessor_height().checked_add(1) != Some(floor.target_height())
    {
        return Err(AvailabilitySignerSafetyStoreError::MalformedViewFloor);
    }
    Ok(Some(floor))
}

/// Called while holding availability_journal_lock. Closed slots may only replay an exact
/// existing record; absence must never turn into a fresh signing authorization.
pub(super) fn availability_view_is_closed(
    store: &TraiDagStore,
    signer_index: u32,
    context: AvailabilityOutcomeContext,
    view: u64,
) -> Result<bool, AvailabilitySignerSafetyStoreError> {
    let Some(floor) = availability_view_floor(store, signer_index)? else {
        return Ok(false);
    };
    if context.target_height() < floor.target_height() {
        return Ok(true);
    }
    if context.target_height() > floor.target_height() {
        return Ok(false);
    }
    if context != floor.context() {
        return Err(AvailabilitySignerSafetyStoreError::InvalidViewFloor);
    }
    Ok(view < floor.view())
}

pub(super) fn availability_signer_safety_layout_marker_needed(
    store: &TraiDagStore,
) -> Result<bool, AvailabilitySignerSafetyStoreError> {
    let metadata = store.cf(schema::CF_META)?;
    match store
        .db
        .get_cf(&metadata, AVAILABILITY_SIGNER_SAFETY_LAYOUT_META_KEY)?
    {
        Some(version) if version.as_slice() == AVAILABILITY_SIGNER_SAFETY_LAYOUT_VERSION => {
            Ok(false)
        }
        Some(_) => Err(AvailabilitySignerSafetyStoreError::UnsupportedJournalLayout),
        None => {
            let column = store.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY)?;
            match store.db.iterator_cf(&column, IteratorMode::Start).next() {
                Some(entry) => {
                    entry?;
                    Err(AvailabilitySignerSafetyStoreError::UnsupportedJournalLayout)
                }
                None => Ok(true),
            }
        }
    }
}

pub(super) fn add_availability_signer_safety_layout_marker(
    store: &TraiDagStore,
    batch: &mut WriteBatch,
) -> Result<(), AvailabilitySignerSafetyStoreError> {
    batch.put_cf(
        &store.cf(schema::CF_META)?,
        AVAILABILITY_SIGNER_SAFETY_LAYOUT_META_KEY,
        AVAILABILITY_SIGNER_SAFETY_LAYOUT_VERSION,
    );
    Ok(())
}

fn availability_signer_safety_journal_target(
    store: &TraiDagStore,
    key: &[u8],
    value: &[u8],
) -> Result<u64, AvailabilitySignerSafetyStoreError> {
    let kind = key
        .get(SLOT_KEY_KIND_OFFSET)
        .copied()
        .ok_or(AvailabilitySignerSafetyStoreError::MalformedRecord)?;
    match kind {
        AVAILABILITY_VOTE_SLOT_KEY_KIND => availability_vote_journal_target(store, key, value),
        AVAILABILITY_PROPOSAL_SLOT_KEY_KIND => {
            availability_proposal_journal_target(store, key, value)?
                .ok_or(AvailabilitySignerSafetyStoreError::MalformedProposalIntent)
        }
        _ => Err(AvailabilitySignerSafetyStoreError::MalformedRecord),
    }
}

fn availability_signer_safety_key_target(
    key: &[u8],
) -> Result<u64, AvailabilitySignerSafetyStoreError> {
    let target: [u8; SLOT_KEY_TARGET_BYTES] = key
        .get(..SLOT_KEY_TARGET_BYTES)
        .ok_or(AvailabilitySignerSafetyStoreError::MalformedRecord)?
        .try_into()
        .expect("fixed availability signer-safety target height");
    Ok(u64::from_be_bytes(target))
}

fn availability_vote_journal_target(
    store: &TraiDagStore,
    key: &[u8],
    value: &[u8],
) -> Result<u64, AvailabilitySignerSafetyStoreError> {
    let key: &[u8; SLOT_KEY_BYTES] = key
        .try_into()
        .map_err(|_| AvailabilitySignerSafetyStoreError::MalformedRecord)?;
    let signer_index = u32::from_be_bytes(
        key[9..13]
            .try_into()
            .expect("fixed availability signer-safety signer index"),
    );
    let (slot, body) = decode_record(value)?;
    if body.chain_id() != store.identity.chain_id() {
        return Err(AvailabilitySignerSafetyStoreError::WrongChain);
    }
    if slot_key(signer_index, body.chain_id(), slot).as_slice() != key.as_slice() {
        return Err(AvailabilitySignerSafetyStoreError::MalformedRecord);
    }
    Ok(slot.target_height())
}

fn slot_key(
    signer_index: u32,
    chain_id: Hash384,
    slot: AvailabilityVoteIntentSlot,
) -> [u8; SLOT_KEY_BYTES] {
    let mut key = [0; SLOT_KEY_BYTES];
    let mut offset = 0;
    write(&mut key, &mut offset, &slot.target_height().to_be_bytes());
    write(&mut key, &mut offset, &[AVAILABILITY_VOTE_SLOT_KEY_KIND]);
    write(&mut key, &mut offset, &signer_index.to_be_bytes());
    write(&mut key, &mut offset, chain_id.as_bytes());
    write(
        &mut key,
        &mut offset,
        &slot.protocol_version().to_be_bytes(),
    );
    write(&mut key, &mut offset, slot.params_hash().as_bytes());
    write(&mut key, &mut offset, slot.validator_set_id().as_bytes());
    write(
        &mut key,
        &mut offset,
        &slot.predecessor_height().to_be_bytes(),
    );
    write(&mut key, &mut offset, slot.predecessor_cut_id().as_bytes());
    write(
        &mut key,
        &mut offset,
        slot.predecessor_state_root().as_bytes(),
    );
    write(
        &mut key,
        &mut offset,
        slot.predecessor_availability_queue_root().as_bytes(),
    );
    write(&mut key, &mut offset, &slot.view().to_be_bytes());
    write(&mut key, &mut offset, &[slot.phase() as u8]);
    debug_assert_eq!(offset, SLOT_KEY_BYTES);
    key
}

fn record(slot: AvailabilityVoteIntentSlot, body: AvailabilityVoteBody) -> [u8; RECORD_BYTES] {
    let mut bytes = [0; RECORD_BYTES];
    bytes[0] = RECORD_VERSION;
    bytes[1..49].copy_from_slice(slot.predecessor_availability_queue_root().as_bytes());
    bytes[49..].copy_from_slice(&body.encode());
    bytes
}

fn decode_record(
    bytes: &[u8],
) -> Result<(AvailabilityVoteIntentSlot, AvailabilityVoteBody), AvailabilitySignerSafetyStoreError>
{
    if bytes.len() != RECORD_BYTES {
        return Err(AvailabilitySignerSafetyStoreError::MalformedRecord);
    }
    if bytes[0] != RECORD_VERSION {
        return Err(AvailabilitySignerSafetyStoreError::UnknownRecord);
    }
    let queue_root = Hash384(
        bytes[1..49]
            .try_into()
            .expect("fixed availability signer-safety queue root"),
    );
    let body = AvailabilityVoteBody::from_bytes(&bytes[49..])
        .map_err(|_| AvailabilitySignerSafetyStoreError::MalformedRecord)?;
    if body.encode().as_slice() != &bytes[49..] {
        return Err(AvailabilitySignerSafetyStoreError::MalformedRecord);
    }
    let slot = AvailabilityVoteIntentSlot::new(
        body.protocol_version(),
        body.params_hash(),
        body.validator_set_id(),
        body.predecessor_height(),
        body.predecessor_cut_id(),
        body.predecessor_state_root(),
        queue_root,
        body.target_height(),
        body.view(),
        body.phase(),
    );
    Ok((slot, body))
}

fn write(target: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let end = offset
        .checked_add(bytes.len())
        .expect("fixed availability signer-safety key length");
    target[*offset..end].copy_from_slice(bytes);
    *offset = end;
}

#[cfg(test)]
#[path = "../tests/validator/availability_intents.rs"]
mod tests;
