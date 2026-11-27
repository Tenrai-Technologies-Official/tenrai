use super::{
    AvailabilitySignerSafetyStoreError, TraiDagStore,
    availability_signer_safety::{
        add_availability_signer_safety_layout_marker,
        availability_signer_safety_layout_marker_needed, availability_view_is_closed,
    },
    schema,
};
use rocksdb::WriteBatch;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{AvailabilityOutcomeContext, RuleSetId};

pub const MAX_AVAILABILITY_PROPOSAL_INTENT_PAYLOAD_BYTES: usize = 64 * 1024;

pub(super) const AVAILABILITY_PROPOSAL_SLOT_KEY_KIND: u8 = b'P';
const SLOT_KEY_TARGET_BYTES: usize = 8;
const SLOT_KEY_KIND_OFFSET: usize = SLOT_KEY_TARGET_BYTES;
const SLOT_KEY_BYTES: usize = 8 + 1 + 4 + 48 + 2 + 48 + 48 + 8 + 48 + 48 + 48 + 8;
const RECORD_VERSION: u8 = 1;
const RECORD_HEADER_BYTES: usize = 1 + 48 + 4;
const PAYLOAD_ID_DOMAIN: &[u8] = b"TRAI_AVAILABILITY_PROPOSAL_INTENT_V1";

/// Identifies one local availability proposal slot without naming its payload.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AvailabilityProposalIntentSlot {
    protocol_version: u16,
    chain_id: Hash384,
    params_hash: Hash384,
    validator_set_id: Hash384,
    predecessor_height: u64,
    predecessor_cut_id: Hash384,
    predecessor_state_root: Hash384,
    predecessor_availability_queue_root: Hash384,
    target_height: u64,
    view: u64,
}

/// Exact canonical payload retained before an availability proposal is signed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AvailabilityProposalIntent {
    payload_id: Hash384,
    payload: Vec<u8>,
}

impl AvailabilityProposalIntentSlot {
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        chain_id: Hash384,
        protocol_version: u16,
        params_hash: Hash384,
        validator_set_id: Hash384,
        predecessor_height: u64,
        predecessor_cut_id: Hash384,
        predecessor_state_root: Hash384,
        predecessor_availability_queue_root: Hash384,
        target_height: u64,
        view: u64,
    ) -> Self {
        Self {
            chain_id,
            protocol_version,
            params_hash,
            validator_set_id,
            predecessor_height,
            predecessor_cut_id,
            predecessor_state_root,
            predecessor_availability_queue_root,
            target_height,
            view,
        }
    }

    pub const fn from_context(context: AvailabilityOutcomeContext, view: u64) -> Self {
        Self::new(
            context.chain_id(),
            context.protocol_version(),
            context.params_hash(),
            context.validator_set_id(),
            context.predecessor_height(),
            context.predecessor_cut_id(),
            context.predecessor_state_root(),
            context.predecessor_availability_queue_root(),
            context.target_height(),
            view,
        )
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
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

    pub(super) const fn context(self) -> AvailabilityOutcomeContext {
        AvailabilityOutcomeContext::new(
            self.chain_id,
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

impl AvailabilityProposalIntent {
    pub const fn payload_id(&self) -> Hash384 {
        self.payload_id
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl TraiDagStore {
    /// Reserves the exact payload before a local availability proposal is signed. `rules` are
    /// those of the proposal's target height.
    pub fn reserve_availability_proposal(
        &self,
        rules: RuleSetId,
        proposer_index: u32,
        slot: AvailabilityProposalIntentSlot,
        payload: &[u8],
    ) -> Result<AvailabilityProposalIntent, AvailabilitySignerSafetyStoreError> {
        self.require_availability_proposal_slot(rules, slot)?;
        let intent = proposal_intent(payload)?;
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| AvailabilitySignerSafetyStoreError::LockPoisoned)?;
        let needs_layout_marker = availability_signer_safety_layout_marker_needed(self)?;
        let closed =
            availability_view_is_closed(self, proposer_index, slot.context(), slot.view())?;
        let column = self.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY)?;
        let key = proposal_slot_key(proposer_index, slot);
        match self.db.get_cf(&column, key)? {
            None => {
                if closed {
                    return Err(AvailabilitySignerSafetyStoreError::StaleView);
                }
                let mut batch = WriteBatch::default();
                if needs_layout_marker {
                    add_availability_signer_safety_layout_marker(self, &mut batch)?;
                }
                batch.put_cf(&column, key, proposal_record(&intent)?);
                self.write_logged(batch)?;
                Ok(intent)
            }
            Some(bytes) => {
                let stored = decode_proposal_record(&bytes)?;
                (stored == intent)
                    .then_some(stored)
                    .ok_or(AvailabilitySignerSafetyStoreError::ProposalEquivocation)
            }
        }
    }

    /// Loads the payload reserved for an availability proposal slot after restart.
    pub fn availability_proposal_intent(
        &self,
        rules: RuleSetId,
        proposer_index: u32,
        slot: AvailabilityProposalIntentSlot,
    ) -> Result<Option<AvailabilityProposalIntent>, AvailabilitySignerSafetyStoreError> {
        self.require_availability_proposal_slot(rules, slot)?;
        let _guard = self
            .availability_journal_lock
            .lock()
            .map_err(|_| AvailabilitySignerSafetyStoreError::LockPoisoned)?;
        let _ = availability_signer_safety_layout_marker_needed(self)?;
        let closed =
            availability_view_is_closed(self, proposer_index, slot.context(), slot.view())?;
        let column = self.cf(schema::CF_AVAILABILITY_SIGNER_SAFETY)?;
        let key = proposal_slot_key(proposer_index, slot);
        match self.db.get_cf(&column, key)? {
            Some(bytes) => decode_proposal_record(&bytes).map(Some),
            None if closed => Err(AvailabilitySignerSafetyStoreError::StaleView),
            None => Ok(None),
        }
    }

    fn require_availability_proposal_slot(
        &self,
        rules: RuleSetId,
        slot: AvailabilityProposalIntentSlot,
    ) -> Result<(), AvailabilitySignerSafetyStoreError> {
        if slot.chain_id() != self.identity.chain_id() {
            return Err(AvailabilitySignerSafetyStoreError::WrongChain);
        }
        (slot.protocol_version() == rules.protocol_version
            && slot.params_hash() == rules.params_hash)
            .then_some(())
            .ok_or(AvailabilitySignerSafetyStoreError::WrongParameters)
    }
}

/// Returns the finalized-target coordinate for one validated proposal journal entry.
///
/// A non-proposal kind is reported as `None`; proposal records are canonicalized first.
pub(super) fn availability_proposal_journal_target(
    store: &TraiDagStore,
    key: &[u8],
    value: &[u8],
) -> Result<Option<u64>, AvailabilitySignerSafetyStoreError> {
    if key.get(SLOT_KEY_KIND_OFFSET).copied() != Some(AVAILABILITY_PROPOSAL_SLOT_KEY_KIND) {
        return Ok(None);
    }

    let (proposer_index, slot) = decode_proposal_slot_key(key)?;
    if slot.chain_id() != store.identity.chain_id() {
        return Err(AvailabilitySignerSafetyStoreError::WrongChain);
    }
    let _intent = decode_proposal_record(value)?;
    if proposal_slot_key(proposer_index, slot).as_slice() != key {
        return Err(AvailabilitySignerSafetyStoreError::MalformedProposalIntent);
    }
    Ok(Some(slot.target_height()))
}

pub(super) fn proposal_slot_key(
    proposer_index: u32,
    slot: AvailabilityProposalIntentSlot,
) -> [u8; SLOT_KEY_BYTES] {
    let mut key = [0; SLOT_KEY_BYTES];
    let mut offset = 0;
    write(&mut key, &mut offset, &slot.target_height().to_be_bytes());
    write(
        &mut key,
        &mut offset,
        &[AVAILABILITY_PROPOSAL_SLOT_KEY_KIND],
    );
    write(&mut key, &mut offset, &proposer_index.to_be_bytes());
    write(&mut key, &mut offset, slot.chain_id().as_bytes());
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
    debug_assert_eq!(offset, SLOT_KEY_BYTES);
    key
}

pub(super) fn decode_proposal_slot_key(
    key: &[u8],
) -> Result<(u32, AvailabilityProposalIntentSlot), AvailabilitySignerSafetyStoreError> {
    let key: &[u8; SLOT_KEY_BYTES] = key
        .try_into()
        .map_err(|_| AvailabilitySignerSafetyStoreError::MalformedProposalIntent)?;
    if key[SLOT_KEY_KIND_OFFSET] != AVAILABILITY_PROPOSAL_SLOT_KEY_KIND {
        return Err(AvailabilitySignerSafetyStoreError::MalformedProposalIntent);
    }

    let proposer_index = u32::from_be_bytes(
        key[9..13]
            .try_into()
            .expect("fixed availability proposal proposer index"),
    );
    let hash = |start| {
        Hash384(
            key[start..start + 48]
                .try_into()
                .expect("fixed availability proposal hash field"),
        )
    };
    let slot = AvailabilityProposalIntentSlot::new(
        hash(13),
        u16::from_be_bytes(
            key[61..63]
                .try_into()
                .expect("fixed availability proposal protocol version"),
        ),
        hash(63),
        hash(111),
        u64::from_be_bytes(
            key[159..167]
                .try_into()
                .expect("fixed availability proposal predecessor height"),
        ),
        hash(167),
        hash(215),
        hash(263),
        u64::from_be_bytes(
            key[..SLOT_KEY_TARGET_BYTES]
                .try_into()
                .expect("fixed availability proposal target height"),
        ),
        u64::from_be_bytes(
            key[311..319]
                .try_into()
                .expect("fixed availability proposal view"),
        ),
    );
    Ok((proposer_index, slot))
}

fn proposal_intent(
    payload: &[u8],
) -> Result<AvailabilityProposalIntent, AvailabilitySignerSafetyStoreError> {
    if payload.len() > MAX_AVAILABILITY_PROPOSAL_INTENT_PAYLOAD_BYTES {
        return Err(AvailabilitySignerSafetyStoreError::ProposalPayloadLimit);
    }
    Ok(AvailabilityProposalIntent {
        payload_id: sha384_domain_hash(PAYLOAD_ID_DOMAIN, &[payload]),
        payload: payload.to_vec(),
    })
}

fn proposal_record(
    intent: &AvailabilityProposalIntent,
) -> Result<Vec<u8>, AvailabilitySignerSafetyStoreError> {
    let length = u32::try_from(intent.payload.len())
        .map_err(|_| AvailabilitySignerSafetyStoreError::ProposalPayloadLimit)?;
    let mut bytes = Vec::with_capacity(RECORD_HEADER_BYTES + intent.payload.len());
    bytes.push(RECORD_VERSION);
    bytes.extend_from_slice(intent.payload_id.as_bytes());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(&intent.payload);
    Ok(bytes)
}

fn decode_proposal_record(
    bytes: &[u8],
) -> Result<AvailabilityProposalIntent, AvailabilitySignerSafetyStoreError> {
    if bytes.len() < RECORD_HEADER_BYTES {
        return Err(AvailabilitySignerSafetyStoreError::MalformedProposalIntent);
    }
    if bytes[0] != RECORD_VERSION {
        return Err(AvailabilitySignerSafetyStoreError::UnknownProposalIntent);
    }
    let payload_id = Hash384(
        bytes[1..49]
            .try_into()
            .expect("fixed availability proposal payload ID"),
    );
    let length = u32::from_be_bytes(
        bytes[49..RECORD_HEADER_BYTES]
            .try_into()
            .expect("fixed availability proposal payload length"),
    );
    let length = usize::try_from(length)
        .map_err(|_| AvailabilitySignerSafetyStoreError::MalformedProposalIntent)?;
    if length > MAX_AVAILABILITY_PROPOSAL_INTENT_PAYLOAD_BYTES
        || bytes.len() != RECORD_HEADER_BYTES + length
    {
        return Err(AvailabilitySignerSafetyStoreError::MalformedProposalIntent);
    }
    let intent = proposal_intent(&bytes[RECORD_HEADER_BYTES..])?;
    (intent.payload_id == payload_id)
        .then_some(intent)
        .ok_or(AvailabilitySignerSafetyStoreError::MalformedProposalIntent)
}

fn write(target: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let end = offset
        .checked_add(bytes.len())
        .expect("fixed availability proposal slot length");
    target[*offset..end].copy_from_slice(bytes);
    *offset = end;
}

#[cfg(test)]
#[path = "../tests/validator/availability_proposal_safety.rs"]
mod tests;
