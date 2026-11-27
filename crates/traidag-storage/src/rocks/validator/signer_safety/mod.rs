use super::{StoreError, TraiDagStore, schema};
use rocksdb::{Direction, IteratorMode, WriteBatch};
use tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    LockedValue, RoundContext, RoundRecoveryState, VOTE_BODY_BYTES, ValidValue, VoteBody, VotePhase,
};
use thiserror::Error;

const RECORD_VERSION: u8 = 1;
const RECORD_BYTES: usize = 1 + VOTE_BODY_BYTES;
const SLOT_BYTES: usize = 4 + 48 + 2 + 48 + 8 + 8 + 1;
const ROUND_RECOVERY_KEY_PREFIX: &[u8] = b"TRAI_FINALITY_RECOVERY_V1";
const ROUND_RECOVERY_RECORD_VERSION: u8 = 1;
const ROUND_RECOVERY_RECORD_FIXED_BYTES: usize =
    1 + 48 + 2 + 48 + 8 + 8 + 1 + 48 + 8 + 1 + 48 + 8 + 2 + 4;
const MAX_ROUND_RECOVERY_PRIORITY_BYTES: usize = 16 * 1024;
const MAX_ROUND_RECOVERY_LEADERS: usize = 64;
const VALIDATOR_SIGNER_SAFETY_RECORD_VERSION: u8 = 1;
const VALIDATOR_SIGNER_SAFETY_RECORD_BYTES: usize = 1 + ML_DSA65_PUBLIC_KEY_BYTES;
const VALIDATOR_SIGNER_SAFETY_KEY_DOMAIN: &[u8] = b"TRAI_VALIDATOR_SIGNER_SAFETY_V1";

mod protected_values;
pub use protected_values::{ProtectedRoundValueProof, ProtectedRoundValueStoreError};

/// Identifies one local vote reservation without naming its value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct VoteIntentSlot {
    protocol_version: u16,
    validator_set_id: Hash384,
    height: u64,
    view: u64,
    phase: VotePhase,
}

#[derive(Debug, Error)]
pub enum SignerSafetyStoreError {
    #[error("signer-safety journal lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error("signer body targets another chain")]
    WrongChain,
    #[error("stored signer-safety record is malformed")]
    MalformedRecord,
    #[error("stored signer-safety record uses an unsupported version")]
    UnknownRecord,
    #[error("local signer already reserved this signing slot for another body")]
    Equivocation,
    #[error("local signer has no reservation for this vote slot")]
    Missing,
    #[error("stored snapshot bridge intent is malformed")]
    MalformedSnapshotBridgeIntent,
    #[error("stored snapshot bridge intent uses an unsupported version")]
    UnknownSnapshotBridgeIntent,
    #[error("stored finality recovery record is malformed")]
    MalformedRecovery,
    #[error("stored finality recovery record uses an unsupported version")]
    UnknownRecovery,
    #[error("finality recovery priority state exceeds its fixed byte limit")]
    RecoveryLimit,
}

/// A validator key has no locally durable anti-equivocation history in this store.
#[derive(Debug, Error)]
pub enum ValidatorSignerSafetyStoreError {
    #[error("validator signer-safety journal lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error("the validator signer has no local continuity record")]
    MissingContinuity,
    #[error("the validator signer continuity record is malformed")]
    MalformedContinuity,
    #[error("the validator signer continuity record uses an unsupported version")]
    UnknownContinuity,
}

impl VoteIntentSlot {
    pub const fn new(
        protocol_version: u16,
        validator_set_id: Hash384,
        height: u64,
        view: u64,
        phase: VotePhase,
    ) -> Self {
        Self {
            protocol_version,
            validator_set_id,
            height,
            view,
            phase,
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

    pub const fn phase(self) -> VotePhase {
        self.phase
    }
}

impl TraiDagStore {
    /// Binds the local signer journal to a consensus key before it can vote.
    pub fn require_validator_signer_continuity(
        &self,
        public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
        allow_create: bool,
    ) -> Result<(), ValidatorSignerSafetyStoreError> {
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorSignerSafetyStoreError::LockPoisoned)?;
        let metadata = self.cf(schema::CF_META)?;
        let key = validator_signer_safety_key(public_key);
        match self.db.get_cf(&metadata, key)? {
            Some(record) => validate_validator_signer_safety_record(&record, public_key),
            None if allow_create => {
                let mut batch = WriteBatch::default();
                batch.put_cf(&metadata, key, validator_signer_safety_record(public_key));
                self.write_sync(batch)?;
                Ok(())
            }
            None => Err(ValidatorSignerSafetyStoreError::MissingContinuity),
        }
    }

    /// Returns whether this store already carries a continuity record for the consensus key.
    pub fn has_validator_signer_continuity(
        &self,
        public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
    ) -> Result<bool, ValidatorSignerSafetyStoreError> {
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| ValidatorSignerSafetyStoreError::LockPoisoned)?;
        let metadata = self.cf(schema::CF_META)?;
        let key = validator_signer_safety_key(public_key);
        match self.db.get_cf(&metadata, key)? {
            Some(record) => {
                validate_validator_signer_safety_record(&record, public_key)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Reserves a local signer slot before its vote is signed. Like every journal record it is
    /// logged; `sync_logged` or the write of a cut puts it on disk before the vote leaves.
    pub fn reserve_vote_body(
        &self,
        signer_index: u32,
        body: VoteBody,
    ) -> Result<(), SignerSafetyStoreError> {
        if body.chain_id() != self.identity.chain_id() {
            return Err(SignerSafetyStoreError::WrongChain);
        }

        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| SignerSafetyStoreError::LockPoisoned)?;
        let mut batch = WriteBatch::default();
        if self.stage_vote_body_reservation(&mut batch, signer_index, body)? {
            self.write_logged(batch)?;
        }
        Ok(())
    }

    /// Loads a reserved vote body for deterministic restart recovery.
    pub fn vote_intent(
        &self,
        signer_index: u32,
        slot: VoteIntentSlot,
    ) -> Result<Option<VoteBody>, SignerSafetyStoreError> {
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| SignerSafetyStoreError::LockPoisoned)?;
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let key = slot_key_from_parts(
            signer_index,
            self.identity.chain_id(),
            slot.protocol_version,
            slot.validator_set_id,
            slot.height,
            slot.view,
            slot.phase,
        );
        let Some(bytes) = self.db.get_cf(&column, key)? else {
            return Ok(None);
        };
        let body = decode_record(&bytes)?;
        if body.chain_id() != self.identity.chain_id()
            || body.protocol_version() != slot.protocol_version
            || body.validator_set_id() != slot.validator_set_id
            || body.height() != slot.height
            || body.view() != slot.view
            || body.phase() != slot.phase
        {
            return Err(SignerSafetyStoreError::MalformedRecord);
        }
        Ok(Some(body))
    }

    /// Stores the local view cursor after a completed precommit timeout.
    pub fn store_round_recovery(
        &self,
        signer_index: u32,
        state: &RoundRecoveryState,
    ) -> Result<(), SignerSafetyStoreError> {
        if state.context().chain_id() != self.identity.chain_id() {
            return Err(SignerSafetyStoreError::WrongChain);
        }
        let record = round_recovery_record(state)?;
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| SignerSafetyStoreError::LockPoisoned)?;
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &column,
            round_recovery_key(signer_index, self.identity.chain_id()),
            record,
        );
        self.write_logged(batch)?;
        Ok(())
    }

    /// Loads the checkpoint for the open round, if it matches.
    pub fn round_recovery(
        &self,
        signer_index: u32,
        context: RoundContext,
    ) -> Result<Option<RoundRecoveryState>, SignerSafetyStoreError> {
        if context.chain_id() != self.identity.chain_id() {
            return Err(SignerSafetyStoreError::WrongChain);
        }
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| SignerSafetyStoreError::LockPoisoned)?;
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let key = round_recovery_key(signer_index, self.identity.chain_id());
        let Some(bytes) = self.db.get_cf(&column, key)? else {
            return Ok(None);
        };
        let state = decode_round_recovery(&bytes)?;
        if state.context().chain_id() != self.identity.chain_id() {
            return Err(SignerSafetyStoreError::MalformedRecovery);
        }
        if state.context() != context {
            return Ok(None);
        }
        Ok(Some(state))
    }

    /// Prunes local vote reservations that precede a durable view checkpoint.
    pub fn prune_vote_intents_before_view(
        &self,
        signer_index: u32,
        context: RoundContext,
        validator_set_id: Hash384,
        exclusive_view: u64,
        maximum_records: usize,
    ) -> Result<usize, SignerSafetyStoreError> {
        if maximum_records == 0 {
            return Ok(0);
        }
        if context.chain_id() != self.identity.chain_id() {
            return Err(SignerSafetyStoreError::WrongChain);
        }
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| SignerSafetyStoreError::LockPoisoned)?;
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let prefix = vote_intent_prefix(signer_index, context, validator_set_id);
        let mut selected = Vec::new();
        for item in self
            .db
            .iterator_cf(&column, IteratorMode::From(&prefix, Direction::Forward))
        {
            let (key, value) = item?;
            if !key.starts_with(&prefix) {
                break;
            }
            let key: [u8; SLOT_BYTES] = key
                .as_ref()
                .try_into()
                .map_err(|_| SignerSafetyStoreError::MalformedRecord)?;
            let body = decode_record(&value)?;
            if body.chain_id() != context.chain_id()
                || body.protocol_version() != context.protocol_version()
                || body.validator_set_id() != validator_set_id
                || body.height() != context.height()
            {
                return Err(SignerSafetyStoreError::MalformedRecord);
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

    /// Removes local vote reservations once their cut is durably finalized.
    pub fn clear_vote_intents_for_round(
        &self,
        signer_index: u32,
        context: RoundContext,
        validator_set_id: Hash384,
        maximum_records: usize,
    ) -> Result<usize, SignerSafetyStoreError> {
        self.prune_vote_intents_before_view(
            signer_index,
            context,
            validator_set_id,
            u64::MAX,
            maximum_records,
        )
    }

    pub(super) fn stage_vote_body_reservation(
        &self,
        batch: &mut WriteBatch,
        signer_index: u32,
        body: VoteBody,
    ) -> Result<bool, SignerSafetyStoreError> {
        if body.chain_id() != self.identity.chain_id() {
            return Err(SignerSafetyStoreError::WrongChain);
        }

        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let key = slot_key(signer_index, body);

        match self.db.get_cf(&column, key)? {
            None => {
                batch.put_cf(&column, key, record(body));
                Ok(true)
            }
            Some(bytes) if decode_record(&bytes)? == body => Ok(false),
            Some(_) => Err(SignerSafetyStoreError::Equivocation),
        }
    }

    pub(super) fn require_vote_body_reservation(
        &self,
        signer_index: u32,
        body: VoteBody,
    ) -> Result<(), SignerSafetyStoreError> {
        if body.chain_id() != self.identity.chain_id() {
            return Err(SignerSafetyStoreError::WrongChain);
        }
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        match self.db.get_cf(&column, slot_key(signer_index, body))? {
            Some(bytes) if decode_record(&bytes)? == body => Ok(()),
            Some(_) => Err(SignerSafetyStoreError::Equivocation),
            None => Err(SignerSafetyStoreError::Missing),
        }
    }
}

fn validator_signer_safety_key(public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES]) -> [u8; 48] {
    sha384_domain_hash(VALIDATOR_SIGNER_SAFETY_KEY_DOMAIN, &[public_key]).0
}

fn validator_signer_safety_record(
    public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
) -> [u8; VALIDATOR_SIGNER_SAFETY_RECORD_BYTES] {
    let mut record = [0; VALIDATOR_SIGNER_SAFETY_RECORD_BYTES];
    record[0] = VALIDATOR_SIGNER_SAFETY_RECORD_VERSION;
    record[1..].copy_from_slice(public_key);
    record
}

fn validate_validator_signer_safety_record(
    record: &[u8],
    expected_public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
) -> Result<(), ValidatorSignerSafetyStoreError> {
    if record.len() != VALIDATOR_SIGNER_SAFETY_RECORD_BYTES {
        return Err(ValidatorSignerSafetyStoreError::MalformedContinuity);
    }
    if record[0] != VALIDATOR_SIGNER_SAFETY_RECORD_VERSION {
        return Err(ValidatorSignerSafetyStoreError::UnknownContinuity);
    }
    if record[1..] != expected_public_key[..] {
        return Err(ValidatorSignerSafetyStoreError::MalformedContinuity);
    }
    Ok(())
}

fn slot_key(signer_index: u32, body: VoteBody) -> [u8; SLOT_BYTES] {
    slot_key_from_parts(
        signer_index,
        body.chain_id(),
        body.protocol_version(),
        body.validator_set_id(),
        body.height(),
        body.view(),
        body.phase(),
    )
}

fn slot_key_from_parts(
    signer_index: u32,
    chain_id: Hash384,
    protocol_version: u16,
    validator_set_id: Hash384,
    height: u64,
    view: u64,
    phase: VotePhase,
) -> [u8; SLOT_BYTES] {
    let mut key = [0; SLOT_BYTES];
    let mut offset = 0;
    write(&mut key, &mut offset, &signer_index.to_be_bytes());
    write(&mut key, &mut offset, chain_id.as_bytes());
    write(&mut key, &mut offset, &protocol_version.to_be_bytes());
    write(&mut key, &mut offset, validator_set_id.as_bytes());
    write(&mut key, &mut offset, &height.to_be_bytes());
    write(&mut key, &mut offset, &view.to_be_bytes());
    write(&mut key, &mut offset, &[phase as u8]);
    debug_assert_eq!(offset, SLOT_BYTES);
    key
}

fn vote_intent_prefix(
    signer_index: u32,
    context: RoundContext,
    validator_set_id: Hash384,
) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(SLOT_BYTES - 8 - 1);
    prefix.extend_from_slice(&signer_index.to_be_bytes());
    prefix.extend_from_slice(context.chain_id().as_bytes());
    prefix.extend_from_slice(&context.protocol_version().to_be_bytes());
    prefix.extend_from_slice(validator_set_id.as_bytes());
    prefix.extend_from_slice(&context.height().to_be_bytes());
    prefix
}

fn record(body: VoteBody) -> [u8; RECORD_BYTES] {
    let mut bytes = [0; RECORD_BYTES];
    bytes[0] = RECORD_VERSION;
    bytes[1..].copy_from_slice(&body.encode());
    bytes
}

fn decode_record(bytes: &[u8]) -> Result<VoteBody, SignerSafetyStoreError> {
    if bytes.len() != RECORD_BYTES {
        return Err(SignerSafetyStoreError::MalformedRecord);
    }
    if bytes[0] != RECORD_VERSION {
        return Err(SignerSafetyStoreError::UnknownRecord);
    }
    let body =
        VoteBody::from_bytes(&bytes[1..]).map_err(|_| SignerSafetyStoreError::MalformedRecord)?;
    (body.encode().as_slice() == &bytes[1..])
        .then_some(body)
        .ok_or(SignerSafetyStoreError::MalformedRecord)
}

fn round_recovery_key(signer_index: u32, chain_id: Hash384) -> Vec<u8> {
    let mut key = Vec::with_capacity(ROUND_RECOVERY_KEY_PREFIX.len() + 4 + 48);
    key.extend_from_slice(ROUND_RECOVERY_KEY_PREFIX);
    key.extend_from_slice(&signer_index.to_be_bytes());
    key.extend_from_slice(chain_id.as_bytes());
    key
}

fn round_recovery_record(state: &RoundRecoveryState) -> Result<Vec<u8>, SignerSafetyStoreError> {
    let priority = state.priority();
    let leaders = state.completed_leaders();
    if priority.len() > MAX_ROUND_RECOVERY_PRIORITY_BYTES
        || leaders.len() > MAX_ROUND_RECOVERY_LEADERS
    {
        return Err(SignerSafetyStoreError::RecoveryLimit);
    }
    let priority_len =
        u32::try_from(priority.len()).map_err(|_| SignerSafetyStoreError::RecoveryLimit)?;
    let leader_count =
        u16::try_from(leaders.len()).map_err(|_| SignerSafetyStoreError::RecoveryLimit)?;
    let capacity = ROUND_RECOVERY_RECORD_FIXED_BYTES
        .checked_add(
            leaders
                .len()
                .checked_mul(8 + 48)
                .ok_or(SignerSafetyStoreError::RecoveryLimit)?,
        )
        .and_then(|capacity| capacity.checked_add(priority.len()))
        .ok_or(SignerSafetyStoreError::RecoveryLimit)?;
    let mut bytes = Vec::with_capacity(capacity);
    bytes.push(ROUND_RECOVERY_RECORD_VERSION);
    bytes.extend_from_slice(state.context().chain_id().as_bytes());
    bytes.extend_from_slice(&state.context().protocol_version().to_be_bytes());
    bytes.extend_from_slice(state.validator_set_id().as_bytes());
    bytes.extend_from_slice(&state.context().height().to_be_bytes());
    bytes.extend_from_slice(&state.view().to_be_bytes());
    write_recovery_value(
        &mut bytes,
        state
            .locked()
            .map(|value| (value.value_digest(), value.view())),
    );
    write_recovery_value(
        &mut bytes,
        state
            .valid()
            .map(|value| (value.value_digest(), value.view())),
    );
    bytes.extend_from_slice(&leader_count.to_be_bytes());
    for (view, leader) in leaders {
        bytes.extend_from_slice(&view.to_be_bytes());
        bytes.extend_from_slice(leader.as_bytes());
    }
    bytes.extend_from_slice(&priority_len.to_be_bytes());
    bytes.extend_from_slice(priority);
    debug_assert_eq!(bytes.len(), capacity);
    Ok(bytes)
}

fn decode_round_recovery(bytes: &[u8]) -> Result<RoundRecoveryState, SignerSafetyStoreError> {
    if bytes.len() < ROUND_RECOVERY_RECORD_FIXED_BYTES {
        return Err(SignerSafetyStoreError::MalformedRecovery);
    }
    let mut offset = 0;
    let version = read_recovery_u8(bytes, &mut offset)?;
    if version != ROUND_RECOVERY_RECORD_VERSION {
        return Err(SignerSafetyStoreError::UnknownRecovery);
    }
    let chain_id = Hash384(read_recovery_array(bytes, &mut offset)?);
    let protocol_version = u16::from_be_bytes(read_recovery_array(bytes, &mut offset)?);
    let validator_set_id = Hash384(read_recovery_array(bytes, &mut offset)?);
    let height = u64::from_be_bytes(read_recovery_array(bytes, &mut offset)?);
    let view = u64::from_be_bytes(read_recovery_array(bytes, &mut offset)?);
    let locked = read_recovery_value(bytes, &mut offset)?
        .map(|(value_digest, view)| LockedValue::new(value_digest, view));
    let valid = read_recovery_value(bytes, &mut offset)?
        .map(|(value_digest, view)| ValidValue::new(value_digest, view));
    let leader_count = usize::from(u16::from_be_bytes(read_recovery_array(bytes, &mut offset)?));
    if leader_count > MAX_ROUND_RECOVERY_LEADERS {
        return Err(SignerSafetyStoreError::MalformedRecovery);
    }
    let leader_bytes = leader_count
        .checked_mul(8 + 48)
        .ok_or(SignerSafetyStoreError::MalformedRecovery)?;
    let leader_end = offset
        .checked_add(leader_bytes)
        .ok_or(SignerSafetyStoreError::MalformedRecovery)?;
    if leader_end > bytes.len() {
        return Err(SignerSafetyStoreError::MalformedRecovery);
    }
    let mut completed_leaders = Vec::with_capacity(leader_count);
    for _ in 0..leader_count {
        let leader_view = u64::from_be_bytes(read_recovery_array(bytes, &mut offset)?);
        let leader = Hash384(read_recovery_array(bytes, &mut offset)?);
        completed_leaders.push((leader_view, leader));
    }
    let priority_len =
        usize::try_from(u32::from_be_bytes(read_recovery_array(bytes, &mut offset)?))
            .map_err(|_| SignerSafetyStoreError::MalformedRecovery)?;
    if priority_len > MAX_ROUND_RECOVERY_PRIORITY_BYTES
        || bytes.len() != offset.saturating_add(priority_len)
    {
        return Err(SignerSafetyStoreError::MalformedRecovery);
    }
    let priority = bytes[offset..].to_vec();
    Ok(RoundRecoveryState::new(
        RoundContext::new(chain_id, protocol_version, height),
        validator_set_id,
        view,
        priority,
        completed_leaders,
        locked,
        valid,
    ))
}

fn write_recovery_value(target: &mut Vec<u8>, value: Option<(Hash384, u64)>) {
    match value {
        Some((digest, view)) => {
            target.push(1);
            target.extend_from_slice(digest.as_bytes());
            target.extend_from_slice(&view.to_be_bytes());
        }
        None => {
            target.push(0);
            target.extend_from_slice(Hash384::ZERO.as_bytes());
            target.extend_from_slice(&0_u64.to_be_bytes());
        }
    }
}

fn read_recovery_value(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<Option<(Hash384, u64)>, SignerSafetyStoreError> {
    let present = read_recovery_u8(bytes, offset)?;
    let digest = Hash384(read_recovery_array(bytes, offset)?);
    let view = u64::from_be_bytes(read_recovery_array(bytes, offset)?);
    match present {
        0 if digest == Hash384::ZERO && view == 0 => Ok(None),
        1 if digest != Hash384::ZERO => Ok(Some((digest, view))),
        _ => Err(SignerSafetyStoreError::MalformedRecovery),
    }
}

fn read_recovery_u8(bytes: &[u8], offset: &mut usize) -> Result<u8, SignerSafetyStoreError> {
    let end = offset
        .checked_add(1)
        .ok_or(SignerSafetyStoreError::MalformedRecovery)?;
    let value = *bytes
        .get(*offset)
        .ok_or(SignerSafetyStoreError::MalformedRecovery)?;
    *offset = end;
    Ok(value)
}

fn read_recovery_array<const N: usize>(
    bytes: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], SignerSafetyStoreError> {
    let end = offset
        .checked_add(N)
        .ok_or(SignerSafetyStoreError::MalformedRecovery)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(SignerSafetyStoreError::MalformedRecovery)?
        .try_into()
        .map_err(|_| SignerSafetyStoreError::MalformedRecovery)?;
    *offset = end;
    Ok(value)
}

fn write(target: &mut [u8], offset: &mut usize, bytes: &[u8]) {
    let end = offset
        .checked_add(bytes.len())
        .expect("fixed signer-safety key length");
    target[*offset..end].copy_from_slice(bytes);
    *offset = end;
}

#[cfg(test)]
#[path = "../../tests/validator/signer_safety.rs"]
mod tests;
