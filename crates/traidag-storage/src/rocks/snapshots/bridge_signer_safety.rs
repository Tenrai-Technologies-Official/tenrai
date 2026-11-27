use super::{TraiDagStore, schema, signer_safety::SignerSafetyStoreError};
use rocksdb::WriteBatch;
use tenrai_primitives::Hash384;
use tenrai_traidag::{FinalizedHead, SNAPSHOT_BRIDGE_BODY_BYTES, SnapshotBridgeBody};

const KEY_PREFIX: &[u8] = b"TRAI_SNAPSHOT_BRIDGE_INTENT_V1/";
const RECORD_VERSION: u8 = 1;
const RECORD_BYTES: usize = 1 + SNAPSHOT_BRIDGE_BODY_BYTES;

/// Identifies one local snapshot-bridge signature reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotBridgeIntentSlot {
    protocol_version: u16,
    source_head: FinalizedHead,
    target_epoch: u64,
}

impl SnapshotBridgeIntentSlot {
    pub const fn new(protocol_version: u16, source_head: FinalizedHead, target_epoch: u64) -> Self {
        Self {
            protocol_version,
            source_head,
            target_epoch,
        }
    }

    pub const fn from_body(body: SnapshotBridgeBody) -> Self {
        Self::new(
            body.source_head().protocol_version(),
            body.source_head(),
            body.target_epoch(),
        )
    }

    pub const fn protocol_version(self) -> u16 {
        self.protocol_version
    }

    pub const fn source_head(self) -> FinalizedHead {
        self.source_head
    }

    pub const fn target_epoch(self) -> u64 {
        self.target_epoch
    }
}

impl TraiDagStore {
    /// Reserves a snapshot-bridge body before the local ML-DSA signature is made.
    pub fn reserve_snapshot_bridge_body(
        &self,
        signer_index: u32,
        body: SnapshotBridgeBody,
    ) -> Result<(), SignerSafetyStoreError> {
        let slot = SnapshotBridgeIntentSlot::from_body(body);
        self.validate_snapshot_bridge_intent_slot(slot)?;
        self.validate_snapshot_bridge_intent_body(slot, body)?;

        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| SignerSafetyStoreError::LockPoisoned)?;
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let key = intent_key(signer_index, self.identity.chain_id(), slot);
        match self.db.get_cf(&column, &key)? {
            None => {
                let mut batch = WriteBatch::default();
                batch.put_cf(&column, key, record(body));
                self.write_sync(batch)?;
            }
            Some(bytes) => {
                let stored = decode_record(&bytes)?;
                self.validate_snapshot_bridge_intent_body(slot, stored)?;
                if stored != body {
                    return Err(SignerSafetyStoreError::Equivocation);
                }
            }
        }
        Ok(())
    }

    /// Loads the reserved bridge body needed to resume a local signature relay.
    pub fn snapshot_bridge_intent(
        &self,
        signer_index: u32,
        slot: SnapshotBridgeIntentSlot,
    ) -> Result<Option<SnapshotBridgeBody>, SignerSafetyStoreError> {
        self.validate_snapshot_bridge_intent_slot(slot)?;
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| SignerSafetyStoreError::LockPoisoned)?;
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let key = intent_key(signer_index, self.identity.chain_id(), slot);
        let Some(bytes) = self.db.get_cf(&column, key)? else {
            return Ok(None);
        };
        let body = decode_record(&bytes)?;
        self.validate_snapshot_bridge_intent_body(slot, body)?;
        Ok(Some(body))
    }

    fn validate_snapshot_bridge_intent_slot(
        &self,
        slot: SnapshotBridgeIntentSlot,
    ) -> Result<(), SignerSafetyStoreError> {
        if slot.source_head.chain_id() != self.identity.chain_id() {
            return Err(SignerSafetyStoreError::WrongChain);
        }
        if slot.source_head.protocol_version() != slot.protocol_version {
            return Err(SignerSafetyStoreError::MalformedSnapshotBridgeIntent);
        }
        Ok(())
    }

    fn validate_snapshot_bridge_intent_body(
        &self,
        slot: SnapshotBridgeIntentSlot,
        body: SnapshotBridgeBody,
    ) -> Result<(), SignerSafetyStoreError> {
        let source = body.source_head();
        let target = body.target_head();
        if source.chain_id() != self.identity.chain_id()
            || target.chain_id() != self.identity.chain_id()
        {
            return Err(SignerSafetyStoreError::WrongChain);
        }
        if source.protocol_version() != slot.protocol_version
            || source != slot.source_head
            || body.target_epoch() != slot.target_epoch
            || target.validator_set_id() != body.attesting_validator_set_id()
            || target.height() <= source.height()
        {
            return Err(SignerSafetyStoreError::MalformedSnapshotBridgeIntent);
        }
        Ok(())
    }
}

fn intent_key(signer_index: u32, chain_id: Hash384, slot: SnapshotBridgeIntentSlot) -> Vec<u8> {
    let source_head = slot.source_head.encode();
    let mut key = Vec::with_capacity(KEY_PREFIX.len() + 4 + 48 + 2 + source_head.len() + 8);
    key.extend_from_slice(KEY_PREFIX);
    key.extend_from_slice(&signer_index.to_be_bytes());
    key.extend_from_slice(chain_id.as_bytes());
    key.extend_from_slice(&slot.protocol_version.to_be_bytes());
    key.extend_from_slice(&source_head);
    key.extend_from_slice(&slot.target_epoch.to_be_bytes());
    key
}

fn record(body: SnapshotBridgeBody) -> [u8; RECORD_BYTES] {
    let mut bytes = [0; RECORD_BYTES];
    bytes[0] = RECORD_VERSION;
    bytes[1..].copy_from_slice(&body.encode());
    bytes
}

fn decode_record(bytes: &[u8]) -> Result<SnapshotBridgeBody, SignerSafetyStoreError> {
    if bytes.len() != RECORD_BYTES {
        return Err(SignerSafetyStoreError::MalformedSnapshotBridgeIntent);
    }
    if bytes[0] != RECORD_VERSION {
        return Err(SignerSafetyStoreError::UnknownSnapshotBridgeIntent);
    }
    let body = SnapshotBridgeBody::decode(&bytes[1..])
        .map_err(|_| SignerSafetyStoreError::MalformedSnapshotBridgeIntent)?;
    (body.encode().as_slice() == &bytes[1..])
        .then_some(body)
        .ok_or(SignerSafetyStoreError::MalformedSnapshotBridgeIntent)
}

#[cfg(test)]
#[path = "../tests/validator/snapshot_bridge_intent.rs"]
mod snapshot_bridge_intent_tests;
