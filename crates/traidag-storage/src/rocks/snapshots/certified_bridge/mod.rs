use super::{StoreError, TraiDagStore, schema};
use rocksdb::{Direction, IteratorMode, WriteBatch};
use std::sync::MutexGuard;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::{
    ActiveCommittee, CertifiedSnapshotBridge, CertifiedSnapshotBridgeError,
    CertifiedSnapshotBridgeLimits, FinalizedHead, GenesisDescriptor, RuleSchedule, StateCommitment,
    TrustedFinalizedCheckpoint, VerifiedSnapshotAnchor,
};
use thiserror::Error;

mod projection;

/// Domain for one exact stored bridge encoding.
pub const CERTIFIED_SNAPSHOT_BRIDGE_RECORD_DOMAIN: &[u8] =
    b"TRAI_CERTIFIED_SNAPSHOT_BRIDGE_RECORD_V1";

const CERTIFIED_SNAPSHOT_BRIDGE_LOGICAL_DOMAIN: &[u8] =
    b"TRAI_CERTIFIED_SNAPSHOT_BRIDGE_LOGICAL_V1";

const KEY_PREFIX: &[u8] = b"certified-snapshot-bridge/v1/";
const SUCCESSOR_KEY_PREFIX: &[u8] = b"certified-snapshot-bridge-successor/v1/";
pub const MAX_CERTIFIED_SNAPSHOT_BRIDGE_LIST: usize = 64;
pub const MAX_CERTIFIED_SNAPSHOT_BRIDGE_PROVENANCE_HOPS: usize = 64;

/// Exact immutable lookup key for one verified bridge segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertifiedSnapshotBridgeKey {
    source_head: FinalizedHead,
    target_head: FinalizedHead,
    commitment: Hash384,
}

/// A bridge loaded only after its source and target are verified again.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedStoredSnapshotBridge {
    key: CertifiedSnapshotBridgeKey,
    bridge: CertifiedSnapshotBridge,
    target: VerifiedSnapshotAnchor,
}

/// The locally verified root from which a stored bridge path is replayed.
///
/// This remains private so callers must choose one of the two explicit public
/// entry points below. In particular, a trusted genesis anchor is never
/// reconstructed from bytes stored beside a bridge record.
#[expect(
    clippy::large_enum_variant,
    reason = "one value per bridge hop; boxing would lose Copy for no gain"
)]
#[derive(Clone, Copy)]
enum CertifiedSnapshotBridgePathRoot {
    Checkpoint(TrustedFinalizedCheckpoint),
    Anchor(VerifiedSnapshotAnchor),
}

#[derive(Debug, Error)]
pub enum CertifiedSnapshotBridgeStoreError {
    #[error("certified snapshot bridge storage lock was poisoned")]
    LockPoisoned,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error("the supplied consensus profile does not match the genesis descriptor")]
    ProfileIdentity,
    #[error("the trusted source checkpoint belongs to another genesis identity")]
    CheckpointGenesis,
    #[error("the supplied verified source anchor belongs to another genesis identity")]
    SourceGenesis,
    #[error("stored certified snapshot bridge exceeds the configured byte limit")]
    EncodedBytesLimit,
    #[error("stored certified snapshot bridge is not canonically encoded")]
    NonCanonicalEncoding,
    #[error(
        "stored certified snapshot bridge key does not bind its exact source, target, and commitment"
    )]
    KeyMismatch,
    #[error("snapshot bridge projection link limit must be between one and {maximum}")]
    ProjectionLimit { maximum: u32 },
    #[error("requested snapshot bridge head is outside the local chain and rule context")]
    ProjectionSourceContext,
    #[error("stored snapshot bridge does not authenticate the exact requested interior head")]
    ProjectionSourceMismatch,
    #[error("snapshot bridge projection lookup exhausted its {maximum}-key serving budget")]
    ProjectionLookupLimit { maximum: usize },
    #[error("certified snapshot bridge list limit must be between one and {maximum}")]
    ListLimit { maximum: usize },
    #[error("stored certified snapshot bridge key is malformed")]
    MalformedKey,
    #[error("a different bridge is already stored under this immutable key")]
    KeyConflict,
    #[error("stored certified snapshot bridge successor index is malformed")]
    MalformedSuccessor,
    #[error("stored certified snapshot bridge successor belongs to another source head")]
    SuccessorSourceMismatch,
    #[error("stored certified snapshot bridge successor refers to a missing raw bridge")]
    MissingSuccessorRecord,
    #[error("certified snapshot bridge successors conflict after finalized height {height}")]
    SuccessorConflict { height: u64 },
    #[error(
        "certified snapshot bridge provenance regresses from height {source_height} to {target_height}"
    )]
    ProvenanceRegression {
        source_height: u64,
        target_height: u64,
    },
    #[error("certified snapshot bridge provenance contains a cycle at finalized height {height}")]
    ProvenanceCycle { height: u64 },
    #[error("certified snapshot bridge provenance exceeds {maximum} verified segments")]
    ProvenanceLimit { maximum: usize },
    #[error(transparent)]
    Bridge(#[from] CertifiedSnapshotBridgeError),
}

impl CertifiedSnapshotBridgeKey {
    pub const fn new(
        source_head: FinalizedHead,
        target_head: FinalizedHead,
        commitment: Hash384,
    ) -> Self {
        Self {
            source_head,
            target_head,
            commitment,
        }
    }

    pub const fn source_head(self) -> FinalizedHead {
        self.source_head
    }

    pub const fn target_head(self) -> FinalizedHead {
        self.target_head
    }

    pub const fn commitment(self) -> Hash384 {
        self.commitment
    }
}

impl VerifiedStoredSnapshotBridge {
    pub const fn key(&self) -> CertifiedSnapshotBridgeKey {
        self.key
    }

    pub fn bridge(&self) -> &CertifiedSnapshotBridge {
        &self.bridge
    }

    pub const fn target(&self) -> VerifiedSnapshotAnchor {
        self.target
    }
}

impl TraiDagStore {
    /// Returns the newest bounded set of bridge lookup hints in target-head order.
    ///
    /// The keys are not finality proofs. Consumers must exact-load and verify a
    /// selected bridge against their own trusted source before using it.
    pub fn latest_certified_snapshot_bridge_keys(
        &self,
        maximum: usize,
    ) -> Result<Vec<CertifiedSnapshotBridgeKey>, CertifiedSnapshotBridgeStoreError> {
        if maximum == 0 || maximum > MAX_CERTIFIED_SNAPSHOT_BRIDGE_LIST {
            return Err(CertifiedSnapshotBridgeStoreError::ListLimit {
                maximum: MAX_CERTIFIED_SNAPSHOT_BRIDGE_LIST,
            });
        }
        let column = self.cf(schema::CF_SNAPSHOT_BRIDGE)?;
        let mut keys = Vec::with_capacity(maximum);
        let range_end = key_range_end(KEY_PREFIX);
        for item in self
            .db
            .iterator_cf(&column, IteratorMode::From(&range_end, Direction::Reverse))
        {
            let (raw, _) = item?;
            if !raw.starts_with(KEY_PREFIX) {
                break;
            }
            let key = CertifiedSnapshotBridgeKey::decode(&raw)
                .ok_or(CertifiedSnapshotBridgeStoreError::MalformedKey)?;
            keys.push(key);
            if keys.len() == maximum {
                break;
            }
        }
        keys.reverse();
        Ok(keys)
    }

    /// Follow the successor index from a trusted checkpoint. Verify each decoded
    /// segment independently and reject cycles, conflicts and height regressions.
    pub fn load_rooted_certified_snapshot_bridge_path(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        checkpoint: TrustedFinalizedCheckpoint,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Vec<VerifiedStoredSnapshotBridge>, CertifiedSnapshotBridgeStoreError> {
        self.assert_certified_snapshot_bridge_context(genesis, rules)?;
        if checkpoint.genesis_id() != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeStoreError::CheckpointGenesis);
        }

        self.load_rooted_certified_snapshot_bridge_path_from_root(
            genesis,
            rules,
            CertifiedSnapshotBridgePathRoot::Checkpoint(checkpoint),
            limits,
        )
    }

    /// Resume a bridge path from a verified anchor, including the compiled genesis.
    pub fn load_rooted_certified_snapshot_bridge_path_from_anchor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        source: VerifiedSnapshotAnchor,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Vec<VerifiedStoredSnapshotBridge>, CertifiedSnapshotBridgeStoreError> {
        self.assert_certified_snapshot_bridge_context(genesis, rules)?;
        if source.genesis_id() != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeStoreError::SourceGenesis);
        }

        self.load_rooted_certified_snapshot_bridge_path_from_root(
            genesis,
            rules,
            CertifiedSnapshotBridgePathRoot::Anchor(source),
            limits,
        )
    }

    fn load_rooted_certified_snapshot_bridge_path_from_root(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        root: CertifiedSnapshotBridgePathRoot,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Vec<VerifiedStoredSnapshotBridge>, CertifiedSnapshotBridgeStoreError> {
        let (checkpoint, mut source_head, mut source_anchor) = match root {
            CertifiedSnapshotBridgePathRoot::Checkpoint(checkpoint) => {
                (Some(checkpoint), checkpoint.head(), None)
            }
            CertifiedSnapshotBridgePathRoot::Anchor(anchor) => (None, anchor.head(), Some(anchor)),
        };

        let mut seen_heads = vec![source_head];
        let mut path = Vec::new();

        loop {
            let successor = self.certified_snapshot_bridge_successor(source_head)?;
            let Some(key) = successor else {
                return Ok(path);
            };
            if path.len() == MAX_CERTIFIED_SNAPSHOT_BRIDGE_PROVENANCE_HOPS {
                return Err(CertifiedSnapshotBridgeStoreError::ProvenanceLimit {
                    maximum: MAX_CERTIFIED_SNAPSHOT_BRIDGE_PROVENANCE_HOPS,
                });
            }

            let stored = match (checkpoint, source_anchor) {
                (Some(checkpoint), None) => self.load_certified_snapshot_bridge_from_checkpoint(
                    genesis, rules, checkpoint, key, limits,
                )?,
                (_, Some(anchor)) => self.load_certified_snapshot_bridge_from_anchor(
                    genesis, rules, anchor, key, limits,
                )?,
                (None, None) => unreachable!("a bridge path root always has a verifier"),
            }
            .ok_or(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)?;

            let target = stored.target();
            validate_provenance_successor(source_head, target.head(), &seen_heads)?;

            source_head = target.head();
            source_anchor = Some(target);
            seen_heads.push(source_head);
            path.push(stored);
        }
    }

    /// Persists a bridge only after the compiled checkpoint verifies every link.
    pub fn store_certified_snapshot_bridge_from_checkpoint(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        checkpoint: TrustedFinalizedCheckpoint,
        bridge: &CertifiedSnapshotBridge,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<VerifiedStoredSnapshotBridge, CertifiedSnapshotBridgeStoreError> {
        self.assert_certified_snapshot_bridge_context(genesis, rules)?;
        if checkpoint.genesis_id() != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeStoreError::CheckpointGenesis);
        }
        let verify = |candidate: &CertifiedSnapshotBridge| {
            candidate.verify_from_checkpoint(rules, genesis, checkpoint, limits)
        };
        let target = verify(bridge)?;
        self.store_verified_certified_snapshot_bridge(
            rules,
            checkpoint.head(),
            bridge,
            target,
            limits,
            verify,
        )
    }

    /// Persists a bridge only after the prior verified anchor authenticates every link.
    pub fn store_certified_snapshot_bridge_from_anchor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        source: VerifiedSnapshotAnchor,
        bridge: &CertifiedSnapshotBridge,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<VerifiedStoredSnapshotBridge, CertifiedSnapshotBridgeStoreError> {
        self.assert_certified_snapshot_bridge_context(genesis, rules)?;
        if source.genesis_id() != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeStoreError::SourceGenesis);
        }
        let verify = |candidate: &CertifiedSnapshotBridge| {
            candidate.verify_from_anchor(rules, genesis, source, limits)
        };
        let target = verify(bridge)?;
        self.store_verified_certified_snapshot_bridge(
            rules,
            source.head(),
            bridge,
            target,
            limits,
            verify,
        )
    }

    /// Loads and rechecks a bridge from an exact compiled checkpoint source.
    pub fn load_certified_snapshot_bridge_from_checkpoint(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        checkpoint: TrustedFinalizedCheckpoint,
        key: CertifiedSnapshotBridgeKey,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Option<VerifiedStoredSnapshotBridge>, CertifiedSnapshotBridgeStoreError> {
        self.assert_certified_snapshot_bridge_context(genesis, rules)?;
        if checkpoint.genesis_id() != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeStoreError::CheckpointGenesis);
        }
        if key.source_head != checkpoint.head() {
            return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
        }
        self.load_verified_certified_snapshot_bridge(rules, key, limits, |bridge| {
            bridge.verify_from_checkpoint(rules, genesis, checkpoint, limits)
        })
    }

    /// Loads and rechecks a bridge from a previously verified source anchor.
    pub fn load_certified_snapshot_bridge_from_anchor(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        source: VerifiedSnapshotAnchor,
        key: CertifiedSnapshotBridgeKey,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Option<VerifiedStoredSnapshotBridge>, CertifiedSnapshotBridgeStoreError> {
        self.assert_certified_snapshot_bridge_context(genesis, rules)?;
        if source.genesis_id() != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeStoreError::SourceGenesis);
        }
        if key.source_head != source.head() {
            return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
        }
        self.load_verified_certified_snapshot_bridge(rules, key, limits, |bridge| {
            bridge.verify_from_anchor(rules, genesis, source, limits)
        })
    }

    /// Like [`Self::load_certified_snapshot_bridge_from_anchor`], also giving the committee of
    /// each link in order.
    pub fn load_certified_snapshot_bridge_with_committees(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
        source: VerifiedSnapshotAnchor,
        key: CertifiedSnapshotBridgeKey,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<
        Option<(VerifiedStoredSnapshotBridge, Vec<ActiveCommittee>)>,
        CertifiedSnapshotBridgeStoreError,
    > {
        self.assert_certified_snapshot_bridge_context(genesis, rules)?;
        if source.genesis_id() != genesis.genesis_id() {
            return Err(CertifiedSnapshotBridgeStoreError::SourceGenesis);
        }
        if key.source_head != source.head() {
            return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
        }
        let mut committees = Vec::new();
        let stored =
            self.load_verified_certified_snapshot_bridge(rules, key, limits, |bridge| {
                let (target, links) =
                    bridge.verify_committees_from_anchor(rules, genesis, source, limits)?;
                committees = links;
                Ok(target)
            })?;
        Ok(stored.map(|stored| (stored, committees)))
    }

    fn store_verified_certified_snapshot_bridge<F>(
        &self,
        rules: RuleSchedule,
        source_head: FinalizedHead,
        bridge: &CertifiedSnapshotBridge,
        target: VerifiedSnapshotAnchor,
        limits: CertifiedSnapshotBridgeLimits,
        verify: F,
    ) -> Result<VerifiedStoredSnapshotBridge, CertifiedSnapshotBridgeStoreError>
    where
        F: Fn(
            &CertifiedSnapshotBridge,
        ) -> Result<VerifiedSnapshotAnchor, CertifiedSnapshotBridgeError>,
    {
        let encoded = canonical_bridge_encoding(rules, bridge, limits)?;
        let key = CertifiedSnapshotBridgeKey::new(
            source_head,
            target.head(),
            certified_snapshot_bridge_record_commitment(&encoded),
        );
        let _guard = self.snapshot_bridge_lock()?;
        let column = self.cf(schema::CF_SNAPSHOT_BRIDGE)?;
        let storage_key = key.encode();
        let successor_key = successor_index_key(source_head);
        let raw = self.db.get_cf(&column, &storage_key)?;
        match raw {
            Some(existing) if existing.as_slice() != encoded.as_slice() => {
                Err(CertifiedSnapshotBridgeStoreError::KeyConflict)
            }
            Some(_) => match self.db.get_cf(&column, &successor_key)? {
                Some(existing) if existing.as_slice() == storage_key.as_slice() => {
                    Ok(VerifiedStoredSnapshotBridge {
                        key,
                        bridge: bridge.clone(),
                        target,
                    })
                }
                Some(existing) => self.resolve_existing_snapshot_bridge_successor(
                    &column,
                    rules,
                    successor_key,
                    source_head,
                    key,
                    storage_key,
                    encoded,
                    bridge,
                    target,
                    limits,
                    &verify,
                    existing,
                ),
                None => {
                    let mut batch = WriteBatch::default();
                    batch.put_cf(&column, successor_key, &storage_key);
                    self.write_sync(batch)?;
                    Ok(VerifiedStoredSnapshotBridge {
                        key,
                        bridge: bridge.clone(),
                        target,
                    })
                }
            },
            None => match self.db.get_cf(&column, &successor_key)? {
                None => {
                    let mut batch = WriteBatch::default();
                    batch.put_cf(&column, &storage_key, &encoded);
                    batch.put_cf(&column, successor_key, &storage_key);
                    self.write_sync(batch)?;
                    Ok(VerifiedStoredSnapshotBridge {
                        key,
                        bridge: bridge.clone(),
                        target,
                    })
                }
                Some(existing) if existing.as_slice() == storage_key.as_slice() => {
                    Err(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)
                }
                Some(existing) => self.resolve_existing_snapshot_bridge_successor(
                    &column,
                    rules,
                    successor_key,
                    source_head,
                    key,
                    storage_key,
                    encoded,
                    bridge,
                    target,
                    limits,
                    &verify,
                    existing,
                ),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_existing_snapshot_bridge_successor<F>(
        &self,
        column: &std::sync::Arc<rocksdb::BoundColumnFamily<'_>>,
        rules: RuleSchedule,
        successor_key: Vec<u8>,
        source_head: FinalizedHead,
        incoming_key: CertifiedSnapshotBridgeKey,
        incoming_storage_key: Vec<u8>,
        incoming_encoded: Vec<u8>,
        incoming_bridge: &CertifiedSnapshotBridge,
        incoming_target: VerifiedSnapshotAnchor,
        limits: CertifiedSnapshotBridgeLimits,
        verify: &F,
        raw_successor: Vec<u8>,
    ) -> Result<VerifiedStoredSnapshotBridge, CertifiedSnapshotBridgeStoreError>
    where
        F: Fn(
            &CertifiedSnapshotBridge,
        ) -> Result<VerifiedSnapshotAnchor, CertifiedSnapshotBridgeError>,
    {
        let existing_key = CertifiedSnapshotBridgeKey::decode(&raw_successor)
            .ok_or(CertifiedSnapshotBridgeStoreError::MalformedSuccessor)?;
        if existing_key.source_head() != source_head {
            return Err(CertifiedSnapshotBridgeStoreError::SuccessorSourceMismatch);
        }
        let Some(existing_encoded) = self.db.get_cf(column, existing_key.encode())? else {
            return Err(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord);
        };
        let existing = self
            .load_verified_certified_snapshot_bridge(rules, existing_key, limits, verify)?
            .ok_or(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)?;
        if certified_snapshot_bridge_logical_commitment(source_head, existing.bridge())
            != certified_snapshot_bridge_logical_commitment(source_head, incoming_bridge)
        {
            return Err(CertifiedSnapshotBridgeStoreError::SuccessorConflict {
                height: source_head.height(),
            });
        }
        if incoming_encoded.as_slice() >= existing_encoded.as_slice() {
            return Ok(existing);
        }

        let mut batch = WriteBatch::default();
        batch.put_cf(column, &incoming_storage_key, &incoming_encoded);
        batch.put_cf(column, successor_key, &incoming_storage_key);
        batch.delete_cf(column, existing_key.encode());
        self.write_sync(batch)?;
        Ok(VerifiedStoredSnapshotBridge {
            key: incoming_key,
            bridge: incoming_bridge.clone(),
            target: incoming_target,
        })
    }

    fn load_verified_certified_snapshot_bridge<F>(
        &self,
        rules: RuleSchedule,
        key: CertifiedSnapshotBridgeKey,
        limits: CertifiedSnapshotBridgeLimits,
        verify: F,
    ) -> Result<Option<VerifiedStoredSnapshotBridge>, CertifiedSnapshotBridgeStoreError>
    where
        F: FnOnce(
            &CertifiedSnapshotBridge,
        ) -> Result<VerifiedSnapshotAnchor, CertifiedSnapshotBridgeError>,
    {
        let column = self.cf(schema::CF_SNAPSHOT_BRIDGE)?;
        let Some(encoded) = self.db.get_cf(&column, key.encode())? else {
            return Ok(None);
        };
        if encoded.len() > limits.maximum_encoded_bytes() {
            return Err(CertifiedSnapshotBridgeStoreError::EncodedBytesLimit);
        }
        let bridge = CertifiedSnapshotBridge::decode(rules, &encoded, limits)?;
        if bridge.encode(rules, limits)? != encoded.as_slice() {
            return Err(CertifiedSnapshotBridgeStoreError::NonCanonicalEncoding);
        }
        if certified_snapshot_bridge_record_commitment(&encoded) != key.commitment {
            return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
        }
        let target = verify(&bridge)?;
        if target.head() != key.target_head {
            return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
        }
        Ok(Some(VerifiedStoredSnapshotBridge {
            key,
            bridge,
            target,
        }))
    }

    /// The key and stored bytes of the bridge that continues from `source_head`, for a peer
    /// that checks them itself. They were verified when stored and must still match their key.
    pub fn certified_snapshot_bridge_bytes_after(
        &self,
        source_head: FinalizedHead,
    ) -> Result<Option<(CertifiedSnapshotBridgeKey, Vec<u8>)>, CertifiedSnapshotBridgeStoreError>
    {
        let Some(key) = self.certified_snapshot_bridge_successor(source_head)? else {
            return Ok(None);
        };
        let column = self.cf(schema::CF_SNAPSHOT_BRIDGE)?;
        let encoded = self
            .db
            .get_cf(&column, key.encode())?
            .ok_or(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)?;
        if certified_snapshot_bridge_record_commitment(&encoded) != key.commitment {
            return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
        }
        Ok(Some((key, encoded)))
    }

    /// The state a stored bridge starts from, as this node recorded it when it checked the bridge.
    pub fn stored_snapshot_bridge_source_state(
        &self,
        rules: RuleSchedule,
        key: CertifiedSnapshotBridgeKey,
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<StateCommitment, CertifiedSnapshotBridgeStoreError> {
        let column = self.cf(schema::CF_SNAPSHOT_BRIDGE)?;
        let encoded = self
            .db
            .get_cf(&column, key.encode())?
            .ok_or(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)?;
        if certified_snapshot_bridge_record_commitment(&encoded) != key.commitment {
            return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
        }
        Ok(CertifiedSnapshotBridge::decode(rules, &encoded, limits)?.source_state())
    }

    /// The key of the stored bridge that continues from `source_head`. It only narrows a lookup:
    /// the bridge it names is checked again when it is loaded.
    pub fn certified_snapshot_bridge_successor(
        &self,
        source_head: FinalizedHead,
    ) -> Result<Option<CertifiedSnapshotBridgeKey>, CertifiedSnapshotBridgeStoreError> {
        let column = self.cf(schema::CF_SNAPSHOT_BRIDGE)?;
        let Some(raw) = self.db.get_cf(&column, successor_index_key(source_head))? else {
            return Ok(None);
        };
        let key = CertifiedSnapshotBridgeKey::decode(&raw)
            .ok_or(CertifiedSnapshotBridgeStoreError::MalformedSuccessor)?;
        if key.source_head() != source_head {
            return Err(CertifiedSnapshotBridgeStoreError::SuccessorSourceMismatch);
        }
        Ok(Some(key))
    }

    fn assert_certified_snapshot_bridge_context(
        &self,
        genesis: GenesisDescriptor,
        rules: RuleSchedule,
    ) -> Result<(), CertifiedSnapshotBridgeStoreError> {
        if !rules.starts_from(genesis) {
            return Err(CertifiedSnapshotBridgeStoreError::ProfileIdentity);
        }
        self.assert_genesis_descriptor(genesis)?;
        Ok(())
    }

    fn snapshot_bridge_lock(
        &self,
    ) -> Result<MutexGuard<'_, ()>, CertifiedSnapshotBridgeStoreError> {
        self.snapshot_bridge_lock
            .lock()
            .map_err(|_| CertifiedSnapshotBridgeStoreError::LockPoisoned)
    }
}

impl CertifiedSnapshotBridgeKey {
    fn encode(self) -> Vec<u8> {
        let source = self.source_head.encode();
        let target = self.target_head.encode();
        let mut bytes = Vec::with_capacity(
            KEY_PREFIX.len() + source.len() + target.len() + self.commitment.as_bytes().len(),
        );
        bytes.extend_from_slice(KEY_PREFIX);
        bytes.extend_from_slice(&target);
        bytes.extend_from_slice(&source);
        bytes.extend_from_slice(self.commitment.as_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let payload = bytes.strip_prefix(KEY_PREFIX)?;
        let head_bytes = tenrai_traidag::FINALIZED_HEAD_RECORD_BYTES;
        if payload.len() != head_bytes * 2 + 48 {
            return None;
        }
        let target_head = FinalizedHead::decode_record(&payload[..head_bytes])
            .ok()?
            .into_head();
        let source_head = FinalizedHead::decode_record(&payload[head_bytes..head_bytes * 2])
            .ok()?
            .into_head();
        let commitment = Hash384(payload[head_bytes * 2..].try_into().ok()?);
        Some(Self::new(source_head, target_head, commitment))
    }
}

fn successor_index_key(source_head: FinalizedHead) -> Vec<u8> {
    let source = source_head.encode();
    let mut bytes = Vec::with_capacity(SUCCESSOR_KEY_PREFIX.len() + source.len());
    bytes.extend_from_slice(SUCCESSOR_KEY_PREFIX);
    bytes.extend_from_slice(&source);
    bytes
}

fn key_range_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    let Some(last) = end.last_mut() else {
        return end;
    };
    *last = last
        .checked_add(1)
        .expect("snapshot bridge key prefix has range end");
    end
}

fn validate_provenance_successor(
    source: FinalizedHead,
    target: FinalizedHead,
    seen: &[FinalizedHead],
) -> Result<(), CertifiedSnapshotBridgeStoreError> {
    if seen.contains(&target) {
        return Err(CertifiedSnapshotBridgeStoreError::ProvenanceCycle {
            height: target.height(),
        });
    }
    if target.height() <= source.height() {
        return Err(CertifiedSnapshotBridgeStoreError::ProvenanceRegression {
            source_height: source.height(),
            target_height: target.height(),
        });
    }
    Ok(())
}

fn canonical_bridge_encoding(
    rules: RuleSchedule,
    bridge: &CertifiedSnapshotBridge,
    limits: CertifiedSnapshotBridgeLimits,
) -> Result<Vec<u8>, CertifiedSnapshotBridgeStoreError> {
    let encoded = bridge.encode(rules, limits)?;
    if encoded.len() > limits.maximum_encoded_bytes() {
        return Err(CertifiedSnapshotBridgeStoreError::EncodedBytesLimit);
    }
    let decoded = CertifiedSnapshotBridge::decode(rules, &encoded, limits)?;
    if decoded.encode(rules, limits)? != encoded {
        return Err(CertifiedSnapshotBridgeStoreError::NonCanonicalEncoding);
    }
    Ok(encoded)
}

fn certified_snapshot_bridge_logical_commitment(
    source_head: FinalizedHead,
    bridge: &CertifiedSnapshotBridge,
) -> Hash384 {
    let links = bridge.links();
    let mut bytes = Vec::with_capacity(
        source_head.encode().len()
            + std::mem::size_of::<u32>()
            + links.len() * tenrai_traidag::SNAPSHOT_BRIDGE_BODY_BYTES,
    );
    bytes.extend_from_slice(&source_head.encode());
    bytes.extend_from_slice(
        &u32::try_from(links.len())
            .expect("certified snapshot bridge link count is bounded")
            .to_be_bytes(),
    );
    for link in links {
        bytes.extend_from_slice(&link.bridge_certificate().body().encode());
    }
    sha384_domain_hash(CERTIFIED_SNAPSHOT_BRIDGE_LOGICAL_DOMAIN, &[&bytes])
}

/// Stable commitment for a canonical certified snapshot bridge encoding.
pub fn certified_snapshot_bridge_record_commitment(encoded: &[u8]) -> Hash384 {
    sha384_domain_hash(CERTIFIED_SNAPSHOT_BRIDGE_RECORD_DOMAIN, &[encoded])
}

#[cfg(test)]
#[path = "../../tests/snapshots/certified_snapshot_bridge.rs"]
mod tests;
