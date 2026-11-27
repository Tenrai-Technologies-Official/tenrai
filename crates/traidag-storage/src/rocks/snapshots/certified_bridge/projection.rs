//! Read-only bounded projection of a stored verified bridge. No index or record is rewritten.
use super::*;
use tenrai_traidag::{
    MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS, ResolvedFinalizedState, next_snapshot_bridge_anchor_height,
};

const MAX_PROJECTION_KEYS: usize = 64;

fn head_context(rules: RuleSchedule, head: FinalizedHead) -> bool {
    let expected = rules.id_at(head.height());
    head.chain_id() == rules.chain_id()
        && head.protocol_version() == expected.protocol_version
        && head.params_hash() == expected.params_hash
        && head.pacing_slot() == head.height()
}

fn key_context(rules: RuleSchedule, key: CertifiedSnapshotBridgeKey) -> bool {
    head_context(rules, key.source_head())
        && head_context(rules, key.target_head())
        && key.source_head().height() < key.target_head().height()
}

fn target_prefix(rules: RuleSchedule, height: u64) -> Vec<u8> {
    // Existing immutable keys encode target_head first: chain, protocol, then big-endian height.
    let mut prefix = Vec::with_capacity(KEY_PREFIX.len() + 48 + 2 + 8);
    prefix.extend_from_slice(KEY_PREFIX);
    prefix.extend_from_slice(rules.chain_id().as_bytes());
    prefix.extend_from_slice(&rules.id_at(height).protocol_version.to_be_bytes());
    prefix.extend_from_slice(&height.to_be_bytes());
    prefix
}

impl TraiDagStore {
    /// Binary response ceiling; hexadecimal plus DTO metadata fits a 2 MiB client response cap.
    pub const MAX_SNAPSHOT_BRIDGE_RESPONSE_BYTES: usize = 768 * 1024;

    /// Return a bounded bridge prefix from an exact source or signed interior head.
    /// Check at most 64 target keys and decode at most one stored segment. The reply
    /// is capped at 768 KiB. Report inconsistent history or exhausted lookup budget as errors.
    pub fn certified_snapshot_bridge_prefix_after(
        &self,
        rules: RuleSchedule,
        after: FinalizedHead,
        maximum_links: u32,
    ) -> Result<Option<(FinalizedHead, FinalizedHead, Vec<u8>)>, CertifiedSnapshotBridgeStoreError>
    {
        if maximum_links == 0 || maximum_links > MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS {
            return Err(CertifiedSnapshotBridgeStoreError::ProjectionLimit {
                maximum: MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS,
            });
        }
        if !head_context(rules, after) {
            return Err(CertifiedSnapshotBridgeStoreError::ProjectionSourceContext);
        }
        let column = self.cf(schema::CF_SNAPSHOT_BRIDGE)?;
        if let Some(key) = self.certified_snapshot_bridge_successor(after)? {
            if !key_context(rules, key) {
                return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
            }
            let encoded = self
                .db
                .get_cf(&column, key.encode())?
                .ok_or(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)?;
            return project(rules, after, key, &encoded, maximum_links).map(Some);
        }
        let mut target = after.height();
        let mut examined = 0;
        let mut iterator = self.db.raw_iterator_cf(&column);
        for _ in 0..MAX_CERTIFIED_SNAPSHOT_BRIDGE_LINKS {
            target = next_snapshot_bridge_anchor_height(rules, target)?;
            let prefix = target_prefix(rules, target);
            iterator.seek(&prefix);
            while iterator.valid() {
                let raw = iterator
                    .key()
                    .ok_or(CertifiedSnapshotBridgeStoreError::MalformedKey)?;
                if !raw.starts_with(&prefix) {
                    break;
                }
                if examined == MAX_PROJECTION_KEYS {
                    return Err(CertifiedSnapshotBridgeStoreError::ProjectionLookupLimit {
                        maximum: MAX_PROJECTION_KEYS,
                    });
                }
                examined += 1;
                let key = CertifiedSnapshotBridgeKey::decode(raw)
                    .ok_or(CertifiedSnapshotBridgeStoreError::MalformedKey)?;
                if !key_context(rules, key) {
                    return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
                }
                if key.source_head().height() <= after.height()
                    && (key.source_head().height() != after.height() || key.source_head() == after)
                {
                    iterator.status()?;
                    let encoded = iterator
                        .value()
                        .ok_or(CertifiedSnapshotBridgeStoreError::MissingSuccessorRecord)?;
                    // Exactly one decode: a mismatch refuses this inconsistent local history.
                    return project(rules, after, key, encoded, maximum_links).map(Some);
                }
                iterator.next();
            }
            iterator.status()?;
        }
        Ok(None)
    }
}

fn project(
    rules: RuleSchedule,
    after: FinalizedHead,
    key: CertifiedSnapshotBridgeKey,
    encoded: &[u8],
    maximum_links: u32,
) -> Result<(FinalizedHead, FinalizedHead, Vec<u8>), CertifiedSnapshotBridgeStoreError> {
    let limits = CertifiedSnapshotBridgeLimits::standard();
    if encoded.len() > limits.maximum_encoded_bytes() {
        return Err(CertifiedSnapshotBridgeStoreError::EncodedBytesLimit);
    }
    if certified_snapshot_bridge_record_commitment(encoded) != key.commitment() {
        return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
    }
    let stored = CertifiedSnapshotBridge::decode(rules, encoded, limits)?;
    ResolvedFinalizedState::new(rules, key.source_head(), stored.source_state())
        .map_err(CertifiedSnapshotBridgeError::from)?;
    let mut prior = key.source_head();
    let mut start = (prior == after).then_some((0, stored.source_state()));
    for (index, link) in stored.links().iter().enumerate() {
        let target = FinalizedHead::from_candidate(link.target());
        let body = link.bridge_certificate().body();
        if !head_context(rules, target)
            || body.source_head() != prior
            || body.target_head() != target
            || next_snapshot_bridge_anchor_height(rules, prior.height())? != target.height()
        {
            return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
        }
        prior = target;
        if target == after {
            start = Some((index + 1, link.target().state()));
        }
    }
    if prior != key.target_head() {
        return Err(CertifiedSnapshotBridgeStoreError::KeyMismatch);
    }
    let (start, source_state) =
        start.ok_or(CertifiedSnapshotBridgeStoreError::ProjectionSourceMismatch)?;
    let links = stored
        .links()
        .get(start..)
        .ok_or(CertifiedSnapshotBridgeStoreError::ProjectionSourceMismatch)?;
    let response_limits = CertifiedSnapshotBridgeLimits::new(
        maximum_links,
        TraiDagStore::MAX_SNAPSHOT_BRIDGE_RESPONSE_BYTES,
    )
    .map_err(CertifiedSnapshotBridgeError::from)?;
    let prefix =
        CertifiedSnapshotBridge::bounded_prefix(rules, source_state, links, response_limits)?;
    let target = prefix
        .links()
        .last()
        .map(|link| FinalizedHead::from_candidate(link.target()))
        .ok_or(CertifiedSnapshotBridgeStoreError::ProjectionSourceMismatch)?;
    Ok((after, target, prefix.encode(rules, response_limits)?))
}
