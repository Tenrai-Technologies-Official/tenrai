use super::*;

impl CertifiedSnapshotBridge {
    /// Selects complete leading links under both local serving budgets before cloning or encoding.
    /// This checks wire bounds only; callers must authenticate the source and the stored history.
    pub fn bounded_prefix(
        rules: RuleSchedule,
        source_state: StateCommitment,
        links: &[CertifiedSnapshotBridgeLink],
        limits: CertifiedSnapshotBridgeLimits,
    ) -> Result<Self, CertifiedSnapshotBridgeError> {
        if links.is_empty() {
            return Err(CertifiedSnapshotBridgeError::Empty);
        }
        let maximum_links = usize::try_from(limits.maximum_links())
            .map_err(|_| CertifiedSnapshotBridgeError::Arithmetic)?;
        let mut encoded_bytes = BRIDGE_HEADER_BYTES;
        let mut count = 0;
        for link in links.iter().take(maximum_links) {
            let link_bytes = link.encoded_len(rules)?;
            let next = encoded_bytes
                .checked_add(4)
                .and_then(|total| total.checked_add(link_bytes))
                .ok_or(CertifiedSnapshotBridgeError::Arithmetic)?;
            if next > limits.maximum_encoded_bytes() {
                break;
            }
            encoded_bytes = next;
            count += 1;
        }
        if count == 0 {
            return Err(CertifiedSnapshotBridgeError::EncodingLimit);
        }
        Self::new(source_state, links[..count].to_vec(), limits)
    }

    /// Largest single-link bridge permitted by the selected rules' wire bounds.
    pub fn maximum_single_link_encoded_bytes(
        rules: RuleSchedule,
    ) -> Result<usize, CertifiedSnapshotBridgeError> {
        let link_bytes = maximum_link_bytes(rules)?;
        BRIDGE_HEADER_BYTES
            .checked_add(4)
            .and_then(|bytes| bytes.checked_add(link_bytes))
            .ok_or(CertifiedSnapshotBridgeError::Arithmetic)
    }
}
