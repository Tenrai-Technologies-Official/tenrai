use super::*;

impl CapturedFrames {
    pub(super) fn accept_private_recovery<S: SnapshotStateNodeSink>(
        &mut self,
        segment: &SnapshotSegment,
        manifest: &StateSnapshotManifest,
        sink: &mut S,
    ) -> Result<(), SnapshotPayloadSinkError<S::Error>> {
        let namespace = segment.namespace();
        visit_segment_frames(namespace, segment.bytes(), |_, key, row| {
            if namespace == SnapshotNamespace::PrivateNoteLog {
                self.note_log
                    .accept(manifest.chain_id(), key, row)
                    .map_err(|_| SnapshotSemanticError::PrivateRecovery)?;
            } else {
                let height =
                    u64::from_be_bytes(key.as_bytes()[..8].try_into().expect("fixed hash prefix"));
                if row.len() != 48
                    || key.as_bytes()[9..].iter().any(|byte| *byte != 0)
                    || height == 0
                    || height > manifest.state().height()
                {
                    return Err(SnapshotSemanticError::PrivateRecovery.into());
                }
                self.private_spend_rows = self
                    .private_spend_rows
                    .checked_add(1)
                    .ok_or(SnapshotSemanticError::PrivateRecovery)?;
            }
            sink.insert_private_recovery_row(namespace, key, row)
                .map_err(SnapshotPayloadSinkError::Insert)
        })
        .map_err(map_sink_visit_error)
    }

    pub(super) fn validate_private_recovery<S: SnapshotStateNodeSink>(
        &self,
        _manifest: &StateSnapshotManifest,
        private: Option<&Tsp2CommittedValues>,
        source: &S,
    ) -> Result<(), SnapshotSemanticError> {
        let notes_match = private.map_or(self.note_log.matches_empty(), |values| {
            values.holds_note_log(&self.note_log)
        });
        if !notes_match || self.private_spend_rows != self.private_nullifier_leaves {
            return Err(SnapshotSemanticError::PrivateRecovery);
        }
        let root = private.map_or(
            Tsp2NullifierSet::empty().root(),
            Tsp2CommittedValues::permanent_nullifier_root,
        );
        validate_spend_rows(source, root, self.private_nullifier_leaves)
    }
}

fn validate_spend_rows<S: SnapshotStateNodeSink>(
    source: &S,
    root: Hash384,
    expected: u64,
) -> Result<(), SnapshotSemanticError> {
    let set = Tsp2NullifierSet::from_root(root);
    let mut valid = true;
    let mut seen = 0u64;
    source
        .visit_private_spend_rows(&mut |_, bytes| {
            seen = seen.saturating_add(1);
            let nullifier = <[u8; 48]>::try_from(bytes)
                .ok()
                .and_then(|bytes| Tsp2NoteNullifier::from_hash384(Hash384(bytes)).ok());
            valid &=
                nullifier.is_some_and(|nullifier| set.contains(source, nullifier).unwrap_or(false));
        })
        .map_err(|_| SnapshotSemanticError::PrivateRecovery)?;
    if !valid || seen != expected {
        return Err(SnapshotSemanticError::PrivateRecovery);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
