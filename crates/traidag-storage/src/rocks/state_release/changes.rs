//! Keep pre-cut values for changed keys until the predecessor state expires.
//! Export these records so snapshots can reconstruct retained anchors.

use super::*;
use tenrai_traidag::{
    AnchorChangeMap, decode_anchor_changes, encode_anchor_changes,
    patricia::{LeafChange, diff_leaves},
};

/// One install deletes the anchor changes of at most this many old heights, so a floor that
/// jumps drains over several cuts.
const MAX_EXPIRED_CHANGE_HEIGHTS: usize = 64;

impl TraiDagStore {
    /// Collects predecessor values for changed anchor-map paths.
    /// Reads the new state from the pending install.
    pub(super) fn cut_anchor_changes(
        &self,
        predecessor: DecodedFinalizedHeadRecord,
        after: &StateCommitment,
        written: &[StateWrite],
    ) -> Result<Vec<AnchorChange>, ReleaseWalkError> {
        let before = self.predecessor_state(predecessor)?;
        if before.height() == 0 {
            return Ok(Vec::new());
        }
        let reader = InstallNodeReader {
            stored: self.state_nodes(),
            written,
        };
        let budget = written
            .len()
            .saturating_mul(RELEASE_WALK_NODES_PER_WRITE)
            .saturating_add(RELEASE_WALK_SLACK);
        let mut changes = Vec::new();
        for map in AnchorChangeMap::ALL {
            let mut leaves = diff_leaves(
                map.config(),
                &reader,
                map.root(before),
                map.root(*after),
                budget,
            )?
            .into_iter()
            .peekable();
            while let Some(leaf) = leaves.next() {
                let (key, value) = match leaf {
                    // A key whose value changed is removed and inserted in one place.
                    LeafChange::Removed(key, value) => {
                        let _ = leaves.next_if(
                            |next| matches!(next, LeafChange::Inserted(inserted, _) if *inserted == key),
                        );
                        (key, Some(value))
                    }
                    LeafChange::Inserted(key, _) => (key, None),
                };
                changes.push(AnchorChange::new(before.height(), map, key, value));
            }
        }
        Ok(changes)
    }

    /// The stored form of the anchor changes at `height`, masked like the nodes they come from.
    pub(in crate::rocks) fn anchor_change_record(
        &self,
        height: u64,
        changes: &[AnchorChange],
    ) -> Result<(Vec<u8>, Vec<u8>), StoreError> {
        let key = height_key(ANCHOR_CHANGES, height).to_vec();
        let bytes = encode_anchor_changes(changes);
        let record = match self.masked_values.as_ref() {
            Some(values) => values
                .frame_value(schema::CF_STATE_RELEASE, &key, &bytes)
                .map_err(StoreError::from)?,
            None => bytes,
        };
        Ok((key, record))
    }

    /// Reads the values at `height` changed by the following cut.
    /// Returns `None` outside retained history and honors the supplied read view.
    pub(in crate::rocks) fn anchor_changes_at(
        &self,
        height: u64,
        view: Option<&ReadView<'_>>,
    ) -> Result<Option<Vec<AnchorChange>>, StoreError> {
        let key = height_key(ANCHOR_CHANGES, height);
        let mut reads = rocksdb::ReadOptions::default();
        if let Some(view) = view {
            view.apply(&mut reads);
        }
        let Some(stored) = self
            .db
            .get_cf_opt(&self.cf(schema::CF_STATE_RELEASE)?, key, &reads)?
        else {
            return Ok(None);
        };
        let bytes = match self.masked_values.as_ref() {
            Some(values) => values
                .unframe_value(schema::CF_STATE_RELEASE, &key, &stored)
                .map_err(StoreError::from)?,
            None => stored,
        };
        let changes = decode_anchor_changes(&bytes).map_err(|_| StoreError::Corrupt)?;
        if changes.iter().any(|change| change.height() != height) {
            return Err(StoreError::Corrupt);
        }
        Ok(Some(changes))
    }

    /// The heights below `floor` whose anchor changes this install deletes, and the cursor after
    /// them. No kept state lies below the floor, so no package needs them.
    pub(super) fn expired_anchor_changes(
        &self,
        floor: u64,
    ) -> Result<(Vec<u64>, Option<u64>), StoreError> {
        let meta = self.cf(schema::CF_META)?;
        let cursor = self
            .db
            .get_cf(&meta, ANCHOR_CHANGE_CURSOR_KEY)?
            .map(|bytes| decode_height(&bytes).ok_or(StoreError::Corrupt))
            .transpose()?
            .unwrap_or(0);
        if cursor >= floor {
            return Ok((Vec::new(), None));
        }
        let column = self.cf(schema::CF_STATE_RELEASE)?;
        let start = height_key(ANCHOR_CHANGES, cursor);
        let mut expired = Vec::new();
        let mut next = floor;
        for entry in self
            .db
            .iterator_cf(&column, IteratorMode::From(&start, Direction::Forward))
        {
            let (key, _) = entry?;
            if key.first() != Some(&ANCHOR_CHANGES) {
                break;
            }
            let height = decode_height_key(&key).ok_or(StoreError::Corrupt)?;
            if height >= floor {
                break;
            }
            if expired.len() == MAX_EXPIRED_CHANGE_HEIGHTS {
                next = height;
                break;
            }
            expired.push(height);
        }
        Ok((expired, Some(next)))
    }

    /// The oldest height whose anchor changes stay: the floor of a node that keeps recent
    /// states, and for an archive what the engine, the pins and the exports still read.
    pub(super) fn anchor_change_floor(&self, predecessor_height: u64) -> Option<u64> {
        let bounds = self.state_history.lock().ok()?;
        Some(if bounds.recent {
            bounds.floor
        } else {
            history_target(&bounds, predecessor_height)
        })
    }
}

/// Oldest state required by a live reader or retention pin.
pub(super) fn history_target(bounds: &HistoryBounds, predecessor_height: u64) -> u64 {
    let pinned = bounds.pins.keys().next().copied();
    let index = bounds.index.filter(|height| *height >= bounds.holds_from);
    [
        Some(bounds.retain_from),
        Some(predecessor_height),
        bounds.retention,
        bounds.export_hold,
        pinned,
        index,
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(0)
}
