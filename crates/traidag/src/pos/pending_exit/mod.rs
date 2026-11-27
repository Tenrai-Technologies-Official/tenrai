use super::StakePositionRecord;
use crate::ordered_index::{
    ORDERED_INDEX_MAX_VALIDATION_NODES, OrderedIndex, OrderedIndexConfig, OrderedIndexError,
    OrderedIndexNodeReader, OrderedIndexOverlay, OrderedIndexOverlayLimits, OrderedIndexUpdate,
    OrderedIndexValidationLimits,
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::{Hash384, params::staking::MAX_STAKE_POSITIONS};
use thiserror::Error;

pub const PENDING_EXIT_INDEX_DOMAIN: &[u8] = b"TRAI_PENDING_EXIT_QUEUE_V1";
pub const PENDING_EXIT_KEY_BYTES: usize = 8 + 48;

const CONFIG: OrderedIndexConfig =
    OrderedIndexConfig::new(PENDING_EXIT_INDEX_DOMAIN, PENDING_EXIT_KEY_BYTES as u8, 0);
const MAX_PENDING_EXIT_ENTRIES: usize = MAX_STAKE_POSITIONS as usize;

/// Bounded work for a complete pending-exit and stake-position cross-check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingExitValidationLimits {
    pub max_nodes: usize,
    pub max_entries: usize,
    pub max_positions: usize,
}

impl Default for PendingExitValidationLimits {
    fn default() -> Self {
        Self {
            max_nodes: ORDERED_INDEX_MAX_VALIDATION_NODES,
            max_entries: MAX_PENDING_EXIT_ENTRIES,
            max_positions: MAX_PENDING_EXIT_ENTRIES,
        }
    }
}

impl PendingExitValidationLimits {
    pub const fn new(max_nodes: usize, max_entries: usize, max_positions: usize) -> Self {
        Self {
            max_nodes,
            max_entries,
            max_positions,
        }
    }

    fn validate(self) -> Result<(), PendingExitError> {
        if self.max_nodes == 0
            || self.max_nodes > ORDERED_INDEX_MAX_VALIDATION_NODES
            || self.max_entries == 0
            || self.max_entries > MAX_PENDING_EXIT_ENTRIES
            || self.max_positions == 0
            || self.max_positions > MAX_PENDING_EXIT_ENTRIES
        {
            return Err(PendingExitError::ValidationLimit);
        }
        Ok(())
    }
}

/// One queued exit, ordered by request height and then position; the key is the whole entry.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PendingExit {
    exit_request_height: u64,
    position_id: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum PendingExitError {
    #[error("pending-exit key has the wrong length")]
    KeyLength,
    #[error("pending-exit entries carry no value")]
    UnexpectedValue,
    #[error("the position already has a queued exit")]
    DuplicateExit,
    #[error("the queue has no entry for this position")]
    MissingExit,
    #[error("the pending-exit release budget must be positive")]
    ZeroReleaseBudget,
    #[error("pending-exit validation limits are outside protocol bounds")]
    ValidationLimit,
    #[error("the pending-exit queue exceeds the validation limit")]
    EntryLimit,
    #[error("the supplied stake positions exceed the validation limit")]
    PositionLimit,
    #[error("the supplied stake positions repeat an identifier")]
    DuplicatePositionRecord,
    #[error("the pending-exit queue repeats a position")]
    DuplicateQueuedPosition,
    #[error("the pending-exit queue names a position that does not exist")]
    QueuedPositionMissing,
    #[error("the pending-exit queue disagrees with a position exit request")]
    QueuedPositionMismatch,
    #[error("an exit-requested position is absent from the pending-exit queue")]
    MissingQueuedPosition,
    #[error(transparent)]
    Index(#[from] OrderedIndexError),
}

impl PendingExit {
    pub const fn new(exit_request_height: u64, position_id: Hash384) -> Self {
        Self {
            exit_request_height,
            position_id,
        }
    }

    pub const fn exit_request_height(self) -> u64 {
        self.exit_request_height
    }

    pub const fn position_id(self) -> Hash384 {
        self.position_id
    }

    pub fn key(self) -> [u8; PENDING_EXIT_KEY_BYTES] {
        let mut key = [0; PENDING_EXIT_KEY_BYTES];
        key[..8].copy_from_slice(&self.exit_request_height.to_be_bytes());
        key[8..].copy_from_slice(self.position_id.as_bytes());
        key
    }

    pub fn from_key(key: &[u8]) -> Result<Self, PendingExitError> {
        let key: &[u8; PENDING_EXIT_KEY_BYTES] =
            key.try_into().map_err(|_| PendingExitError::KeyLength)?;
        Ok(Self {
            exit_request_height: u64::from_be_bytes(key[..8].try_into().expect("fixed key")),
            position_id: Hash384(key[8..].try_into().expect("fixed key")),
        })
    }

    pub const fn is_eligible_at(self, active_snapshot_source_height: u64) -> bool {
        self.exit_request_height <= active_snapshot_source_height
    }
}

/// The committed queue of positions waiting for their exit to retire.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingExitQueue {
    index: OrderedIndex,
}

impl PendingExitQueue {
    pub fn empty() -> Self {
        Self {
            index: OrderedIndex::new(CONFIG).expect("fixed pending-exit index configuration"),
        }
    }

    pub fn from_root(root: Hash384) -> Result<Self, PendingExitError> {
        Ok(Self {
            index: OrderedIndex::from_root(CONFIG, root)?,
        })
    }

    pub const fn root(&self) -> Hash384 {
        self.index.root()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub const fn index(&self) -> &OrderedIndex {
        &self.index
    }

    pub fn contains<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        entry: PendingExit,
    ) -> Result<bool, PendingExitError> {
        Ok(self.index.get(reader, &entry.key())?.is_some())
    }

    /// The oldest queued exit, or `None` when nothing is waiting.
    pub fn head<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
    ) -> Result<Option<PendingExit>, PendingExitError> {
        Ok(self.page(reader, None, 1)?.into_iter().next())
    }

    /// Reads queued exits in order, starting at or after `start`.
    pub fn page<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        start: Option<PendingExit>,
        limit: usize,
    ) -> Result<Vec<PendingExit>, PendingExitError> {
        if self.index.is_empty() {
            return Ok(Vec::new());
        }
        let start = start.map(PendingExit::key);
        let page = self.index.page_from(
            reader,
            start.as_ref().map_or(&[][..], |key| &key[..]),
            limit,
        )?;
        page.into_entries()
            .into_iter()
            .map(|entry| {
                let (key, value) = entry.into_parts();
                if !value.is_empty() {
                    return Err(PendingExitError::UnexpectedValue);
                }
                PendingExit::from_key(&key)
            })
            .collect()
    }

    /// Every queued exit eligible at this snapshot source height, up to `budget`.
    pub fn eligible_prefix<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        active_snapshot_source_height: u64,
        budget: usize,
    ) -> Result<Vec<PendingExit>, PendingExitError> {
        if budget == 0 {
            return Err(PendingExitError::ZeroReleaseBudget);
        }
        let mut eligible: Vec<PendingExit> = Vec::new();
        while eligible.len() < budget {
            let wanted = (budget - eligible.len()).min(MAX_PAGE);
            let cursor = match eligible.last().copied() {
                Some(entry) => match next_key_after(entry) {
                    Some(next) => Some(next),
                    None => return Ok(eligible),
                },
                None => None,
            };
            let page = self.page(reader, cursor, wanted)?;
            let read = page.len();
            for entry in page {
                if !entry.is_eligible_at(active_snapshot_source_height) {
                    return Ok(eligible);
                }
                eligible.push(entry);
            }
            if read < wanted {
                break;
            }
        }
        Ok(eligible)
    }

    pub fn overlay<'a, R: OrderedIndexNodeReader>(
        &'a self,
        reader: &'a R,
        limits: OrderedIndexOverlayLimits,
    ) -> Result<PendingExitOverlay<'a, R>, PendingExitError> {
        Ok(PendingExitOverlay {
            overlay: self.index.overlay_with_limits(reader, limits)?,
        })
    }

    pub fn apply(&self, update: &OrderedIndexUpdate) -> Result<Self, PendingExitError> {
        Ok(Self {
            index: self.index.apply(update)?,
        })
    }

    /// Validates the committed queue against the complete finalized position set.
    pub fn validate_against_positions<R: OrderedIndexNodeReader>(
        &self,
        reader: &R,
        positions: &[StakePositionRecord],
        limits: PendingExitValidationLimits,
    ) -> Result<(), PendingExitError> {
        limits.validate()?;
        if positions.len() > limits.max_positions {
            return Err(PendingExitError::PositionLimit);
        }
        self.index.validate_structure(
            reader,
            OrderedIndexValidationLimits {
                max_nodes: limits.max_nodes,
            },
        )?;

        let mut positions_by_id = BTreeMap::new();
        for position in positions {
            if positions_by_id
                .insert(position.position_id(), position)
                .is_some()
            {
                return Err(PendingExitError::DuplicatePositionRecord);
            }
        }

        let mut queued_entries = BTreeSet::new();
        let mut queued_positions = BTreeSet::new();
        let mut cursor = None;
        let mut exhausted = false;
        while !exhausted {
            if queued_entries.len() == limits.max_entries {
                if !self.page(reader, cursor, 1)?.is_empty() {
                    return Err(PendingExitError::EntryLimit);
                }
                break;
            }
            let wanted = (limits.max_entries - queued_entries.len()).min(MAX_PAGE);
            let page = self.page(reader, cursor, wanted)?;
            let Some(last) = page.last().copied() else {
                break;
            };

            for entry in page {
                if !queued_entries.insert(entry) || !queued_positions.insert(entry.position_id()) {
                    return Err(PendingExitError::DuplicateQueuedPosition);
                }
                let position = positions_by_id
                    .get(&entry.position_id())
                    .ok_or(PendingExitError::QueuedPositionMissing)?;
                if position.exit_request_height() != Some(entry.exit_request_height()) {
                    return Err(PendingExitError::QueuedPositionMismatch);
                }
            }

            match next_key_after(last) {
                Some(next) => cursor = Some(next),
                None => exhausted = true,
            }
        }

        for position in positions {
            let Some(exit_request_height) = position.exit_request_height() else {
                continue;
            };
            if !queued_entries.contains(&PendingExit::new(
                exit_request_height,
                position.position_id(),
            )) {
                return Err(PendingExitError::MissingQueuedPosition);
            }
        }
        Ok(())
    }
}

const MAX_PAGE: usize = 256;

fn next_key_after(entry: PendingExit) -> Option<PendingExit> {
    let mut bytes = *entry.position_id().as_bytes();
    for byte in bytes.iter_mut().rev() {
        if *byte == u8::MAX {
            *byte = 0;
        } else {
            *byte += 1;
            return Some(PendingExit::new(
                entry.exit_request_height(),
                Hash384(bytes),
            ));
        }
    }
    entry
        .exit_request_height()
        .checked_add(1)
        .map(|height| PendingExit::new(height, Hash384([0; 48])))
}

pub struct PendingExitOverlay<'a, R: OrderedIndexNodeReader> {
    overlay: OrderedIndexOverlay<'a, R>,
}

impl<R: OrderedIndexNodeReader> PendingExitOverlay<'_, R> {
    /// Queues one exit. A position that already has a queued exit is an error.
    pub fn enqueue(&mut self, entry: PendingExit) -> Result<(), PendingExitError> {
        if self.overlay.get(&entry.key())?.is_some() {
            return Err(PendingExitError::DuplicateExit);
        }
        self.overlay.insert(entry.key().to_vec(), Vec::new())?;
        Ok(())
    }

    /// Removes one queued exit. An entry that is not there is an error.
    pub fn dequeue(&mut self, entry: PendingExit) -> Result<(), PendingExitError> {
        if self.overlay.get(&entry.key())?.is_none() {
            return Err(PendingExitError::MissingExit);
        }
        self.overlay.remove(&entry.key())?;
        Ok(())
    }

    pub fn root(&self) -> Hash384 {
        self.overlay.root()
    }

    pub fn finish(self) -> Result<OrderedIndexUpdate, PendingExitError> {
        Ok(self.overlay.finish()?)
    }
}

#[cfg(test)]
mod tests;
