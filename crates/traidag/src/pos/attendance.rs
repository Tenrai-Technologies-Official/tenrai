#[cfg(test)]
use crate::patricia::MemoryNodeStore;
use crate::patricia::{
    Key, MapError, MapValue, NodeReader, OverlayLimits, StateMap, StateUpdate, WalkError,
    WalkLimits,
};
use crate::state::StateNodeClosureSink;
use crate::{CanonicalDecodeError, Decoder, Encoder};
use tenrai_primitives::member_bits::{MEMBER_WORDS, MemberBits};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const ATTENDANCE_SLOTS_PER_EPOCH: usize = 12;
pub const MIN_ATTENDANCE_SLOTS_PER_EPOCH: usize = 9;
pub const MAX_ATTENDANCE_MEMBERS: usize = tenrai_primitives::member_bits::MAX_MEMBERS;

pub const ATTENDANCE_STATE_MAP_DOMAIN: &[u8] = b"TRAI_ATTENDANCE_STATE_MAP_V1";
pub const ATTENDANCE_STATE_KEY_DOMAIN: &[u8] = b"TRAI_ATTENDANCE_STATE_KEY_V1";

pub const ATTENDANCE_WINDOW_RECORD_VERSION: u16 = 1;
pub const EPOCH_ATTENDANCE_SUMMARY_RECORD_VERSION: u16 = 1;

pub const ATTENDANCE_WINDOW_RECORD_BYTES: usize =
    2 + 8 + 48 + 48 + 1 + (8 * ATTENDANCE_SLOTS_PER_EPOCH);
pub const EPOCH_ATTENDANCE_SUMMARY_RECORD_BYTES: usize = 2 + 8 + 48 + 48 + 1 + 8 + (48 * 64);
const WIDE_VERSION: u16 = 2;
const WIDE_HEADER_BYTES: usize = 2 + 8 + 48 + 48 + 2;
const WIDE_WINDOW_BYTES: usize = WIDE_HEADER_BYTES + 8 * MEMBER_WORDS * ATTENDANCE_SLOTS_PER_EPOCH;
pub const MAX_ATTENDANCE_STATE_RECORD_BYTES: usize =
    WIDE_HEADER_BYTES + 8 * MEMBER_WORDS + 48 * MAX_ATTENDANCE_MEMBERS;
const _: () = assert!(WIDE_WINDOW_BYTES <= MAX_ATTENDANCE_STATE_RECORD_BYTES);

fn decode_mask(decoder: &mut Decoder<'_>, wide: bool) -> Result<MemberBits, AttendanceError> {
    let mut words = [0; MEMBER_WORDS];
    for word in &mut words[..if wide { MEMBER_WORDS } else { 1 }] {
        *word = decoder.u64()?;
    }
    Ok(MemberBits::from_words(words))
}

fn encode_mask(encoder: &mut Encoder, bits: MemberBits, wide: bool) {
    for word in &bits.words()[..if wide { MEMBER_WORDS } else { 1 }] {
        encoder.u64(*word);
    }
}

pub const ATTENDANCE_STATE_UPDATE_LIMITS: OverlayLimits = OverlayLimits {
    max_nodes: 64,
    max_changes: 2,
};

const _: () = assert!(MIN_ATTENDANCE_SLOTS_PER_EPOCH <= ATTENDANCE_SLOTS_PER_EPOCH);
const _: () = assert!(MAX_ATTENDANCE_MEMBERS <= u8::MAX as usize + 1);
const _: () = assert!(ATTENDANCE_WINDOW_RECORD_BYTES <= MAX_ATTENDANCE_STATE_RECORD_BYTES);

const ACTIVE_WINDOW_KEY_TAG: &[u8] = b"active-window";
const LATEST_SUMMARY_KEY_TAG: &[u8] = b"latest-summary";
const ATTENDANCE_STATE_MAX_NODES: usize = 6;
const ATTENDANCE_STATE_MAX_LEAVES: usize = 2;

use crate::patricia::maps::ATTENDANCE_STATE_MAP as ATTENDANCE_STATE_MAP_CONFIG;

/// One deterministic attendance slot within a finalized epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttendanceSlot {
    epoch: u64,
    slot: u8,
}

impl AttendanceSlot {
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    pub const fn slot(self) -> u8 {
        self.slot
    }
}

/// Result of recording one member's attendance for one slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttendanceClaim {
    Recorded,
    Duplicate,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AttendanceError {
    #[error(
        "an attendance epoch must contain at least {ATTENDANCE_SLOTS_PER_EPOCH} finalized cuts"
    )]
    EpochTooShort,
    #[error("the attendance committee has no members")]
    EmptyCommittee,
    #[error("the attendance committee exceeds its member limit")]
    MemberLimit,
    #[error("the attendance validator-set identifier is zero")]
    ZeroValidatorSet,
    #[error("the attendance committee-members root is zero")]
    ZeroMembersRoot,
    #[error("the attendance slot is outside the profiled epoch")]
    Slot,
    #[error("the attendance member is outside the committed committee")]
    Member,
    #[error("the attendance member list contains a zero identifier")]
    ZeroMemberId,
    #[error("the attendance member list contains a duplicate identifier")]
    DuplicateMemberId,
    #[error("the attendance member list has nonzero padding")]
    MemberPadding,
    #[error("the attendance window record has the wrong length")]
    WindowRecordLength,
    #[error("the attendance summary record has the wrong length")]
    SummaryRecordLength,
    #[error("the attendance window record has an unsupported version")]
    WindowRecordVersion,
    #[error("the attendance summary record has an unsupported version")]
    SummaryRecordVersion,
    #[error("the attendance claims contain a member outside the committee")]
    ClaimBits,
    #[error("the attendance summary contains a member outside the committee")]
    QualifiedBits,
    #[error("the attendance map contains an unknown record")]
    UnknownRecord,
    #[error("the attendance map record has a nonzero subtotal")]
    RecordSubtotal,
    #[error("the attendance state has a closed summary without an active window")]
    MissingActiveWindow,
    #[error("the attendance state does not advance by exactly one epoch")]
    EpochSequence,
    #[error("the active attendance window is missing")]
    ActiveWindowMissing,
    #[error("the replacement attendance window uses another epoch")]
    WindowEpochMismatch,
    #[error("the replacement attendance window uses another committee")]
    WindowCommitteeMismatch,
    #[error("attendance claims cannot be removed from an active window")]
    ClaimRegression,
    #[error("the successor attendance window uses another epoch")]
    SuccessorEpoch,
    #[error("the successor attendance window must be empty")]
    SuccessorClaims,
    #[error("the attendance epoch overflowed")]
    EpochOverflow,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
    #[error(transparent)]
    StateMap(#[from] MapError),
}

/// Returns the sole attendance slot that can count at a finalized height. The slots divide the
/// epoch of that height, whatever length it began with.
pub fn attendance_slot_at_finalized_height(
    epochs: super::EpochRules,
    finalized_height: u64,
) -> Result<AttendanceSlot, AttendanceError> {
    let epoch = epochs.epoch_at_finalized_height(finalized_height);
    let cuts_per_epoch = epochs
        .epoch_length(epoch)
        .map_err(|_| AttendanceError::EpochOverflow)?;
    if cuts_per_epoch < ATTENDANCE_SLOTS_PER_EPOCH as u64 {
        return Err(AttendanceError::EpochTooShort);
    }
    let offset = epochs.offset_in_epoch(finalized_height);
    let slot = ((u128::from(offset) * ATTENDANCE_SLOTS_PER_EPOCH as u128)
        / u128::from(cuts_per_epoch)) as u8;
    debug_assert!((slot as usize) < ATTENDANCE_SLOTS_PER_EPOCH);
    Ok(AttendanceSlot { epoch, slot })
}

/// Bounded claims for the active committee during one epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttendanceWindow {
    epoch: u64,
    validator_set_id: Hash384,
    committee_members_root: Hash384,
    member_count: u16,
    slot_claims: [MemberBits; ATTENDANCE_SLOTS_PER_EPOCH],
}

impl AttendanceWindow {
    pub fn new(
        epoch: u64,
        validator_set_id: Hash384,
        committee_members_root: Hash384,
        member_count: u16,
    ) -> Result<Self, AttendanceError> {
        validate_committee(validator_set_id, committee_members_root, member_count)?;
        Ok(Self {
            epoch,
            validator_set_id,
            committee_members_root,
            member_count,
            slot_claims: [MemberBits::EMPTY; ATTENDANCE_SLOTS_PER_EPOCH],
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AttendanceError> {
        let wide = match bytes.len() {
            ATTENDANCE_WINDOW_RECORD_BYTES => false,
            WIDE_WINDOW_BYTES => true,
            _ => return Err(AttendanceError::WindowRecordLength),
        };
        let mut decoder = Decoder::new(bytes);
        if decoder.u16()?
            != if wide {
                WIDE_VERSION
            } else {
                ATTENDANCE_WINDOW_RECORD_VERSION
            }
        {
            return Err(AttendanceError::WindowRecordVersion);
        }
        let epoch = decoder.u64()?;
        let validator_set_id = decoder.hash384()?;
        let committee_members_root = decoder.hash384()?;
        let member_count = if wide {
            decoder.u16()?
        } else {
            u16::from(decoder.u8()?)
        };
        if wide != (member_count > 64) || member_count as usize > MAX_ATTENDANCE_MEMBERS {
            return Err(AttendanceError::MemberLimit);
        }
        let mut slot_claims = [MemberBits::EMPTY; ATTENDANCE_SLOTS_PER_EPOCH];
        for claims in &mut slot_claims {
            *claims = decode_mask(&mut decoder, wide)?;
        }
        decoder.ensure_finished()?;

        let window = Self {
            epoch,
            validator_set_id,
            committee_members_root,
            member_count,
            slot_claims,
        };
        window.validate()?;
        Ok(window)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let wide = self.member_count > 64;
        let mut encoder = Encoder::default();
        encoder.u16(if wide {
            WIDE_VERSION
        } else {
            ATTENDANCE_WINDOW_RECORD_VERSION
        });
        encoder.u64(self.epoch);
        encoder.hash384(self.validator_set_id);
        encoder.hash384(self.committee_members_root);
        if wide {
            encoder.u16(self.member_count);
        } else {
            encoder.u8(self.member_count as u8);
        }
        for claims in self.slot_claims {
            encode_mask(&mut encoder, claims, wide);
        }
        encoder.finish()
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn committee_members_root(&self) -> Hash384 {
        self.committee_members_root
    }

    pub const fn member_count(&self) -> u16 {
        self.member_count
    }

    pub const fn slot_claims(&self) -> &[MemberBits; ATTENDANCE_SLOTS_PER_EPOCH] {
        &self.slot_claims
    }

    pub fn matches_committee(
        &self,
        epoch: u64,
        validator_set_id: Hash384,
        committee_members_root: Hash384,
        member_count: u16,
    ) -> bool {
        self.epoch == epoch
            && self.validator_set_id == validator_set_id
            && self.committee_members_root == committee_members_root
            && self.member_count == member_count
    }

    /// Records a claim once; a repeat is a deterministic no-op.
    pub fn claim(
        &mut self,
        member_index: u8,
        slot: u8,
    ) -> Result<AttendanceClaim, AttendanceError> {
        let index = self.checked_index(member_index)?;
        let claims = self
            .slot_claims
            .get_mut(slot as usize)
            .ok_or(AttendanceError::Slot)?;
        if claims.contains(index) {
            return Ok(AttendanceClaim::Duplicate);
        }
        claims.insert(index);
        Ok(AttendanceClaim::Recorded)
    }

    pub fn claimed(&self, member_index: u8, slot: u8) -> Result<bool, AttendanceError> {
        let index = self.checked_index(member_index)?;
        let claims = self
            .slot_claims
            .get(slot as usize)
            .ok_or(AttendanceError::Slot)?;
        Ok(claims.contains(index))
    }

    pub fn qualified_members(&self) -> MemberBits {
        let mut qualified = MemberBits::EMPTY;
        for member_index in 0..self.member_count {
            let index = usize::from(member_index);
            let claims = self
                .slot_claims
                .iter()
                .filter(|slot| slot.contains(index))
                .count();
            if claims >= MIN_ATTENDANCE_SLOTS_PER_EPOCH {
                qualified.insert(index);
            }
        }
        qualified
    }

    pub fn summarize(
        &self,
        member_ids: [Hash384; MAX_ATTENDANCE_MEMBERS],
    ) -> Result<EpochAttendanceSummary, AttendanceError> {
        validate_member_ids(self.member_count, &member_ids)?;
        Ok(EpochAttendanceSummary {
            epoch: self.epoch,
            validator_set_id: self.validator_set_id,
            committee_members_root: self.committee_members_root,
            member_count: self.member_count,
            qualified_members: self.qualified_members(),
            member_ids,
        })
    }

    fn checked_index(&self, member_index: u8) -> Result<usize, AttendanceError> {
        if u16::from(member_index) >= self.member_count {
            return Err(AttendanceError::Member);
        }
        Ok(usize::from(member_index))
    }

    fn validate(&self) -> Result<(), AttendanceError> {
        validate_committee(
            self.validator_set_id,
            self.committee_members_root,
            self.member_count,
        )?;
        if self.slot_claims.iter().any(|claims| {
            !claims
                .without(MemberBits::below(self.member_count as usize))
                .is_empty()
        }) {
            return Err(AttendanceError::ClaimBits);
        }
        Ok(())
    }
}

/// Immutable attendance result for one committed committee epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochAttendanceSummary {
    epoch: u64,
    validator_set_id: Hash384,
    committee_members_root: Hash384,
    member_count: u16,
    qualified_members: MemberBits,
    member_ids: [Hash384; MAX_ATTENDANCE_MEMBERS],
}

impl EpochAttendanceSummary {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AttendanceError> {
        let wide = match bytes.len() {
            EPOCH_ATTENDANCE_SUMMARY_RECORD_BYTES => false,
            MAX_ATTENDANCE_STATE_RECORD_BYTES => true,
            _ => return Err(AttendanceError::SummaryRecordLength),
        };
        let mut decoder = Decoder::new(bytes);
        if decoder.u16()?
            != if wide {
                WIDE_VERSION
            } else {
                EPOCH_ATTENDANCE_SUMMARY_RECORD_VERSION
            }
        {
            return Err(AttendanceError::SummaryRecordVersion);
        }
        let epoch = decoder.u64()?;
        let validator_set_id = decoder.hash384()?;
        let committee_members_root = decoder.hash384()?;
        let member_count = if wide {
            decoder.u16()?
        } else {
            u16::from(decoder.u8()?)
        };
        if wide != (member_count > 64) || member_count as usize > MAX_ATTENDANCE_MEMBERS {
            return Err(AttendanceError::MemberLimit);
        }
        let qualified_members = decode_mask(&mut decoder, wide)?;
        let mut member_ids = [Hash384::ZERO; MAX_ATTENDANCE_MEMBERS];
        for member_id in &mut member_ids[..if wide { MAX_ATTENDANCE_MEMBERS } else { 64 }] {
            *member_id = decoder.hash384()?;
        }
        decoder.ensure_finished()?;

        let summary = Self {
            epoch,
            validator_set_id,
            committee_members_root,
            member_count,
            qualified_members,
            member_ids,
        };
        summary.validate()?;
        Ok(summary)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let wide = self.member_count > 64;
        let mut encoder = Encoder::default();
        encoder.u16(if wide {
            WIDE_VERSION
        } else {
            EPOCH_ATTENDANCE_SUMMARY_RECORD_VERSION
        });
        encoder.u64(self.epoch);
        encoder.hash384(self.validator_set_id);
        encoder.hash384(self.committee_members_root);
        if wide {
            encoder.u16(self.member_count);
        } else {
            encoder.u8(self.member_count as u8);
        }
        encode_mask(&mut encoder, self.qualified_members, wide);
        for member_id in &self.member_ids[..if wide { MAX_ATTENDANCE_MEMBERS } else { 64 }] {
            encoder.hash384(*member_id);
        }
        encoder.finish()
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn committee_members_root(&self) -> Hash384 {
        self.committee_members_root
    }

    pub const fn member_count(&self) -> u16 {
        self.member_count
    }

    pub const fn qualified_members(&self) -> MemberBits {
        self.qualified_members
    }

    pub fn qualified_member_count(&self) -> u16 {
        self.qualified_members.len() as u16
    }

    pub fn is_qualified(&self, member_index: u8) -> bool {
        self.qualified_members.contains(usize::from(member_index))
    }

    pub fn member_ids(&self) -> &[Hash384] {
        &self.member_ids[..self.member_count as usize]
    }

    pub fn matches_committee(
        &self,
        epoch: u64,
        validator_set_id: Hash384,
        committee_members_root: Hash384,
        member_ids: &[Hash384],
    ) -> bool {
        self.epoch == epoch
            && self.validator_set_id == validator_set_id
            && self.committee_members_root == committee_members_root
            && self.member_ids() == member_ids
    }

    fn validate(&self) -> Result<(), AttendanceError> {
        validate_committee(
            self.validator_set_id,
            self.committee_members_root,
            self.member_count,
        )?;
        if !self
            .qualified_members
            .without(MemberBits::below(self.member_count as usize))
            .is_empty()
        {
            return Err(AttendanceError::QualifiedBits);
        }
        validate_member_ids(self.member_count, &self.member_ids)
    }
}

/// The two records committed by the bounded attendance map.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AttendanceStateRecords {
    active_window: Option<AttendanceWindow>,
    latest_closed_epoch: Option<EpochAttendanceSummary>,
}

impl AttendanceStateRecords {
    pub const fn active_window(&self) -> Option<&AttendanceWindow> {
        self.active_window.as_ref()
    }

    pub const fn latest_closed_epoch(&self) -> Option<&EpochAttendanceSummary> {
        self.latest_closed_epoch.as_ref()
    }
}

/// Authenticated attendance state with one active window and one retained summary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttendanceState {
    map: StateMap,
}

impl AttendanceState {
    pub fn empty() -> Self {
        Self {
            map: StateMap::new(ATTENDANCE_STATE_MAP_CONFIG),
        }
    }

    pub fn from_root(root: Hash384) -> Self {
        Self {
            map: StateMap::from_root(ATTENDANCE_STATE_MAP_CONFIG, root),
        }
    }

    pub const fn root(&self) -> Hash384 {
        self.map.root()
    }

    /// Loads both records and rejects any noncanonical map shape or value.
    pub fn load<R: NodeReader>(
        &self,
        reader: &R,
    ) -> Result<AttendanceStateRecords, AttendanceError> {
        let mut records = AttendanceStateRecords::default();
        let result = self.map.visit_leaves(
            reader,
            WalkLimits::new(ATTENDANCE_STATE_MAX_NODES, ATTENDANCE_STATE_MAX_LEAVES),
            |key, value| {
                if key == active_window_key() {
                    if records.active_window.is_some() {
                        return Err(AttendanceError::UnknownRecord);
                    }
                    records.active_window = Some(decode_window_value(value)?);
                    return Ok(());
                }
                if key == latest_summary_key() {
                    if records.latest_closed_epoch.is_some() {
                        return Err(AttendanceError::UnknownRecord);
                    }
                    records.latest_closed_epoch = Some(decode_summary_value(value)?);
                    return Ok(());
                }
                Err(AttendanceError::UnknownRecord)
            },
        );
        match result {
            Ok(_) => {}
            Err(WalkError::Map(error)) => return Err(error.into()),
            Err(WalkError::Visitor(error)) => return Err(error),
        }

        match (&records.latest_closed_epoch, &records.active_window) {
            (None, _) => Ok(records),
            (Some(_), None) => Err(AttendanceError::MissingActiveWindow),
            (Some(summary), Some(active)) => {
                if summary.epoch().checked_add(1) != Some(active.epoch()) {
                    return Err(AttendanceError::EpochSequence);
                }
                Ok(records)
            }
        }
    }

    /// Stages a monotonic update for the current attendance window.
    pub fn store<R: NodeReader>(
        &self,
        reader: &R,
        window: AttendanceWindow,
    ) -> Result<StateUpdate, AttendanceError> {
        let records = self.load(reader)?;
        if let Some(active) = records.active_window() {
            if active.epoch() != window.epoch() {
                return Err(AttendanceError::WindowEpochMismatch);
            }
            if !active.matches_committee(
                window.epoch(),
                window.validator_set_id(),
                window.committee_members_root(),
                window.member_count(),
            ) {
                return Err(AttendanceError::WindowCommitteeMismatch);
            }
            if active
                .slot_claims()
                .iter()
                .zip(window.slot_claims())
                .any(|(before, after)| !before.without(*after).is_empty())
            {
                return Err(AttendanceError::ClaimRegression);
            }
        } else if records.latest_closed_epoch().is_some() {
            return Err(AttendanceError::MissingActiveWindow);
        }

        let mut overlay = self
            .map
            .overlay_with_limits(reader, ATTENDANCE_STATE_UPDATE_LIMITS)?;
        overlay.put(active_window_key(), window_value(&window))?;
        Ok(overlay.finish()?)
    }

    /// Closes the active epoch and atomically opens its successor.
    pub fn close<R: NodeReader>(
        &self,
        reader: &R,
        member_ids: [Hash384; MAX_ATTENDANCE_MEMBERS],
        next_window: AttendanceWindow,
    ) -> Result<StateUpdate, AttendanceError> {
        let records = self.load(reader)?;
        let active = records
            .active_window()
            .ok_or(AttendanceError::ActiveWindowMissing)?;
        let successor_epoch = active
            .epoch()
            .checked_add(1)
            .ok_or(AttendanceError::EpochOverflow)?;
        if next_window.epoch() != successor_epoch {
            return Err(AttendanceError::SuccessorEpoch);
        }
        if next_window
            .slot_claims()
            .iter()
            .any(|claims| !claims.is_empty())
        {
            return Err(AttendanceError::SuccessorClaims);
        }
        let summary = active.summarize(member_ids)?;

        let mut overlay = self
            .map
            .overlay_with_limits(reader, ATTENDANCE_STATE_UPDATE_LIMITS)?;
        overlay.put(latest_summary_key(), summary_value(&summary))?;
        overlay.put(active_window_key(), window_value(&next_window))?;
        Ok(overlay.finish()?)
    }

    pub fn apply(&self, update: &StateUpdate) -> Result<Self, AttendanceError> {
        Ok(Self {
            map: self.map.apply(update)?,
        })
    }

    pub(crate) fn collect_closure_nodes<S: StateNodeClosureSink + ?Sized>(
        &self,
        sink: &mut S,
    ) -> Result<(), AttendanceError> {
        sink.retain_state_map_nodes(&self.map)?;
        Ok(())
    }

    #[cfg(test)]
    fn apply_to_memory_store(
        &self,
        store: &mut MemoryNodeStore,
        update: &StateUpdate,
    ) -> Result<Self, AttendanceError> {
        let next = self.apply(update)?;
        store.apply(&self.map, update.clone())?;
        Ok(next)
    }
}

/// Returns the fixed Patricia key for the active attendance window.
pub fn active_attendance_window_map_key() -> Hash384 {
    sha384_domain_hash(ATTENDANCE_STATE_KEY_DOMAIN, &[ACTIVE_WINDOW_KEY_TAG])
}

/// Returns the fixed Patricia key for the latest closed attendance epoch.
pub fn latest_attendance_summary_map_key() -> Hash384 {
    sha384_domain_hash(ATTENDANCE_STATE_KEY_DOMAIN, &[LATEST_SUMMARY_KEY_TAG])
}

fn active_window_key() -> Key {
    *active_attendance_window_map_key().as_bytes()
}

fn latest_summary_key() -> Key {
    *latest_attendance_summary_map_key().as_bytes()
}

fn window_value(window: &AttendanceWindow) -> MapValue {
    MapValue::new(window.to_bytes(), 0)
}

fn summary_value(summary: &EpochAttendanceSummary) -> MapValue {
    MapValue::new(summary.to_bytes(), 0)
}

fn decode_window_value(value: &MapValue) -> Result<AttendanceWindow, AttendanceError> {
    if value.subtotal() != 0 {
        return Err(AttendanceError::RecordSubtotal);
    }
    AttendanceWindow::from_bytes(value.bytes())
}

fn decode_summary_value(value: &MapValue) -> Result<EpochAttendanceSummary, AttendanceError> {
    if value.subtotal() != 0 {
        return Err(AttendanceError::RecordSubtotal);
    }
    EpochAttendanceSummary::from_bytes(value.bytes())
}

fn validate_committee(
    validator_set_id: Hash384,
    committee_members_root: Hash384,
    member_count: u16,
) -> Result<(), AttendanceError> {
    if validator_set_id == Hash384::ZERO {
        return Err(AttendanceError::ZeroValidatorSet);
    }
    if committee_members_root == Hash384::ZERO {
        return Err(AttendanceError::ZeroMembersRoot);
    }
    if member_count == 0 {
        return Err(AttendanceError::EmptyCommittee);
    }
    if member_count as usize > MAX_ATTENDANCE_MEMBERS {
        return Err(AttendanceError::MemberLimit);
    }
    Ok(())
}

fn validate_member_ids(
    member_count: u16,
    member_ids: &[Hash384; MAX_ATTENDANCE_MEMBERS],
) -> Result<(), AttendanceError> {
    let count = member_count as usize;
    for index in 0..count {
        let member = member_ids[index];
        if member == Hash384::ZERO {
            return Err(AttendanceError::ZeroMemberId);
        }
        if member_ids[..index].contains(&member) {
            return Err(AttendanceError::DuplicateMemberId);
        }
    }
    if member_ids[count..]
        .iter()
        .any(|member| *member != Hash384::ZERO)
    {
        return Err(AttendanceError::MemberPadding);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/attendance.rs"]
mod tests;
