use super::{TENQ_WORK_VALUE_BYTES, TenQAnchor, TenQProfile};
use crate::{RewardLock, Target, WorkHeader};
use tenrai_primitives::Hash384;

#[derive(Clone)]
pub(super) struct HeaderParts {
    pub(super) chain_id: Hash384,
    pub(super) work_ref: Hash384,
    pub(super) parents_root: Hash384,
    pub(super) payload_root: Hash384,
    pub(super) payload_length: u32,
    pub(super) payload_mass: u64,
    pub(super) reward_lock: RewardLock,
    pub(super) nonce: [u8; 32],
    pub(super) extranonce: [u8; 32],
}

pub(super) fn target(bytes: [u8; TENQ_WORK_VALUE_BYTES]) -> Target {
    Target::from_be_bytes(bytes).unwrap()
}

pub(super) fn anchor(
    height: u64,
    work_ref: Hash384,
    work_target: [u8; TENQ_WORK_VALUE_BYTES],
) -> TenQAnchor {
    TenQAnchor::new(
        Hash384([1; 48]),
        work_ref,
        height,
        TenQProfile::Test,
        target(work_target),
    )
    .unwrap()
}

pub(super) fn header_parts() -> HeaderParts {
    HeaderParts {
        chain_id: Hash384([1; 48]),
        work_ref: Hash384([2; 48]),
        parents_root: Hash384([3; 48]),
        payload_root: Hash384([4; 48]),
        payload_length: 5,
        payload_mass: 6,
        reward_lock: RewardLock::key_mldsa65([7; 40]).unwrap(),
        nonce: [8; 32],
        extranonce: [9; 32],
    }
}

pub(super) fn header_from(parts: &HeaderParts) -> WorkHeader {
    WorkHeader::new(
        parts.chain_id,
        parts.work_ref,
        parts.parents_root,
        parts.payload_root,
        parts.payload_length,
        parts.payload_mass,
        parts.reward_lock,
        parts.nonce,
        parts.extranonce,
    )
    .unwrap()
}

pub(super) fn header() -> WorkHeader {
    header_from(&header_parts())
}
