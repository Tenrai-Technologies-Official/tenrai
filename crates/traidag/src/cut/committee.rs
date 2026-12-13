use super::CommitteeMembers;
use tenrai_primitives::{Hash384, MLDSA65_PUBLIC_KEY_BYTES, sha384_domain_hash};
use tenrai_wire::ValidatorOverlayEndpoint;
use thiserror::Error;

pub const VALIDATOR_SET_DOMAIN: &[u8] = b"TRAI_VALIDATOR_SET_V1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveValidator {
    pub validator_id: Hash384,
    pub consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    pub endpoint: ValidatorOverlayEndpoint,
    pub weight: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitteeLimits {
    pub max_active_validators: u32,
    pub required_coverage_bps: u16,
}

/// The committee summary an epoch snapshot stores; members live under `members_root`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitteeDescriptor {
    validator_set_id: Hash384,
    total_eligible_weight: u128,
    active_weight: u128,
    quorum_weight: u128,
    member_count: u32,
    members_root: Hash384,
}

impl CommitteeDescriptor {
    pub fn from_record(
        validator_set_id: Hash384,
        total_eligible_weight: u128,
        active_weight: u128,
        quorum_weight: u128,
        member_count: u32,
        members_root: Hash384,
    ) -> Result<Self, CommitteeError> {
        if member_count == 0 || total_eligible_weight == 0 {
            return Err(CommitteeError::Empty);
        }
        if quorum_weight != quorum_weight_for(total_eligible_weight)? {
            return Err(CommitteeError::InsufficientQuorumCapacity);
        }
        if active_weight > total_eligible_weight {
            return Err(CommitteeError::ActiveWeightExceedsEligible);
        }
        Ok(Self {
            validator_set_id,
            total_eligible_weight,
            active_weight,
            quorum_weight,
            member_count,
            members_root,
        })
    }

    pub const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn total_eligible_weight(&self) -> u128 {
        self.total_eligible_weight
    }

    pub const fn active_weight(&self) -> u128 {
        self.active_weight
    }

    pub const fn quorum_weight(&self) -> u128 {
        self.quorum_weight
    }

    pub const fn member_count(&self) -> u32 {
        self.member_count
    }

    pub const fn members_root(&self) -> Hash384 {
        self.members_root
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveCommittee {
    validator_set_id: Hash384,
    total_eligible_weight: u128,
    quorum_weight: u128,
    active: Vec<ActiveValidator>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CommitteeError {
    #[error("committee has no active validators")]
    Empty,
    #[error("committee exceeds the manifest active-validator limit")]
    TooManyValidators,
    #[error("committee coverage requirement is invalid")]
    InvalidCoverage,
    #[error("committee active-validator limit is invalid")]
    InvalidLimit,
    #[error("committee has a zero-weight active validator")]
    ZeroWeight,
    #[error("committee active validators are not in canonical order")]
    InvalidOrder,
    #[error("committee reuses a validator ID")]
    DuplicateValidatorId,
    #[error("committee reuses a consensus public key")]
    DuplicateConsensusKey,
    #[error("committee reuses a validator overlay peer ID")]
    DuplicateEndpointPeerId,
    #[error("committee reuses a validator overlay node-auth identity")]
    DuplicateEndpointNodeAuthIdentity,
    #[error("committee active weight exceeds eligible weight")]
    ActiveWeightExceedsEligible,
    #[error("committee does not meet the active coverage requirement")]
    InsufficientCoverage,
    #[error("committee cannot form the eligible-weight quorum")]
    InsufficientQuorumCapacity,
    #[error("committee members do not match the committed descriptor")]
    MembersRootMismatch,
    #[error("committee member encoding is not canonical")]
    MembersEncoding,
    #[error("committee weight arithmetic overflowed")]
    Arithmetic,
}

impl ActiveCommittee {
    pub fn new(
        chain_id: Hash384,
        protocol_version: u16,
        total_eligible_weight: u128,
        active: Vec<ActiveValidator>,
        limits: CommitteeLimits,
    ) -> Result<Self, CommitteeError> {
        if active.is_empty() || total_eligible_weight == 0 {
            return Err(CommitteeError::Empty);
        }
        validate_limits(limits)?;
        if active.len()
            > usize::try_from(limits.max_active_validators)
                .map_err(|_| CommitteeError::TooManyValidators)?
        {
            return Err(CommitteeError::TooManyValidators);
        }

        let mut active_weight = 0_u128;
        for pair in active.windows(2) {
            if pair[0].validator_id == pair[1].validator_id
                || pair[0].weight < pair[1].weight
                || (pair[0].weight == pair[1].weight && pair[0].validator_id > pair[1].validator_id)
            {
                return Err(CommitteeError::InvalidOrder);
            }
        }
        for validator in &active {
            if validator.weight == 0 {
                return Err(CommitteeError::ZeroWeight);
            }
            active_weight = active_weight
                .checked_add(validator.weight)
                .ok_or(CommitteeError::Arithmetic)?;
        }
        if let Some(error) = duplicate_error(&active) {
            return Err(error);
        }
        let quorum_weight = quorum_weight(total_eligible_weight)?;
        let validator_set_id =
            validator_set_id(chain_id, protocol_version, total_eligible_weight, &active)?;
        let committee = Self {
            validator_set_id,
            total_eligible_weight,
            quorum_weight,
            active,
        };
        debug_assert_eq!(committee.active_weight()?, active_weight);
        committee.validate_against(limits)?;
        Ok(committee)
    }

    pub const fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub const fn total_eligible_weight(&self) -> u128 {
        self.total_eligible_weight
    }

    pub const fn quorum_weight(&self) -> u128 {
        self.quorum_weight
    }

    pub fn active(&self) -> &[ActiveValidator] {
        &self.active
    }

    pub fn validator(&self, index: u32) -> Option<&ActiveValidator> {
        self.active.get(usize::try_from(index).ok()?)
    }

    pub fn members(&self) -> Result<CommitteeMembers, CommitteeError> {
        CommitteeMembers::new(self.active.clone())
    }

    pub fn members_root(&self) -> Result<Hash384, CommitteeError> {
        self.members()?.root()
    }

    pub fn descriptor(&self) -> Result<CommitteeDescriptor, CommitteeError> {
        Ok(CommitteeDescriptor {
            validator_set_id: self.validator_set_id,
            total_eligible_weight: self.total_eligible_weight,
            active_weight: self.active_weight()?,
            quorum_weight: self.quorum_weight,
            member_count: u32::try_from(self.active.len())
                .map_err(|_| CommitteeError::TooManyValidators)?,
            members_root: self.members_root()?,
        })
    }

    pub fn resolve(
        chain_id: Hash384,
        protocol_version: u16,
        descriptor: CommitteeDescriptor,
        members: &CommitteeMembers,
        limits: CommitteeLimits,
    ) -> Result<Self, CommitteeError> {
        if members.root()? != descriptor.members_root {
            return Err(CommitteeError::MembersRootMismatch);
        }
        if u32::try_from(members.len()).map_err(|_| CommitteeError::TooManyValidators)?
            != descriptor.member_count
        {
            return Err(CommitteeError::MembersRootMismatch);
        }
        let committee = Self::new(
            chain_id,
            protocol_version,
            descriptor.total_eligible_weight,
            members.as_slice().to_vec(),
            limits,
        )?;
        if committee.descriptor()? != descriptor {
            return Err(CommitteeError::MembersRootMismatch);
        }
        Ok(committee)
    }

    /// Confirms that this active set satisfies the immutable profile limits.
    pub fn validate_against(&self, limits: CommitteeLimits) -> Result<(), CommitteeError> {
        validate_limits(limits)?;
        if self.active.len()
            > usize::try_from(limits.max_active_validators)
                .map_err(|_| CommitteeError::TooManyValidators)?
        {
            return Err(CommitteeError::TooManyValidators);
        }
        let active_weight = self.active_weight()?;
        if active_weight > self.total_eligible_weight {
            return Err(CommitteeError::ActiveWeightExceedsEligible);
        }
        if active_weight
            < required_coverage(self.total_eligible_weight, limits.required_coverage_bps)?
        {
            return Err(CommitteeError::InsufficientCoverage);
        }
        if active_weight < self.quorum_weight {
            return Err(CommitteeError::InsufficientQuorumCapacity);
        }
        Ok(())
    }

    fn active_weight(&self) -> Result<u128, CommitteeError> {
        self.active.iter().try_fold(0_u128, |total, validator| {
            total
                .checked_add(validator.weight)
                .ok_or(CommitteeError::Arithmetic)
        })
    }
}

pub(super) fn duplicate_error(active: &[ActiveValidator]) -> Option<CommitteeError> {
    // Sorting side tables keeps the committed member order intact.
    let duplicate_validator_index = first_duplicate_index(
        active
            .iter()
            .enumerate()
            .map(|(index, validator)| (validator.validator_id, index))
            .collect(),
    );
    let duplicate_key_index = first_duplicate_index(
        active
            .iter()
            .enumerate()
            .map(|(index, validator)| (&validator.consensus_public_key, index))
            .collect(),
    );
    let duplicate_peer_id_index = first_duplicate_index(
        active
            .iter()
            .enumerate()
            .map(|(index, validator)| (validator.endpoint.peer_id(), index))
            .collect(),
    );
    let duplicate_node_auth_index = first_duplicate_index(
        active
            .iter()
            .enumerate()
            .map(|(index, validator)| (validator.endpoint.node_auth_identity(), index))
            .collect(),
    );

    let (_, kind) = [
        (duplicate_validator_index, 0_u8),
        (duplicate_key_index, 1),
        (duplicate_peer_id_index, 2),
        (duplicate_node_auth_index, 3),
    ]
    .into_iter()
    .filter_map(|(index, kind)| index.map(|index| (index, kind)))
    .min_by_key(|(index, kind)| (*index, *kind))?;
    Some(match kind {
        0 => CommitteeError::DuplicateValidatorId,
        1 => CommitteeError::DuplicateConsensusKey,
        2 => CommitteeError::DuplicateEndpointPeerId,
        3 => CommitteeError::DuplicateEndpointNodeAuthIdentity,
        _ => unreachable!("duplicate kind is fixed"),
    })
}

fn first_duplicate_index<K: Ord>(mut entries: Vec<(K, usize)>) -> Option<usize> {
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    let mut earliest = None;
    for pair in entries.windows(2) {
        let (left_key, left_index) = &pair[0];
        let (right_key, right_index) = &pair[1];
        if left_key == right_key {
            earliest = earliest_duplicate(earliest, (*left_index).min(*right_index));
        }
    }
    earliest
}

fn earliest_duplicate(current: Option<usize>, candidate: usize) -> Option<usize> {
    Some(current.map_or(candidate, |index| index.min(candidate)))
}

fn validate_limits(limits: CommitteeLimits) -> Result<(), CommitteeError> {
    if limits.required_coverage_bps == 0 || limits.required_coverage_bps > 10_000 {
        return Err(CommitteeError::InvalidCoverage);
    }
    if limits.max_active_validators == 0
        || limits.max_active_validators > tenrai_primitives::params::staking::MAX_VALIDATOR_RECORDS
    {
        return Err(CommitteeError::InvalidLimit);
    }
    Ok(())
}

fn validator_set_id(
    chain_id: Hash384,
    protocol_version: u16,
    total_eligible_weight: u128,
    active: &[ActiveValidator],
) -> Result<Hash384, CommitteeError> {
    let count = u32::try_from(active.len()).map_err(|_| CommitteeError::TooManyValidators)?;
    let entry_bytes = 48 + MLDSA65_PUBLIC_KEY_BYTES + 16;
    let capacity = 48usize
        .checked_add(2)
        .and_then(|value| value.checked_add(16))
        .and_then(|value| value.checked_add(4))
        .and_then(|value| value.checked_add(active.len().checked_mul(entry_bytes)?))
        .ok_or(CommitteeError::Arithmetic)?;
    let mut bytes = Vec::with_capacity(capacity);
    bytes.extend_from_slice(chain_id.as_bytes());
    bytes.extend_from_slice(&protocol_version.to_be_bytes());
    bytes.extend_from_slice(&total_eligible_weight.to_be_bytes());
    bytes.extend_from_slice(&count.to_be_bytes());
    for validator in active {
        bytes.extend_from_slice(validator.validator_id.as_bytes());
        bytes.extend_from_slice(&validator.consensus_public_key);
        bytes.extend_from_slice(&validator.weight.to_be_bytes());
    }
    Ok(sha384_domain_hash(VALIDATOR_SET_DOMAIN, &[&bytes]))
}

pub fn quorum_weight_for(total_eligible_weight: u128) -> Result<u128, CommitteeError> {
    quorum_weight(total_eligible_weight)
}

pub fn quorum_weight(total_eligible_weight: u128) -> Result<u128, CommitteeError> {
    if total_eligible_weight == 0 {
        return Err(CommitteeError::Empty);
    }
    let quotient = total_eligible_weight / 3;
    let remainder = total_eligible_weight % 3;
    quotient
        .checked_mul(2)
        .and_then(|value| value.checked_add((remainder * 2) / 3))
        .and_then(|value| value.checked_add(1))
        .ok_or(CommitteeError::Arithmetic)
}

pub fn required_active_coverage(total: u128, coverage_bps: u16) -> Result<u128, CommitteeError> {
    required_coverage(total, coverage_bps)
}

fn required_coverage(total: u128, coverage_bps: u16) -> Result<u128, CommitteeError> {
    let quotient = total / 10_000;
    let remainder = total % 10_000;
    quotient
        .checked_mul(u128::from(coverage_bps))
        .and_then(|value| {
            let partial = remainder * u128::from(coverage_bps);
            value.checked_add(partial.div_ceil(10_000))
        })
        .ok_or(CommitteeError::Arithmetic)
}

#[cfg(test)]
#[path = "tests/committee.rs"]
mod tests;
