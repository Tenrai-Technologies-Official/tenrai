use crate::daa_int::{I256, U256};
use crate::{ActiveCommittee, CanonicalDecodeError, Decoder, Encoder};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const PROPOSER_PRIORITY_DOMAIN: &[u8] = b"TRAI_PROPOSER_PRIORITY_V1";
pub const PROPOSER_PRIORITY_RECORD_VERSION: u16 = 1;
pub const PROPOSER_PRIORITY_ENTRY_BYTES: usize = 48 + 16;
pub const PROPOSER_PRIORITY_RECORD_HEADER_BYTES: usize = 2 + 48 + 4;

// The manifest bounds active stake below 2^120, leaving room for a 256-bit step.
const MAX_ACTIVE_WEIGHT_EXCLUSIVE: u128 = 1_u128 << 120;
const PRIORITY_BOUND_MULTIPLIER: u128 = 2;

/// One committed priority in the active committee's canonical index order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProposerPriorityEntry {
    validator_id: Hash384,
    priority: i128,
}

impl ProposerPriorityEntry {
    pub const fn validator_id(self) -> Hash384 {
        self.validator_id
    }

    pub const fn priority(self) -> i128 {
        self.priority
    }
}

/// Result of advancing the committed proposer schedule by exactly one height.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposerPriorityAdvance {
    leader: Hash384,
    next: ProposerPriorityState,
}

impl ProposerPriorityAdvance {
    pub const fn leader(&self) -> Hash384 {
        self.leader
    }

    pub fn next(&self) -> &ProposerPriorityState {
        &self.next
    }

    pub fn into_next(self) -> ProposerPriorityState {
        self.next
    }
}

/// Authenticated proposer-schedule state for one frozen active descriptor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProposerPriorityState {
    validator_set_id: Hash384,
    entries: Vec<ProposerPriorityEntry>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ProposerPriorityError {
    #[error("proposer priority has no active validators")]
    EmptyCommittee,
    #[error("proposer priority record has the wrong length")]
    WrongLength,
    #[error("proposer priority record has an unsupported version")]
    UnsupportedVersion,
    #[error("proposer priority entry count does not match the active committee")]
    EntryCount,
    #[error("proposer priority record belongs to another active descriptor")]
    ValidatorSetMismatch,
    #[error("proposer priority entry does not match the canonical active descriptor")]
    ValidatorMismatch,
    #[error("proposer priority contains a zero validator identifier")]
    ZeroValidatorId,
    #[error("committee stake is outside the profiled proposer-priority range")]
    WeightRange,
    #[error("proposer priority falls outside its canonical bound")]
    PriorityRange,
    #[error("proposer priority arithmetic overflowed")]
    Arithmetic,
    #[error("the requested view overflows its required schedule step")]
    ViewOverflow,
    #[error("the requested view exceeds the caller's bounded scratch schedule")]
    ViewLimit,
    #[error("proposer priority root does not match the expected commitment")]
    RootMismatch,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

#[derive(Clone, Copy)]
struct PriorityParameters {
    total_active_weight: I256,
    absolute_bound: I256,
    absolute_bound_i128: i128,
    active_count: u64,
}

impl ProposerPriorityState {
    /// Starts a newly activated descriptor with the required zero priority vector.
    pub fn for_activated_committee(
        committee: &ActiveCommittee,
    ) -> Result<Self, ProposerPriorityError> {
        let entries = committee
            .active()
            .iter()
            .map(|validator| ProposerPriorityEntry {
                validator_id: validator.validator_id,
                priority: 0,
            })
            .collect();
        let state = Self {
            validator_set_id: committee.validator_set_id(),
            entries,
        };
        state.validate_against(committee)?;
        Ok(state)
    }

    /// Rebuilds a state from canonical priorities after checking its active descriptor.
    pub fn from_priorities(
        committee: &ActiveCommittee,
        priorities: &[i128],
    ) -> Result<Self, ProposerPriorityError> {
        if priorities.len() != committee.active().len() {
            return Err(ProposerPriorityError::EntryCount);
        }
        let entries = committee
            .active()
            .iter()
            .zip(priorities)
            .map(|(validator, priority)| ProposerPriorityEntry {
                validator_id: validator.validator_id,
                priority: *priority,
            })
            .collect();
        let state = Self {
            validator_set_id: committee.validator_set_id(),
            entries,
        };
        state.validate_against(committee)?;
        Ok(state)
    }

    /// Decodes the fixed-width state record and binds it to the supplied descriptor.
    pub fn from_bytes(
        bytes: &[u8],
        committee: &ActiveCommittee,
    ) -> Result<Self, ProposerPriorityError> {
        let mut decoder = Decoder::new(bytes);
        if decoder.u16()? != PROPOSER_PRIORITY_RECORD_VERSION {
            return Err(ProposerPriorityError::UnsupportedVersion);
        }
        let validator_set_id = decoder.hash384()?;
        let count = decoder.u32()?;
        let expected_count = u32::try_from(committee.active().len())
            .map_err(|_| ProposerPriorityError::EntryCount)?;
        if count != expected_count {
            return Err(ProposerPriorityError::EntryCount);
        }
        let expected_length =
            record_length(usize::try_from(count).map_err(|_| ProposerPriorityError::EntryCount)?)?;
        if bytes.len() != expected_length {
            return Err(ProposerPriorityError::WrongLength);
        }

        let mut entries = Vec::with_capacity(
            usize::try_from(count).map_err(|_| ProposerPriorityError::EntryCount)?,
        );
        for _ in 0..count {
            entries.push(ProposerPriorityEntry {
                validator_id: decoder.hash384()?,
                priority: decoder.i128()?,
            });
        }
        decoder.ensure_finished()?;

        let state = Self {
            validator_set_id,
            entries,
        };
        state.validate_against(committee)?;
        Ok(state)
    }

    pub fn validator_set_id(&self) -> Hash384 {
        self.validator_set_id
    }

    pub fn entries(&self) -> &[ProposerPriorityEntry] {
        &self.entries
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.u16(PROPOSER_PRIORITY_RECORD_VERSION);
        encoder.hash384(self.validator_set_id);
        encoder.u32(
            u32::try_from(self.entries.len())
                .expect("validated proposer-priority entry count fits u32"),
        );
        for entry in &self.entries {
            encoder.hash384(entry.validator_id);
            encoder.i128(entry.priority);
        }
        encoder.finish()
    }

    pub fn root(&self) -> Hash384 {
        let bytes = self.to_bytes();
        sha384_domain_hash(PROPOSER_PRIORITY_DOMAIN, &[&bytes])
    }

    pub fn verify_root(&self, expected: Hash384) -> Result<(), ProposerPriorityError> {
        (self.root() == expected)
            .then_some(())
            .ok_or(ProposerPriorityError::RootMismatch)
    }

    pub fn priority_bound(committee: &ActiveCommittee) -> Result<i128, ProposerPriorityError> {
        Ok(priority_parameters(committee)?.absolute_bound_i128)
    }

    pub fn validate_against(
        &self,
        committee: &ActiveCommittee,
    ) -> Result<(), ProposerPriorityError> {
        let parameters = priority_parameters(committee)?;
        self.validate_with_parameters(committee, parameters)
    }

    fn validate_with_parameters(
        &self,
        committee: &ActiveCommittee,
        parameters: PriorityParameters,
    ) -> Result<(), ProposerPriorityError> {
        if self.validator_set_id != committee.validator_set_id() {
            return Err(ProposerPriorityError::ValidatorSetMismatch);
        }
        if self.entries.len() != committee.active().len() {
            return Err(ProposerPriorityError::EntryCount);
        }

        let lower = -parameters.absolute_bound_i128;
        for (entry, validator) in self.entries.iter().zip(committee.active()) {
            if entry.validator_id == Hash384::ZERO {
                return Err(ProposerPriorityError::ZeroValidatorId);
            }
            if entry.validator_id != validator.validator_id {
                return Err(ProposerPriorityError::ValidatorMismatch);
            }
            if entry.priority < lower || entry.priority > parameters.absolute_bound_i128 {
                return Err(ProposerPriorityError::PriorityRange);
            }
        }
        Ok(())
    }

    /// Advances the proposer schedule by one step.
    pub fn advance(
        &self,
        committee: &ActiveCommittee,
    ) -> Result<ProposerPriorityAdvance, ProposerPriorityError> {
        let parameters = priority_parameters(committee)?;
        self.validate_with_parameters(committee, parameters)?;
        let step = advance_entries(&self.entries, committee, parameters)?;
        let next = Self {
            validator_set_id: self.validator_set_id,
            entries: step.entries,
        };
        next.validate_with_parameters(committee, parameters)?;
        Ok(ProposerPriorityAdvance {
            leader: step.leader,
            next,
        })
    }

    /// Resolves a view against a scratch copy without changing committed state.
    pub fn leader_for_view(
        &self,
        committee: &ActiveCommittee,
        view: u64,
        maximum_steps: u64,
    ) -> Result<Hash384, ProposerPriorityError> {
        let steps = view
            .checked_add(1)
            .ok_or(ProposerPriorityError::ViewOverflow)?;
        if steps > maximum_steps {
            return Err(ProposerPriorityError::ViewLimit);
        }

        let parameters = priority_parameters(committee)?;
        self.validate_with_parameters(committee, parameters)?;
        let mut entries = self.entries.clone();
        let mut leader = None;
        for _ in 0..steps {
            let step = advance_entries(&entries, committee, parameters)?;
            leader = Some(step.leader);
            entries = step.entries;
        }
        leader.ok_or(ProposerPriorityError::EmptyCommittee)
    }
}

#[derive(Clone)]
struct PriorityStep {
    leader: Hash384,
    entries: Vec<ProposerPriorityEntry>,
}

fn priority_parameters(
    committee: &ActiveCommittee,
) -> Result<PriorityParameters, ProposerPriorityError> {
    if committee.active().is_empty() {
        return Err(ProposerPriorityError::EmptyCommittee);
    }
    let total = committee
        .active()
        .iter()
        .try_fold(0_u128, |sum, validator| {
            sum.checked_add(validator.weight)
                .ok_or(ProposerPriorityError::Arithmetic)
        })?;
    if committee.total_eligible_weight() >= MAX_ACTIVE_WEIGHT_EXCLUSIVE
        || total == 0
        || total >= MAX_ACTIVE_WEIGHT_EXCLUSIVE
    {
        return Err(ProposerPriorityError::WeightRange);
    }
    let bound = total
        .checked_mul(PRIORITY_BOUND_MULTIPLIER)
        .ok_or(ProposerPriorityError::Arithmetic)?;
    let active_count =
        u64::try_from(committee.active().len()).map_err(|_| ProposerPriorityError::EntryCount)?;
    let total_active_weight = i256_from_u128(total)?;
    let absolute_bound = i256_from_u128(bound)?;
    let absolute_bound_i128 =
        i128::try_from(bound).map_err(|_| ProposerPriorityError::Arithmetic)?;
    Ok(PriorityParameters {
        total_active_weight,
        absolute_bound,
        absolute_bound_i128,
        active_count,
    })
}

fn advance_entries(
    entries: &[ProposerPriorityEntry],
    committee: &ActiveCommittee,
    parameters: PriorityParameters,
) -> Result<PriorityStep, ProposerPriorityError> {
    let mut priorities = entries
        .iter()
        .map(|entry| i256_from_i128(entry.priority))
        .collect::<Vec<_>>();
    for (priority, validator) in priorities.iter_mut().zip(committee.active()) {
        *priority = priority
            .checked_add(i256_from_u128(validator.weight)?)
            .ok_or(ProposerPriorityError::Arithmetic)?;
    }

    let leader_index = select_leader(&priorities, entries)?;
    priorities[leader_index] = priorities[leader_index]
        .checked_sub(parameters.total_active_weight)
        .ok_or(ProposerPriorityError::Arithmetic)?;

    let sum = priorities.iter().try_fold(I256::ZERO, |sum, priority| {
        sum.checked_add(*priority)
            .ok_or(ProposerPriorityError::Arithmetic)
    })?;
    let mean = sum
        .div_floor_u64(parameters.active_count)
        .ok_or(ProposerPriorityError::Arithmetic)?;
    let lower = parameters
        .absolute_bound
        .checked_neg()
        .ok_or(ProposerPriorityError::Arithmetic)?;

    let entries = entries
        .iter()
        .zip(priorities)
        .map(|(entry, priority)| {
            let centred = priority
                .checked_sub(mean)
                .ok_or(ProposerPriorityError::Arithmetic)?;
            let clamped = clamp_i256(centred, lower, parameters.absolute_bound);
            Ok(ProposerPriorityEntry {
                validator_id: entry.validator_id,
                priority: i128_from_i256(clamped).ok_or(ProposerPriorityError::Arithmetic)?,
            })
        })
        .collect::<Result<Vec<_>, ProposerPriorityError>>()?;

    Ok(PriorityStep {
        leader: entries[leader_index].validator_id,
        entries,
    })
}

fn select_leader(
    priorities: &[I256],
    entries: &[ProposerPriorityEntry],
) -> Result<usize, ProposerPriorityError> {
    let Some((first, rest)) = priorities.split_first() else {
        return Err(ProposerPriorityError::EmptyCommittee);
    };
    let mut leader_index = 0;
    let mut leader_priority = *first;
    for (offset, priority) in rest.iter().enumerate() {
        let index = offset + 1;
        if *priority > leader_priority
            || (*priority == leader_priority
                && entries[index].validator_id < entries[leader_index].validator_id)
        {
            leader_index = index;
            leader_priority = *priority;
        }
    }
    Ok(leader_index)
}

fn record_length(entries: usize) -> Result<usize, ProposerPriorityError> {
    PROPOSER_PRIORITY_RECORD_HEADER_BYTES
        .checked_add(
            entries
                .checked_mul(PROPOSER_PRIORITY_ENTRY_BYTES)
                .ok_or(ProposerPriorityError::WrongLength)?,
        )
        .ok_or(ProposerPriorityError::WrongLength)
}

fn i256_from_u128(value: u128) -> Result<I256, ProposerPriorityError> {
    I256::from_nonnegative(U256::from_u128(value)).ok_or(ProposerPriorityError::Arithmetic)
}

fn i256_from_i128(value: i128) -> I256 {
    let mut bytes = if value.is_negative() {
        [0xff; 32]
    } else {
        [0; 32]
    };
    bytes[16..].copy_from_slice(&value.to_be_bytes());
    I256::from_be_bytes(bytes)
}

fn i128_from_i256(value: I256) -> Option<i128> {
    let bytes = value.to_be_bytes();
    let negative = (bytes[16] & 0x80) != 0;
    let extension = if negative { 0xff } else { 0 };
    if bytes[..16].iter().all(|byte| *byte == extension) {
        Some(i128::from_be_bytes(bytes[16..].try_into().ok()?))
    } else {
        None
    }
}

fn clamp_i256(value: I256, lower: I256, upper: I256) -> I256 {
    if value < lower {
        lower
    } else if value > upper {
        upper
    } else {
        value
    }
}

#[cfg(test)]
#[path = "tests/proposer_priority.rs"]
mod tests;
