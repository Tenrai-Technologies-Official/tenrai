use super::work_pool::VerifiedRawWork;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    AvailabilityBatchLimits, FinalizedHead, RegistrationBatchLimits, RegistrationBatchUsage,
    ResolvedFinalizedState, TenQCacheKey, WorkRegistration,
};
use thiserror::Error;

/// The role a raw work artifact has in one certified cut. Work the cut admits and registers at
/// once has both and is fetched and checked as a registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CutWorkRole {
    Registration,
    Availability,
}

/// Verified work collected while a certified cut is being reconstructed.
#[derive(Clone)]
pub(crate) struct CutWorkStage {
    candidate_id: Hash384,
    registration_height: u64,
    sync_owner: Option<u64>,
    expected_registrations: BTreeSet<Hash384>,
    expected_availability: BTreeSet<Hash384>,
    registrations: BTreeMap<Hash384, VerifiedRawWork>,
    availability: BTreeMap<Hash384, VerifiedRawWork>,
    registration_usage: RegistrationBatchUsage,
    availability_usage: RegistrationBatchUsage,
    registration_limits: RegistrationBatchLimits,
    availability_limits: AvailabilityBatchLimits,
    predecessor: Option<(FinalizedHead, ResolvedFinalizedState)>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub(crate) enum CutStageError {
    #[error("work was fetched at the wrong registration height")]
    HeightMismatch,
    #[error("work was not requested by the certified cut")]
    UnexpectedWork,
    #[error("work was requested for the wrong certified-cut role")]
    RoleMismatch,
    #[error("certified cut work repeats a block identifier")]
    DuplicateWork,
    #[error("certified cut work exceeds its registration resource limits")]
    RegistrationResourceLimit,
    #[error("certified cut work exceeds its availability resource limits")]
    AvailabilityResourceLimit,
    #[error("certified cut work accounting overflowed")]
    Arithmetic,
}

impl CutWorkStage {
    pub(crate) fn new(
        candidate_id: Hash384,
        registration_height: u64,
        sync_owner: Option<u64>,
        expected_registrations: impl IntoIterator<Item = Hash384>,
        expected_availability: impl IntoIterator<Item = Hash384>,
        registration_limits: RegistrationBatchLimits,
        availability_limits: AvailabilityBatchLimits,
    ) -> Result<Self, CutStageError> {
        let expected_registrations = collect_expected(expected_registrations)?;
        let expected_availability = collect_expected(expected_availability)?;
        Ok(Self {
            candidate_id,
            registration_height,
            sync_owner,
            expected_registrations,
            expected_availability,
            registrations: BTreeMap::new(),
            availability: BTreeMap::new(),
            registration_usage: empty_usage(),
            availability_usage: empty_usage(),
            registration_limits,
            availability_limits,
            predecessor: None,
        })
    }

    /// The head a sync worker planned this cut on, read once instead of for every body.
    pub(crate) const fn predecessor(&self) -> Option<(FinalizedHead, ResolvedFinalizedState)> {
        self.predecessor
    }

    pub(crate) const fn remember_predecessor(
        &mut self,
        head: FinalizedHead,
        state: ResolvedFinalizedState,
    ) {
        self.predecessor = Some((head, state));
    }

    pub(crate) const fn candidate_id(&self) -> Hash384 {
        self.candidate_id
    }

    pub(crate) const fn registration_height(&self) -> u64 {
        self.registration_height
    }

    pub(crate) fn matches(&self, candidate_id: Hash384, registration_height: u64) -> bool {
        self.candidate_id == candidate_id && self.registration_height == registration_height
    }

    pub(crate) fn matches_sync_owner(
        &self,
        candidate_id: Hash384,
        registration_height: u64,
        sync_owner: u64,
    ) -> bool {
        self.matches(candidate_id, registration_height) && self.sync_owner == Some(sync_owner)
    }

    pub(crate) const fn sync_owner(&self) -> Option<u64> {
        self.sync_owner
    }

    pub(crate) fn expects(
        &self,
        registrations: impl IntoIterator<Item = Hash384>,
        availability: impl IntoIterator<Item = Hash384>,
    ) -> bool {
        let Ok(registrations) = collect_expected(registrations) else {
            return false;
        };
        let Ok(availability) = collect_expected(availability) else {
            return false;
        };
        registrations == self.expected_registrations && availability == self.expected_availability
    }

    pub(crate) fn contains_any(&self, block_id: Hash384) -> bool {
        self.registrations.contains_key(&block_id) || self.availability.contains_key(&block_id)
    }

    pub(crate) fn expected_role(&self, block_id: Hash384) -> Option<CutWorkRole> {
        if self.expected_registrations.contains(&block_id) {
            Some(CutWorkRole::Registration)
        } else if self.expected_availability.contains(&block_id) {
            Some(CutWorkRole::Availability)
        } else {
            None
        }
    }

    #[cfg(test)]
    pub(crate) fn expected_ids(&self, role: CutWorkRole) -> impl Iterator<Item = Hash384> + '_ {
        self.expected(role).iter().copied()
    }

    #[cfg(test)]
    pub(crate) fn all_expected_ids(&self) -> impl Iterator<Item = Hash384> + '_ {
        self.expected_registrations
            .union(&self.expected_availability)
            .copied()
    }

    pub(crate) fn raw(&self, block_id: Hash384) -> Option<&VerifiedRawWork> {
        self.registrations
            .get(&block_id)
            .or_else(|| self.availability.get(&block_id))
    }

    pub(crate) fn registration_raw(&self, block_id: Hash384) -> Option<&VerifiedRawWork> {
        self.registrations.get(&block_id)
    }

    pub(crate) fn availability_raw(&self, block_id: Hash384) -> Option<&VerifiedRawWork> {
        self.availability.get(&block_id)
    }

    pub(crate) fn verified_work(&self) -> Vec<VerifiedRawWork> {
        self.registrations
            .iter()
            .map(|(block_id, work)| (*block_id, work.clone()))
            .chain(
                self.availability
                    .iter()
                    .map(|(block_id, work)| (*block_id, work.clone())),
            )
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .collect()
    }

    pub(crate) fn tenq_cache_keys(&self) -> BTreeSet<TenQCacheKey> {
        self.registrations
            .values()
            .map(VerifiedRawWork::tenq_cache_key)
            .chain(
                self.availability
                    .values()
                    .map(VerifiedRawWork::tenq_cache_key),
            )
            .collect()
    }

    pub(crate) fn insert_registration(
        &mut self,
        verified: VerifiedRawWork,
        registration: WorkRegistration,
    ) -> Result<bool, CutStageError> {
        let block_id = verified.header.block_id();
        self.require_expected(CutWorkRole::Registration, block_id)?;
        if verified.admitted_at_height() != self.registration_height
            || registration.registered.block_id() != block_id
            || registration.registered.registration_height() != self.registration_height
        {
            return Err(CutStageError::HeightMismatch);
        }
        if self.registrations.contains_key(&block_id) {
            return Ok(false);
        }

        let usage = add_registration_usage(self.registration_usage, &registration)?;
        if exceeds_registration_limits(usage, self.registration_limits) {
            return Err(CutStageError::RegistrationResourceLimit);
        }
        if self.expected_availability.contains(&block_id) {
            self.add_availability(verified.clone())?;
        }
        self.registration_usage = usage;
        self.registrations.insert(block_id, verified);
        Ok(true)
    }

    pub(crate) fn insert_availability(
        &mut self,
        verified: VerifiedRawWork,
    ) -> Result<bool, CutStageError> {
        let block_id = verified.header.block_id();
        self.require_expected(CutWorkRole::Availability, block_id)?;
        if self.expected_registrations.contains(&block_id) {
            return Err(CutStageError::RoleMismatch);
        }
        if verified.admitted_at_height() != self.registration_height {
            return Err(CutStageError::HeightMismatch);
        }
        if self.availability.contains_key(&block_id) {
            return Ok(false);
        }
        self.add_availability(verified)?;
        Ok(true)
    }

    fn add_availability(&mut self, verified: VerifiedRawWork) -> Result<(), CutStageError> {
        let usage = add_verified_usage(self.availability_usage, &verified)?;
        if exceeds_availability_limits(usage, self.availability_limits) {
            return Err(CutStageError::AvailabilityResourceLimit);
        }
        self.availability_usage = usage;
        self.availability
            .insert(verified.header.block_id(), verified);
        Ok(())
    }

    fn expected(&self, role: CutWorkRole) -> &BTreeSet<Hash384> {
        match role {
            CutWorkRole::Registration => &self.expected_registrations,
            CutWorkRole::Availability => &self.expected_availability,
        }
    }

    fn require_expected(&self, role: CutWorkRole, block_id: Hash384) -> Result<(), CutStageError> {
        if self.expected(role).contains(&block_id) {
            return Ok(());
        }
        let other = match role {
            CutWorkRole::Registration => CutWorkRole::Availability,
            CutWorkRole::Availability => CutWorkRole::Registration,
        };
        if self.expected(other).contains(&block_id) {
            Err(CutStageError::RoleMismatch)
        } else {
            Err(CutStageError::UnexpectedWork)
        }
    }
}

fn collect_expected(
    expected: impl IntoIterator<Item = Hash384>,
) -> Result<BTreeSet<Hash384>, CutStageError> {
    let mut ids = BTreeSet::new();
    for block_id in expected {
        if !ids.insert(block_id) {
            return Err(CutStageError::DuplicateWork);
        }
    }
    Ok(ids)
}

fn empty_usage() -> RegistrationBatchUsage {
    RegistrationBatchUsage {
        blocks: 0,
        encoded_bytes: 0,
        logical_mass: 0,
        authorizations: 0,
    }
}

fn add_registration_usage(
    usage: RegistrationBatchUsage,
    registration: &WorkRegistration,
) -> Result<RegistrationBatchUsage, CutStageError> {
    let registered = registration.registered;
    add_usage(
        usage,
        registered.encoded_bytes(),
        registered.logical_mass(),
        registered.authorizations(),
    )
}

fn add_verified_usage(
    usage: RegistrationBatchUsage,
    verified: &VerifiedRawWork,
) -> Result<RegistrationBatchUsage, CutStageError> {
    let authorizations =
        verified
            .body
            .transactions()
            .iter()
            .try_fold(0_u32, |total, transaction| {
                total
                    .checked_add(transaction.signature_check_count())
                    .ok_or(CutStageError::Arithmetic)
            })?;
    add_usage(
        usage,
        u64::from(verified.header.payload_length()),
        verified.header.payload_mass(),
        authorizations,
    )
}

fn add_usage(
    usage: RegistrationBatchUsage,
    encoded_bytes: u64,
    logical_mass: u64,
    authorizations: u32,
) -> Result<RegistrationBatchUsage, CutStageError> {
    Ok(RegistrationBatchUsage {
        blocks: usage
            .blocks
            .checked_add(1)
            .ok_or(CutStageError::Arithmetic)?,
        encoded_bytes: usage
            .encoded_bytes
            .checked_add(encoded_bytes)
            .ok_or(CutStageError::Arithmetic)?,
        logical_mass: usage
            .logical_mass
            .checked_add(logical_mass)
            .ok_or(CutStageError::Arithmetic)?,
        authorizations: usage
            .authorizations
            .checked_add(authorizations)
            .ok_or(CutStageError::Arithmetic)?,
    })
}

fn exceeds_registration_limits(
    usage: RegistrationBatchUsage,
    limits: RegistrationBatchLimits,
) -> bool {
    usage.blocks > limits.blocks
        || usage.encoded_bytes > limits.encoded_bytes
        || usage.logical_mass > limits.logical_mass
        || usage.authorizations > limits.authorizations
}

fn exceeds_availability_limits(
    usage: RegistrationBatchUsage,
    limits: AvailabilityBatchLimits,
) -> bool {
    usage.blocks > limits.max_entries
        || usage.encoded_bytes > limits.max_encoded_bytes
        || usage.logical_mass > limits.max_logical_mass
        || usage.authorizations > limits.max_authorizations
}

#[cfg(test)]
#[path = "tests/execution/cut_stage.rs"]
mod tests;
