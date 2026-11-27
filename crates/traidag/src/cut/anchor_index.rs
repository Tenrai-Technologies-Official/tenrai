use super::{CertifiedCut, FinalizedAnchorDescriptor, FinalizedHead};
use crate::Target;
#[cfg(test)]
use crate::pos::PendingExitQueue;
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnchorInstall {
    Installed,
    AlreadyInstalled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedWorkAnchor {
    chain_id: Hash384,
    descriptor: FinalizedAnchorDescriptor,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FinalizedAnchorIndex {
    chain_id: Hash384,
    by_work_ref: BTreeMap<Hash384, FinalizedAnchorDescriptor>,
    by_height: BTreeMap<u64, Hash384>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum AnchorIndexError {
    #[error("finalized anchor index chain ID must be nonzero")]
    ZeroChainId,
    #[error("certified cut belongs to a different chain")]
    ChainIdMismatch,
    #[error("finalized anchor descriptor does not match the certified cut ID")]
    CutIdMismatch,
    #[error("finalized anchor descriptor does not match the certified cut height")]
    HeightMismatch,
    #[error("a different finalized anchor is already installed")]
    ConflictingDescriptor,
    #[error("work reference is not a finalized anchor")]
    UnknownWorkReference,
    #[error("registration height is outside the finalized anchor window")]
    RegistrationOutsideWindow,
    #[error("finalized anchor registration window overflows the height range")]
    RegistrationWindowOverflow,
}

impl FinalizedAnchorIndex {
    pub fn new(chain_id: Hash384) -> Result<Self, AnchorIndexError> {
        if chain_id == Hash384::ZERO {
            return Err(AnchorIndexError::ZeroChainId);
        }
        Ok(Self {
            chain_id,
            by_work_ref: BTreeMap::new(),
            by_height: BTreeMap::new(),
        })
    }

    pub fn install(
        &mut self,
        certified: &CertifiedCut,
        descriptor: FinalizedAnchorDescriptor,
    ) -> Result<AnchorInstall, AnchorIndexError> {
        let head = certified.head();
        if head.chain_id() != self.chain_id {
            return Err(AnchorIndexError::ChainIdMismatch);
        }
        self.install_descriptor(head.cut_id(), head.height(), descriptor)
    }

    /// Restores an anchor descriptor from durable state.
    pub fn restore(
        &mut self,
        head: FinalizedHead,
        descriptor: FinalizedAnchorDescriptor,
    ) -> Result<AnchorInstall, AnchorIndexError> {
        if head.chain_id() != self.chain_id {
            return Err(AnchorIndexError::ChainIdMismatch);
        }
        self.install_descriptor(head.cut_id(), head.height(), descriptor)
    }

    pub fn resolve(
        &self,
        work_ref: Hash384,
        registration_height: u64,
    ) -> Result<ResolvedWorkAnchor, AnchorIndexError> {
        let descriptor = self
            .by_work_ref
            .get(&work_ref)
            .copied()
            .ok_or(AnchorIndexError::UnknownWorkReference)?;
        self.resolve_descriptor(descriptor, registration_height)
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub fn len(&self) -> usize {
        self.by_work_ref.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_work_ref.is_empty()
    }

    /// Returns the anchors still retained by this index.
    pub fn work_refs(&self) -> BTreeSet<Hash384> {
        self.by_work_ref.keys().copied().collect()
    }

    /// Returns descriptors retained for local work handling.
    pub fn descriptors(&self) -> impl Iterator<Item = FinalizedAnchorDescriptor> + '_ {
        self.by_work_ref.values().copied()
    }

    /// Prunes expired anchors; window ends are inclusive.
    pub fn prune_closed_windows(&mut self, prospective_registration_height: u64) -> usize {
        self.prune_closed_windows_except(prospective_registration_height, &BTreeSet::new())
    }

    /// Retains anchors referenced by queued work.
    pub fn prune_closed_windows_except(
        &mut self,
        prospective_registration_height: u64,
        protected_work_refs: &BTreeSet<Hash384>,
    ) -> usize {
        let expired = self
            .by_work_ref
            .iter()
            .filter_map(|(&work_ref, descriptor)| {
                if protected_work_refs.contains(&work_ref) {
                    return None;
                }
                descriptor
                    .finalized_height()
                    .checked_add(descriptor.registration_window_heights())
                    .filter(|&window_end| prospective_registration_height > window_end)
                    .map(|_| (descriptor.finalized_height(), work_ref))
            })
            .collect::<Vec<_>>();

        for (height, work_ref) in &expired {
            self.by_work_ref.remove(work_ref);
            self.by_height.remove(height);
        }
        expired.len()
    }

    fn install_descriptor(
        &mut self,
        cut_id: Hash384,
        height: u64,
        descriptor: FinalizedAnchorDescriptor,
    ) -> Result<AnchorInstall, AnchorIndexError> {
        if descriptor.cut_id() != cut_id {
            return Err(AnchorIndexError::CutIdMismatch);
        }
        if descriptor.finalized_height() != height {
            return Err(AnchorIndexError::HeightMismatch);
        }

        if let Some(installed) = self.by_work_ref.get(&descriptor.work_ref()) {
            return (*installed == descriptor)
                .then_some(AnchorInstall::AlreadyInstalled)
                .ok_or(AnchorIndexError::ConflictingDescriptor);
        }
        if self.by_height.contains_key(&descriptor.finalized_height()) {
            return Err(AnchorIndexError::ConflictingDescriptor);
        }

        self.by_height
            .insert(descriptor.finalized_height(), descriptor.work_ref());
        self.by_work_ref.insert(descriptor.work_ref(), descriptor);
        Ok(AnchorInstall::Installed)
    }

    /// Validates an anchor descriptor before it is retained locally.
    pub fn resolve_descriptor(
        &self,
        descriptor: FinalizedAnchorDescriptor,
        registration_height: u64,
    ) -> Result<ResolvedWorkAnchor, AnchorIndexError> {
        let window_end = descriptor
            .finalized_height()
            .checked_add(descriptor.registration_window_heights())
            .ok_or(AnchorIndexError::RegistrationWindowOverflow)?;
        if registration_height <= descriptor.finalized_height() || registration_height > window_end
        {
            return Err(AnchorIndexError::RegistrationOutsideWindow);
        }
        Ok(ResolvedWorkAnchor {
            chain_id: self.chain_id,
            descriptor,
        })
    }
}

impl ResolvedWorkAnchor {
    pub const fn chain_id(self) -> Hash384 {
        self.chain_id
    }

    pub const fn finalized_cut_id(self) -> Hash384 {
        self.descriptor.cut_id()
    }

    pub const fn work_ref(self) -> Hash384 {
        self.descriptor.work_ref()
    }

    pub const fn finalized_height(self) -> u64 {
        self.descriptor.finalized_height()
    }

    pub const fn daa_target(self) -> Target {
        self.descriptor.daa_target()
    }

    pub const fn registration_window_version(self) -> u16 {
        self.descriptor.registration_window_version()
    }

    pub const fn registration_window_heights(self) -> u64 {
        self.descriptor.registration_window_heights()
    }

    pub const fn controller_segment_id(self) -> Hash384 {
        self.descriptor.controller_segment_id()
    }

    pub const fn registration_profile_id(self) -> Hash384 {
        self.descriptor.registration_profile_id()
    }

    pub const fn work_profile_id(self) -> Hash384 {
        self.descriptor.work_profile_id()
    }

    #[cfg(test)]
    pub(crate) fn test_anchor(chain_id: Hash384, work_ref: Hash384, finalized_height: u64) -> Self {
        Self {
            chain_id,
            descriptor: FinalizedAnchorDescriptor::new(
                work_ref,
                finalized_height,
                work_ref,
                Target::from_be_bytes([1; 32]).expect("fixed nonzero test target"),
                1,
                1,
                Hash384([2; 48]),
                Hash384([3; 48]),
                Hash384([4; 48]),
            )
            .expect("fixed test anchor descriptor"),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_anchor_with(
        chain_id: Hash384,
        work_ref: Hash384,
        finalized_height: u64,
        daa_target: Target,
        registration_profile_id: Hash384,
        work_profile_id: Hash384,
    ) -> Self {
        Self {
            chain_id,
            descriptor: FinalizedAnchorDescriptor::new(
                work_ref,
                finalized_height,
                work_ref,
                daa_target,
                1,
                96,
                Hash384([2; 48]),
                registration_profile_id,
                work_profile_id,
            )
            .expect("fixed test anchor descriptor"),
        }
    }
}

#[cfg(test)]
#[path = "tests/anchor_index.rs"]
mod tests;
