use crate::Target;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

pub const FINALIZED_ANCHOR_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_ANCHOR_DESCRIPTOR_V1";
pub const FINALIZED_ANCHOR_DESCRIPTOR_BYTES: usize = 48 + 8 + 48 + 32 + 2 + 8 + 48 + 48 + 48;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalizedAnchorDescriptor {
    cut_id: Hash384,
    finalized_height: u64,
    work_ref: Hash384,
    daa_target: Target,
    registration_window_version: u16,
    registration_window_heights: u64,
    controller_segment_id: Hash384,
    registration_profile_id: Hash384,
    work_profile_id: Hash384,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum FinalizedAnchorDescriptorError {
    #[error("finalized anchor descriptor has the wrong length")]
    WrongLength,
    #[error("work reference does not identify the finalized cut")]
    WorkReferenceMismatch,
    #[error("registration window version must be positive")]
    ZeroRegistrationWindowVersion,
    #[error("registration window must be positive")]
    ZeroRegistrationWindow,
    #[error("proof-of-work target must be positive")]
    ZeroTarget,
    #[error("controller segment ID must be nonzero")]
    ZeroControllerSegment,
    #[error("registration capacity profile ID must be nonzero")]
    ZeroRegistrationProfile,
    #[error("proof-of-work profile ID must be nonzero")]
    ZeroWorkProfile,
}

impl FinalizedAnchorDescriptor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cut_id: Hash384,
        finalized_height: u64,
        work_ref: Hash384,
        daa_target: Target,
        registration_window_version: u16,
        registration_window_heights: u64,
        controller_segment_id: Hash384,
        registration_profile_id: Hash384,
        work_profile_id: Hash384,
    ) -> Result<Self, FinalizedAnchorDescriptorError> {
        if cut_id != work_ref {
            return Err(FinalizedAnchorDescriptorError::WorkReferenceMismatch);
        }
        if registration_window_version == 0 {
            return Err(FinalizedAnchorDescriptorError::ZeroRegistrationWindowVersion);
        }
        if registration_window_heights == 0 {
            return Err(FinalizedAnchorDescriptorError::ZeroRegistrationWindow);
        }
        if controller_segment_id == Hash384::ZERO {
            return Err(FinalizedAnchorDescriptorError::ZeroControllerSegment);
        }
        if registration_profile_id == Hash384::ZERO {
            return Err(FinalizedAnchorDescriptorError::ZeroRegistrationProfile);
        }
        if work_profile_id == Hash384::ZERO {
            return Err(FinalizedAnchorDescriptorError::ZeroWorkProfile);
        }

        Ok(Self {
            cut_id,
            finalized_height,
            work_ref,
            daa_target,
            registration_window_version,
            registration_window_heights,
            controller_segment_id,
            registration_profile_id,
            work_profile_id,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FinalizedAnchorDescriptorError> {
        let bytes: &[u8; FINALIZED_ANCHOR_DESCRIPTOR_BYTES] = bytes
            .try_into()
            .map_err(|_| FinalizedAnchorDescriptorError::WrongLength)?;
        let cut_id = Hash384(bytes[0..48].try_into().expect("fixed descriptor field"));
        let finalized_height =
            u64::from_be_bytes(bytes[48..56].try_into().expect("fixed descriptor field"));
        let work_ref = Hash384(bytes[56..104].try_into().expect("fixed descriptor field"));
        let daa_target =
            Target::from_be_bytes(bytes[104..136].try_into().expect("fixed descriptor field"))
                .map_err(|_| FinalizedAnchorDescriptorError::ZeroTarget)?;
        let registration_window_version =
            u16::from_be_bytes(bytes[136..138].try_into().expect("fixed descriptor field"));
        let registration_window_heights =
            u64::from_be_bytes(bytes[138..146].try_into().expect("fixed descriptor field"));
        let controller_segment_id =
            Hash384(bytes[146..194].try_into().expect("fixed descriptor field"));
        let registration_profile_id =
            Hash384(bytes[194..242].try_into().expect("fixed descriptor field"));
        let work_profile_id = Hash384(bytes[242..290].try_into().expect("fixed descriptor field"));

        Self::new(
            cut_id,
            finalized_height,
            work_ref,
            daa_target,
            registration_window_version,
            registration_window_heights,
            controller_segment_id,
            registration_profile_id,
            work_profile_id,
        )
    }

    pub fn encode(self) -> [u8; FINALIZED_ANCHOR_DESCRIPTOR_BYTES] {
        let mut bytes = [0; FINALIZED_ANCHOR_DESCRIPTOR_BYTES];
        bytes[0..48].copy_from_slice(self.cut_id.as_bytes());
        bytes[48..56].copy_from_slice(&self.finalized_height.to_be_bytes());
        bytes[56..104].copy_from_slice(self.work_ref.as_bytes());
        bytes[104..136].copy_from_slice(&self.daa_target.to_be_bytes());
        bytes[136..138].copy_from_slice(&self.registration_window_version.to_be_bytes());
        bytes[138..146].copy_from_slice(&self.registration_window_heights.to_be_bytes());
        bytes[146..194].copy_from_slice(self.controller_segment_id.as_bytes());
        bytes[194..242].copy_from_slice(self.registration_profile_id.as_bytes());
        bytes[242..290].copy_from_slice(self.work_profile_id.as_bytes());
        bytes
    }

    pub fn id(self) -> Hash384 {
        let encoded = self.encode();
        sha384_domain_hash(FINALIZED_ANCHOR_DESCRIPTOR_DOMAIN, &[&encoded])
    }

    pub const fn cut_id(self) -> Hash384 {
        self.cut_id
    }

    pub const fn finalized_height(self) -> u64 {
        self.finalized_height
    }

    pub const fn work_ref(self) -> Hash384 {
        self.work_ref
    }

    pub const fn daa_target(self) -> Target {
        self.daa_target
    }

    pub const fn registration_window_version(self) -> u16 {
        self.registration_window_version
    }

    pub const fn registration_window_heights(self) -> u64 {
        self.registration_window_heights
    }

    pub const fn controller_segment_id(self) -> Hash384 {
        self.controller_segment_id
    }

    pub const fn registration_profile_id(self) -> Hash384 {
        self.registration_profile_id
    }

    pub const fn work_profile_id(self) -> Hash384 {
        self.work_profile_id
    }
}

#[cfg(test)]
#[path = "tests/anchor.rs"]
mod tests;
