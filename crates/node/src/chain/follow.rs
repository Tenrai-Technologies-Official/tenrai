use super::engine::{
    AuthorizedRawWorkAdmission, CutEngine, CutEngineError, CutOutcome, PreparedCut,
    PreparedRawWorkAdmission, RawWorkAuthorizationError, StepClock,
};
use super::{
    cut_stage::{CutStageError, CutWorkRole, CutWorkStage},
    work_pool::{VerifiedRawWork, WorkPoolError},
};
use std::collections::{BTreeMap, BTreeSet};
use tenrai_primitives::Hash384;
use tenrai_traidag::tsp2::cut_items::Tsp2CutItems;
use tenrai_traidag::{
    AvailabilityReceipt, AvailabilityTransition, Certificate, CertifiedCut, ConsensusCutVerifier,
    CutCandidate, CutTransitionProof, DaaControllerState, FinalizedHead, ParentPrecommitReceipt,
    RegistrationBatch, RegistrationBatchError, RegistrationBatchUsage, TenQAnchor, TenQCache,
    WorkBody, WorkHeader, WorkRegistration,
};
use tenrai_traidag_storage::RocksEpochSnapshotResolver;
use thiserror::Error;

mod prepare;
mod stage;
use stage::*;

/// Rules the network follows from `height` on that this release does not know.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NewerRules {
    pub height: u64,
    pub protocol_version: u16,
}

/// One raw work block on the wire.
#[derive(Clone, Debug)]
pub struct RawWorkPayload {
    pub header: WorkHeader,
    pub body: WorkBody,
}

/// Certified cut and work identifiers for relay.
#[derive(Clone, Debug)]
pub struct CutAnnouncement {
    pub candidate: CutCandidate,
    pub certificate: Certificate,
    pub parent_precommit_receipt: ParentPrecommitReceipt,
    pub transition_proof: CutTransitionProof,
    pub registrations: Vec<Hash384>,
    pub availability_receipt: AvailabilityReceipt,
    /// The private items the cut ran; a receiver holds or fetches them before it replays.
    pub private: Tsp2CutItems,
}

/// A missing cut above the initial head could be installed before the gap is recorded.
pub(crate) fn read_cut_range<E>(
    first: u64,
    head: u64,
    maximum: usize,
    mut read: impl FnMut(u64) -> Result<Option<CutAnnouncement>, E>,
) -> Result<Vec<CutAnnouncement>, E> {
    let mut cuts = Vec::new();
    for height in (first..=head).take(maximum) {
        let Some(cut) = read(height)? else {
            break;
        };
        cuts.push(cut);
    }
    Ok(cuts)
}

/// A fetched sync body checked against its stage under the engine lock. Its transactions are
/// authorized outside the lock before it joins the stage.
pub(crate) struct PreparedSyncWork {
    candidate_id: Hash384,
    sync_owner: u64,
    role: CutWorkRole,
    admission: PreparedRawWorkAdmission,
}

/// A fetched sync body whose transactions were authorized outside the engine lock.
pub(crate) struct AuthorizedSyncWork {
    candidate_id: Hash384,
    sync_owner: u64,
    role: CutWorkRole,
    admission: AuthorizedRawWorkAdmission,
}

impl PreparedSyncWork {
    pub(crate) fn block_id(&self) -> Hash384 {
        self.admission.block_id()
    }

    pub(crate) fn authorize(self) -> Result<AuthorizedSyncWork, RawWorkAuthorizationError> {
        Ok(AuthorizedSyncWork {
            candidate_id: self.candidate_id,
            sync_owner: self.sync_owner,
            role: self.role,
            admission: self.admission.authorize()?,
        })
    }
}

/// A certified cut plus the work a receiver needs to replay it.
#[derive(Clone, Debug)]
pub struct CutPayload {
    pub candidate: CutCandidate,
    pub certificate: Certificate,
    pub parent_precommit_receipt: ParentPrecommitReceipt,
    pub transition_proof: CutTransitionProof,
    pub registrations: Vec<RawWorkPayload>,
    pub availability_receipt: AvailabilityReceipt,
    pub availability_admissions: Vec<RawWorkPayload>,
    pub private: Tsp2CutItems,
}

#[derive(Clone, Debug)]
struct CutWorkIds {
    registrations: Vec<Hash384>,
    availability: Vec<Hash384>,
}

#[derive(Clone, Copy)]
struct RawWorkBatchLimits {
    blocks: u32,
    encoded_bytes: u64,
    logical_mass: u64,
    authorizations: u32,
}

fn availability_ids(receipt: &AvailabilityReceipt) -> Vec<Hash384> {
    receipt
        .outcome()
        .descriptors()
        .iter()
        .map(|descriptor| descriptor.block_id())
        .collect()
}

impl CutPayload {
    /// The compact form that goes on the wire.
    pub fn announcement(&self) -> CutAnnouncement {
        CutAnnouncement {
            candidate: self.candidate,
            certificate: self.certificate.clone(),
            parent_precommit_receipt: self.parent_precommit_receipt.clone(),
            transition_proof: self.transition_proof.clone(),
            registrations: self
                .registrations
                .iter()
                .map(|work| work.header.block_id())
                .collect(),
            availability_receipt: self.availability_receipt.clone(),
            private: self.private.clone(),
        }
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum FollowError {
    #[error("the cut belongs to another chain")]
    ChainId,
    #[error("the cut does not follow the local head")]
    Height,
    #[error("the cut does not use the next pacing slot")]
    PacingSlot,
    #[error("the cut names another predecessor")]
    Predecessor,
    #[error("the cut uses another protocol version")]
    Protocol,
    #[error("the cut was built under other consensus parameters")]
    Parameters,
    #[error("the cut exceeds the active registration block limit")]
    RegistrationLimit,
    #[error("the cut exceeds the active registration resource limits")]
    RegistrationResources,
    #[error("cut registration accounting overflowed")]
    RegistrationArithmetic,
    #[error("the cut exceeds the active availability block limit")]
    AvailabilityLimit,
    #[error("the cut exceeds the active availability resource limits")]
    AvailabilityResources,
    #[error("cut availability accounting overflowed")]
    AvailabilityArithmetic,
    #[error("cut exceeds the remaining registration capacity of one work anchor")]
    AnchorRegistrationCapacity,
    #[error("the cut announces the same work block twice")]
    DuplicateRegistration,
    #[error("the cut announces the same availability block twice")]
    DuplicateAvailability,
    #[error("availability block identifiers are not in canonical order")]
    AvailabilityOrder,
    #[error("the cut announces a zero work block identifier")]
    ZeroWorkId,
    #[error("the cut availability receipt does not match its candidate")]
    AvailabilityReceiptMismatch,
    #[error("the cut parent precommit receipt does not match its candidate")]
    ParentPrecommitReceiptMismatch,
    #[error("work does not belong to the active certified cut")]
    StagingContext,
    #[error("replaying the cut locally produced a different commitment")]
    CommitmentMismatch,
    #[error(
        "the network follows protocol version {} from height {}, which this release does not know",
        .0.protocol_version,
        .0.height
    )]
    NewerRules(NewerRules),
}

impl CutEngine {
    /// Replays and verifies a certified cut.
    pub fn apply_certified_cut(
        &mut self,
        incoming: CutPayload,
    ) -> Result<CutOutcome, CutEngineError> {
        let candidate_id = incoming.candidate.id();
        let result = (|| {
            let (registration_height, registrations) = self.validate_payload(&incoming)?;
            self.verify_follow_certificate(
                &incoming.candidate,
                &incoming.certificate,
                &incoming.transition_proof,
            )?;
            self.stage_payload(registration_height, &incoming)?;
            let mut steps = StepClock::new(std::time::Instant::now());
            let prepared = self.prepare_validated_cut(
                incoming,
                registration_height,
                registrations,
                &mut steps,
            )?;
            self.install_prepared_cut(prepared)
        })();
        if result.is_err() {
            self.discard_unowned_staged_cut(candidate_id);
        }
        result
    }

    /// Stages verified work until the cut commits.
    pub(crate) fn admit_cut_work(&mut self, incoming: &CutPayload) -> Result<(), CutEngineError> {
        let (registration_height, _) = self.validate_payload(incoming)?;
        if !self.has_staged_payload(incoming, registration_height) {
            self.verify_follow_certificate(
                &incoming.candidate,
                &incoming.certificate,
                &incoming.transition_proof,
            )?;
        }
        let result = self.stage_payload(registration_height, incoming);
        if result.is_err() {
            self.discard_unowned_staged_cut(incoming.candidate.id());
        }
        result
    }

    /// Verifies that one sync owner still controls the staged payload it planned.
    pub(crate) fn admit_owned_sync_cut_work(
        &mut self,
        incoming: &CutPayload,
        sync_owner: u64,
    ) -> Result<(), CutEngineError> {
        let (registration_height, _) = self.validate_payload(incoming)?;
        if !self.has_owned_staged_payload(incoming, registration_height, sync_owner) {
            return Err(FollowError::StagingContext.into());
        }
        Ok(())
    }

    /// Admits raw work for the local successor availability update.
    #[cfg(test)]
    pub(crate) fn admit_live_work(
        &mut self,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<(), CutEngineError> {
        let prepared = self.prepare_live_work(header, body)?;
        let block_id = prepared.block_id();
        let height = prepared.evaluation_height();
        let authorized = match prepared.authorize() {
            Ok(authorized) => authorized,
            Err(error) => {
                if error.is_invalid() {
                    self.reject_raw_work(height, block_id);
                }
                return Err(error.into());
            }
        };
        self.commit_live_work(authorized)
    }

    /// The cheap rejections of `prepare_live_work` plus the verifier it will use.
    pub(crate) fn live_work_precheck(
        &self,
        header: &WorkHeader,
    ) -> Result<Option<(TenQCache, TenQAnchor)>, CutEngineError> {
        // Reject foreign headers before waiting for a head read.
        self.pool().require_chain(header)?;
        let head = self.chain().try_finalized_head()?;
        let height = head.height().checked_add(1).ok_or(FollowError::Height)?;
        self.pool().preflight_live_header(height, header)?;
        Ok(self.pool().pow_check(header, height))
    }

    /// The verifier and anchor for a live header, with its anchor restored and its epoch cache
    /// prepared as admitting the block would; nothing is held.
    pub(crate) fn prepare_live_header(
        &mut self,
        header: &WorkHeader,
    ) -> Result<(TenQCache, TenQAnchor), CutEngineError> {
        let head = self.chain().finalized_head()?;
        let height = head.height().checked_add(1).ok_or(FollowError::Height)?;
        self.prepare_live_header_at(height, header)
    }

    /// The verifier sync work at `registration_height` will use.
    pub(crate) fn sync_pow_check(
        &self,
        header: &WorkHeader,
        registration_height: u64,
    ) -> Option<(TenQCache, TenQAnchor)> {
        self.pool().pow_check(header, registration_height)
    }

    /// Performs bounded work checks against one finalized head.
    pub(crate) fn prepare_live_work(
        &mut self,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<PreparedRawWorkAdmission, CutEngineError> {
        let head = self.chain().finalized_head()?;
        let availability_height = head.height().checked_add(1).ok_or(FollowError::Height)?;
        self.prepare_live_raw_work(head, availability_height, header, body)
    }

    /// Commits work only if its authorization snapshot is still current.
    pub(crate) fn commit_live_work(
        &mut self,
        admission: AuthorizedRawWorkAdmission,
    ) -> Result<(), CutEngineError> {
        self.commit_live_raw_work(admission)
    }

    /// Stages requested sync work.
    pub(crate) fn stage_sync_work(
        &mut self,
        candidate_id: Hash384,
        registration_height: u64,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<bool, CutEngineError> {
        if registration_height != self.next_registration_height()? {
            return Err(FollowError::Height.into());
        }
        let role = self
            .staged_cut
            .as_ref()
            .filter(|stage| {
                stage.matches(candidate_id, registration_height) && stage.sync_owner().is_none()
            })
            .and_then(|stage| stage.expected_role(header.block_id()))
            .ok_or(FollowError::StagingContext)?;
        let result = self.stage_raw_work(role, registration_height, header, body);
        if result.is_err() {
            self.discard_staged_cut(candidate_id);
        }
        result
    }

    /// Checks a body fetched for the owned sync stage; `None` when it is already held.
    pub(crate) fn prepare_owned_sync_work(
        &mut self,
        candidate_id: Hash384,
        registration_height: u64,
        sync_owner: u64,
        header: WorkHeader,
        body: WorkBody,
    ) -> Result<Option<PreparedSyncWork>, CutEngineError> {
        // Every install clears the stage first, so its head is still the durable one.
        let (head, state) = self
            .staged_cut
            .as_ref()
            .filter(|stage| stage.matches_sync_owner(candidate_id, registration_height, sync_owner))
            .and_then(CutWorkStage::predecessor)
            .ok_or(FollowError::StagingContext)?;
        if head.height().checked_add(1) != Some(registration_height) {
            return Err(FollowError::Height.into());
        }
        let block_id = header.block_id();
        let role = self.owned_sync_role(candidate_id, registration_height, sync_owner, block_id)?;
        if self.holds_work(block_id) {
            return Ok(None);
        }
        match self.prepare_sync_raw_work(head, state, role, registration_height, header, body) {
            Ok(admission) => Ok(Some(PreparedSyncWork {
                candidate_id,
                sync_owner,
                role,
                admission,
            })),
            Err(error) => {
                self.discard_owned_sync_stage(candidate_id, sync_owner);
                Err(error)
            }
        }
    }

    /// Adds an authorized body while its stage, the head and its anchor are unchanged.
    pub(crate) fn commit_owned_sync_work(
        &mut self,
        work: AuthorizedSyncWork,
    ) -> Result<bool, CutEngineError> {
        let AuthorizedSyncWork {
            candidate_id,
            sync_owner,
            role,
            admission,
        } = work;
        let (head, _) = self
            .staged_cut
            .as_ref()
            .filter(|stage| {
                stage.candidate_id() == candidate_id && stage.sync_owner() == Some(sync_owner)
            })
            .and_then(CutWorkStage::predecessor)
            .ok_or(FollowError::StagingContext)?;
        let (verified, _lease) = self.take_authorized_work_at(admission, head)?;
        let registration_height = verified.admitted_at_height();
        let block_id = verified.header.block_id();
        if self.owned_sync_role(candidate_id, registration_height, sync_owner, block_id)? != role {
            return Err(FollowError::StagingContext.into());
        }
        if self.holds_work(block_id) {
            return Ok(false);
        }
        let staged = self.insert_owned_sync_work(role, registration_height, verified);
        if staged.is_err() {
            self.discard_owned_sync_stage(candidate_id, sync_owner);
        }
        staged
    }

    /// A body whose authorization failed takes its stage with it, as staging it did.
    pub(crate) fn refuse_owned_sync_work(
        &mut self,
        candidate_id: Hash384,
        sync_owner: u64,
        registration_height: u64,
        block_id: Hash384,
        invalid: bool,
    ) {
        if invalid {
            self.reject_raw_work(registration_height, block_id);
        }
        self.discard_owned_sync_stage(candidate_id, sync_owner);
    }

    fn owned_sync_role(
        &self,
        candidate_id: Hash384,
        registration_height: u64,
        sync_owner: u64,
        block_id: Hash384,
    ) -> Result<CutWorkRole, CutEngineError> {
        self.staged_cut
            .as_ref()
            .filter(|stage| stage.matches_sync_owner(candidate_id, registration_height, sync_owner))
            .and_then(|stage| stage.expected_role(block_id))
            .ok_or_else(|| FollowError::StagingContext.into())
    }

    fn holds_work(&self, block_id: Hash384) -> bool {
        self.pool().get(block_id).is_some()
            || self
                .staged_cut
                .as_ref()
                .is_some_and(|stage| stage.contains_any(block_id))
    }

    fn insert_owned_sync_work(
        &mut self,
        role: CutWorkRole,
        registration_height: u64,
        verified: VerifiedRawWork,
    ) -> Result<bool, CutEngineError> {
        let registration = match role {
            CutWorkRole::Registration => Some(
                self.pool()
                    .registration_for_verified(&verified, registration_height)?,
            ),
            CutWorkRole::Availability => None,
        };
        let stage = self
            .staged_cut
            .as_mut()
            .expect("the matching stage remains held");
        match registration {
            Some(registration) => stage.insert_registration(verified, registration),
            None => stage.insert_availability(verified),
        }
        .map_err(|error| stage_insert_failure(role, error))
    }
}

#[cfg(test)]
#[path = "tests/history/follow.rs"]
mod tests;

#[cfg(test)]
#[path = "follow_anchor_tests.rs"]
mod anchor_tests;
