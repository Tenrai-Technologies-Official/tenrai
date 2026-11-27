use super::{FinalizedAnchorDescriptor, FinalizedAnchorDescriptorError, ResolvedFinalizedState};
#[cfg(test)]
use crate::pos::PendingExitQueue;
use crate::{
    DaaControllerError, DaaControllerState, DaaControllerStateRecord, DaaStateRecordError,
    RuleSchedule,
};
use thiserror::Error;

/// The anchor work mined on a finalized cut refers to. Such work registers in the cuts after
/// it, so the anchor follows their rules: when an upgrade activates with the next cut, it
/// already names the new difficulty segment.
pub fn derive_finalized_anchor(
    rules: RuleSchedule,
    predecessor: ResolvedFinalizedState,
    predecessor_daa_record: DaaControllerStateRecord,
) -> Result<FinalizedAnchorDescriptor, FinalizedAnchorDerivationError> {
    let head = predecessor.head();
    if head.chain_id() != rules.chain_id() {
        return Err(FinalizedAnchorDerivationError::HeadChain);
    }
    let produced = rules.id_at(head.height());
    if head.protocol_version() != produced.protocol_version {
        return Err(FinalizedAnchorDerivationError::HeadProtocol);
    }
    if head.params_hash() != produced.params_hash {
        return Err(FinalizedAnchorDerivationError::HeadParameters);
    }
    let controller = entering_daa(rules, predecessor, predecessor_daa_record)?;
    let profile = rules.at(controller.next_finalized_height());

    FinalizedAnchorDescriptor::new(
        head.cut_id(),
        head.height(),
        head.cut_id(),
        controller.target(),
        profile.registration_window_version(),
        profile.operating_work().registration_window_heights(),
        profile.controller_segment_id(),
        profile.admission().profile_id(),
        profile.execution_rules().work_profile_id(),
    )
    .map_err(FinalizedAnchorDerivationError::from)
}

/// The difficulty controller the cut after `predecessor` starts from: the one the predecessor
/// committed, or its successor segment when an upgrade activates with that cut.
pub fn entering_daa(
    rules: RuleSchedule,
    predecessor: ResolvedFinalizedState,
    predecessor_daa_record: DaaControllerStateRecord,
) -> Result<DaaControllerState, FinalizedAnchorDerivationError> {
    let head = predecessor.head();
    if predecessor.state().daa_root() != predecessor_daa_record.commitment() {
        return Err(FinalizedAnchorDerivationError::DaaRoot);
    }
    predecessor_daa_record.require_post_state_height(head.height())?;
    let controller = predecessor_daa_record.state()?;
    let produced = rules.at(head.height());
    if controller.parameters() != produced.daa() {
        return Err(FinalizedAnchorDerivationError::DaaParameters);
    }
    if controller.capacity_profile() != produced.admission() {
        return Err(FinalizedAnchorDerivationError::DaaCapacity);
    }
    if controller.controller_segment_id() != produced.controller_segment_id() {
        return Err(FinalizedAnchorDerivationError::DaaControllerSegment);
    }
    match rules.upgrade_at(controller.next_finalized_height()) {
        Some(upgrade) => {
            let next = upgrade.profile();
            Ok(controller.succeed(next.daa(), next.admission(), next.controller_segment_id())?)
        }
        None => Ok(controller),
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum FinalizedAnchorDerivationError {
    #[error("finalized predecessor belongs to another chain")]
    HeadChain,
    #[error("finalized predecessor uses another protocol version")]
    HeadProtocol,
    #[error("finalized predecessor uses another parameter profile")]
    HeadParameters,
    #[error("finalized predecessor does not commit to the supplied DAA record")]
    DaaRoot,
    #[error("DAA record uses parameters outside the active profile")]
    DaaParameters,
    #[error("DAA record uses another admission capacity profile")]
    DaaCapacity,
    #[error("DAA record uses another controller segment")]
    DaaControllerSegment,
    #[error(transparent)]
    DaaRecord(#[from] DaaStateRecordError),
    #[error(transparent)]
    Controller(#[from] DaaControllerError),
    #[error(transparent)]
    Descriptor(#[from] FinalizedAnchorDescriptorError),
}

#[cfg(test)]
#[path = "tests/anchor_derivation.rs"]
mod tests;
