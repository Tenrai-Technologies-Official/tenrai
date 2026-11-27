use super::CutEngineError;
use crate::chain::follow::RawWorkPayload;
use crate::chain::work_pool::WorkPoolError;
use std::collections::BTreeMap;
use tenrai_traidag::{
    AvailabilityTransition, CutCandidate, FinalizedHead, RuleSchedule, WorkRegistration,
};
use tenrai_traidag_storage::{
    AvailableWorkRecord, CutAvailabilityParts, CutAvailabilityRecord, CutAvailabilityRecordLimits,
    CutRegistrationRecord, MAX_CUT_REGISTRATION_ENTRIES, RetainedWork,
};

/// Derive the registration and availability records for installation.
/// Storage can check them while votes are collected.
pub(crate) fn availability_parts(
    rules: RuleSchedule,
    candidate: CutCandidate,
    registered: &[(WorkRegistration, RawWorkPayload)],
    transition: AvailabilityTransition,
    admitted: &[RawWorkPayload],
    requires_artifacts: bool,
) -> Result<CutAvailabilityParts, CutEngineError> {
    let head = FinalizedHead::from_candidate(candidate);
    let registration = CutRegistrationRecord::from_finalized_cut(
        FinalizedHead::decode_record(&head.encode())?,
        candidate.commitment(),
        registered
            .iter()
            .map(|(entry, _)| entry.registered)
            .collect(),
        rules.at(head.height()).admission().registration_limits(),
        MAX_CUT_REGISTRATION_ENTRIES,
    )?;
    let retained = registered
        .iter()
        .map(|(entry, held)| {
            Ok(RetainedWork::new(
                &held.header,
                &held.body,
                entry.registered.registration_height(),
                rules,
            )?)
        })
        .collect::<Result<Vec<_>, CutEngineError>>()?;
    let artifacts = if requires_artifacts {
        let raw_by_block = admitted
            .iter()
            .map(|raw| (raw.header.block_id(), raw))
            .collect::<BTreeMap<_, _>>();
        let mut work = transition
            .admitted()
            .iter()
            .map(|entry| {
                let raw = raw_by_block
                    .get(&entry.descriptor().block_id())
                    .ok_or(WorkPoolError::MissingArtifact)?;
                AvailableWorkRecord::new(*entry, raw.header.clone(), raw.body.clone(), rules)
                    .map_err(CutEngineError::from)
            })
            .collect::<Result<Vec<_>, CutEngineError>>()?;
        work.sort_unstable_by_key(AvailableWorkRecord::block_id);
        let record = CutAvailabilityRecord::from_transition(
            FinalizedHead::decode_record(&head.encode())?,
            candidate,
            transition.predecessor_queue_root(),
            &transition,
            &registration,
            CutAvailabilityRecordLimits::from_profile(rules.at(head.height()))?,
        )?;
        Some((transition, record, work))
    } else {
        None
    };
    Ok(CutAvailabilityParts::new(registration, retained, artifacts))
}
