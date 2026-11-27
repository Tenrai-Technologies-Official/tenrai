use super::{
    FinalityActor, FinalityConfig, FinalityError, FinalityProgress, SharedCutEngine,
    availability::{
        AvailabilityActor, MAX_PENDING_OUTBOUND, RECEIPT_HELPERS, receipt_recipients, vote_body,
    },
};
use crate::chain::engine::EngineLock;
use crate::{
    chain::{
        engine::CutEngineError,
        engine::tests::{
            advance_with_receipt, directory, engine as test_engine, mine, mine_to, seats,
            validator_endpoint,
        },
        holdings::HoldingsBook,
        work_pool::WorkPoolError,
    },
    p2p::{
        availability::{AvailabilityMessage, AvailabilityOutbound},
        host::NodeHost,
    },
};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::Hash384;
use tenrai_traidag::{
    ActiveCommittee, ActiveValidator, AvailabilityProposal, AvailabilityVote, CommitteeLimits,
    ProposerPriorityState, RoundContext, RoundLimits, RoundState,
};

#[path = "availability_tests/leaders.rs"]
mod leaders;
#[path = "availability_tests/views.rs"]
mod views;

fn make_finality(path: &std::path::PathBuf) -> (SharedCutEngine, FinalityActor) {
    let engine = Arc::new(EngineLock::new(test_engine(path)));
    let config = FinalityConfig::for_rules(engine.read().unwrap().chain().rules()).unwrap();
    let finality = FinalityActor::new(Arc::clone(&engine), seats().remove(0), config).unwrap();
    (engine, finality)
}

/// One step of the service: a proposal signed in the first pass gets this node's vote in the
/// second.
fn drive_step(
    availability: &mut AvailabilityActor,
    finality: &mut FinalityActor,
) -> Result<(), FinalityError> {
    availability.drive(finality)?;
    if availability.owes_own_vote(finality) {
        availability.drive(finality)?;
    }
    Ok(())
}

fn proposal(finality: &FinalityActor, marker: u8) -> AvailabilityProposal {
    let outcome = finality
        .with_engine_read(|engine| {
            engine.build_local_availability_outcome(finality.round().view(), &|_, _| None)
        })
        .unwrap();
    AvailabilityProposal::sign(
        outcome,
        finality.round().view(),
        finality.seat.signer_index,
        &finality.seat.seed,
        [marker; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    )
    .unwrap()
}

fn finality_over(engine: crate::chain::engine::CutEngine) -> (SharedCutEngine, FinalityActor) {
    let shared = Arc::new(EngineLock::new(engine));
    let config = FinalityConfig::for_rules(shared.read().unwrap().chain().rules()).unwrap();
    let finality = FinalityActor::new(Arc::clone(&shared), seats().remove(0), config).unwrap();
    (shared, finality)
}

fn proposer(round: &RoundState, view: u64) -> u32 {
    let id = round.expected_proposer(view).unwrap();
    let index = round
        .committee()
        .active()
        .iter()
        .position(|validator| validator.validator_id == id)
        .unwrap();
    u32::try_from(index).unwrap()
}
