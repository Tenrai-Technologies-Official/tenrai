use super::*;

pub(super) fn nonblocking_chain_error(error: ChainStoreError) -> HostError {
    match error {
        ChainStoreError::Retention(RetentionStoreError::Busy) => HostError::Busy,
        ChainStoreError::FinalizedState(FinalizedStateStoreError::Busy) => HostError::Busy,
        error => HostError::Chain(error),
    }
}

pub(super) fn newer_rules_error(newer: NewerRules) -> HostError {
    HostError::Engine(CutEngineError::Follow(FollowError::NewerRules(newer)))
}

/// A successor race may have turned this candidate into finalized history.
pub(super) fn recheck_historical_cut(error: &HostError) -> bool {
    matches!(
        error,
        HostError::Engine(
            crate::chain::engine::CutEngineError::HeadMoved
                | crate::chain::engine::CutEngineError::Follow(
                    crate::chain::follow::FollowError::Height
                )
        )
    )
}

/// True when an error proves peer misconduct.
/// A certified cut that replayed to another state here; only the local state can be wrong.
pub(crate) fn is_local_divergence(error: &HostError) -> bool {
    matches!(
        error,
        HostError::Engine(crate::chain::engine::CutEngineError::Follow(
            crate::chain::follow::FollowError::CommitmentMismatch
        ))
    )
}

pub(crate) fn is_peer_misconduct(error: &HostError) -> bool {
    use crate::chain::engine::CutEngineError;
    use crate::chain::follow::FollowError;

    match error {
        HostError::MalformedTransaction | HostError::CompactWork(_) => true,
        HostError::Engine(CutEngineError::Produce(tenrai_traidag::ProducedCutError::Daa(
            tenrai_traidag::DaaControllerError::AnchorRegistrationLimit,
        ))) => true,
        HostError::Engine(CutEngineError::Follow(follow)) => match follow {
            // Depends on local head, or on the release this node runs.
            FollowError::Height | FollowError::StagingContext | FollowError::NewerRules(_) => false,
            // A verified certificate followed by replay divergence is a local fault.
            FollowError::CommitmentMismatch => false,
            FollowError::ChainId
            | FollowError::Predecessor
            | FollowError::Protocol
            | FollowError::Parameters
            | FollowError::RegistrationLimit
            | FollowError::RegistrationResources
            | FollowError::RegistrationArithmetic
            | FollowError::AvailabilityLimit
            | FollowError::AvailabilityResources
            | FollowError::AvailabilityArithmetic
            | FollowError::AnchorRegistrationCapacity
            | FollowError::DuplicateRegistration
            | FollowError::DuplicateAvailability
            | FollowError::AvailabilityOrder
            | FollowError::ZeroWorkId
            | FollowError::AvailabilityReceiptMismatch
            | FollowError::ParentPrecommitReceiptMismatch
            | FollowError::PacingSlot => true,
        },
        HostError::Engine(
            CutEngineError::AvailabilityReceipt(_)
            | CutEngineError::AvailabilityReceiptContextMismatch
            | CutEngineError::AvailabilityReceiptDescriptorMismatch
            | CutEngineError::AvailabilityReceiptOutcomeMismatch,
        ) => true,
        HostError::Engine(CutEngineError::Verify(error)) => is_invalid_certified_cut(error),
        HostError::Engine(CutEngineError::Certificate(_) | CutEngineError::Vote(_)) => true,
        HostError::Engine(CutEngineError::TransactionAdmission(error)) => {
            invalid_transaction_signature(error)
        }
        HostError::Engine(CutEngineError::RawWorkAuthorization(error)) => {
            is_invalid_work_authorization(error)
        }
        HostError::Engine(CutEngineError::Pool(work)) | HostError::Work(work) => {
            is_invalid_work(work)
        }
        _ => false,
    }
}

fn is_invalid_work_authorization(error: &crate::chain::engine::RawWorkAuthorizationError) -> bool {
    use crate::chain::engine::RawWorkAuthorizationError;
    use tenrai_traidag::{
        AnchoredWorkAuthorizationError, EvidenceVerificationError, StakeAdmissionError,
    };

    let RawWorkAuthorizationError::Invalid { source, .. } = error else {
        return false;
    };
    // Peers checking a different height can legitimately reach another verdict for these.
    !matches!(
        source.as_ref(),
        AnchoredWorkAuthorizationError::Stake(
            StakeAdmissionError::HeartbeatNotAdvanceable
                | StakeAdmissionError::Evidence(EvidenceVerificationError::OutsideWindow)
        )
    )
}

/// Failing to resolve the durable predecessor is a local fault, not peer misconduct.
fn is_invalid_certified_cut(error: &tenrai_traidag::ConsensusCutVerifierError) -> bool {
    use tenrai_traidag::ConsensusCutVerifierError;

    !matches!(
        error,
        ConsensusCutVerifierError::GenesisNetwork
            | ConsensusCutVerifierError::GenesisChain
            | ConsensusCutVerifierError::GenesisProtocol
            | ConsensusCutVerifierError::GenesisParameters
            | ConsensusCutVerifierError::HeadChain
            | ConsensusCutVerifierError::HeadProtocol
            | ConsensusCutVerifierError::HeadParameters
            | ConsensusCutVerifierError::Committee(_)
            | ConsensusCutVerifierError::EpochSnapshotUnavailable
            | ConsensusCutVerifierError::EpochSnapshot(_)
    )
}

fn invalid_transaction_signature(
    error: &crate::chain::transaction_admission::TransactionAdmissionError,
) -> bool {
    use crate::chain::transaction_admission::TransactionAdmissionError;
    use tenrai_traidag::{
        AuthorizationError, OperationAuthorizationError, PaymentError, StakeAdmissionError,
    };

    matches!(
        error,
        TransactionAdmissionError::Payment(PaymentError::Authorization(
            AuthorizationError::Signature
        )) | TransactionAdmissionError::Stake(
            StakeAdmissionError::Payment(PaymentError::Authorization(
                AuthorizationError::Signature
            )) | StakeAdmissionError::Authorization(OperationAuthorizationError::Signature)
        )
    )
}

fn is_invalid_work(error: &crate::chain::work_pool::WorkPoolError) -> bool {
    use crate::chain::work_pool::WorkPoolError;
    use tenrai_traidag::{AvailabilityTransitionError, WorkRegistrationError};

    match error {
        WorkPoolError::Registration(WorkRegistrationError::RegistrationOutsideWindow)
        | WorkPoolError::Registration(WorkRegistrationError::RegistrationWindowOverflow)
        | WorkPoolError::Registration(WorkRegistrationError::TransactionNotYetValid { .. })
        | WorkPoolError::Duplicate
        | WorkPoolError::AlreadyRejected
        | WorkPoolError::Full
        | WorkPoolError::ByteBudget
        | WorkPoolError::Anchor(_)
        | WorkPoolError::MissingArtifact
        | WorkPoolError::MissingCache
        | WorkPoolError::QueueAccounting
        | WorkPoolError::ArtifactCapacity
        | WorkPoolError::Daa(_)
        | WorkPoolError::Availability(
            AvailabilityTransitionError::UnknownAnchor
            | AvailabilityTransitionError::RegistrationWindowOverflow
            | AvailabilityTransitionError::NoRemainingRegistrationHeight
            | AvailabilityTransitionError::AnchorSaturated
            | AvailabilityTransitionError::Daa(_),
        ) => false,
        WorkPoolError::Registration(WorkRegistrationError::TenQ(error))
        | WorkPoolError::TenQ(error) => tenq_blames_sender(error),
        WorkPoolError::Registration(_)
        | WorkPoolError::Availability(_)
        | WorkPoolError::Batch(_)
        | WorkPoolError::Artifacts(_)
        | WorkPoolError::Rules(_) => true,
    }
}

/// Only what the header decides: its proof, its anchor and the chain it names. A cache, a
/// dataset or an evaluation that fails here is this node's fault, as when memory runs short.
fn tenq_blames_sender(error: &tenrai_traidag::TenQError) -> bool {
    use tenrai_traidag::TenQError;

    match error {
        TenQError::TargetNotMet
        | TenQError::CacheContextMismatch
        | TenQError::WorkReferenceMismatch
        | TenQError::AnchorHeightOutOfRange => true,
        TenQError::UnsupportedProfile
        | TenQError::InvalidCache
        | TenQError::EvaluationFailed
        | TenQError::DatasetMismatch
        | TenQError::DatasetBuildThreads
        | TenQError::DatasetAllocation
        | TenQError::DatasetMissing => false,
    }
}

/// Honest work this node turned down for good: it holds the block already, or the anchor it
/// names is full or closed. Asking a peer for it again only moves the same bytes once more.
pub(crate) fn is_final_work_rejection(error: &HostError) -> bool {
    use crate::chain::engine::CutEngineError;
    use crate::chain::work_pool::WorkPoolError;
    use tenrai_traidag::{AvailabilityTransitionError, WorkRegistrationError};

    let (HostError::Engine(CutEngineError::Pool(work)) | HostError::Work(work)) = error else {
        return false;
    };
    matches!(
        work,
        WorkPoolError::Duplicate
            | WorkPoolError::Registration(
                WorkRegistrationError::RegistrationOutsideWindow
                    | WorkRegistrationError::RegistrationWindowOverflow
            )
            | WorkPoolError::Availability(
                AvailabilityTransitionError::UnknownAnchor
                    | AvailabilityTransitionError::RegistrationWindowOverflow
                    | AvailabilityTransitionError::NoRemainingRegistrationHeight
                    | AvailabilityTransitionError::AnchorSaturated
            )
    )
}

/// A body that cannot become valid with another witness. Fee, mass and witness validation
/// failures do not establish this: the transaction ID commits only to the body.
pub(crate) fn is_final_transaction_rejection(error: &HostError) -> bool {
    use crate::chain::engine::CutEngineError;
    use crate::chain::transaction_admission::TransactionAdmissionError;
    use tenrai_traidag::PaymentError;

    let HostError::Engine(CutEngineError::TransactionAdmission(error)) = error else {
        return false;
    };
    matches!(
        error,
        TransactionAdmissionError::Expired
            | TransactionAdmissionError::EvidenceSettled
            | TransactionAdmissionError::Payment(
                PaymentError::ChainMismatch
                    | PaymentError::NonPayment
                    | PaymentError::InputValueOverflow
                    | PaymentError::OutputValueOverflow
                    | PaymentError::InsufficientInputValue
                    | PaymentError::OutputIndexOverflow
            )
    )
}

pub(in crate::p2p) fn host_error(error: HostError) -> std::io::Error {
    if matches!(&error, HostError::Busy) {
        return std::io::Error::new(std::io::ErrorKind::WouldBlock, error.to_string());
    }
    tracing::warn!(%error, "node rejected peer data");
    std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
}
