use crate::chain::{
    engine::CutEngineError, mempool::MempoolError,
    transaction_admission::TransactionAdmissionError, work_pool::WorkPoolError,
};
use crate::p2p::host::HostError;
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use tenrai_client_api::{ApiError, ApiErrorCode, ApiErrorReason};
use tenrai_traidag::{
    AvailabilityTransitionError, PaymentError, StakeAdmissionError, WorkRegistrationError,
};

/// What every address read answers on a node that runs without the address index.
pub(crate) const ADDRESS_INDEX_OFF: &str = "the address index is turned off on this node";

const RETRY_AFTER_MILLIS: u64 = 250;

/// A failed API call, answered with the shared `ApiError` document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Failure {
    status: StatusCode,
    code: ApiErrorCode,
    message: &'static str,
    reason: Option<ApiErrorReason>,
}

impl Failure {
    pub(crate) const fn message(&self) -> &'static str {
        self.message
    }

    pub(crate) const fn invalid(message: &'static str) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            ApiErrorCode::InvalidRequest,
            message,
        )
    }

    pub(crate) const fn not_found(message: &'static str) -> Self {
        Self::new(StatusCode::NOT_FOUND, ApiErrorCode::NotFound, message)
    }

    /// What this node does not hold, which says nothing about the chain.
    pub(crate) const fn not_held(message: &'static str) -> Self {
        Self {
            reason: Some(ApiErrorReason::HistoryNotHeld),
            ..Self::not_found(message)
        }
    }

    pub(crate) const fn conflict(message: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, ApiErrorCode::Conflict, message)
    }

    /// A refused transaction, with the reason a wallet acts on.
    pub(crate) const fn refused(message: &'static str, reason: ApiErrorReason) -> Self {
        Self {
            reason: Some(reason),
            ..Self::conflict(message)
        }
    }

    pub(crate) const fn forbidden(message: &'static str) -> Self {
        Self::new(StatusCode::FORBIDDEN, ApiErrorCode::InvalidRequest, message)
    }

    /// A failure for any read of the address index, which says so when the node runs without it.
    pub(crate) fn of_address_index(error: &tenrai_traidag_storage::LockIndexError) -> Self {
        match error {
            tenrai_traidag_storage::LockIndexError::Disabled => {
                Self::unavailable(ADDRESS_INDEX_OFF)
            }
            _ => Self::internal(),
        }
    }

    pub(crate) const fn unavailable(message: &'static str) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            ApiErrorCode::Unavailable,
            message,
        )
    }

    pub(crate) const fn rate_limited() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            ApiErrorCode::RateLimited,
            "request rate limit reached; retry shortly",
        )
    }

    pub(crate) const fn busy() -> Self {
        Self::unavailable("the node is busy; retry shortly")
    }

    pub(crate) const fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ApiErrorCode::Internal,
            "the node could not answer this request",
        )
    }

    /// The JSON body for axum's plain-text router and extractor refusals.
    pub(crate) const fn rejected(status: StatusCode) -> Self {
        match status.as_u16() {
            404 => Self::not_found("this node has no such route"),
            405 => Self::new(
                status,
                ApiErrorCode::InvalidRequest,
                "this route takes another method",
            ),
            413 => Self::new(
                status,
                ApiErrorCode::PayloadTooLarge,
                "the request body is too large",
            ),
            _ => Self::new(
                status,
                ApiErrorCode::InvalidRequest,
                "the request does not fit this route",
            ),
        }
    }

    const fn new(status: StatusCode, code: ApiErrorCode, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            reason: None,
        }
    }

    pub(crate) fn document(self) -> ApiError {
        let error = ApiError::new(self.code, self.message.to_owned())
            .expect("failure messages are short single-line text");
        let error = match self.reason {
            Some(reason) => error
                .with_reason(reason)
                .expect("a reason is only attached to the code it belongs to"),
            None => error,
        };
        if self.code.is_retryable() {
            error
                .with_retry_after(RETRY_AFTER_MILLIS)
                .expect("retry delays are only attached to retryable codes")
        } else {
            error
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.status, Json(self.document())).into_response()
    }
}

impl From<HostError> for Failure {
    fn from(error: HostError) -> Self {
        match error {
            HostError::Busy => Self::busy(),
            HostError::StoragePressure => {
                Self::unavailable("local storage is under pressure; retry later")
            }
            HostError::Poisoned => Self::internal(),
            HostError::Mempool(error) => mempool_failure(&error),
            HostError::Engine(error) => Self::from(error),
            _ => Self::invalid("the node rejected the request"),
        }
    }
}

impl From<CutEngineError> for Failure {
    fn from(error: CutEngineError) -> Self {
        match error {
            CutEngineError::TransactionAdmission(
                TransactionAdmissionError::SnapshotStale
                | TransactionAdmissionError::AnchorMismatch
                | TransactionAdmissionError::NoAnchor,
            ) => Self::unavailable("finalized state moved; resubmit the transaction"),
            CutEngineError::TransactionAdmission(TransactionAdmissionError::NotYetValid) => {
                Self::invalid("the transaction validity interval has not opened yet")
            }
            CutEngineError::TransactionAdmission(TransactionAdmissionError::Expired) => {
                Self::invalid("the transaction validity interval has expired")
            }
            CutEngineError::TransactionAdmission(TransactionAdmissionError::EvidenceSettled) => {
                Self::invalid("the double-signature proof names a validator that is gone already")
            }
            CutEngineError::TransactionAdmission(TransactionAdmissionError::Payment(error))
            | CutEngineError::TransactionAdmission(TransactionAdmissionError::Stake(
                StakeAdmissionError::Payment(error),
            )) => payment_failure(&error),
            CutEngineError::TransactionAdmission(TransactionAdmissionError::Stake(error)) => {
                stake_failure(&error)
            }
            CutEngineError::Mempool(error) => mempool_failure(&error),
            _ => Self::invalid("the transaction was rejected"),
        }
    }
}

/// Mining candidates get their own reasons; the transaction wording above does not fit them.
pub(crate) fn work_failure(error: HostError) -> Failure {
    match error {
        // Local mining and engine admission use different error wrappers for the same pool limits.
        HostError::Engine(CutEngineError::Pool(error)) | HostError::Work(error) => match error {
            WorkPoolError::Full | WorkPoolError::ByteBudget => {
                Failure::conflict("the work pool is full; the block came too late for this cut")
            }
            WorkPoolError::AlreadyRejected => {
                Failure::conflict("this work block was already rejected")
            }
            WorkPoolError::Registration(WorkRegistrationError::TransactionNotYetValid {
                ..
            }) => Failure::conflict("a transaction in the work block is not valid at this height"),
            WorkPoolError::Anchor(_)
            | WorkPoolError::Registration(
                WorkRegistrationError::RegistrationOutsideWindow
                | WorkRegistrationError::AnchorMismatch,
            )
            | WorkPoolError::Availability(
                AvailabilityTransitionError::UnknownAnchor
                | AvailabilityTransitionError::RegistrationWindowOverflow,
            ) => Failure::conflict("the work names an anchor that is no longer open"),
            WorkPoolError::Availability(
                AvailabilityTransitionError::NoRemainingRegistrationHeight
                | AvailabilityTransitionError::AnchorSaturated,
            ) => Failure::conflict("the anchor of this work is full; the block came too late"),
            WorkPoolError::TenQ(_)
            | WorkPoolError::Registration(WorkRegistrationError::TenQ(_)) => {
                Failure::invalid("the work does not meet its TenQ target")
            }
            _ => Failure::invalid("the node rejected the work block"),
        },
        HostError::Engine(CutEngineError::RawWorkAuthorization(_)) => {
            Failure::invalid("a transaction in the work block is not authorized")
        }
        HostError::Engine(_) => Failure::invalid("the node rejected the work block"),
        other => Failure::from(other),
    }
}

fn payment_failure(error: &PaymentError) -> Failure {
    match error {
        PaymentError::FeeTooLow => {
            Failure::invalid("the fee is below the minimum for the transaction mass")
        }
        PaymentError::InsufficientInputValue => Failure::invalid("the outputs exceed the inputs"),
        PaymentError::MissingAnchorInput => Failure::refused(
            "an input is not in the finalized UTXO set",
            ApiErrorReason::InputMissing,
        ),
        PaymentError::ChainMismatch
        | PaymentError::VersionMismatch
        | PaymentError::RulesMismatch => {
            Failure::invalid("the transaction is bound to different chain rules")
        }
        PaymentError::Authorization(_) => Failure::invalid("an input authorization is invalid"),
        _ => Failure::invalid("the transaction was rejected"),
    }
}

fn stake_failure(error: &StakeAdmissionError) -> Failure {
    Failure::invalid(match error {
        StakeAdmissionError::DelegationMinimum => {
            "the stake is below the minimum delegation that /v1/staking/validators names"
        }
        StakeAdmissionError::SelfBondMinimum => {
            "the self-bond is below the minimum that /v1/staking/validators names"
        }
        StakeAdmissionError::ValidatorUnavailable => "the validator does not take new stake",
        StakeAdmissionError::MissingValidator => "the validator does not exist",
        StakeAdmissionError::MissingPosition => "the stake position does not exist",
        StakeAdmissionError::DuplicateValidator => "the validator is already registered",
        StakeAdmissionError::DuplicateValidatorEndpoint => {
            "another validator already uses this overlay endpoint"
        }
        StakeAdmissionError::DuplicatePosition => "the stake position already exists",
        StakeAdmissionError::OwnerNonceMismatch | StakeAdmissionError::PositionNonceMismatch => {
            "the validator or position changed since it was read; build the operation again"
        }
        _ => "the staking operation does not match the finalized stake state",
    })
}

fn mempool_failure(error: &MempoolError) -> Failure {
    match error {
        MempoolError::Duplicate => Failure::refused(
            "the transaction is already pooled",
            ApiErrorReason::AlreadyPooled,
        ),
        MempoolError::InputConflict => Failure::refused(
            "an input is already spent by a pooled transaction",
            ApiErrorReason::InputPooled,
        ),
        MempoolError::Full | MempoolError::WireCapacity | MempoolError::MassCapacity => {
            Failure::unavailable("the mempool is full; retry with a higher fee later")
        }
        MempoolError::StatefulCapacity => Failure::unavailable(
            "the native operation queue is full; retry with a higher fee later",
        ),
        _ => Failure::invalid("the transaction was rejected by the mempool"),
    }
}
