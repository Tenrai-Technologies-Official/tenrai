use crate::ApiVersion;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use thiserror::Error;

pub const MAX_API_ERROR_MESSAGE_BYTES: usize = 512;

/// Stable machine-readable categories for public API failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorCode {
    InvalidRequest,
    UnsupportedApiVersion,
    NotFound,
    Conflict,
    PayloadTooLarge,
    RateLimited,
    Unavailable,
    Internal,
}

impl ApiErrorCode {
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::RateLimited | Self::Unavailable)
    }
}

/// Why a node refused a transaction with `conflict`, so a client knows what became of it, or why
/// `not_found` says nothing about the chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiErrorReason {
    /// The node already holds this very transaction.
    AlreadyPooled,
    /// Another pooled transaction spends one of its inputs; this one was not taken.
    InputPooled,
    /// An input is not in the finalized UTXO set the node admits against: spent, or not final there yet.
    InputMissing,
    /// A note of the private statement is spent by another statement the node holds; this one was
    /// not taken.
    NotePooled,
    /// A note of the private statement is spent in a finalized cut, perhaps by an earlier copy of
    /// this very statement.
    NoteSpent,
    /// The owner of the registration has a record already.
    AlreadyRegistered,
    /// With `not_found`: this node does not hold that history, because it keeps less or started
    /// later. The chain may well hold it: it is no answer that there is none.
    HistoryNotHeld,
}

/// A bounded, single-line API error message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApiErrorMessage(String);

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ApiErrorMessageError {
    #[error("API error message is empty")]
    Empty,
    #[error("API error message exceeds its transport bound")]
    TooLong,
    #[error("API error message contains a control character")]
    ControlCharacter,
}

impl ApiErrorMessage {
    pub fn new(value: String) -> Result<Self, ApiErrorMessageError> {
        if value.is_empty() {
            return Err(ApiErrorMessageError::Empty);
        }
        if value.len() > MAX_API_ERROR_MESSAGE_BYTES {
            return Err(ApiErrorMessageError::TooLong);
        }
        if value.chars().any(char::is_control) {
            return Err(ApiErrorMessageError::ControlCharacter);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl Serialize for ApiErrorMessage {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ApiErrorMessage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// The common error body returned by HTTP endpoints.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ApiError {
    pub api_version: ApiVersion,
    pub code: ApiErrorCode,
    pub message: ApiErrorMessage,
    pub retry_after_millis: Option<u64>,
    /// Only on a refused transaction, so every other error reads as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ApiErrorReason>,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ApiErrorValidationError {
    #[error("retry_after_millis is only valid for retryable API errors")]
    RetryDelayForNonRetryable,
    #[error("retry_after_millis must be positive when present")]
    ZeroRetryDelay,
    #[error("this reason is not valid for this error code")]
    ReasonForOtherCode,
}

impl ApiError {
    pub fn new(code: ApiErrorCode, message: String) -> Result<Self, ApiErrorMessageError> {
        Ok(Self {
            api_version: ApiVersion::V1,
            code,
            message: ApiErrorMessage::new(message)?,
            retry_after_millis: None,
            reason: None,
        })
    }

    pub fn with_retry_after(
        mut self,
        retry_after_millis: u64,
    ) -> Result<Self, ApiErrorValidationError> {
        self.retry_after_millis = Some(retry_after_millis);
        self.validate()?;
        Ok(self)
    }

    pub fn with_reason(mut self, reason: ApiErrorReason) -> Result<Self, ApiErrorValidationError> {
        self.reason = Some(reason);
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), ApiErrorValidationError> {
        let code_of_reason = match self.reason {
            None => self.code,
            Some(ApiErrorReason::HistoryNotHeld) => ApiErrorCode::NotFound,
            Some(_) => ApiErrorCode::Conflict,
        };
        if self.code != code_of_reason {
            return Err(ApiErrorValidationError::ReasonForOtherCode);
        }
        match self.retry_after_millis {
            Some(0) => Err(ApiErrorValidationError::ZeroRetryDelay),
            Some(_) if !self.code.is_retryable() => {
                Err(ApiErrorValidationError::RetryDelayForNonRetryable)
            }
            _ => Ok(()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiErrorDocument {
    api_version: ApiVersion,
    code: ApiErrorCode,
    message: ApiErrorMessage,
    retry_after_millis: Option<u64>,
    #[serde(default)]
    reason: Option<ApiErrorReason>,
}

impl<'de> Deserialize<'de> for ApiError {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let document = ApiErrorDocument::deserialize(deserializer)?;
        let error = Self {
            api_version: document.api_version,
            code: document.code,
            message: document.message,
            retry_after_millis: document.retry_after_millis,
            reason: document.reason,
        };
        error.validate().map_err(D::Error::custom)?;
        Ok(error)
    }
}

#[cfg(test)]
#[path = "tests/error.rs"]
mod tests;
