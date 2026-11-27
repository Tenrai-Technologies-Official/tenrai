use crate::{ApiVersion, AtomAmount, Hash384Hex, Network};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use tenrai_primitives::{Address, Hash384, SPEND_LOCK_BYTES, SpendLock};
use thiserror::Error;

const MAX_CURSOR_BYTES: usize = 512;
const UTXO_PAGE_CURSOR_VERSION: u8 = 1;
const UTXO_PAGE_CURSOR_BYTES: usize = 1 + SPEND_LOCK_BYTES + 8 + 48 + 48 + 48 + 4;
pub const MAX_UTXO_PAGE_LIMIT: u16 = 512;

/// An opaque server cursor for one finalized UTXO snapshot.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct UtxoCursor(String);

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum UtxoCursorError {
    #[error("UTXO cursor is empty")]
    Empty,
    #[error("UTXO cursor exceeds its transport bound")]
    TooLong,
    #[error("UTXO cursor must use URL-safe characters")]
    InvalidCharacter,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum UtxoPageRequestError {
    #[error("UTXO page size must be positive")]
    ZeroLimit,
    #[error("UTXO page size exceeds the API limit")]
    LimitTooLarge,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum UtxoPageValidationError {
    #[error("invalid UTXO page request: {0}")]
    Request(#[from] UtxoPageRequestError),
    #[error("UTXO page exceeds the API limit")]
    TooManyRecords,
    #[error("UTXO page has a continuation cursor without records")]
    EmptyContinuation,
    #[error("UTXO record was created after the page anchor")]
    RecordAfterAnchor,
    #[error("UTXO records are not strictly ordered by outpoint")]
    OutpointsNotStrictlyOrdered,
    #[error("UTXO page exceeds the requested page size")]
    ExceedsRequestedLimit,
    #[error("UTXO page repeats its request cursor")]
    RepeatedCursor,
    #[error("UTXO page belongs to a different finalized snapshot")]
    AnchorChanged,
    #[error("UTXO page address is not valid for its network")]
    Address,
    #[error("UTXO page continuation cursor is not valid")]
    ContinuationCursor,
    #[error("UTXO page continuation cursor belongs to another address")]
    ContinuationAddress,
    #[error("UTXO page continuation cursor belongs to another finalized snapshot")]
    ContinuationAnchor,
    #[error("UTXO page continuation cursor does not follow the last output")]
    ContinuationOutPoint,
}

impl UtxoCursor {
    pub fn new(value: String) -> Result<Self, UtxoCursorError> {
        if value.is_empty() {
            return Err(UtxoCursorError::Empty);
        }
        if value.len() > MAX_CURSOR_BYTES {
            return Err(UtxoCursorError::TooLong);
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(UtxoCursorError::InvalidCharacter);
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

impl Serialize for UtxoCursor {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for UtxoCursor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// A finalized outpoint.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutPointDto {
    pub transaction_id: Hash384Hex,
    pub output_index: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UtxoSource {
    Regular,
    Genesis,
    WorkReward,
    StakeReward,
    /// The output of a private EXIT; its transaction ID is the EXIT's statement digest.
    PrivateExit,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtxoRecord {
    pub outpoint: OutPointDto,
    pub amount: AtomAmount,
    pub created_finalized_height: u64,
    pub source: UtxoSource,
}

/// The finalized anchor shared by every item in a UTXO page.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtxoPageAnchor {
    pub height: u64,
    pub cut_id: Hash384Hex,
    pub state_root: Hash384Hex,
}

/// Decoded state carried by an opaque UTXO continuation cursor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UtxoPageCursor {
    lock: SpendLock,
    anchor: UtxoPageAnchor,
    after: OutPointDto,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum UtxoPageCursorError {
    #[error("UTXO cursor is not valid")]
    Invalid,
}

impl UtxoPageCursor {
    pub const fn new(lock: SpendLock, anchor: UtxoPageAnchor, after: OutPointDto) -> Self {
        Self {
            lock,
            anchor,
            after,
        }
    }

    pub const fn lock(self) -> SpendLock {
        self.lock
    }

    pub const fn anchor(self) -> UtxoPageAnchor {
        self.anchor
    }

    pub const fn after(self) -> OutPointDto {
        self.after
    }

    pub fn encode(self) -> UtxoCursor {
        let mut bytes = Vec::with_capacity(UTXO_PAGE_CURSOR_BYTES);
        bytes.push(UTXO_PAGE_CURSOR_VERSION);
        bytes.extend_from_slice(self.lock.as_bytes());
        bytes.extend_from_slice(&self.anchor.height.to_be_bytes());
        bytes.extend_from_slice(self.anchor.cut_id.hash().as_bytes());
        bytes.extend_from_slice(self.anchor.state_root.hash().as_bytes());
        bytes.extend_from_slice(self.after.transaction_id.hash().as_bytes());
        bytes.extend_from_slice(&self.after.output_index.to_be_bytes());
        UtxoCursor::new(hex::encode(bytes)).expect("hex cursor is valid")
    }

    pub fn decode(cursor: &UtxoCursor) -> Result<Self, UtxoPageCursorError> {
        let bytes = hex::decode(cursor.as_str()).map_err(|_| UtxoPageCursorError::Invalid)?;
        if bytes.len() != UTXO_PAGE_CURSOR_BYTES
            || hex::encode(&bytes) != cursor.as_str()
            || bytes[0] != UTXO_PAGE_CURSOR_VERSION
        {
            return Err(UtxoPageCursorError::Invalid);
        }

        let mut offset = 1;
        let lock = SpendLock::from_bytes(
            bytes[offset..offset + SPEND_LOCK_BYTES]
                .try_into()
                .map_err(|_| UtxoPageCursorError::Invalid)?,
        )
        .map_err(|_| UtxoPageCursorError::Invalid)?;
        offset += SPEND_LOCK_BYTES;
        let height = u64::from_be_bytes(
            bytes[offset..offset + 8]
                .try_into()
                .map_err(|_| UtxoPageCursorError::Invalid)?,
        );
        offset += 8;
        let cut_id = Hash384(
            bytes[offset..offset + 48]
                .try_into()
                .map_err(|_| UtxoPageCursorError::Invalid)?,
        );
        offset += 48;
        let state_root = Hash384(
            bytes[offset..offset + 48]
                .try_into()
                .map_err(|_| UtxoPageCursorError::Invalid)?,
        );
        offset += 48;
        let transaction_id = Hash384(
            bytes[offset..offset + 48]
                .try_into()
                .map_err(|_| UtxoPageCursorError::Invalid)?,
        );
        offset += 48;
        let output_index = u32::from_be_bytes(
            bytes[offset..]
                .try_into()
                .map_err(|_| UtxoPageCursorError::Invalid)?,
        );

        Ok(Self {
            lock,
            anchor: UtxoPageAnchor {
                height,
                cut_id: Hash384Hex::new(cut_id),
                state_root: Hash384Hex::new(state_root),
            },
            after: OutPointDto {
                transaction_id: Hash384Hex::new(transaction_id),
                output_index,
            },
        })
    }
}

/// Query parameters for cursor-paginated UTXO retrieval.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UtxoPageRequest {
    pub api_version: ApiVersion,
    pub cursor: Option<UtxoCursor>,
    pub limit: u16,
}

impl UtxoPageRequest {
    pub fn validate(&self) -> Result<(), UtxoPageRequestError> {
        if self.limit == 0 {
            return Err(UtxoPageRequestError::ZeroLimit);
        }
        if self.limit > MAX_UTXO_PAGE_LIMIT {
            return Err(UtxoPageRequestError::LimitTooLarge);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UtxoPageRequestDocument {
    api_version: ApiVersion,
    cursor: Option<UtxoCursor>,
    limit: u16,
}

impl<'de> Deserialize<'de> for UtxoPageRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let document = UtxoPageRequestDocument::deserialize(deserializer)?;
        let request = Self {
            api_version: document.api_version,
            cursor: document.cursor,
            limit: document.limit,
        };
        request.validate().map_err(D::Error::custom)?;
        Ok(request)
    }
}

/// One page from a finalized address UTXO snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UtxoPage {
    pub api_version: ApiVersion,
    pub network: Network,
    pub address: String,
    pub anchor: UtxoPageAnchor,
    pub utxos: Vec<UtxoRecord>,
    pub next_cursor: Option<UtxoCursor>,
}

impl UtxoPage {
    pub fn validate(&self) -> Result<(), UtxoPageValidationError> {
        if self.utxos.len() > usize::from(MAX_UTXO_PAGE_LIMIT) {
            return Err(UtxoPageValidationError::TooManyRecords);
        }
        if self.next_cursor.is_some() && self.utxos.is_empty() {
            return Err(UtxoPageValidationError::EmptyContinuation);
        }

        let mut previous = None;
        for record in &self.utxos {
            if record.created_finalized_height > self.anchor.height {
                return Err(UtxoPageValidationError::RecordAfterAnchor);
            }
            if previous.is_some_and(|outpoint| record.outpoint <= outpoint) {
                return Err(UtxoPageValidationError::OutpointsNotStrictlyOrdered);
            }
            previous = Some(record.outpoint);
        }
        let address = Address::parse_for_network(&self.address, self.network.address_network())
            .map_err(|_| UtxoPageValidationError::Address)?;
        if let Some(next) = &self.next_cursor {
            let cursor = UtxoPageCursor::decode(next)
                .map_err(|_| UtxoPageValidationError::ContinuationCursor)?;
            if cursor.lock() != address.lock() {
                return Err(UtxoPageValidationError::ContinuationAddress);
            }
            if cursor.anchor() != self.anchor {
                return Err(UtxoPageValidationError::ContinuationAnchor);
            }
            if self
                .utxos
                .last()
                .is_none_or(|record| cursor.after() != record.outpoint)
            {
                return Err(UtxoPageValidationError::ContinuationOutPoint);
            }
        }
        Ok(())
    }

    pub fn validate_for(&self, request: &UtxoPageRequest) -> Result<(), UtxoPageValidationError> {
        self.validate()?;
        request.validate()?;
        if self.utxos.len() > usize::from(request.limit) {
            return Err(UtxoPageValidationError::ExceedsRequestedLimit);
        }
        if self.next_cursor == request.cursor && self.next_cursor.is_some() {
            return Err(UtxoPageValidationError::RepeatedCursor);
        }
        Ok(())
    }

    pub fn validate_continuation(
        &self,
        anchor: UtxoPageAnchor,
    ) -> Result<(), UtxoPageValidationError> {
        self.validate()?;
        if self.anchor != anchor {
            return Err(UtxoPageValidationError::AnchorChanged);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UtxoPageDocument {
    api_version: ApiVersion,
    network: Network,
    address: String,
    anchor: UtxoPageAnchor,
    utxos: Vec<UtxoRecord>,
    next_cursor: Option<UtxoCursor>,
}

impl<'de> Deserialize<'de> for UtxoPage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let document = UtxoPageDocument::deserialize(deserializer)?;
        let page = Self {
            api_version: document.api_version,
            network: document.network,
            address: document.address,
            anchor: document.anchor,
            utxos: document.utxos,
            next_cursor: document.next_cursor,
        };
        page.validate().map_err(D::Error::custom)?;
        Ok(page)
    }
}

#[cfg(test)]
#[path = "tests/utxo.rs"]
mod tests;
