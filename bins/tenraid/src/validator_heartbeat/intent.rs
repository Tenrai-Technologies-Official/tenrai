use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tenrai_node::ValidatorHeartbeatSnapshot;
use tenrai_primitives::{
    Hash384, MLDSA65_PUBLIC_KEY_BYTES, SpendLock, params::consensus::MAX_WIRE_BYTES,
};
use tenrai_wallet::Signed;
use tenrai_wire::{
    EquivocationEvidence, NativeOperation, OutPoint, TransactionType, WireTransaction,
};
use thiserror::Error;

const FORMAT: u16 = 2;
const MAX_JOURNAL_BYTES: u64 = (MAX_WIRE_BYTES as u64)
    .saturating_mul(2)
    .saturating_add(16 * 1024);

/// A signed transaction that spends the fee reserve, kept until its successor is final.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ReserveIntent {
    chain_id: Hash384,
    validator_id: Hash384,
    consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    fee_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    operation: IntentOperation,
    valid_from_height: u64,
    valid_until_height: u64,
    transaction_id: Hash384,
    input: OutPoint,
    successor: OutPoint,
    successor_amount: u128,
    wire: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum IntentOperation {
    Heartbeat {
        expected_consensus_key_version: u64,
        expected_heartbeat_epoch: u64,
    },
    /// The proof itself travels in the signed transaction.
    Evidence,
}

impl IntentOperation {
    const fn transaction_type(self) -> TransactionType {
        match self {
            Self::Heartbeat { .. } => TransactionType::Heartbeat,
            Self::Evidence => TransactionType::Evidence,
        }
    }

    fn matches(self, operation: Option<&NativeOperation>, validator_id: Hash384) -> bool {
        match (self, operation) {
            (
                Self::Heartbeat {
                    expected_consensus_key_version,
                    expected_heartbeat_epoch,
                },
                Some(NativeOperation::Heartbeat {
                    validator_id: operation_validator,
                    expected_consensus_key_version: key_version,
                    expected_heartbeat_epoch: heartbeat_epoch,
                }),
            ) => {
                *operation_validator == validator_id
                    && *key_version == expected_consensus_key_version
                    && *heartbeat_epoch == expected_heartbeat_epoch
            }
            (Self::Evidence, Some(NativeOperation::Evidence { .. })) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Error)]
pub(super) enum JournalError {
    #[error("cannot read or write validator heartbeat journal {0}")]
    Io(PathBuf),
    #[error("validator heartbeat journal {0} is malformed")]
    Format(PathBuf),
    #[error("validator heartbeat journal does not match the local validator configuration")]
    Configuration,
    #[error("validator heartbeat journal does not match the local finalized chain")]
    Chain,
    #[error("the local finalized state is behind the validator heartbeat journal")]
    Behind,
    #[error("the local finalized state conflicts with the validator heartbeat journal")]
    Diverged,
}

impl ReserveIntent {
    pub(super) fn from_signed(
        chain_id: Hash384,
        validator_id: Hash384,
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        fee_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        reserve: OutPoint,
        signed: Signed,
    ) -> Result<Self, JournalError> {
        let body = signed.transaction.body();
        let operation = match body.operation().ok_or(JournalError::Configuration)? {
            NativeOperation::Heartbeat {
                expected_consensus_key_version,
                expected_heartbeat_epoch,
                ..
            } => IntentOperation::Heartbeat {
                expected_consensus_key_version: *expected_consensus_key_version,
                expected_heartbeat_epoch: *expected_heartbeat_epoch,
            },
            NativeOperation::Evidence { .. } => IntentOperation::Evidence,
            _ => return Err(JournalError::Configuration),
        };
        let [successor] = body.outputs() else {
            return Err(JournalError::Configuration);
        };
        let fee_lock = SpendLock::for_mldsa65(&fee_public_key);
        if body.transaction_type() != operation.transaction_type()
            || !operation.matches(body.operation(), validator_id)
            || body.chain_id() != chain_id
            || body.inputs().len() != 1
            || body.inputs()[0] != reserve
            || successor.lock != fee_lock
            || !body.payload().is_empty()
        {
            return Err(JournalError::Configuration);
        }
        Ok(Self {
            chain_id,
            validator_id,
            consensus_public_key,
            fee_public_key,
            operation,
            valid_from_height: body.valid_from_height(),
            valid_until_height: body.valid_until_height(),
            transaction_id: signed.id,
            input: reserve,
            successor: OutPoint {
                transaction_id: signed.id,
                output_index: 0,
            },
            successor_amount: successor.amount,
            wire: signed.bytes,
        })
    }

    pub(super) const fn transaction_id(&self) -> Hash384 {
        self.transaction_id
    }

    pub(super) const fn operation(&self) -> IntentOperation {
        self.operation
    }

    pub(super) const fn label(&self) -> &'static str {
        match self.operation {
            IntentOperation::Heartbeat { .. } => "validator heartbeat",
            IntentOperation::Evidence => "equivocation report",
        }
    }

    pub(super) const fn valid_until_height(&self) -> u64 {
        self.valid_until_height
    }

    pub(super) const fn input(&self) -> OutPoint {
        self.input
    }

    pub(super) const fn successor(&self) -> OutPoint {
        self.successor
    }

    pub(super) const fn successor_amount(&self) -> u128 {
        self.successor_amount
    }

    pub(super) fn wire(&self) -> &[u8] {
        &self.wire
    }

    /// The proof an equivocation report carries.
    pub(super) fn evidence(
        &self,
        snapshot: &ValidatorHeartbeatSnapshot,
    ) -> Result<Option<EquivocationEvidence>, JournalError> {
        Ok(match self.decode(snapshot)?.body().operation() {
            Some(NativeOperation::Evidence { evidence }) => Some(evidence.clone()),
            _ => None,
        })
    }

    pub(super) fn validate(
        &self,
        snapshot: &ValidatorHeartbeatSnapshot,
        consensus_public_key: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
        fee_public_key: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
    ) -> Result<(), JournalError> {
        if self.chain_id != snapshot.finalized_head().chain_id()
            || self.validator_id != snapshot.validator().validator_id()
            || &self.consensus_public_key != consensus_public_key
            || &self.fee_public_key != fee_public_key
        {
            return Err(JournalError::Configuration);
        }
        let transaction = self.decode(snapshot)?;
        let body = transaction.body();
        let fee_lock = SpendLock::for_mldsa65(fee_public_key);
        let [successor] = body.outputs() else {
            return Err(JournalError::Chain);
        };
        if body.chain_id() != self.chain_id
            || body.transaction_type() != self.operation.transaction_type()
            || !self.operation.matches(body.operation(), self.validator_id)
            || body.valid_from_height() != self.valid_from_height
            || body.valid_until_height() != self.valid_until_height
            || body.inputs().len() != 1
            || body.inputs()[0] != self.input
            || successor.lock != fee_lock
            || successor.amount != self.successor_amount
            || self.successor
                != (OutPoint {
                    transaction_id: self.transaction_id,
                    output_index: 0,
                })
            || !body.payload().is_empty()
            || transaction
                .witnesses()
                .iter()
                .any(|witness| witness.is_referenced())
        {
            return Err(JournalError::Chain);
        }
        Ok(())
    }

    fn decode(
        &self,
        snapshot: &ValidatorHeartbeatSnapshot,
    ) -> Result<WireTransaction, JournalError> {
        let limits = snapshot
            .profile()
            .execution_rules()
            .ledger()
            .transaction_limits();
        let transaction =
            WireTransaction::from_bytes(&self.wire, limits).map_err(|_| JournalError::Chain)?;
        if transaction.canonical_bytes() != self.wire
            || transaction.transaction_id() != self.transaction_id
        {
            return Err(JournalError::Chain);
        }
        Ok(transaction)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct HeartbeatJournal {
    chain_id: Hash384,
    validator_id: Hash384,
    consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    fee_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    /// None when the service picks its reserve from the fee address.
    configured_reserve: Option<OutPoint>,
    observed: ObservedHead,
    state: JournalState,
}

#[expect(
    clippy::large_enum_variant,
    reason = "a validator keeps one journal, which already holds both public keys inline"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
enum JournalState {
    Available { reserve: OutPoint },
    Pending { intent: ReserveIntent },
    Suspended { reserve: OutPoint },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ObservedHead {
    height: u64,
    cut_id: Hash384,
    state_root: Hash384,
}

impl ObservedHead {
    fn from_snapshot(snapshot: &ValidatorHeartbeatSnapshot) -> Self {
        let head = snapshot.finalized_head();
        Self {
            height: head.height(),
            cut_id: head.cut_id(),
            state_root: head.state_root(),
        }
    }
}

impl HeartbeatJournal {
    pub(super) fn new(
        snapshot: &ValidatorHeartbeatSnapshot,
        validator_id: Hash384,
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        fee_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        configured_reserve: Option<OutPoint>,
        reserve: OutPoint,
    ) -> Self {
        Self {
            chain_id: snapshot.finalized_head().chain_id(),
            validator_id,
            consensus_public_key,
            fee_public_key,
            configured_reserve,
            observed: ObservedHead::from_snapshot(snapshot),
            state: JournalState::Available { reserve },
        }
    }

    pub(super) fn validate(
        &self,
        snapshot: &ValidatorHeartbeatSnapshot,
        validator_id: Hash384,
        consensus_public_key: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
        fee_public_key: &[u8; MLDSA65_PUBLIC_KEY_BYTES],
        configured_reserve: Option<OutPoint>,
    ) -> Result<(), JournalError> {
        if self.chain_id != snapshot.finalized_head().chain_id()
            || self.validator_id != validator_id
            || &self.consensus_public_key != consensus_public_key
            || &self.fee_public_key != fee_public_key
            || self.configured_reserve != configured_reserve
        {
            return Err(JournalError::Configuration);
        }
        self.validate_head(snapshot)
    }

    pub(super) const fn configured_reserve(&self) -> Option<OutPoint> {
        self.configured_reserve
    }

    pub(super) const fn reserve(&self) -> OutPoint {
        match &self.state {
            JournalState::Available { reserve } | JournalState::Suspended { reserve } => *reserve,
            JournalState::Pending { intent } => intent.input(),
        }
    }

    pub(super) fn pending(&self) -> Option<&ReserveIntent> {
        match &self.state {
            JournalState::Pending { intent } => Some(intent),
            JournalState::Available { .. } | JournalState::Suspended { .. } => None,
        }
    }

    pub(super) const fn is_suspended(&self) -> bool {
        matches!(&self.state, JournalState::Suspended { .. })
    }

    pub(super) fn set_pending(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        intent: ReserveIntent,
    ) {
        self.observed = ObservedHead::from_snapshot(snapshot);
        self.state = JournalState::Pending { intent };
    }

    pub(super) fn set_available(
        &mut self,
        snapshot: &ValidatorHeartbeatSnapshot,
        reserve: OutPoint,
    ) {
        self.set_available_at(ObservedHead::from_snapshot(snapshot), reserve);
    }

    fn set_available_at(&mut self, observed: ObservedHead, reserve: OutPoint) {
        self.observed = observed;
        self.state = JournalState::Available { reserve };
    }

    pub(super) fn suspend(&mut self, snapshot: &ValidatorHeartbeatSnapshot, reserve: OutPoint) {
        self.observed = ObservedHead::from_snapshot(snapshot);
        self.state = JournalState::Suspended { reserve };
    }

    fn validate_head(&self, snapshot: &ValidatorHeartbeatSnapshot) -> Result<(), JournalError> {
        let head = snapshot.finalized_head();
        if head.height() < self.observed.height {
            return Err(JournalError::Behind);
        }
        if head.height() == self.observed.height
            && (head.cut_id() != self.observed.cut_id
                || head.state_root() != self.observed.state_root)
        {
            return Err(JournalError::Diverged);
        }
        Ok(())
    }
}

pub(super) struct JournalStore {
    path: PathBuf,
}

impl JournalStore {
    pub(super) fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("validator-heartbeat.state.json"),
        }
    }

    pub(super) fn load(&self) -> Result<Option<HeartbeatJournal>, JournalError> {
        let metadata = match fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(JournalError::Io(self.path.clone())),
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_JOURNAL_BYTES
        {
            return Err(JournalError::Format(self.path.clone()));
        }
        let file = tenrai_platform::open_private_read_file(&self.path)
            .map_err(|_| JournalError::Io(self.path.clone()))?;
        tenrai_platform::validate_private_file(&file)
            .map_err(|_| JournalError::Format(self.path.clone()))?;
        let opened = file
            .metadata()
            .map_err(|_| JournalError::Io(self.path.clone()))?;
        if opened.len() > MAX_JOURNAL_BYTES {
            return Err(JournalError::Format(self.path.clone()));
        }
        let mut text = String::with_capacity(usize::try_from(opened.len()).unwrap_or(0));
        file.take(MAX_JOURNAL_BYTES.saturating_add(1))
            .read_to_string(&mut text)
            .map_err(|_| JournalError::Io(self.path.clone()))?;
        if text.len() > usize::try_from(MAX_JOURNAL_BYTES).unwrap_or(usize::MAX) {
            return Err(JournalError::Format(self.path.clone()));
        }
        let file: JournalFile =
            serde_json::from_str(&text).map_err(|_| JournalError::Format(self.path.clone()))?;
        HeartbeatJournal::try_from(file)
            .map(Some)
            .map_err(|_| JournalError::Format(self.path.clone()))
    }

    pub(super) fn save(&self, journal: &HeartbeatJournal) -> Result<(), JournalError> {
        let staging = self.staging_path();
        remove_stale_staging(&staging)?;
        let encoded = serde_json::to_vec_pretty(&JournalFile::from(journal))
            .map_err(|_| JournalError::Io(self.path.clone()))?;
        if encoded.len() > usize::try_from(MAX_JOURNAL_BYTES).unwrap_or(usize::MAX) {
            return Err(JournalError::Format(self.path.clone()));
        }
        let mut file = tenrai_platform::create_private_file(&staging)
            .map_err(|_| JournalError::Io(staging.clone()))?;
        let written = file
            .write_all(&encoded)
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all());
        drop(file);
        if written.is_err() {
            let _ = fs::remove_file(&staging);
            return Err(JournalError::Io(staging));
        }
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) if !metadata.file_type().is_symlink() && metadata.is_file() => {
                let existing = tenrai_platform::open_private_read_file(&self.path)
                    .map_err(|_| JournalError::Io(self.path.clone()))?;
                tenrai_platform::validate_private_file(&existing)
                    .map_err(|_| JournalError::Format(self.path.clone()))?;
                drop(existing);
                tenrai_platform::replace_file_atomically(&staging, &self.path)
                    .map_err(|_| JournalError::Io(self.path.clone()))
            }
            Ok(_) => Err(JournalError::Format(self.path.clone())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                tenrai_platform::install_file_atomically(&staging, &self.path)
                    .map_err(|_| JournalError::Io(self.path.clone()))
            }
            Err(_) => Err(JournalError::Io(self.path.clone())),
        }
    }

    fn staging_path(&self) -> PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".next");
        PathBuf::from(path)
    }
}

fn remove_stale_staging(path: &Path) -> Result<(), JournalError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_symlink() && metadata.is_file() => {
            let file = tenrai_platform::open_private_read_file(path)
                .map_err(|_| JournalError::Io(path.to_owned()))?;
            tenrai_platform::validate_private_file(&file)
                .map_err(|_| JournalError::Format(path.to_owned()))?;
            drop(file);
            fs::remove_file(path).map_err(|_| JournalError::Io(path.to_owned()))
        }
        Ok(_) => Err(JournalError::Format(path.to_owned())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(JournalError::Io(path.to_owned())),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalFile {
    format: u16,
    chain_id: String,
    validator_id: String,
    consensus_public_key: String,
    fee_public_key: String,
    configured_reserve: Option<String>,
    observed: ObservedHeadFile,
    state: JournalStateFile,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedHeadFile {
    height: u64,
    cut_id: String,
    state_root: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum JournalStateFile {
    Available { reserve: String },
    Pending { intent: IntentFile },
    Suspended { reserve: String },
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentFile {
    operation: OperationFile,
    valid_from_height: u64,
    valid_until_height: u64,
    transaction_id: String,
    input: String,
    successor: String,
    successor_amount: String,
    wire_hex: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum OperationFile {
    Heartbeat {
        expected_consensus_key_version: u64,
        expected_heartbeat_epoch: u64,
    },
    Evidence,
}

impl From<&HeartbeatJournal> for JournalFile {
    fn from(journal: &HeartbeatJournal) -> Self {
        Self {
            format: FORMAT,
            chain_id: journal.chain_id.to_hex(),
            validator_id: journal.validator_id.to_hex(),
            consensus_public_key: hex::encode(journal.consensus_public_key),
            fee_public_key: hex::encode(journal.fee_public_key),
            configured_reserve: journal.configured_reserve.map(encode_outpoint),
            observed: ObservedHeadFile {
                height: journal.observed.height,
                cut_id: journal.observed.cut_id.to_hex(),
                state_root: journal.observed.state_root.to_hex(),
            },
            state: match &journal.state {
                JournalState::Available { reserve } => JournalStateFile::Available {
                    reserve: encode_outpoint(*reserve),
                },
                JournalState::Pending { intent } => JournalStateFile::Pending {
                    intent: IntentFile::from(intent),
                },
                JournalState::Suspended { reserve } => JournalStateFile::Suspended {
                    reserve: encode_outpoint(*reserve),
                },
            },
        }
    }
}

impl TryFrom<JournalFile> for HeartbeatJournal {
    type Error = ();

    fn try_from(file: JournalFile) -> Result<Self, Self::Error> {
        if file.format != FORMAT {
            return Err(());
        }
        let chain_id = canonical_hash(&file.chain_id)?;
        let validator_id = canonical_hash(&file.validator_id)?;
        let consensus_public_key = canonical_key(&file.consensus_public_key)?;
        let fee_public_key = canonical_key(&file.fee_public_key)?;
        let state = match file.state {
            JournalStateFile::Available { reserve } => JournalState::Available {
                reserve: canonical_outpoint(&reserve)?,
            },
            JournalStateFile::Pending { intent } => JournalState::Pending {
                intent: ReserveIntent::from_file(
                    intent,
                    chain_id,
                    validator_id,
                    consensus_public_key,
                    fee_public_key,
                )?,
            },
            JournalStateFile::Suspended { reserve } => JournalState::Suspended {
                reserve: canonical_outpoint(&reserve)?,
            },
        };
        Ok(Self {
            chain_id,
            validator_id,
            consensus_public_key,
            fee_public_key,
            configured_reserve: file
                .configured_reserve
                .as_deref()
                .map(canonical_outpoint)
                .transpose()?,
            observed: ObservedHead {
                height: file.observed.height,
                cut_id: canonical_hash(&file.observed.cut_id)?,
                state_root: canonical_hash(&file.observed.state_root)?,
            },
            state,
        })
    }
}

impl From<&ReserveIntent> for IntentFile {
    fn from(intent: &ReserveIntent) -> Self {
        Self {
            operation: match intent.operation {
                IntentOperation::Heartbeat {
                    expected_consensus_key_version,
                    expected_heartbeat_epoch,
                } => OperationFile::Heartbeat {
                    expected_consensus_key_version,
                    expected_heartbeat_epoch,
                },
                IntentOperation::Evidence => OperationFile::Evidence,
            },
            valid_from_height: intent.valid_from_height,
            valid_until_height: intent.valid_until_height,
            transaction_id: intent.transaction_id.to_hex(),
            input: encode_outpoint(intent.input),
            successor: encode_outpoint(intent.successor),
            successor_amount: intent.successor_amount.to_string(),
            wire_hex: hex::encode(&intent.wire),
        }
    }
}

impl ReserveIntent {
    fn from_file(
        file: IntentFile,
        chain_id: Hash384,
        validator_id: Hash384,
        consensus_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        fee_public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
    ) -> Result<Self, ()> {
        Ok(Self {
            chain_id,
            validator_id,
            consensus_public_key,
            fee_public_key,
            operation: match file.operation {
                OperationFile::Heartbeat {
                    expected_consensus_key_version,
                    expected_heartbeat_epoch,
                } => IntentOperation::Heartbeat {
                    expected_consensus_key_version,
                    expected_heartbeat_epoch,
                },
                OperationFile::Evidence => IntentOperation::Evidence,
            },
            valid_from_height: file.valid_from_height,
            valid_until_height: file.valid_until_height,
            transaction_id: canonical_hash(&file.transaction_id)?,
            input: canonical_outpoint(&file.input)?,
            successor: canonical_outpoint(&file.successor)?,
            successor_amount: canonical_amount(&file.successor_amount)?,
            wire: decode_bounded_hex(&file.wire_hex, MAX_WIRE_BYTES)?,
        })
    }
}

fn encode_outpoint(outpoint: OutPoint) -> String {
    format!(
        "{}:{}",
        outpoint.transaction_id.to_hex(),
        outpoint.output_index
    )
}

fn canonical_outpoint(value: &str) -> Result<OutPoint, ()> {
    let (transaction_id, output_index) = value.split_once(':').ok_or(())?;
    if output_index.is_empty()
        || (output_index.len() > 1 && output_index.starts_with('0'))
        || output_index.bytes().any(|byte| !byte.is_ascii_digit())
    {
        return Err(());
    }
    Ok(OutPoint {
        transaction_id: canonical_hash(transaction_id)?,
        output_index: output_index.parse().map_err(|_| ())?,
    })
}

fn canonical_amount(value: &str) -> Result<u128, ()> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || value.bytes().any(|byte| !byte.is_ascii_digit())
    {
        return Err(());
    }
    let amount = value.parse::<u128>().map_err(|_| ())?;
    if amount == 0 || amount.to_string() != value {
        return Err(());
    }
    Ok(amount)
}

fn canonical_hash(value: &str) -> Result<Hash384, ()> {
    if value.len() != 96
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_lowercase() && !byte.is_ascii_digit())
    {
        return Err(());
    }
    Hash384::from_hex(value).map_err(|_| ())
}

fn canonical_key(value: &str) -> Result<[u8; MLDSA65_PUBLIC_KEY_BYTES], ()> {
    decode_bounded_hex(value, MLDSA65_PUBLIC_KEY_BYTES)
        .and_then(|bytes| bytes.try_into().map_err(|_| ()))
}

fn decode_bounded_hex(value: &str, maximum: usize) -> Result<Vec<u8>, ()> {
    if !value.len().is_multiple_of(2)
        || value.len() / 2 > maximum
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_lowercase() && !byte.is_ascii_digit())
    {
        return Err(());
    }
    hex::decode(value).map_err(|_| ())
}

#[cfg(test)]
#[path = "intent_tests.rs"]
mod tests;
