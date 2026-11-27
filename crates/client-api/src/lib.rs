#![forbid(unsafe_code)]

mod address;
mod address_range;
pub use address_range::{
    AddressHistoryRange, AddressHistoryRangeEvent, AddressHistoryRangesPage,
    AddressHistoryRangesRequest,
};
mod address_proof;
mod amount;
mod compact_history;
mod economics;
mod error;
mod events;
mod identifiers;
mod key_registry;
mod ledger;
mod mempool;
mod miner_tag;
mod network;
mod node;
mod pending;
mod private;
mod private_registration;
pub use private_registration::PrivateRegistrationFeeRule;
mod socket;
mod staking;
mod status;
mod transaction;
mod utxo;
mod utxo_presence;
mod utxo_proof;
pub use utxo_presence::{FinalizedUtxoPresenceResponse, UtxoPresenceProof};
mod validator_positions;
mod version;
mod work;

pub use address::{
    AddressBalance, AddressBalances, AddressBatchRequest, AddressChange, AddressChanges,
    AddressChangesRequest, AddressEvent, AddressEventKind, AddressHistoryPage, AddressUtxoBatch,
    AddressUtxos, AddressWords, BalanceEntry, CutAddresses, CutChange, CutChanges,
    MAX_ADDRESS_BATCH, MAX_BATCH_UTXOS_PER_ADDRESS, MAX_CHANGE_EVENTS_PER_ADDRESS,
    MAX_CUT_CHANGE_PAGE, MAX_HISTORY_PAGE_LIMIT,
};
pub use address_proof::{
    ADDRESS_PROOF_REQUEST_TYPE, ADDRESS_PROOF_TYPE, ADDRESS_PROOF_VERSION, AddressProofDocument,
    AddressProofFormatError, AddressProofRequest, MAX_ADDRESS_PROOF_EXPIRES_AT,
};
pub use amount::{AtomAmount, AtomAmountError};
pub use compact_history::{CompactHistoryProvenance, CompactTransactionView, PrivateFundingView};
pub use economics::{
    CoinSupply, EmissionSchedule, FeeEstimate, FeePriority, FeeSuggestion, MiningEstimate,
    StakingEstimate,
};
pub use error::{
    ApiError, ApiErrorCode, ApiErrorMessage, ApiErrorMessageError, ApiErrorReason,
    ApiErrorValidationError, MAX_API_ERROR_MESSAGE_BYTES,
};
pub use events::{
    CutFinalizedEvent, EventCheckpoint, EventResyncReason, EventStreamQuery, NODE_EVENT_PROTOCOL,
    NodeEvent, ResyncRequiredEvent, RewardReference, StakePayoutReference,
    TRANSACTION_STATUS_PROTOCOL, TransactionStatusResyncRequired, TransactionStatusStreamFrame,
};
pub use identifiers::{
    CanonicalHex, CanonicalHexError, HASH384_HEX_LENGTH, Hash384Hex, Hash384HexError,
    MLDSA65_PUBLIC_KEY_HEX_LENGTH, Mldsa65PublicKeyHex, NODE_IDENTITY_HEX_LENGTH, NodeIdentityHex,
    SPEND_LOCK_COMMITMENT_HEX_LENGTH, SpendLockCommitmentHex,
};
pub use key_registry::{
    AdmissionAnchor, FinalizedKeyRegistryProofRequest, FinalizedKeyRegistryProofRequestError,
    FinalizedKeyRegistryProofResponse, FinalizedKeyRegistryProofResponseError,
    KEY_REGISTRY_RECORD_BYTES, KeyReference, KeyReferenceBatch, KeyRegistryProofEntry,
    KeyRegistryProofHex, KeyRegistryProofHexError, KeyRegistryRecordHex,
    MAX_KEY_REGISTRY_PROOF_BYTES, MAX_KEY_REGISTRY_PROOFS,
};
pub use ledger::{
    BlockList, BlockReward, BlockRewardState, BlockState, BlockSummary, BlockView, CutBlocks,
    CutList, CutSummary, CutTransactions, CutView, InputAuthorizationView, InputView,
    MAX_CUT_TRANSACTION_PAGE, NativeLockBranch, NativeLockType, OperationView, OutputView,
    SpentOutput, TransactionKind, TransactionList, TransactionSummary, TransactionView,
};
pub use mempool::{MAX_MEMPOOL_PAGE_LIMIT, MempoolEntries, MempoolEntry, MempoolInfo};
pub use miner_tag::{MinerTag, MinerTagError};
pub use network::{Network, NetworkParseError};
pub use node::{
    FinalizedCut, ManifestError, NodeIdentity, NodeKeyScheme, NodeStatus, RuleChange,
    TransactionLimitsDto, TransactionManifest, TransactionMassRulesDto, UnknownRules,
};
pub use pending::{
    MempoolOutput, MempoolRemovalReason, MempoolTransaction, MempoolTransactionRemoved,
    MempoolTxRemoved, MempoolTxSeen, PendingOutput, PendingPayment, PendingPayments,
};
pub use private::{
    FinalityBridge, FinalizedCutProofAnswer, PrivateAnchor, PrivateCapacity, PrivateCircuitKey,
    PrivateCutItems, PrivateCutStatement, PrivateFeeComponent, PrivateFeeRule, PrivateNote,
    PrivateNoteCounts, PrivateNotePage, PrivateNullifier, PrivateNullifierPage,
    PrivateNullifierUpdate, PrivatePoolCounts, PrivateProofProtocol, PrivateRecord,
    PrivateRecordPage, PrivateSecurityQualification, PrivateStatement, PrivateStatementDetails,
    PrivateStatementList, PrivateStatementNote, PrivateStatementRow, PrivateSubmission,
    PrivateSubmissionReceipt, PrivateTransferLimits, PrivateTransferStatus,
};
pub use socket::{
    ClientFrame, MAX_SOCKET_ADDRESSES, MAX_SOCKET_PATH_BYTES, MAX_SOCKET_SUBSCRIPTIONS,
    NODE_API_PROTOCOL, PingRequest, ServerFrame, SocketEvent, SocketFailure, SocketNotification,
    SocketRequest, SocketResponse, SocketTopic, SubscribeRequest, SubscribeRequestError,
    Subscribed, SubscriptionResync, UnsubscribeRequest, Unsubscribed,
};
pub use staking::{
    MAX_STAKE_POSITION_PAGE_LIMIT, MAX_VALIDATOR_PAGE_LIMIT, StakePositionDetail,
    StakePositionKindName, StakePositionList, StakePositionState, StakePositionView,
    UnbondingPositions, ValidatorDetail, ValidatorInactiveReason, ValidatorList,
    ValidatorPendingCommission, ValidatorPendingEndpoint, ValidatorSlashForfeiture,
    ValidatorSlashStatus, ValidatorState, ValidatorUptime, ValidatorUptimeList, ValidatorView,
};
pub use status::{
    ChainRates, DaaInfo, EpochInfo, HistoryCheck, HistoryCheckPhase, HistorySyncBlocker,
    HistorySyncStatus, NetworkMiningInfo, NodeInfo, PeerInfo, PeerList, RateWindow, StorageInfo,
    StorageModeName, SyncStatus, WorkPoolInfo,
};
pub use transaction::{
    MAX_STATUS_BATCH, ObservedWork, TransactionFailure, TransactionLifecycle, TransactionStatus,
    TransactionStatusBatch, TransactionStatusBatchRequest, TransactionStatusError,
    TransactionSubmissionError, TransactionSubmissionReceipt, TransactionSubmissionRequest,
};
pub use utxo::{
    MAX_UTXO_PAGE_LIMIT, OutPointDto, UtxoCursor, UtxoCursorError, UtxoPage, UtxoPageAnchor,
    UtxoPageCursor, UtxoPageCursorError, UtxoPageRequest, UtxoPageRequestError,
    UtxoPageValidationError, UtxoRecord, UtxoSource,
};
pub use utxo_proof::{
    FINALIZED_STATE_COMMITMENT_BYTES, FinalizedStateCommitmentHex, FinalizedUtxoProofRequest,
    FinalizedUtxoProofRequestError, FinalizedUtxoProofResponse, FinalizedUtxoProofResponseError,
    MAX_UTXO_MEMBERSHIP_PROOF_BYTES, MAX_UTXO_MEMBERSHIP_PROOFS, UTXO_MEMBERSHIP_RECORD_BYTES,
    UtxoMembershipProof, UtxoMembershipProofHex, UtxoMembershipProofHexError,
    UtxoMembershipRecordHex,
};
pub use validator_positions::ValidatorPositionList;
pub use version::{API_VERSION, ApiVersion, ApiVersionError, MAX_SIGNED_RESPONSE_BYTES};
pub use work::{MAX_WORK_CONFIRMATIONS, WorkTally};

#[cfg(test)]
#[path = "tests/key_registry.rs"]
mod key_registry_tests;
#[cfg(test)]
#[path = "tests/ledger.rs"]
mod ledger_tests;
#[cfg(test)]
#[path = "tests/miner_tag.rs"]
mod miner_tag_tests;
#[cfg(test)]
#[path = "tests/socket.rs"]
mod socket_tests;
#[cfg(test)]
#[path = "tests/staking.rs"]
mod staking_tests;
#[cfg(test)]
#[path = "tests/validator_positions.rs"]
mod validator_positions_tests;
#[cfg(test)]
#[path = "tests/work.rs"]
mod work_tests;

pub use private::PrivateNullifierKeyPage;

#[cfg(test)]
#[path = "tests/private_funding.rs"]
mod private_funding_tests;
