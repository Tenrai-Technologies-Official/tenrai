#![forbid(unsafe_code)]

//! Local key handling, transaction construction and the signed service client.

mod account;
mod address_outputs;
mod finalized_utxos;
mod incoming;
mod multisig;
mod multisig_consolidation;
mod native;
mod outbox;
mod refund_watch;
mod service;
mod spend;
mod stop;
mod text;
mod vault;

pub use account::{
    Account, AccountCoins, AccountError, AccountHistory, Activity, Holding, HoldingPage, Owned,
    Scan, activity, branch_name, source_name,
};
pub use address_outputs::AddressOutputsError;
pub use finalized_utxos::{
    FinalizedUtxoError, FinalizedUtxos, MAX_FINALIZED_UTXO_PAGES, load_finalized_utxos,
};
pub use incoming::{FINALIZING_GRACE_MILLIS, Incoming, IncomingPayment, IncomingState};
pub use multisig::{
    MAX_MULTISIG_DESCRIPTOR_BYTES, MAX_MULTISIG_PACKAGE_BYTES, MultisigCoin, MultisigError,
    MultisigPackage, MultisigPaymentRequest, MultisigPlan, MultisigWitnessProfile,
    build_payment_package, build_payment_package_with_profile, decode_multisig_descriptor,
    encode_multisig_descriptor,
};
pub use multisig_consolidation::{
    FinalizedMultisigCoin, MAX_MULTISIG_CONSOLIDATION_INPUTS, MultisigConsolidationError,
    MultisigConsolidationRequest, build_multisig_consolidation_package,
};
pub use native::{
    NativeCoin, NativePlan, NativeSpendError, NativeSweepRequest, build_native_sweep,
    sign_native_sweep,
};
pub use outbox::{ChangeOutput, Outbox, OutboxError, PRIVATE_REGISTRATION_KIND, Sent, Settlement};
pub use refund_watch::{
    MAX_REFUND_WATCH_ATTEMPTS, MAX_REFUND_WATCH_WIRE_BYTES, REFUND_WATCH_CONTEXT, RefundWatchError,
    RefundWatchIntent, RefundWatchRecord, SignedRefundWatchRecord,
};
pub use service::{
    FinalityPollBudget, RegisteredKeyAvailability, RegistrationExecutionVerifier, Service,
    ServiceError, StatementExecutionVerifier, Trust,
};
pub use spend::{
    Coin, CoinSource, CompoundBatch, FeePolicy, HeartbeatFeeCoin, Merge, OperationSigners, Plan,
    Request, Rules, Signed, SpendError, WitnessProfile, bond, compound,
    compound_with_registered_locks, compound_with_registered_locks_limited, heartbeat, plan,
    plan_evidence, plan_heartbeat, plan_merge, plan_merge_limited, plan_with_coin_source,
    plan_with_registered_locks, sign, sign_evidence_with_key, sign_heartbeat_with_keys,
    sign_private_enter, sign_private_registration_funding, sign_with_operation_signers, unbond,
    withdraw,
};
pub use stop::request_stop;
pub use text::{is_safe_text, is_unsafe_char, payload_preview, payload_text, printable};
pub use vault::{
    AddressBranch, CreatedWallet, DerivationPath, LockedWallet, MnemonicWords, SigningPurpose,
    Wallet, WalletError,
};

pub use service::{
    PublicClosureOutcome, PublicSendVerifier, VerifiedPublicClosure, VerifiedPublicConflict,
    VerifiedPublicHead,
};
