use crate::{
    ApiVersion, AtomAmount, Hash384Hex, InputAuthorizationView, InputView, OperationView,
    OutputView, TransactionKind, TransactionStatus,
};
use serde::{Deserialize, Serialize};

/// A display record produced by this node from a fully validated cut.
/// Its unsigned body hashes to the transaction ID. The saved witness identifier does
/// not authenticate that body without the pruned witness bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactTransactionView {
    pub api_version: ApiVersion,
    pub provenance: CompactHistoryProvenance,
    pub transaction_id: Hash384Hex,
    pub recorded_witness_id: Hash384Hex,
    pub kind: TransactionKind,
    pub protocol_version: u16,
    pub rules_hash: Hash384Hex,
    pub valid_from_height: u64,
    pub valid_until_height: u64,
    pub inputs: Vec<InputView>,
    pub outputs: Vec<OutputView>,
    pub payload_hex: Option<String>,
    pub operation: Option<OperationView>,
    pub witnesses: u32,
    pub signature_checks: u32,
    /// Descriptors, branch and revealed secret of native inputs; no signatures.
    pub native_spends: Vec<InputAuthorizationView>,
    pub wire_bytes: u32,
    pub mass: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_total: Option<AtomAmount>,
    pub output_total: Option<AtomAmount>,
    pub fee: AtomAmount,
    pub unsigned_body_hex: String,
    pub status: TransactionStatus,
    pub block_id: Option<Hash384Hex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_funding: Option<PrivateFundingView>,
    pub confirmations: u64,
    pub work_confirmations: Option<u64>,
    pub finalized_at_millis: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactHistoryProvenance {
    LocalValidation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PrivateFundingView {
    Enter {
        statement_id: Hash384Hex,
    },
    Registration {
        registration_id: Hash384Hex,
        authorization_id: Hash384Hex,
        owner_lock_hex: String,
    },
}
