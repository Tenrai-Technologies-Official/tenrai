#[cfg(test)]
#[path = "tests/adversarial_payment.rs"]
mod adversarial_payment_tests;
mod cut_batch;
#[cfg(test)]
mod cut_phase_bench;
mod emission_transition;
mod key_registry_authorization;
mod key_registry_stage;
#[cfg(test)]
#[path = "tests/native_payment.rs"]
mod native_payment_tests;
mod payment;
mod payment_anchor;
#[cfg(test)]
#[path = "tests/payment_commit.rs"]
mod payment_commit_tests;
#[cfg(test)]
#[path = "tests/payment_key_registry.rs"]
mod payment_key_registry_tests;
#[cfg(test)]
mod payment_test_support;
#[cfg(test)]
#[path = "tests/payment.rs"]
mod payment_tests;
pub(crate) mod staged_node_reader;
pub(crate) use staged_node_reader::StagedNodeReader;
mod staged_node_compaction;
pub use staged_node_compaction::StagedNodeCompactionError;
pub(crate) use staged_node_compaction::{
    FinalStateNodeRoots, StateNodeClosureSink, compact_final_state_nodes,
};
mod snapshot_node_collector;
pub use snapshot_node_collector::{
    AnchorClosureSource, SnapshotNodeOutput, SnapshotStateNodeCollectionError,
    collect_finalized_snapshot_nodes, snapshot_walked_map, validate_anchor_stake_nodes,
    write_finalized_snapshot_nodes,
};
mod utxo_stage;
mod work_execution;

pub(crate) use cut_batch::PreparedCutStateBatch;
pub use cut_batch::{
    CutStateBatch, CutStateBatchUpdate, CutStateError, CutStateOperation, CutStateReceipt,
};
pub use emission_transition::{EmissionTransitionError, PreparedEmissionTransition};
pub(crate) use key_registry_authorization::verify_anchored_input_authorizations;
pub(crate) use key_registry_stage::{
    KeyRegistryStage, KeyRegistryStageError, PreparedKeyRegistryStageUpdate,
};
pub(crate) use payment::{
    AnchoredPaymentState, AnchoredTransactionRequest, AnchoredValueAdjustment,
    register_anchored_transaction,
};
pub use payment::{
    PaymentError, PaymentFee, PaymentNoEffect, PaymentOutcome, PaymentReceipt, PaymentRegistration,
    PaymentRules, PaymentRulesError, register_payment,
};
pub use payment_anchor::{PaymentAnchor, PaymentAnchorError};
pub(crate) use utxo_stage::{
    UtxoStage, UtxoStageError, burned_output_atoms, regular_output_records,
};
pub use work_execution::{
    AnchoredWorkAuthorization, AnchoredWorkAuthorizationError, HistoricalAnchorState,
    HistoricalAnchorStateError, HistoricalAnchorStates, PreparedTransparentExecution,
    PreparedTransparentOperation, PreparedTransparentWork, TenQExecutionCacheError,
    TenQExecutionCaches, TransparentWorkExecutionError, TransparentWorkPreparationError,
    TransparentWorkReceipt, WorkArtifactError, WorkArtifacts, WorkEnvelope,
};
