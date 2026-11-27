use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::CutEngine;
use crate::chain::engine::tests::{directory, engine, mine_to, seats};
use crate::chain::mempool::MempoolFee;
use crate::chain::restart_tests::{funded_manifest, signed_payment_at};
use crate::chain::transaction_admission::{CONTEXT_RESOLUTIONS, TransactionAdmissionError};
use crate::chain::transaction_status::finalized_status_from_store;
use crate::chain::work_pool::WorkPoolError;
use tenrai_client_api::TransactionLifecycle;
use tenrai_primitives::{Hash384, SpendLock, params::consensus::MAX_TRANSACTION_VALIDITY_CUTS};
use tenrai_traidag::{
    AvailabilityTransitionError, MLDSA65_SIGNATURE_BYTES, NativeOperation, OutPoint, ParentSet,
    PaymentError, RewardLock, StakeAdmissionError, TenQAnchor, TenQCacheKey, TenQError,
    TenQVerifier, TransactionBody, TransactionType, TxOutput, WireTransaction, Witness, WorkBody,
    WorkHeader, WorkRegistrationError,
};

#[path = "admission/refused.rs"]
mod refused;
#[path = "admission/stale.rs"]
mod stale;

fn unknown_payment(
    node: &CutEngine,
    valid_from_height: u64,
    valid_until_height: u64,
) -> WireTransaction {
    let rules = node.chain().rules().genesis().execution_rules();
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        TransactionType::Payment,
        valid_from_height,
        valid_until_height,
        vec![OutPoint {
            transaction_id: Hash384([0xa5; 48]),
            output_index: 0,
        }],
        vec![TxOutput {
            amount: 1,
            lock: SpendLock::key_mldsa65([0x42; 40]).unwrap(),
        }],
        None,
        rules.ledger().transaction_limits(),
    )
    .unwrap();
    WireTransaction::new(
        body,
        vec![Witness::inline(
            [0x11; tenrai_auth::ML_DSA65_PUBLIC_KEY_BYTES],
            [0x22; MLDSA65_SIGNATURE_BYTES],
        )],
        rules.ledger().transaction_limits(),
    )
    .unwrap()
}

fn header_for_body(node: &CutEngine, body: &WorkBody, nonce: u32) -> WorkHeader {
    let rules = node.chain().rules().genesis().execution_rules();
    let anchor = node.work_anchor().expect("an anchor");
    let mut nonce_bytes = [0_u8; 32];
    nonce_bytes[..4].copy_from_slice(&nonce.to_be_bytes());
    WorkHeader::new(
        rules.chain_id(),
        anchor.work_ref(),
        body.parents_root(),
        body.payload_root(),
        u32::try_from(body.encode().len()).unwrap(),
        rules.work_mass().payload_mass(body).unwrap(),
        RewardLock::key_mldsa65([0x55; 40]).unwrap(),
        nonce_bytes,
        [0; 32],
    )
    .unwrap()
}
