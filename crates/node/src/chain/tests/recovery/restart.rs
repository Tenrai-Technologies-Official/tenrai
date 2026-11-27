use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::tests::{directory, engine, manifest, mine_to, seats};
use crate::chain::engine::{CutEngine, CutEngineError};
use crate::chain::transaction_status::finalized_status_from_store;
use crate::chain::work_pool::WorkPoolError;
use crate::genesis::manifest::GenesisManifest;
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_client_api::TransactionLifecycle;
use tenrai_primitives::{
    Address, AddressNetwork, Hash384, SpendLock, ThresholdDescriptor,
    params::consensus::MAX_TRANSACTION_VALIDITY_CUTS,
};
use tenrai_traidag::transaction::SPEND_CONTEXT;
use tenrai_traidag::{
    GenesisAllocation, GenesisAllocationManifest, IndexedSignature, OutPoint, RegistrationQueue,
    RewardLock, TransactionBody, TransactionType, TxOutput, UtxoMap, WireTransaction, Witness,
    WorkBody, WorkHeader, WorkRegistrationError,
};

#[path = "restart_reopened.rs"]
mod reopened;
pub(crate) use reopened::*;

pub(crate) fn signed_payment_at(
    node: &CutEngine,
    outpoint: OutPoint,
    amount: u128,
    owner: &MlDsa65KeygenSeed,
    valid_from_height: u64,
) -> WireTransaction {
    signed_payment_to(
        node,
        outpoint,
        amount,
        owner,
        valid_from_height,
        SpendLock::key_mldsa65([0x53; 40]).unwrap(),
    )
}

/// As `signed_payment_at`, paying `destination`: spends of one coin to different recipients
/// are different transactions that are all valid at once.
pub(crate) fn signed_payment_to(
    node: &CutEngine,
    outpoint: OutPoint,
    amount: u128,
    owner: &MlDsa65KeygenSeed,
    valid_from_height: u64,
    destination: SpendLock,
) -> WireTransaction {
    let rules = node.chain().rules().genesis().execution_rules();
    let owner_lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let build = |output_amount| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            TransactionType::Payment,
            valid_from_height,
            valid_from_height + MAX_TRANSACTION_VALIDITY_CUTS,
            vec![outpoint],
            vec![TxOutput {
                amount: output_amount,
                lock: destination,
            }],
            None,
            rules.ledger().transaction_limits(),
        )
        .unwrap();
        let message = body.spend_message(0, amount, owner_lock).unwrap();
        let signature = owner
            .sign(message.as_bytes(), SPEND_CONTEXT, [0x3c; 32])
            .unwrap();
        WireTransaction::new(
            body,
            vec![Witness::inline(
                owner.public_key().to_bytes(),
                signature.to_bytes(),
            )],
            rules.ledger().transaction_limits(),
        )
        .unwrap()
    };

    let probe = build(amount - 1);
    let fee = u128::from(rules.ledger().mass_rules().mass(&probe).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass;
    let transaction = build(amount - fee);
    assert_eq!(
        rules.ledger().mass_rules().mass(&transaction).unwrap(),
        rules.ledger().mass_rules().mass(&probe).unwrap(),
        "the fee calculation must use the encoded transaction mass"
    );
    transaction
}
