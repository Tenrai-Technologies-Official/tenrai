use crate::chain::bootstrap::ChainStore;
use crate::chain::engine::tests::{advance_with_receipt, directory, prepare_signer, seats};
use crate::chain::engine::{CutEngine, CutEngineError};
use crate::chain::restart_tests::{FundedManifest, funded_manifest, mine_body, signed_payment_to};
use crate::chain::transaction_admission::TransactionAdmissionError;
use std::path::PathBuf;
use tenrai_auth::{ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed};
use tenrai_primitives::{NativeBranch, NativeLock, SpendLock, native_hash};
use tenrai_traidag::{
    OutPoint, ParentSet, PaymentError, SPEND_CONTEXT, TransactionBody, TransactionType, TxOutput,
    UtxoMap, UtxoRecord, WireTransaction, Witness, WorkBody,
};

fn open(path: &PathBuf, fixture: &FundedManifest) -> CutEngine {
    let node = CutEngine::new(ChainStore::open(path, &fixture.manifest).unwrap(), seats()).unwrap();
    prepare_signer(&node);
    node
}

fn owner(seed: &MlDsa65KeygenSeed) -> SpendLock {
    SpendLock::for_mldsa65(seed.public_key().as_bytes())
}

fn advance_pair(producer: &mut CutEngine, follower: &mut CutEngine) {
    let produced = advance_with_receipt(producer);
    assert_eq!(
        follower.apply_certified_cut(produced.payload).unwrap().head,
        produced.head
    );
}

fn record(node: &CutEngine, outpoint: OutPoint) -> Option<UtxoRecord> {
    let chain = node.chain();
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let reader = view.state_nodes();
    UtxoMap::from_root(view.state().utxo().root())
        .get(&reader, outpoint)
        .unwrap()
}

fn output_point(transaction: &WireTransaction) -> OutPoint {
    OutPoint {
        transaction_id: transaction.transaction_id(),
        output_index: 0,
    }
}

fn mine_transactions(node: &mut CutEngine, height: u64, transactions: Vec<WireTransaction>) {
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        transactions,
        node.chain()
            .rules()
            .at(height)
            .execution_rules()
            .work_body(),
    )
    .unwrap();
    mine_body(node, height, body);
}

fn fund_native(
    producer: &mut CutEngine,
    follower: &mut CutEngine,
    fixture: &FundedManifest,
    descriptor: NativeLock,
) -> UtxoRecord {
    advance_pair(producer, follower);
    let funding = signed_payment_to(
        producer,
        fixture.outpoint,
        fixture.amount,
        &fixture.owner,
        1,
        descriptor.lock(),
    );
    producer
        .admit_transaction_bytes(&funding.canonical_bytes())
        .unwrap();
    mine_transactions(producer, 2, vec![funding.clone()]);
    advance_pair(producer, follower);
    advance_pair(producer, follower);
    let funded = record(producer, output_point(&funding)).expect("native funding must finalize");
    assert_eq!(record(follower, output_point(&funding)), Some(funded));
    assert_eq!(funded.lock(), descriptor.lock());
    assert_eq!(funded.amount(), funding.body().outputs()[0].amount);
    assert!(record(producer, fixture.outpoint).is_none());
    funded
}

#[allow(clippy::too_many_arguments)]
fn native_spend(
    node: &CutEngine,
    input: UtxoRecord,
    descriptor: NativeLock,
    branch: NativeBranch,
    preimage: Vec<u8>,
    seed: &MlDsa65KeygenSeed,
    amount: u128,
    from: u64,
    until: u64,
) -> WireTransaction {
    let rules = node.chain().rules().genesis().execution_rules();
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        TransactionType::Payment,
        from,
        until,
        vec![input.outpoint()],
        vec![TxOutput {
            amount,
            lock: owner(seed),
        }],
        None,
        rules.ledger().transaction_limits(),
    )
    .unwrap();
    let message = body.spend_message(0, input.amount(), input.lock()).unwrap();
    let signature = seed
        .sign(
            message.as_bytes(),
            SPEND_CONTEXT,
            [0x7a; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
        )
        .unwrap();
    WireTransaction::new(
        body,
        vec![
            Witness::native(
                descriptor,
                branch,
                preimage,
                seed.public_key().to_bytes(),
                signature.to_bytes(),
            )
            .unwrap(),
        ],
        rules.ledger().transaction_limits(),
    )
    .unwrap()
}

#[test]
fn native_timelock_hashlock_and_htlc_claim_converge_on_a_delayed_follower() {
    for opcode in 1..=3 {
        let fixture = funded_manifest();
        let claim = MlDsa65KeygenSeed::from_bytes([0x76; 32]);
        let refund = MlDsa65KeygenSeed::from_bytes([0x77; 32]);
        let secret = if opcode == 3 {
            vec![0x75; tenrai_primitives::HTLC_PREIMAGE_BYTES]
        } else {
            b"native swap integration".to_vec()
        };
        let descriptor = match opcode {
            1 => NativeLock::Timelock {
                owner: owner(&claim),
                not_before_height: 4,
            },
            2 => NativeLock::Hashlock {
                owner: owner(&claim),
                hash: native_hash(&secret),
            },
            _ => NativeLock::Htlc {
                claim: owner(&claim),
                refund: owner(&refund),
                hash: native_hash(&secret),
                refund_height: 10,
            },
        };
        let paths = [directory("native-producer"), directory("native-follower")];
        let mut producer = open(&paths[0], &fixture);
        let mut follower = open(&paths[1], &fixture);
        let input = fund_native(&mut producer, &mut follower, &fixture, descriptor);
        let preimage = if opcode == 1 { vec![] } else { secret.clone() };
        let first = native_spend(
            &producer,
            input,
            descriptor,
            NativeBranch::Claim,
            preimage.clone(),
            &claim,
            input.amount() - 10_000,
            4,
            8,
        );
        let conflicting = native_spend(
            &producer,
            input,
            descriptor,
            NativeBranch::Claim,
            preimage.clone(),
            &claim,
            input.amount() - 10_001,
            4,
            8,
        );

        // A valid signature must never authorize an output one atom above its input.
        let inflation = native_spend(
            &producer,
            input,
            descriptor,
            NativeBranch::Claim,
            preimage,
            &claim,
            input.amount() + 1,
            4,
            8,
        );
        assert!(matches!(
            producer.admit_transaction_bytes(&inflation.canonical_bytes()),
            Err(CutEngineError::TransactionAdmission(
                TransactionAdmissionError::Payment(PaymentError::InsufficientInputValue)
            ))
        ));
        assert!(producer.mempool().get(inflation.transaction_id()).is_none());
        producer
            .admit_transaction_bytes(&first.canonical_bytes())
            .unwrap();

        // Both spends are individually valid at this anchor. Consensus must resolve
        // the conflict even when a miner bypasses local mempool conflict policy.
        mine_transactions(&mut producer, 4, vec![first.clone(), conflicting.clone()]);
        let delayed = [
            advance_with_receipt(&mut producer),
            advance_with_receipt(&mut producer),
        ];
        assert_eq!(follower.chain().finalized_head().unwrap().height(), 3);
        for cut in delayed {
            assert_eq!(
                follower.apply_certified_cut(cut.payload).unwrap().head,
                cut.head
            );
        }
        assert_eq!(
            producer.chain().finalized_head().unwrap(),
            follower.chain().finalized_head().unwrap()
        );
        for node in [&producer, &follower] {
            assert!(record(node, input.outpoint()).is_none());
            assert_eq!(
                record(node, output_point(&first)).unwrap().amount() + 10_000,
                input.amount()
            );
            assert!(record(node, output_point(&conflicting)).is_none());
        }
        assert!(
            producer
                .admit_transaction_bytes(&first.canonical_bytes())
                .is_err()
        );
        assert!(
            follower
                .admit_transaction_bytes(&conflicting.canonical_bytes())
                .is_err()
        );
        drop((producer, follower));
        for path in paths {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

#[test]
fn native_expired_claim_keeps_refund_spendable_after_delayed_certified_delivery() {
    let fixture = funded_manifest();
    let claim = MlDsa65KeygenSeed::from_bytes([0x78; 32]);
    let refund = MlDsa65KeygenSeed::from_bytes([0x79; 32]);
    let secret = vec![0x7a; tenrai_primitives::HTLC_PREIMAGE_BYTES];
    let descriptor = NativeLock::Htlc {
        claim: owner(&claim),
        refund: owner(&refund),
        hash: native_hash(&secret),
        refund_height: 5,
    };
    let paths = [
        directory("native-expiry-producer"),
        directory("native-expiry-follower"),
    ];
    let mut producer = open(&paths[0], &fixture);
    let mut follower = open(&paths[1], &fixture);
    let input = fund_native(&mut producer, &mut follower, &fixture, descriptor);
    let claim_tx = native_spend(
        &producer,
        input,
        descriptor,
        NativeBranch::Claim,
        secret,
        &claim,
        input.amount() - 10_000,
        4,
        4,
    );
    let refund_tx = native_spend(
        &producer,
        input,
        descriptor,
        NativeBranch::Refund,
        vec![],
        &refund,
        input.amount() - 10_000,
        5,
        8,
    );
    assert!(matches!(
        producer.admit_transaction_bytes(&refund_tx.canonical_bytes()),
        Err(CutEngineError::TransactionAdmission(
            TransactionAdmissionError::NotYetValid
        ))
    ));
    producer
        .admit_transaction_bytes(&claim_tx.canonical_bytes())
        .unwrap();
    mine_transactions(&mut producer, 4, vec![claim_tx.clone()]);
    let mut delayed = vec![advance_with_receipt(&mut producer)];
    producer
        .admit_transaction_bytes(&refund_tx.canonical_bytes())
        .unwrap();
    mine_transactions(&mut producer, 5, vec![refund_tx.clone()]);
    delayed.push(advance_with_receipt(&mut producer));
    assert_eq!(
        record(&producer, input.outpoint()),
        Some(input),
        "late claim changes no coins"
    );
    assert!(record(&producer, output_point(&claim_tx)).is_none());
    delayed.push(advance_with_receipt(&mut producer));
    assert_eq!(follower.chain().finalized_head().unwrap().height(), 3);
    for cut in delayed {
        assert_eq!(
            follower.apply_certified_cut(cut.payload).unwrap().head,
            cut.head
        );
    }
    assert_eq!(
        producer.chain().finalized_head().unwrap(),
        follower.chain().finalized_head().unwrap()
    );
    for node in [&producer, &follower] {
        assert!(record(node, input.outpoint()).is_none());
        assert!(record(node, output_point(&claim_tx)).is_none());
        assert_eq!(
            record(node, output_point(&refund_tx)).unwrap().amount() + 10_000,
            input.amount()
        );
    }
    drop((producer, follower));
    for path in paths {
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
fn native_reward_template_requests_are_rejected_before_leasing_work() {
    let fixture = funded_manifest();
    let path = directory("native-reward-template");
    let node = open(&path, &fixture);
    assert!(matches!(
        node.work_template(SpendLock::native_v1([7; 40]), 1),
        Err(crate::chain::mining::MiningError::PayoutLock)
    ));
    assert!(matches!(
        node.work_template(SpendLock::BURN, 1),
        Err(crate::chain::mining::MiningError::NoAnchor)
    ));
    assert!(node.mempool().is_empty());
    drop(node);
    let _ = std::fs::remove_dir_all(path);
}
