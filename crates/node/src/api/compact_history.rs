use super::{
    error::Failure,
    ledger_view::{Depth, address, spent_output},
    spends,
    state::ApiState,
    transaction_routes::parse_id,
};
use crate::chain::api_limits::RpcLane;
use axum::{
    Json,
    extract::{Path, State},
};
use tenrai_client_api::{
    ApiVersion, AtomAmount, CompactHistoryProvenance, CompactTransactionView, Hash384Hex,
    InputAuthorizationView, InputView, NativeLockBranch, NativeLockType, OperationView, OutputView,
    PrivateFundingView, SpendLockCommitmentHex, TransactionKind,
};
use tenrai_primitives::{Hash384, NativeBranch, NativeLock};
use tenrai_traidag_storage::{CompactTransaction, PrivateFundingSource};

struct Record {
    transaction: CompactTransaction,
    fee: u128,
    input_total: Option<u128>,
    block_id: Option<Hash384>,
    private_funding: Option<PrivateFundingView>,
}

fn load(chain: &crate::chain::bootstrap::ChainStore, id: Hash384) -> Result<Record, Failure> {
    let store = chain.store();
    if let Some(record) = store
        .finalized_transaction_location(id)
        .map_err(|_| Failure::internal())?
    {
        let block_id = record.location().work_id();
        let (_, work, _) = store
            .compact_work(chain.rules(), block_id)
            .map_err(|_| Failure::internal())?
            .ok_or(Failure::not_held(
                "compact transaction history is not retained",
            ))?;
        let transaction = work
            .transactions()
            .iter()
            .find(|tx| tx.body().transaction_id() == id)
            .cloned()
            .ok_or_else(Failure::internal)?;
        return Ok(Record {
            transaction,
            fee: record.fee_atoms(),
            input_total: None,
            block_id: Some(block_id),
            private_funding: None,
        });
    }
    let (_, facts) = store
        .private_funding_facts(id, chain.rules())
        .map_err(|_| Failure::internal())?
        .ok_or(Failure::not_held(
            "compact transaction history is not retained",
        ))?;
    let private_funding = match facts.source() {
        PrivateFundingSource::Enter { statement_digest } => PrivateFundingView::Enter {
            statement_id: Hash384Hex::new(statement_digest),
        },
        PrivateFundingSource::Registration {
            frame_id,
            authorization_id,
            owner,
        } => PrivateFundingView::Registration {
            registration_id: Hash384Hex::new(frame_id),
            authorization_id: Hash384Hex::new(authorization_id),
            owner_lock_hex: hex::encode(owner.as_bytes()),
        },
    };
    Ok(Record {
        transaction: facts.transaction().clone(),
        fee: facts.fee_atoms(),
        input_total: Some(facts.input_total()),
        block_id: None,
        private_funding: Some(private_funding),
    })
}

pub(crate) async fn transaction(
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<CompactTransactionView>, Failure> {
    let _permit = state.admit(RpcLane::Status).await?;
    let id = parse_id(&id)?;
    let snapshot = state.snapshot()?;
    let status = state
        .finalized_transaction_status(id.hash())
        .await?
        .ok_or_else(|| state.unknown_transaction())?;
    let depth = Depth::of(&state, snapshot.head.height());
    let network = state.feed.address_network();
    let records = match status.finalized_cut {
        Some(cut) => spends::spent_in(&state, cut.height)
            .await
            .unwrap_or_default()
            .remove(&id.hash())
            .unwrap_or_default(),
        None => Default::default(),
    };
    let view = state
        .query(move |chain| {
            let record = load(&chain, id.hash())?;
            let tx = &record.transaction;
            let body = tx.body();
            let inputs = spends::attribute(&chain, records);
            let finalized = status.finalized_cut.map(|cut| cut.height);
            let (confirmations, work_depth) = depth.below(finalized);
            let work_confirmations = record.block_id.and(work_depth);
            Ok(CompactTransactionView {
                api_version: ApiVersion::V1,
                provenance: CompactHistoryProvenance::LocalValidation,
                transaction_id: id,
                recorded_witness_id: Hash384Hex::new(tx.witness_id()),
                kind: TransactionKind::from(body.transaction_type()),
                protocol_version: body.protocol_version(),
                rules_hash: Hash384Hex::new(body.rules_hash()),
                valid_from_height: body.valid_from_height(),
                valid_until_height: body.valid_until_height(),
                inputs: body
                    .inputs()
                    .iter()
                    .map(|input| InputView {
                        transaction_id: Hash384Hex::new(input.transaction_id),
                        output_index: input.output_index,
                        spends: inputs
                            .get(input)
                            .map(|record| spent_output(record, network)),
                    })
                    .collect(),
                outputs: body
                    .outputs()
                    .iter()
                    .enumerate()
                    .map(|(index, output)| OutputView {
                        index: index as u32,
                        amount: AtomAmount::new(output.amount),
                        address: address(output.lock, network),
                        lock: hex::encode(output.lock.as_bytes()),
                    })
                    .collect(),
                payload_hex: (!body.payload().is_empty())
                    .then(|| hex::encode(body.payload().as_bytes())),
                operation: body
                    .operation()
                    .map(|op| OperationView::from_operation(op, network)),
                witnesses: tx.witnesses(),
                signature_checks: tx.signature_checks(),
                native_spends: tx
                    .native_spends()
                    .iter()
                    .map(|spend| {
                        let descriptor = spend.descriptor();
                        InputAuthorizationView::NativeLock {
                            input_index: spend.input_index(),
                            signature_count: 1,
                            lock_commitment: SpendLockCommitmentHex::from_bytes(
                                descriptor.lock().commitment(),
                            ),
                            lock_type: match descriptor {
                                NativeLock::Timelock { .. } => NativeLockType::Timelock,
                                NativeLock::Hashlock { .. } => NativeLockType::Hashlock,
                                NativeLock::Htlc { .. } => NativeLockType::Htlc,
                            },
                            branch: match spend.branch() {
                                NativeBranch::Claim => NativeLockBranch::Claim,
                                NativeBranch::Refund => NativeLockBranch::Refund,
                            },
                            descriptor_hex: hex::encode(descriptor.canonical_bytes()),
                            preimage_hex: hex::encode(spend.preimage()),
                        }
                    })
                    .collect(),
                wire_bytes: tx.wire_bytes(),
                mass: tx.mass(),
                input_total: record
                    .input_total
                    .or_else(|| {
                        body.inputs().iter().try_fold(0u128, |sum, outpoint| {
                            sum.checked_add(inputs.get(outpoint)?.record.amount())
                        })
                    })
                    .map(AtomAmount::new),
                output_total: body
                    .outputs()
                    .iter()
                    .try_fold(0u128, |sum, out| sum.checked_add(out.amount))
                    .map(AtomAmount::new),
                fee: AtomAmount::new(record.fee),
                unsigned_body_hex: hex::encode(body.canonical_bytes()),
                status,
                block_id: record.block_id.map(Hash384Hex::new),
                private_funding: record.private_funding,
                confirmations,
                work_confirmations,
                finalized_at_millis: depth.finalized_at(finalized),
            })
        })
        .await?;
    Ok(Json(view))
}
