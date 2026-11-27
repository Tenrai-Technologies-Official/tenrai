use super::*;

/// Builds a stake operation and returns its change output.
pub(crate) fn signed(
    profile: ConsensusProfile,
    from: u64,
    owner: &MlDsa65KeygenSeed,
    (input, amount): (OutPoint, u128),
    change: u128,
    operation: NativeOperation,
) -> WireTransaction {
    let rules = profile.execution_rules();
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let kind = match operation {
        NativeOperation::Bond { .. } => TransactionType::Bond,
        _ => TransactionType::Unbond,
    };
    let body = TransactionBody::new(
        rules.protocol_version(),
        rules.chain_id(),
        rules.ledger().hash(),
        kind,
        from,
        from + MAX_TRANSACTION_VALIDITY_CUTS,
        vec![input],
        vec![TxOutput {
            amount: change,
            lock,
        }],
        Some(operation),
        rules.ledger().transaction_limits(),
    )
    .unwrap();
    let witness = |message: Hash384, context: &[u8]| {
        let signature = owner.sign(message.as_bytes(), context, [0x3c; 32]).unwrap();
        Witness::inline(owner.public_key().to_bytes(), signature.to_bytes())
    };
    let spend = body.spend_message(0, amount, lock).unwrap();
    let authority = body.operation_authorization_message(1);
    WireTransaction::new(
        body,
        vec![
            witness(spend, SPEND_CONTEXT),
            witness(authority, OPERATION_CONTEXT),
        ],
        rules.ledger().transaction_limits(),
    )
    .unwrap()
}

/// Builds an equivocation report funded by the reporter.
pub(crate) fn evidence_report(
    profile: ConsensusProfile,
    from: u64,
    spenders: &[Spender],
    reporter: &Funded,
    evidence: EquivocationEvidence,
) -> WireTransaction {
    let rules = profile.execution_rules();
    let limits = rules.ledger().transaction_limits();
    let owner = &spenders[reporter.owner].seed;
    let lock = SpendLock::for_mldsa65(owner.public_key().as_bytes());
    let build = |change: u128| {
        let body = TransactionBody::new(
            rules.protocol_version(),
            rules.chain_id(),
            rules.ledger().hash(),
            TransactionType::Evidence,
            from,
            from + MAX_TRANSACTION_VALIDITY_CUTS,
            vec![reporter.outpoint],
            vec![TxOutput {
                amount: change,
                lock,
            }],
            Some(NativeOperation::Evidence {
                evidence: evidence.clone(),
            }),
            limits,
        )
        .unwrap();
        let spend = body.spend_message(0, reporter.amount, lock).unwrap();
        let signature = owner
            .sign(spend.as_bytes(), SPEND_CONTEXT, [0x3d; 32])
            .unwrap();
        let witness = Witness::inline(owner.public_key().to_bytes(), signature.to_bytes());
        WireTransaction::new(body, vec![witness], limits).unwrap()
    };
    let fee = fee_of(profile, &build(reporter.amount - 1));
    build(reporter.amount - fee)
}

pub(super) fn fee_of(profile: ConsensusProfile, transaction: &WireTransaction) -> u128 {
    let rules = profile.execution_rules();
    u128::from(rules.ledger().mass_rules().mass(transaction).unwrap())
        * rules.ledger().fee_rules().minimum_fee_per_mass
}

/// Signs one transaction per item on all cores, in the order of the items.
pub(super) fn sign_all<T: Sync>(
    items: &[T],
    sign: impl Fn(usize, &T) -> WireTransaction + Sync,
) -> Vec<WireTransaction> {
    let workers = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    let per = items.len().div_ceil(workers).max(1);
    let mut signed = vec![Vec::new(); workers];
    std::thread::scope(|scope| {
        for (chunk, (part, sink)) in items.chunks(per).zip(signed.iter_mut()).enumerate() {
            let sign = &sign;
            scope.spawn(move || {
                *sink = part
                    .iter()
                    .enumerate()
                    .map(|(offset, item)| sign(chunk * per + offset, item))
                    .collect();
            });
        }
    });
    signed.into_iter().flatten().collect()
}

/// Number of operation blocks that fit within one cut's registration limits.
pub(super) fn blocks_per_cut(chain: &ChainStore, sample: &[WireTransaction]) -> usize {
    let height = chain.finalized_head().unwrap().height() + 1;
    let profile = chain.rules().at(height);
    let limits = profile.admission().registration_limits();
    let rules = profile.execution_rules();
    let body = WorkBody::new(
        ParentSet::new(Vec::new()).unwrap(),
        sample.to_vec(),
        rules.work_body(),
    )
    .unwrap();
    let bytes = (body.encode().len() + WORK_HEADER_BYTES) as u64;
    let mass = rules.work_mass().payload_mass(&body).unwrap();
    [
        limits.blocks as usize,
        limits.authorizations as usize / (2 * PER_BODY),
        (limits.encoded_bytes / bytes) as usize,
        (limits.logical_mass / mass.max(1)) as usize,
        128,
    ]
    .into_iter()
    .min()
    .unwrap()
}

/// Whether each outpoint is unspent in the finalized state, the anchor of the next cut's blocks.
pub(super) fn unspent(chain: &ChainStore, outpoints: &[OutPoint]) -> Vec<bool> {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let utxos = tenrai_traidag::UtxoMap::from_root(view.state().utxo().root());
    let nodes = view.state_nodes();
    outpoints
        .iter()
        .map(|outpoint| utxos.get(&nodes, *outpoint).unwrap().is_some())
        .collect()
}

pub(super) fn paid_state(chain: &ChainStore) -> [Hash384; 7] {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let state = view.state();
    [
        state.utxo().root(),
        state.stake_state_root(),
        state.validator_registry_root(),
        state.pending_exit_root(),
        state.settlement_root(),
        state.emission_root(),
        state.block_status_root(),
    ]
}

pub(crate) fn positions(chain: &ChainStore) -> Vec<StakePositionRecord> {
    let view = chain
        .store()
        .finalized_state(chain.genesis(), chain.rules())
        .unwrap();
    let state = view.state();
    let limits = chain.rules().widest().epoch_snapshot_limits();
    PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )
    .unwrap()
    .position_records(
        &view.state_nodes(),
        WalkLimits::new(
            limits.max_nodes_per_map() as usize,
            limits.max_stake_positions() as usize,
        ),
    )
    .unwrap()
}
