use super::*;
use crate::chain::step_costs::{Step, timed};

pub(super) fn certify(
    store: &TraiDagStore,
    seats: &[CommitteeSeat],
    produced: &ProducedCut,
) -> Result<Certificate, CutEngineError> {
    let commitment = produced.candidate.commitment();
    'views: for view in 1..=DEVELOPMENT_VIEWS {
        let body = VoteBody::new(
            commitment.chain_id(),
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            view,
            VotePhase::Precommit,
            produced.candidate.id(),
        );
        let slot = VoteIntentSlot::new(
            commitment.protocol_version(),
            commitment.validator_set_id(),
            commitment.height(),
            view,
            VotePhase::Precommit,
        );
        // A vote for a different cut can survive a crash before that cut is stored.
        for seat in seats {
            if store
                .vote_intent(seat.signer_index, slot)?
                .is_some_and(|reserved| reserved != body)
            {
                continue 'views;
            }
        }
        if view > 1 {
            tracing::warn!(
                "the votes of height {} name a cut that was never stored; signing in view {view}",
                commitment.height()
            );
        }
        return certify_votes(store, seats, body);
    }
    Err(CutEngineError::DevelopmentViewsExhausted)
}

pub(super) fn certify_votes(
    store: &TraiDagStore,
    seats: &[CommitteeSeat],
    body: VoteBody,
) -> Result<Certificate, CutEngineError> {
    let mut votes = Vec::with_capacity(seats.len());
    for seat in seats {
        store.reserve_vote_body(seat.signer_index, body)?;
        votes.push(Vote::sign(
            body,
            seat.signer_index,
            &seat.seed,
            signing_randomness()?,
        )?);
    }
    Ok(Certificate::from_votes(votes)?)
}

/// Release builds sign hedged. Test builds use the deterministic variant of FIPS 204, so a test
/// chain built again from the same inputs keeps its cut ids and pre-mined work still fits it.
pub(super) fn signing_randomness() -> Result<[u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES], CutEngineError>
{
    let randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
    #[cfg(not(test))]
    let randomness = {
        let mut randomness = randomness;
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|_| CutEngineError::Randomness)?;
        randomness
    };
    Ok(randomness)
}

pub(super) fn authorize_raw_work(
    snapshot: &RawWorkAuthorizationSnapshot,
    header: &tenrai_traidag::WorkHeader,
    body: &tenrai_traidag::WorkBody,
) -> Result<(), RawWorkAuthorizationError> {
    timed(Step::BlockCheck, || {
        authorize_raw_work_counted(snapshot, header, body)
    })
}

fn authorize_raw_work_counted(
    snapshot: &RawWorkAuthorizationSnapshot,
    header: &tenrai_traidag::WorkHeader,
    body: &tenrai_traidag::WorkBody,
) -> Result<(), RawWorkAuthorizationError> {
    let _purpose = tenrai_traidag::read_purpose::enter_read_purpose(
        tenrai_traidag::read_purpose::ReadPurpose::BlockCheck,
    );
    let rules = snapshot.chain.rules();
    let view = snapshot.chain.store().finalized_work_state_at(
        snapshot.chain.genesis(),
        rules,
        snapshot.locator,
    )?;
    let state = view.state();
    let utxos = UtxoMap::from_root(state.utxo().root());
    let key_registry = KeyRegistry::from_root(state.key_registry_root());
    let stakes = PosState::from_roots(
        state.validator_registry_root(),
        state.stake_state_root(),
        state.pending_exit_root(),
    )?;
    let reader = view.state_nodes();
    let historical = HistoricalAnchorState::new(
        snapshot.anchor,
        view.resolved(),
        &utxos,
        &key_registry,
        &stakes,
        &reader,
        &reader,
        &reader,
        &reader,
    )?;
    let profile = rules.at(snapshot.evaluation_height);
    let authorization = historical
        .authorization_context(
            rules,
            profile.execution_rules(),
            profile.stake_admission_policy(),
            profile
                .epoch_rules()
                .epoch_at_finalized_height(snapshot.evaluation_height),
        )
        .map_err(|source| RawWorkAuthorizationError::Unavailable {
            block_id: header.block_id(),
            source: Box::new(source),
        })?;
    let evidence_resolver = RocksEvidenceCommitteeResolver::new(
        snapshot.chain.store(),
        rules,
        snapshot.chain.genesis(),
        snapshot.evidence_state,
        snapshot.evaluation_height,
    )?;
    let mut checked = Vec::new();
    for transaction in body.transactions() {
        // The pool or an earlier block may have checked this payment under the same rules and
        // anchor; the check reads nothing else, so its answer stands.
        let payment = (transaction.body().transaction_type()
            == tenrai_traidag::TransactionType::Payment)
            .then(|| transaction.witness_id());
        if let Some(witness_id) = payment
            && snapshot.payments.passed(
                witness_id,
                authorization.payment_rules(),
                authorization.payment_anchor(),
            )
        {
            timed(Step::BlockPaymentRepeat, || ());
            continue;
        }
        let validate = || {
            authorization.validate_transaction_with_evidence(
                transaction,
                Some(EvidenceAdmission::VerifyWork(EvidenceVerificationContext {
                    rules,
                    genesis: snapshot.chain.genesis(),
                    evaluation_height: snapshot.evaluation_height,
                    resolver: &evidence_resolver,
                })),
            )
        };
        let validated = if payment.is_some() {
            timed(Step::BlockPayment, validate)
        } else {
            validate()
        };
        if let Err(source) = validated {
            return Err(if authorization_needs_local_recovery(&source) {
                RawWorkAuthorizationError::Unavailable {
                    block_id: header.block_id(),
                    source: Box::new(source),
                }
            } else {
                RawWorkAuthorizationError::Invalid {
                    block_id: header.block_id(),
                    transaction_id: transaction.transaction_id(),
                    source: Box::new(source),
                }
            });
        }
        if let Some(witness_id) = payment {
            snapshot.payments.note(
                witness_id,
                authorization.payment_rules(),
                authorization.payment_anchor(),
                None,
            );
        }
        checked.push(transaction);
    }
    // Transactions checked here first; their paths load before the cut runs them, as does the
    // path of the status record the cut that registers this block writes.
    let state = snapshot.evidence_state.state();
    snapshot.warm_ahead.request(
        &snapshot.chain,
        state,
        super::warm_paths::touched_by(checked),
    );
    snapshot
        .warm_ahead
        .request_blocks(&snapshot.chain, state, vec![header.block_id()]);
    Ok(())
}

fn authorization_needs_local_recovery(error: &AnchoredWorkAuthorizationError) -> bool {
    matches!(
        error,
        AnchoredWorkAuthorizationError::HistoricalState(_)
            | AnchoredWorkAuthorizationError::PaymentAnchor(_)
            | AnchoredWorkAuthorizationError::StakeAnchor(_)
            | AnchoredWorkAuthorizationError::Payment(
                PaymentError::Utxo(_) | PaymentError::KeyRegistry(_)
            )
            | AnchoredWorkAuthorizationError::Stake(
                StakeAdmissionError::Payment(PaymentError::Utxo(_) | PaymentError::KeyRegistry(_))
                    | StakeAdmissionError::PosState(_)
                    | StakeAdmissionError::Evidence(
                        tenrai_traidag::EvidenceVerificationError::Resolver(
                            tenrai_traidag::EvidenceCommitteeResolverError::Unavailable
                        )
                    )
            )
    )
}
