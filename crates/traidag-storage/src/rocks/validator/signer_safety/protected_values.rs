//! The two protected values and their view cursor form one durable recovery record.

use super::*;
use crate::{AvailabilitySignerSafetyStoreError, AvailabilityViewRetention};
use std::collections::BTreeSet;
use tenrai_traidag::{
    ActiveCommittee, Certificate, CertificateError, ProposalEnvelope, ProposalEnvelopeError,
    ProposalEnvelopeLimits, ProposalError, nil_value,
};

mod codec;
use codec::*;

const VALUES_KEY_DOMAIN: &[u8] = b"TRAI_FINALITY_PROTECTED_VALUES_V1";
const MAX_PROTECTED_VALUES: usize = 2;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectedRoundValueProof {
    context: RoundContext,
    previous_cut_id: Hash384,
    envelope: ProposalEnvelope,
    prevote: Certificate,
}

#[derive(Debug, Error)]
pub enum ProtectedRoundValueStoreError {
    #[error(transparent)]
    Journal(#[from] SignerSafetyStoreError),
    #[error(transparent)]
    Availability(#[from] AvailabilitySignerSafetyStoreError),
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Rocks(#[from] rocksdb::Error),
    #[error(transparent)]
    Envelope(#[from] ProposalEnvelopeError),
    #[error(transparent)]
    Proposal(#[from] ProposalError),
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    #[error("protected finality proof belongs to another round or predecessor")]
    WrongContext,
    #[error("a protected finality value has no complete quorum proof")]
    MissingProof,
    #[error("protected finality record is malformed")]
    MalformedRecord,
    #[error("protected finality record exceeds its fixed limits")]
    Limit,
    #[error("protected finality checkpoint would regress durable signing state")]
    Regression,
}

impl ProtectedRoundValueProof {
    /// Verifies the signed recovery proof. The caller must also execute/validate its proposal.
    pub fn new(
        context: RoundContext,
        previous_cut_id: Hash384,
        committee: &ActiveCommittee,
        envelope: ProposalEnvelope,
        prevote: Certificate,
        limits: ProposalEnvelopeLimits,
    ) -> Result<Self, ProtectedRoundValueStoreError> {
        let body = envelope.proposal().body();
        let commitment = envelope.candidate().commitment();
        if body.chain_id() != context.chain_id()
            || body.protocol_version() != context.protocol_version()
            || body.height() != context.height()
            || body.validator_set_id() != committee.validator_set_id()
            || commitment.chain_id() != context.chain_id()
            || commitment.protocol_version() != context.protocol_version()
            || commitment.height() != context.height()
            || commitment.validator_set_id() != committee.validator_set_id()
            || commitment.previous_cut_id() != previous_cut_id
            || body.candidate_id() == nil_value()
        {
            return Err(ProtectedRoundValueStoreError::WrongContext);
        }
        let encoded = envelope.encode()?;
        if encoded.len() > limits.max_encoded_bytes()?
            || ProposalEnvelope::from_bytes(&encoded, limits)? != envelope
        {
            return Err(ProtectedRoundValueStoreError::MalformedRecord);
        }
        envelope.proposal().verify_member_signature(committee)?;
        envelope
            .proposal()
            .verify_polc(committee, envelope.polc())?;
        prevote.verify_expected(
            committee,
            VoteBody::new(
                context.chain_id(),
                context.protocol_version(),
                committee.validator_set_id(),
                context.height(),
                body.view(),
                VotePhase::Prevote,
                body.candidate_id(),
            ),
        )?;
        if prevote.encode().len() > limits.max_polc_bytes()
            || prevote.signatures().len() > limits.max_polc_signers() as usize
        {
            return Err(ProtectedRoundValueStoreError::Limit);
        }
        Ok(Self {
            context,
            previous_cut_id,
            envelope,
            prevote,
        })
    }

    pub const fn context(&self) -> RoundContext {
        self.context
    }
    pub const fn previous_cut_id(&self) -> Hash384 {
        self.previous_cut_id
    }
    pub fn envelope(&self) -> &ProposalEnvelope {
        &self.envelope
    }
    pub fn prevote(&self) -> &Certificate {
        &self.prevote
    }

    fn reference(&self) -> (u64, Hash384) {
        (
            self.prevote.body().view(),
            self.prevote.body().value_digest(),
        )
    }
}

impl TraiDagStore {
    /// Syncs the cursor and all protected proposal/QC data before signing or pruning depends on it.
    pub fn store_round_recovery_with_values(
        &self,
        signer_index: u32,
        state: &RoundRecoveryState,
        previous_cut_id: Hash384,
        proofs: &[ProtectedRoundValueProof],
        limits: ProposalEnvelopeLimits,
    ) -> Result<(), ProtectedRoundValueStoreError> {
        self.store_round_recovery_with_availability(
            signer_index,
            state,
            previous_cut_id,
            proofs,
            limits,
            None,
        )
    }

    /// Commits the round proofs and the availability signing floor with one WAL sync.
    pub fn store_round_recovery_with_availability(
        &self,
        signer_index: u32,
        state: &RoundRecoveryState,
        previous_cut_id: Hash384,
        proofs: &[ProtectedRoundValueProof],
        limits: ProposalEnvelopeLimits,
        retention: Option<AvailabilityViewRetention>,
    ) -> Result<(), ProtectedRoundValueStoreError> {
        if state.context().chain_id() != self.identity.chain_id() {
            return Err(ProtectedRoundValueStoreError::WrongContext);
        }
        validate_references(state, previous_cut_id, proofs)?;
        let recovery = round_recovery_record(state)?;
        let values = encode_values(state, previous_cut_id, proofs, limits)?;
        // Availability retention takes these locks in the same order.
        let _availability_guard = if let Some(retention) = retention {
            if retention.round_context(self)? != state.context()
                || retention.context.predecessor_cut_id() != previous_cut_id
            {
                return Err(ProtectedRoundValueStoreError::WrongContext);
            }
            Some(
                self.availability_journal_lock
                    .lock()
                    .map_err(|_| AvailabilitySignerSafetyStoreError::LockPoisoned)?,
            )
        } else {
            None
        };
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| SignerSafetyStoreError::LockPoisoned)?;
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let recovery_key = round_recovery_key(signer_index, self.identity.chain_id());
        let previous_values = self
            .db
            .get_cf(&column, values_key(signer_index, self.identity.chain_id()))?;
        if let Some(old) = self.db.get_cf(&column, &recovery_key)? {
            let old = decode_round_recovery(&old)?;
            check_monotonic(&old, state)?;
            // A certified successor replaces the closed round's payload.
            // Keep the predecessor and bounded proof references for the open round.
            if old.context().height() == state.context().height() {
                if let Some(values) = &previous_values {
                    let (bound, predecessor) = values_header(values, limits)?;
                    if bound != old || predecessor != previous_cut_id {
                        return Err(ProtectedRoundValueStoreError::WrongContext);
                    }
                } else if !references(&old).is_empty() {
                    return Err(ProtectedRoundValueStoreError::MissingProof);
                }
            }
        } else if previous_values.is_some() {
            return Err(ProtectedRoundValueStoreError::MalformedRecord);
        }
        let mut batch = WriteBatch::default();
        batch.put_cf(&column, recovery_key, recovery);
        if previous_values.as_deref() != Some(values.as_slice()) {
            batch.put_cf(
                &column,
                values_key(signer_index, self.identity.chain_id()),
                values,
            );
        }
        if let Some(retention) = retention {
            self.stage_availability_view_floor(&mut batch, signer_index, state, retention)?;
        }
        // Even identical visible bytes need a successful barrier: a preceding sync may
        // have failed after RocksDB applied its batch in memory.
        self.write_sync(batch)?;
        Ok(())
    }

    /// Loads only the current round's proofs; old-height state cannot authorize a new round.
    pub fn protected_round_values(
        &self,
        signer_index: u32,
        context: RoundContext,
        previous_cut_id: Hash384,
        committee: &ActiveCommittee,
        limits: ProposalEnvelopeLimits,
    ) -> Result<Vec<ProtectedRoundValueProof>, ProtectedRoundValueStoreError> {
        if context.chain_id() != self.identity.chain_id() {
            return Err(ProtectedRoundValueStoreError::WrongContext);
        }
        let _guard = self
            .validator_journal_lock
            .lock()
            .map_err(|_| SignerSafetyStoreError::LockPoisoned)?;
        let column = self.cf(schema::CF_SIGNER_SAFETY)?;
        let Some(recovery) = self.db.get_cf(
            &column,
            round_recovery_key(signer_index, self.identity.chain_id()),
        )?
        else {
            return Ok(Vec::new());
        };
        let state = decode_round_recovery(&recovery)?;
        if state.context().chain_id() != self.identity.chain_id() {
            return Err(ProtectedRoundValueStoreError::MalformedRecord);
        }
        if state.context() != context {
            return Ok(Vec::new());
        }
        if state.validator_set_id() != committee.validator_set_id() {
            return Err(ProtectedRoundValueStoreError::WrongContext);
        }
        let Some(bytes) = self
            .db
            .get_cf(&column, values_key(signer_index, self.identity.chain_id()))?
        else {
            return if references(&state).is_empty() {
                Ok(Vec::new())
            } else {
                Err(ProtectedRoundValueStoreError::MissingProof)
            };
        };
        let (stored, predecessor, proofs) = decode_values(&bytes, committee, limits)?;
        if stored != state || predecessor != previous_cut_id {
            return Err(ProtectedRoundValueStoreError::WrongContext);
        }
        validate_references(&state, previous_cut_id, &proofs)?;
        Ok(proofs)
    }
}

fn references(state: &RoundRecoveryState) -> BTreeSet<(u64, Hash384)> {
    state
        .locked()
        .map(|v| (v.view(), v.value_digest()))
        .into_iter()
        .chain(state.valid().map(|v| (v.view(), v.value_digest())))
        .collect()
}

fn validate_references(
    state: &RoundRecoveryState,
    previous_cut_id: Hash384,
    proofs: &[ProtectedRoundValueProof],
) -> Result<(), ProtectedRoundValueStoreError> {
    let wanted = references(state);
    if proofs.len() > MAX_PROTECTED_VALUES {
        return Err(ProtectedRoundValueStoreError::Limit);
    }
    if wanted
        .iter()
        .any(|(view, digest)| *view > state.view() || *digest == nil_value())
    {
        return Err(ProtectedRoundValueStoreError::WrongContext);
    }
    if let Some(lock) = state.locked()
        && state.valid().is_none_or(|valid| {
            valid.view() < lock.view()
                || (valid.view() == lock.view() && valid.value_digest() != lock.value_digest())
        })
    {
        return Err(ProtectedRoundValueStoreError::WrongContext);
    }
    let mut found = BTreeSet::new();
    for proof in proofs {
        if proof.context != state.context()
            || proof.previous_cut_id != previous_cut_id
            || proof.prevote.body().validator_set_id() != state.validator_set_id()
            || !found.insert(proof.reference())
        {
            return Err(ProtectedRoundValueStoreError::WrongContext);
        }
    }
    if wanted != found {
        return Err(ProtectedRoundValueStoreError::MissingProof);
    }
    Ok(())
}

fn check_monotonic(
    old: &RoundRecoveryState,
    next: &RoundRecoveryState,
) -> Result<(), ProtectedRoundValueStoreError> {
    if next.context().chain_id() != old.context().chain_id()
        || next.context().height() < old.context().height()
    {
        return Err(ProtectedRoundValueStoreError::Regression);
    }
    if next.context().height() != old.context().height() {
        return Ok(());
    }
    if next.context() != old.context()
        || next.validator_set_id() != old.validator_set_id()
        || next.view() < old.view()
    {
        return Err(ProtectedRoundValueStoreError::Regression);
    }
    for (before, after) in [
        (
            old.locked().map(|v| (v.view(), v.value_digest())),
            next.locked().map(|v| (v.view(), v.value_digest())),
        ),
        (
            old.valid().map(|v| (v.view(), v.value_digest())),
            next.valid().map(|v| (v.view(), v.value_digest())),
        ),
    ] {
        if let Some(before) = before
            && after
                .is_none_or(|after| after.0 < before.0 || (after.0 == before.0 && after != before))
        {
            return Err(ProtectedRoundValueStoreError::Regression);
        }
    }
    Ok(())
}

fn values_key(signer: u32, chain_id: Hash384) -> [u8; 48] {
    *sha384_domain_hash(
        VALUES_KEY_DOMAIN,
        &[chain_id.as_bytes(), &signer.to_be_bytes()],
    )
    .as_bytes()
}

#[cfg(test)]
mod tests;
