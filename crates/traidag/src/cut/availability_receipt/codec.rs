use super::*;

impl AvailabilityVote {
    pub fn sign(
        body: AvailabilityVoteBody,
        signer_index: u32,
        key: &MlDsa65KeygenSeed,
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<Self, AvailabilityVoteError> {
        let signature = key.sign(
            body.signable().as_bytes(),
            AVAILABILITY_VOTE_CONTEXT,
            signing_randomness,
        )?;
        Ok(Self {
            body,
            signer_index,
            signature: signature.to_bytes(),
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AvailabilityVoteError> {
        let bytes: &[u8; AVAILABILITY_VOTE_BYTES] = bytes
            .try_into()
            .map_err(|_| AvailabilityVoteError::NonCanonicalEncoding)?;
        let body = AvailabilityVoteBody::from_bytes(&bytes[..AVAILABILITY_VOTE_BODY_BYTES])?;
        let signer_index = u32::from_be_bytes(
            bytes[AVAILABILITY_VOTE_BODY_BYTES..AVAILABILITY_VOTE_BODY_BYTES + 4]
                .try_into()
                .expect("fixed availability vote index length"),
        );
        let signature = bytes[AVAILABILITY_VOTE_BODY_BYTES + 4..]
            .try_into()
            .expect("fixed availability vote signature length");
        Ok(Self {
            body,
            signer_index,
            signature,
        })
    }

    pub fn encode(&self) -> [u8; AVAILABILITY_VOTE_BYTES] {
        let mut bytes = [0; AVAILABILITY_VOTE_BYTES];
        bytes[..AVAILABILITY_VOTE_BODY_BYTES].copy_from_slice(&self.body.encode());
        bytes[AVAILABILITY_VOTE_BODY_BYTES..AVAILABILITY_VOTE_BODY_BYTES + 4]
            .copy_from_slice(&self.signer_index.to_be_bytes());
        bytes[AVAILABILITY_VOTE_BODY_BYTES + 4..].copy_from_slice(&self.signature);
        bytes
    }

    pub fn verify(&self, committee: &ActiveCommittee) -> Result<(), AvailabilityVoteError> {
        verify_mldsa_signature(
            committee,
            self.body.validator_set_id(),
            self.signer_index,
            self.body.signable(),
            AVAILABILITY_VOTE_CONTEXT,
            &self.signature,
        )
        .map_err(map_vote_error)
    }

    pub const fn body(&self) -> AvailabilityVoteBody {
        self.body
    }

    pub const fn signer_index(&self) -> u32 {
        self.signer_index
    }
}

impl AvailabilityCertificate {
    pub fn new(
        body: AvailabilityVoteBody,
        signatures: Vec<AvailabilityCertificateSignature>,
    ) -> Result<Self, AvailabilityCertificateError> {
        if body.phase() != AvailabilityVotePhase::Precommit {
            return Err(AvailabilityCertificateError::WrongPhase);
        }
        if signatures.is_empty() {
            return Err(AvailabilityCertificateError::Empty);
        }
        if u32::try_from(signatures.len()).is_err() {
            return Err(AvailabilityCertificateError::TooManySigners);
        }
        validate_weighted_signature_order(&signatures).map_err(map_weighted_error)?;
        Ok(Self { body, signatures })
    }

    pub fn from_votes(votes: Vec<AvailabilityVote>) -> Result<Self, AvailabilityCertificateError> {
        let Some(first) = votes.first() else {
            return Err(AvailabilityCertificateError::Empty);
        };
        let body = first.body();
        let signatures = votes
            .into_iter()
            .map(|vote| {
                if vote.body() != body {
                    return Err(AvailabilityCertificateError::VoteBodyMismatch);
                }
                Ok(AvailabilityCertificateSignature {
                    signer_index: vote.signer_index,
                    signature: vote.signature,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(body, signatures)
    }

    pub fn from_bytes(
        bytes: &[u8],
        max_signers: u32,
    ) -> Result<Self, AvailabilityCertificateError> {
        if bytes.len() < AVAILABILITY_VOTE_BODY_BYTES + 4 {
            return Err(AvailabilityCertificateError::NonCanonicalEncoding);
        }
        let body = AvailabilityVoteBody::from_bytes(&bytes[..AVAILABILITY_VOTE_BODY_BYTES])
            .map_err(|_| AvailabilityCertificateError::NonCanonicalEncoding)?;
        let mut decoder = Decoder::new(&bytes[AVAILABILITY_VOTE_BODY_BYTES..]);
        let signer_count = decoder
            .u32()
            .map_err(|_| AvailabilityCertificateError::NonCanonicalEncoding)?;
        if signer_count > max_signers {
            return Err(AvailabilityCertificateError::TooManySigners);
        }
        let expected = usize::try_from(signer_count)
            .ok()
            .and_then(|count| count.checked_mul(4 + ML_DSA65_SIGNATURE_BYTES))
            .and_then(|size| size.checked_add(4))
            .ok_or(AvailabilityCertificateError::NonCanonicalEncoding)?;
        if expected != bytes.len() - AVAILABILITY_VOTE_BODY_BYTES {
            return Err(AvailabilityCertificateError::NonCanonicalEncoding);
        }

        let mut signatures = Vec::with_capacity(
            usize::try_from(signer_count)
                .map_err(|_| AvailabilityCertificateError::TooManySigners)?,
        );
        for _ in 0..signer_count {
            signatures.push(AvailabilityCertificateSignature {
                signer_index: decoder
                    .u32()
                    .map_err(|_| AvailabilityCertificateError::NonCanonicalEncoding)?,
                signature: decoder
                    .fixed()
                    .map_err(|_| AvailabilityCertificateError::NonCanonicalEncoding)?,
            });
        }
        decoder
            .ensure_finished()
            .map_err(|_| AvailabilityCertificateError::NonCanonicalEncoding)?;
        Self::new(body, signatures)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            AVAILABILITY_VOTE_BODY_BYTES
                + 4
                + self.signatures.len() * (4 + ML_DSA65_SIGNATURE_BYTES),
        );
        bytes.extend_from_slice(&self.body.encode());
        bytes.extend_from_slice(
            &u32::try_from(self.signatures.len())
                .expect("validated availability certificate signer count")
                .to_be_bytes(),
        );
        for signature in &self.signatures {
            bytes.extend_from_slice(&signature.signer_index.to_be_bytes());
            bytes.extend_from_slice(&signature.signature);
        }
        bytes
    }

    /// Identifies the exact availability certificate.
    pub fn id(&self) -> Hash384 {
        sha384_domain_hash(AVAILABILITY_CERTIFICATE_DOMAIN, &[&self.encode()])
    }

    pub fn verify(&self, committee: &ActiveCommittee) -> Result<(), AvailabilityCertificateError> {
        verify_weighted_mldsa_signatures(
            committee,
            self.body.validator_set_id(),
            self.body.signable(),
            AVAILABILITY_VOTE_CONTEXT,
            &self.signatures,
        )
        .map_err(map_weighted_error)
    }

    pub fn verify_expected(
        &self,
        committee: &ActiveCommittee,
        expected: AvailabilityVoteBody,
    ) -> Result<(), AvailabilityCertificateError> {
        if self.body != expected {
            return Err(AvailabilityCertificateError::UnexpectedVoteBody);
        }
        self.verify(committee)
    }

    pub const fn body(&self) -> AvailabilityVoteBody {
        self.body
    }

    pub fn signatures(&self) -> &[AvailabilityCertificateSignature] {
        &self.signatures
    }
}

pub fn availability_nil_value() -> Hash384 {
    sha384_domain_hash(AVAILABILITY_NIL_DOMAIN, &[])
}

pub(super) fn validate_context(
    context: AvailabilityOutcomeContext,
) -> Result<(), AvailabilityOutcomeError> {
    if context.chain_id == Hash384::ZERO {
        return Err(AvailabilityOutcomeError::ZeroChainId);
    }
    if context.params_hash == Hash384::ZERO {
        return Err(AvailabilityOutcomeError::ZeroParamsHash);
    }
    if context.predecessor_cut_id == Hash384::ZERO {
        return Err(AvailabilityOutcomeError::ZeroPredecessorCut);
    }
    if context.predecessor_state_root == Hash384::ZERO {
        return Err(AvailabilityOutcomeError::ZeroPredecessorState);
    }
    if context.predecessor_availability_queue_root == Hash384::ZERO {
        return Err(AvailabilityOutcomeError::ZeroPredecessorQueue);
    }
    if context.validator_set_id == Hash384::ZERO {
        return Err(AvailabilityOutcomeError::ZeroValidatorSet);
    }
    if context
        .predecessor_height
        .checked_add(1)
        .filter(|height| *height == context.target_height)
        .is_none()
    {
        return Err(AvailabilityOutcomeError::TargetHeight);
    }
    Ok(())
}

pub(super) fn descriptor_key(
    descriptor: AvailabilityDescriptor,
) -> (u64, u64, Hash384, Hash384, Hash384) {
    (
        descriptor.anchor_height(),
        descriptor.registration_not_before(),
        descriptor.work_ref(),
        descriptor.registration_profile_id(),
        descriptor.block_id(),
    )
}

pub(super) fn encode_context(encoder: &mut Encoder, context: AvailabilityOutcomeContext) {
    encoder.hash384(context.chain_id);
    encoder.u16(context.protocol_version);
    encoder.hash384(context.params_hash);
    encoder.u64(context.predecessor_height);
    encoder.hash384(context.predecessor_cut_id);
    encoder.hash384(context.predecessor_state_root);
    encoder.hash384(context.predecessor_availability_queue_root);
    encoder.hash384(context.validator_set_id);
    encoder.u64(context.target_height);
}

impl WeightedSignature for AvailabilityCertificateSignature {
    fn signer_index(&self) -> u32 {
        self.signer_index
    }

    fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }
}

fn map_vote_error(error: WeightedSignatureError) -> AvailabilityVoteError {
    match error {
        WeightedSignatureError::ValidatorSetMismatch => AvailabilityVoteError::ValidatorSetMismatch,
        WeightedSignatureError::UnknownSigner => AvailabilityVoteError::UnknownSigner,
        WeightedSignatureError::Signature => AvailabilityVoteError::Signature,
        WeightedSignatureError::SignerOrder
        | WeightedSignatureError::TooManySigners
        | WeightedSignatureError::Arithmetic
        | WeightedSignatureError::InsufficientWeight => AvailabilityVoteError::Signature,
    }
}

pub(super) fn map_weighted_error(error: WeightedSignatureError) -> AvailabilityCertificateError {
    match error {
        WeightedSignatureError::ValidatorSetMismatch => {
            AvailabilityCertificateError::ValidatorSetMismatch
        }
        WeightedSignatureError::SignerOrder => AvailabilityCertificateError::SignerOrder,
        WeightedSignatureError::TooManySigners => AvailabilityCertificateError::TooManySigners,
        WeightedSignatureError::UnknownSigner => AvailabilityCertificateError::UnknownSigner,
        WeightedSignatureError::Signature => AvailabilityCertificateError::Signature,
        WeightedSignatureError::Arithmetic => AvailabilityCertificateError::Arithmetic,
        WeightedSignatureError::InsufficientWeight => {
            AvailabilityCertificateError::InsufficientWeight
        }
    }
}
