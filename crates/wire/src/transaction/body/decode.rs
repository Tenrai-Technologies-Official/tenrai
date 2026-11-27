use super::*;

impl TransactionBody {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        protocol_version: u16,
        chain_id: Hash384,
        rules_hash: Hash384,
        transaction_type: TransactionType,
        valid_from_height: u64,
        valid_until_height: u64,
        inputs: Vec<OutPoint>,
        outputs: Vec<TxOutput>,
        operation: Option<NativeOperation>,
        limits: TransactionLimits,
    ) -> Result<Self, TransactionError> {
        Self::with_payload(
            protocol_version,
            chain_id,
            rules_hash,
            transaction_type,
            valid_from_height,
            valid_until_height,
            inputs,
            outputs,
            OpaquePayload::empty(),
            operation,
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_payload(
        protocol_version: u16,
        chain_id: Hash384,
        rules_hash: Hash384,
        transaction_type: TransactionType,
        valid_from_height: u64,
        valid_until_height: u64,
        inputs: Vec<OutPoint>,
        outputs: Vec<TxOutput>,
        payload: OpaquePayload,
        operation: Option<NativeOperation>,
        limits: TransactionLimits,
    ) -> Result<Self, TransactionError> {
        let body = Self {
            protocol_version,
            chain_id,
            rules_hash,
            transaction_type,
            valid_from_height,
            valid_until_height,
            inputs,
            outputs,
            payload,
            operation,
        };
        body.validate_against(limits)?;
        Ok(body)
    }

    pub fn decode(
        decoder: &mut Decoder<'_>,
        limits: TransactionLimits,
    ) -> Result<Self, TransactionError> {
        let protocol_version = decoder.u16()?;
        let chain_id = decoder.hash384()?;
        let rules_hash = decoder.hash384()?;
        let transaction_type = TransactionType::from_byte(decoder.u8()?)?;
        let valid_from_height = decoder.u64()?;
        let valid_until_height = decoder.u64()?;
        let inputs = decode_inputs(decoder, limits)?;
        let outputs = decode_outputs(decoder, limits)?;
        let payload = OpaquePayload::decode(decoder)?;
        let operation_length =
            usize::try_from(decoder.u32()?).map_err(|_| TransactionError::OperationTooLarge)?;
        if operation_length > limits.max_operation_bytes {
            return Err(TransactionError::OperationTooLarge);
        }
        let operation =
            NativeOperation::decode(transaction_type, decoder.bytes(operation_length)?)?;
        Self::with_payload(
            protocol_version,
            chain_id,
            rules_hash,
            transaction_type,
            valid_from_height,
            valid_until_height,
            inputs,
            outputs,
            payload,
            operation,
            limits,
        )
    }

    pub fn encode(&self, encoder: &mut Encoder) {
        encoder.u16(self.protocol_version);
        encoder.hash384(self.chain_id);
        encoder.hash384(self.rules_hash);
        encoder.u8(self.transaction_type as u8);
        encoder.u64(self.valid_from_height);
        encoder.u64(self.valid_until_height);
        encoder.u32(u32::try_from(self.inputs.len()).expect("validated input count"));
        for input in &self.inputs {
            input.encode(encoder);
        }
        encoder.u32(u32::try_from(self.outputs.len()).expect("validated output count"));
        for output in &self.outputs {
            output.encode(encoder);
        }
        self.payload.encode(encoder);
        let operation = self.operation_bytes();
        encoder.length_prefixed(&operation);
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        self.encode(&mut encoder);
        encoder.finish()
    }

    pub fn transaction_id(&self) -> Hash384 {
        let bytes = self.canonical_bytes();
        sha384_domain_hash(TX_ID_DOMAIN, &[&bytes])
    }

    pub fn spend_message(
        &self,
        input_index: u32,
        anchor_input_amount: u128,
        anchor_input_lock: SpendLock,
    ) -> Result<Hash384, TransactionError> {
        let input_index =
            usize::try_from(input_index).map_err(|_| TransactionError::InvalidInputIndex)?;
        if input_index >= self.inputs.len() {
            return Err(TransactionError::InvalidInputIndex);
        }
        let transaction_id = self.transaction_id();
        Ok(sha384_domain_hash(
            SPEND_DOMAIN,
            &[
                self.chain_id.as_bytes(),
                &self.protocol_version.to_be_bytes(),
                transaction_id.as_bytes(),
                &(input_index as u32).to_be_bytes(),
                &anchor_input_amount.to_be_bytes(),
                anchor_input_lock.as_bytes(),
            ],
        ))
    }

    pub fn operation_authorization_message(&self, role: u8) -> Hash384 {
        let transaction_id = self.transaction_id();
        sha384_domain_hash(
            OPERATION_AUTH_DOMAIN,
            &[
                self.chain_id.as_bytes(),
                &self.protocol_version.to_be_bytes(),
                transaction_id.as_bytes(),
                &[role],
            ],
        )
    }

    pub fn proof_of_possession_message(&self) -> Hash384 {
        let transaction_id = self.transaction_id();
        sha384_domain_hash(
            PROOF_OF_POSSESSION_DOMAIN,
            &[
                self.chain_id.as_bytes(),
                &self.protocol_version.to_be_bytes(),
                transaction_id.as_bytes(),
                &[2],
            ],
        )
    }

    pub fn validator_heartbeat_message(&self) -> Hash384 {
        let transaction_id = self.transaction_id();
        sha384_domain_hash(
            VALIDATOR_HEARTBEAT_DOMAIN,
            &[
                self.chain_id.as_bytes(),
                &self.protocol_version.to_be_bytes(),
                transaction_id.as_bytes(),
            ],
        )
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub const fn rules_hash(&self) -> Hash384 {
        self.rules_hash
    }

    pub const fn transaction_type(&self) -> TransactionType {
        self.transaction_type
    }

    pub const fn valid_from_height(&self) -> u64 {
        self.valid_from_height
    }

    pub const fn valid_until_height(&self) -> u64 {
        self.valid_until_height
    }

    pub fn inputs(&self) -> &[OutPoint] {
        &self.inputs
    }

    pub fn outputs(&self) -> &[TxOutput] {
        &self.outputs
    }

    pub const fn payload(&self) -> &OpaquePayload {
        &self.payload
    }

    pub fn operation(&self) -> Option<&NativeOperation> {
        self.operation.as_ref()
    }

    pub const fn embedded_signature_checks(&self) -> u32 {
        match self.operation.as_ref() {
            Some(operation) => operation.embedded_signature_checks(),
            None => 0,
        }
    }

    /// Canonical operation bytes, excluding the body length prefix.
    pub fn operation_length(&self) -> usize {
        self.operation.as_ref().map_or(0, |operation| {
            operation
                .encoded_length()
                .expect("validated operation length")
        })
    }

    pub(crate) fn validate_against(
        &self,
        limits: TransactionLimits,
    ) -> Result<(), TransactionError> {
        if self.rules_hash == Hash384::ZERO {
            return Err(TransactionError::ZeroRulesHash);
        }
        if self.valid_until_height < self.valid_from_height {
            return Err(TransactionError::EmptyValidityInterval);
        }
        if self.valid_until_height - self.valid_from_height > MAX_TRANSACTION_VALIDITY_CUTS {
            return Err(TransactionError::ValidityWindowTooLong);
        }
        if self.inputs.is_empty() {
            return Err(TransactionError::NoInputs);
        }
        let max_inputs =
            usize::try_from(limits.max_inputs).map_err(|_| TransactionError::TooManyInputs)?;
        let max_outputs =
            usize::try_from(limits.max_outputs).map_err(|_| TransactionError::TooManyOutputs)?;
        if self.inputs.len() > max_inputs {
            return Err(TransactionError::TooManyInputs);
        }
        if self.outputs.len() > max_outputs {
            return Err(TransactionError::TooManyOutputs);
        }
        if self.outputs.iter().any(|output| output.amount == 0) {
            return Err(TransactionError::ZeroOutput);
        }
        if self.protocol_version < super::super::NATIVE_LOCK_MIN_PROTOCOL_VERSION
            && self.outputs.iter().any(|output| {
                output.lock.auth_profile() == tenrai_primitives::AuthProfile::NativeV1
            })
        {
            return Err(TransactionError::NativeLocksUnavailable);
        }
        // Native conditions are UTXO locks. PoS owner and reward records do not carry
        // the descriptor needed to enforce or recover them.
        if self
            .operation
            .as_ref()
            .is_some_and(|operation| match operation {
                NativeOperation::Register {
                    owner_lock,
                    reward_lock,
                    ..
                }
                | NativeOperation::Bond {
                    owner_lock,
                    reward_lock,
                    ..
                } => {
                    owner_lock.auth_profile() == tenrai_primitives::AuthProfile::NativeV1
                        || reward_lock.auth_profile() == tenrai_primitives::AuthProfile::NativeV1
                }
                NativeOperation::RewardLock {
                    new_reward_lock, ..
                } => new_reward_lock.auth_profile() == tenrai_primitives::AuthProfile::NativeV1,
                _ => false,
            })
        {
            return Err(TransactionError::InvalidOperation);
        }
        if self.transaction_type != TransactionType::Payment && !self.payload.is_empty() {
            return Err(TransactionError::NativePayload);
        }
        // Everything an ENTER takes becomes notes and fee; a transparent output would let the
        // proof's entered amount differ from what leaves the transparent side.
        if self.transaction_type == TransactionType::PrivateEnter && !self.outputs.is_empty() {
            return Err(TransactionError::InvalidOperation);
        }
        let mut seen = BTreeSet::new();
        if self.inputs.iter().any(|input| !seen.insert(*input)) {
            return Err(TransactionError::DuplicateInput);
        }
        if !self.inputs.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(TransactionError::InputOrder);
        }
        match (self.transaction_type, self.operation.as_ref()) {
            (TransactionType::Payment, None) => {}
            (TransactionType::Payment, Some(_)) => return Err(TransactionError::PaymentOperation),
            (kind, Some(operation)) if kind == operation.transaction_type() => {
                operation.validate(limits)?
            }
            _ => return Err(TransactionError::InvalidOperation),
        }
        Ok(())
    }

    pub(super) fn operation_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        if let Some(operation) = &self.operation {
            operation.encode(&mut encoder);
        }
        encoder.finish()
    }
}

pub fn operation_authority_count(transaction_type: TransactionType) -> u32 {
    match transaction_type {
        TransactionType::Payment
        | TransactionType::Evidence
        | TransactionType::PrivateEnter
        | TransactionType::PrivateRegister => 0,
        TransactionType::Register | TransactionType::Rotate | TransactionType::Endpoint => 2,
        TransactionType::Bond
        | TransactionType::Exit
        | TransactionType::Unbond
        | TransactionType::Withdraw
        | TransactionType::RewardLock
        | TransactionType::Heartbeat
        | TransactionType::Commission => 1,
    }
}

fn decode_inputs(
    decoder: &mut Decoder<'_>,
    limits: TransactionLimits,
) -> Result<Vec<OutPoint>, TransactionError> {
    let count = decoder.u32()?;
    if count == 0 {
        return Err(TransactionError::NoInputs);
    }
    if count > limits.max_inputs {
        return Err(TransactionError::TooManyInputs);
    }
    let count = usize::try_from(count).map_err(|_| TransactionError::TooManyInputs)?;
    if count > decoder.remaining() / (48 + 4) {
        return Err(TransactionError::NonCanonicalEncoding);
    }
    let mut inputs = Vec::with_capacity(count);
    for _ in 0..count {
        inputs.push(OutPoint::decode(decoder)?);
    }
    Ok(inputs)
}

fn decode_outputs(
    decoder: &mut Decoder<'_>,
    limits: TransactionLimits,
) -> Result<Vec<TxOutput>, TransactionError> {
    let count = decoder.u32()?;
    if count > limits.max_outputs {
        return Err(TransactionError::TooManyOutputs);
    }
    let count = usize::try_from(count).map_err(|_| TransactionError::TooManyOutputs)?;
    if count > decoder.remaining() / (16 + tenrai_primitives::SPEND_LOCK_BYTES) {
        return Err(TransactionError::NonCanonicalEncoding);
    }
    let mut outputs = Vec::with_capacity(count);
    for _ in 0..count {
        outputs.push(TxOutput::decode(decoder)?);
    }
    Ok(outputs)
}

pub(super) fn decode_lock(decoder: &mut Decoder<'_>) -> Result<SpendLock, TransactionError> {
    SpendLock::from_bytes(decoder.fixed()?).map_err(|_| TransactionError::InvalidLock)
}
