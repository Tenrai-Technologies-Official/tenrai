use super::*;
use tenrai_traidag::TransactionLimits;

impl CompactTransaction {
    pub(crate) fn require_mass(
        &self,
        weights: tenrai_traidag::TransactionMassRules,
    ) -> Result<(), CompactWorkError> {
        weights.validate().map_err(|_| CompactWorkError::Invalid)?;
        let body = &self.body;
        let expected = u64::from(self.wire_bytes)
            .checked_mul(weights.wire_byte_mass)
            .and_then(|mass| {
                mass.checked_add((body.inputs().len() as u64).checked_mul(weights.input_mass)?)
            })
            .and_then(|mass| {
                mass.checked_add((body.outputs().len() as u64).checked_mul(weights.output_mass)?)
            })
            .and_then(|mass| {
                mass.checked_add(
                    u64::from(self.signature_checks).checked_mul(weights.witness_mass)?,
                )
            })
            .and_then(|mass| {
                mass.checked_add(
                    (body.operation_length() as u64).checked_mul(weights.operation_byte_mass)?,
                )
            })
            .and_then(|mass| {
                mass.checked_add(
                    (body.payload().len() as u64).checked_mul(weights.payload_byte_mass)?,
                )
            })
            .ok_or(CompactWorkError::Invalid)?;
        if expected != self.mass {
            return Err(CompactWorkError::Invalid);
        }
        Ok(())
    }

    pub(super) fn encode_facts(&self, encoder: &mut Encoder) {
        encoder.hash384(self.witness_id);
        encoder.u32(self.wire_bytes);
        encoder.u64(self.mass);
        encoder.u32(self.witnesses);
        encoder.u32(self.signature_checks);
        encoder.u32(self.native_spends.len() as u32);
        for spend in &self.native_spends {
            encoder.u32(spend.input_index);
            encoder.length_prefixed(&spend.descriptor.canonical_bytes());
            encoder.u8(spend.branch.as_byte());
            encoder.length_prefixed(&spend.preimage);
        }
    }

    pub(super) fn decode_facts(
        body: TransactionBody,
        decoder: &mut Decoder<'_>,
        limits: TransactionLimits,
    ) -> Result<Self, CompactWorkError> {
        let witness_id = decoder.hash384()?;
        let wire_bytes = decoder.u32()?;
        let mass = decoder.u64()?;
        let witnesses = decoder.u32()?;
        let signature_checks = decoder.u32()?;
        let expected = body
            .inputs()
            .len()
            .checked_add(operation_authority_count(body.transaction_type()) as usize)
            .ok_or(CompactWorkError::Invalid)?;
        let minimum_wire = expected
            .checked_mul(MIN_WITNESS_BYTES)
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(body.canonical_bytes().len()))
            .ok_or(CompactWorkError::Invalid)?;
        if witnesses as usize != expected
            || wire_bytes as usize > limits.max_wire_bytes
            || (wire_bytes as usize) < minimum_wire
            || mass == 0
            || signature_checks > limits.max_signature_checks
            || signature_checks < witnesses
        {
            return Err(CompactWorkError::Invalid);
        }
        let native_count = decoder.u32()?;
        if native_count as usize > body.inputs().len() {
            return Err(CompactWorkError::Invalid);
        }
        if native_count != 0
            && body.protocol_version() < tenrai_primitives::NATIVE_LOCK_MIN_PROTOCOL_VERSION
        {
            return Err(CompactWorkError::Invalid);
        }
        let mut native_spends = Vec::with_capacity(native_count as usize);
        for _ in 0..native_count {
            let input_index = decoder.u32()?;
            if input_index as usize >= body.inputs().len()
                || native_spends
                    .last()
                    .is_some_and(|previous: &CompactNativeSpend| {
                        previous.input_index >= input_index
                    })
            {
                return Err(CompactWorkError::Invalid);
            }
            let length = decoder.u32()? as usize;
            if length > MAX_NATIVE_LOCK_DESCRIPTOR_BYTES {
                return Err(CompactWorkError::Invalid);
            }
            let descriptor = NativeLock::from_bytes(decoder.bytes(length)?)?;
            let branch = NativeBranch::from_byte(decoder.u8()?)?;
            let length = decoder.u32()? as usize;
            if length > MAX_NATIVE_PREIMAGE_BYTES {
                return Err(CompactWorkError::Invalid);
            }
            let preimage = decoder.bytes(length)?.to_vec();
            // A failed execution is still valid history. Retain the witness's canonical
            // shape without changing its original acceptance or execution outcome.
            let shape = match (descriptor, branch) {
                (NativeLock::Timelock { .. }, NativeBranch::Claim)
                | (NativeLock::Htlc { .. }, NativeBranch::Refund) => preimage.is_empty(),
                (NativeLock::Hashlock { .. }, NativeBranch::Claim) => !preimage.is_empty(),
                (NativeLock::Htlc { .. }, NativeBranch::Claim) => preimage.len() == 32,
                _ => false,
            };
            if !shape {
                return Err(CompactWorkError::Invalid);
            }
            native_spends.push(CompactNativeSpend {
                input_index,
                descriptor,
                branch,
                preimage,
            });
        }
        Ok(Self {
            body,
            witness_id,
            wire_bytes,
            mass,
            witnesses,
            signature_checks,
            native_spends,
        })
    }

    pub(crate) fn encode_record(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.length_prefixed(&self.body.canonical_bytes());
        self.encode_facts(&mut encoder);
        encoder.finish()
    }

    pub(crate) fn decode_record(
        bytes: &[u8],
        limits: TransactionLimits,
    ) -> Result<Self, CompactWorkError> {
        if bytes.len() > limits.max_wire_bytes.saturating_add(4096) {
            return Err(CompactWorkError::Invalid);
        }
        let mut decoder = Decoder::new(bytes);
        let length = decoder.u32()? as usize;
        if length > limits.max_wire_bytes {
            return Err(CompactWorkError::Invalid);
        }
        let mut body_input = Decoder::new(decoder.bytes(length)?);
        let body = TransactionBody::decode(&mut body_input, limits)?;
        body_input.ensure_finished()?;
        let tx = Self::decode_facts(body, &mut decoder, limits)?;
        decoder.ensure_finished()?;
        if tx.encode_record() != bytes {
            return Err(CompactWorkError::Invalid);
        }
        Ok(tx)
    }
}
