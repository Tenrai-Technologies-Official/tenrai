use super::*;

const VERSION: u8 = 1;
const MAX_RECOVERY_BYTES: usize = ROUND_RECOVERY_RECORD_FIXED_BYTES
    + MAX_ROUND_RECOVERY_PRIORITY_BYTES
    + MAX_ROUND_RECOVERY_LEADERS * (8 + 48);

pub(super) fn encode_values(
    state: &RoundRecoveryState,
    previous_cut_id: Hash384,
    proofs: &[ProtectedRoundValueProof],
    limits: ProposalEnvelopeLimits,
) -> Result<Vec<u8>, ProtectedRoundValueStoreError> {
    let recovery = round_recovery_record(state)?;
    let mut bytes = vec![VERSION];
    bytes.extend_from_slice(previous_cut_id.as_bytes());
    append_part(&mut bytes, &recovery, MAX_RECOVERY_BYTES)?;
    bytes.push(u8::try_from(proofs.len()).map_err(|_| ProtectedRoundValueStoreError::Limit)?);
    let mut sorted: Vec<_> = proofs.iter().collect();
    sorted.sort_by_key(|proof| proof.reference());
    for proof in sorted {
        append_part(
            &mut bytes,
            &proof.envelope.encode()?,
            limits.max_encoded_bytes()?,
        )?;
        append_part(&mut bytes, &proof.prevote.encode(), limits.max_polc_bytes())?;
    }
    if bytes.len() > maximum_record_bytes(limits)? {
        return Err(ProtectedRoundValueStoreError::Limit);
    }
    Ok(bytes)
}

pub(super) fn decode_values(
    bytes: &[u8],
    committee: &ActiveCommittee,
    limits: ProposalEnvelopeLimits,
) -> Result<
    (RoundRecoveryState, Hash384, Vec<ProtectedRoundValueProof>),
    ProtectedRoundValueStoreError,
> {
    if bytes.len() > maximum_record_bytes(limits)? {
        return Err(ProtectedRoundValueStoreError::Limit);
    }
    let mut offset = 0;
    if read_recovery_u8(bytes, &mut offset)? != VERSION {
        return Err(ProtectedRoundValueStoreError::MalformedRecord);
    }
    let predecessor = Hash384(read_recovery_array(bytes, &mut offset)?);
    let state = decode_round_recovery(take_part(bytes, &mut offset, MAX_RECOVERY_BYTES)?)?;
    let count = usize::from(read_recovery_u8(bytes, &mut offset)?);
    if count > MAX_PROTECTED_VALUES {
        return Err(ProtectedRoundValueStoreError::Limit);
    }
    let mut proofs = Vec::with_capacity(count);
    let mut previous = None;
    for _ in 0..count {
        let envelope = ProposalEnvelope::from_bytes(
            take_part(bytes, &mut offset, limits.max_encoded_bytes()?)?,
            limits,
        )?;
        let prevote = Certificate::from_bytes(
            take_part(bytes, &mut offset, limits.max_polc_bytes())?,
            limits.max_polc_signers(),
        )?;
        let proof = ProtectedRoundValueProof::new(
            state.context(),
            predecessor,
            committee,
            envelope,
            prevote,
            limits,
        )?;
        if previous.is_some_and(|before| before >= proof.reference()) {
            return Err(ProtectedRoundValueStoreError::MalformedRecord);
        }
        previous = Some(proof.reference());
        proofs.push(proof);
    }
    if offset != bytes.len() {
        return Err(ProtectedRoundValueStoreError::MalformedRecord);
    }
    Ok((state, predecessor, proofs))
}

/// Reads the bounded journal header without needing an old committee to verify its proofs.
pub(super) fn values_header(
    bytes: &[u8],
    limits: ProposalEnvelopeLimits,
) -> Result<(RoundRecoveryState, Hash384), ProtectedRoundValueStoreError> {
    if bytes.len() > maximum_record_bytes(limits)? {
        return Err(ProtectedRoundValueStoreError::Limit);
    }
    let mut offset = 0;
    if read_recovery_u8(bytes, &mut offset)? != VERSION {
        return Err(ProtectedRoundValueStoreError::MalformedRecord);
    }
    let previous = Hash384(read_recovery_array(bytes, &mut offset)?);
    let state = decode_round_recovery(take_part(bytes, &mut offset, MAX_RECOVERY_BYTES)?)?;
    let count = usize::from(read_recovery_u8(bytes, &mut offset)?);
    if count > MAX_PROTECTED_VALUES {
        return Err(ProtectedRoundValueStoreError::Limit);
    }
    for _ in 0..count {
        take_part(bytes, &mut offset, limits.max_encoded_bytes()?)?;
        take_part(bytes, &mut offset, limits.max_polc_bytes())?;
    }
    if offset != bytes.len() {
        return Err(ProtectedRoundValueStoreError::MalformedRecord);
    }
    Ok((state, previous))
}

fn maximum_record_bytes(
    limits: ProposalEnvelopeLimits,
) -> Result<usize, ProtectedRoundValueStoreError> {
    limits
        .max_encoded_bytes()?
        .checked_add(limits.max_polc_bytes())
        .and_then(|part| part.checked_add(8))
        .and_then(|part| part.checked_mul(MAX_PROTECTED_VALUES))
        .and_then(|parts| parts.checked_add(1 + 48 + 4 + MAX_RECOVERY_BYTES + 1))
        .ok_or(ProtectedRoundValueStoreError::Limit)
}

fn append_part(
    bytes: &mut Vec<u8>,
    value: &[u8],
    limit: usize,
) -> Result<(), ProtectedRoundValueStoreError> {
    if value.len() > limit {
        return Err(ProtectedRoundValueStoreError::Limit);
    }
    let length = u32::try_from(value.len()).map_err(|_| ProtectedRoundValueStoreError::Limit)?;
    let needed = value
        .len()
        .checked_add(4)
        .ok_or(ProtectedRoundValueStoreError::Limit)?;
    bytes
        .try_reserve(needed)
        .map_err(|_| ProtectedRoundValueStoreError::Limit)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

fn take_part<'a>(
    bytes: &'a [u8],
    offset: &mut usize,
    limit: usize,
) -> Result<&'a [u8], ProtectedRoundValueStoreError> {
    let length = usize::try_from(u32::from_be_bytes(read_recovery_array(bytes, offset)?))
        .map_err(|_| ProtectedRoundValueStoreError::Limit)?;
    if length > limit {
        return Err(ProtectedRoundValueStoreError::Limit);
    }
    let end = offset
        .checked_add(length)
        .ok_or(ProtectedRoundValueStoreError::MalformedRecord)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(ProtectedRoundValueStoreError::MalformedRecord)?;
    *offset = end;
    Ok(value)
}
