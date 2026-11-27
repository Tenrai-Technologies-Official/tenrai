use super::*;

impl ValidatorRecord {
    pub fn to_bytes(&self) -> [u8; VALIDATOR_RECORD_BYTES] {
        let mut encoder = Encoder::default();
        encoder.u16(VALIDATOR_RECORD_VERSION);
        encoder.hash384(self.validator_id);
        encoder.bytes(self.owner_lock.as_bytes());
        encoder.u64(self.owner_nonce);
        encoder.u64(self.consensus_key_version);
        encoder.u64(self.last_heartbeat_epoch);
        encoder.u64(self.eligible_after_epoch);
        encoder.u64(self.last_attendance_epoch);
        encoder.u64(self.jailed_until_epoch);
        encoder.u16(self.commission_bps);
        encoder.bytes(&self.consensus_public_key);
        encode_endpoint_slot(&self.endpoint, &mut encoder);
        encoder.hash384(self.self_bond_position_id);
        encoder.hash384(self.live_position_index_root);
        encoder.u32(self.live_position_count);
        encoder.u8(self.lifecycle as u8);
        encoder.u64(self.penalty_generation);
        encode_pending_key(self.pending_consensus_key.as_ref(), &mut encoder);
        encode_pending_commission(self.pending_commission, &mut encoder);
        encode_pending_endpoint(self.pending_endpoint.as_ref(), &mut encoder);
        encoder
            .finish()
            .try_into()
            .expect("fixed validator record encoding length")
    }

    pub fn validate(&self) -> Result<(), ValidatorRecordError> {
        if self.validator_id == Hash384::ZERO {
            return Err(ValidatorRecordError::ZeroValidatorId);
        }
        if self.self_bond_position_id == Hash384::ZERO {
            return Err(ValidatorRecordError::ZeroSelfBondPositionId);
        }
        if self.live_position_index_root == Hash384::ZERO {
            return Err(ValidatorRecordError::ZeroLivePositionIndexRoot);
        }
        if self.live_position_count == 0 {
            return Err(ValidatorRecordError::ZeroLivePositionCount);
        }
        if self.last_attendance_epoch == NO_ATTENDANCE_EPOCH && self.jailed_until_epoch != 0 {
            return Err(ValidatorRecordError::JailWithoutAttendance);
        }
        if !valid_record_commission_bps(self.commission_bps) {
            return Err(ValidatorRecordError::CommissionBps);
        }
        self.endpoint.validate()?;
        if self
            .pending_consensus_key
            .as_ref()
            .is_some_and(|pending| pending.public_key == self.consensus_public_key)
        {
            return Err(ValidatorRecordError::RepeatedPendingKey);
        }
        if self
            .pending_consensus_key
            .as_ref()
            .is_some_and(|pending| pending.activate_after_epoch == 0)
        {
            return Err(ValidatorRecordError::ZeroActivationEpoch);
        }
        if let Some(pending) = &self.pending_consensus_key {
            pending.endpoint.validate()?;
        }
        if let Some(pending) = self.pending_commission {
            pending.validate()?;
            if pending.commission_bps == self.commission_bps {
                return Err(ValidatorRecordError::RepeatedPendingCommission);
            }
        }
        if self.pending_consensus_key.is_some() && self.pending_endpoint.is_some() {
            return Err(ValidatorRecordError::ConflictingPendingValidatorUpdate);
        }
        if let Some(pending) = &self.pending_endpoint
            && pending.endpoint == self.endpoint
        {
            return Err(ValidatorRecordError::RepeatedPendingEndpoint);
        }
        Ok(())
    }

    pub fn request_exit(&self, expected_owner_nonce: u64) -> Result<Self, ValidatorRecordError> {
        self.require_owner_nonce(expected_owner_nonce)?;
        if self.lifecycle != ValidatorLifecycle::Eligible {
            return Err(ValidatorRecordError::LifecycleTransition);
        }
        let mut next = self.clone();
        next.owner_nonce = next
            .owner_nonce
            .checked_add(1)
            .ok_or(ValidatorRecordError::OwnerNonceOverflow)?;
        next.lifecycle = ValidatorLifecycle::ExitRequested;
        next.pending_commission = None;
        next.pending_endpoint = None;
        Ok(next)
    }

    pub fn schedule_key_rotation(
        &self,
        expected_owner_nonce: u64,
        public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES],
        endpoint: ValidatorOverlayEndpoint,
        activate_after_epoch: u64,
    ) -> Result<Self, ValidatorRecordError> {
        self.require_owner_nonce(expected_owner_nonce)?;
        if self.lifecycle != ValidatorLifecycle::Eligible {
            return Err(ValidatorRecordError::LifecycleTransition);
        }
        if activate_after_epoch == 0 {
            return Err(ValidatorRecordError::ZeroActivationEpoch);
        }
        if public_key == self.consensus_public_key {
            return Err(ValidatorRecordError::RepeatedPendingKey);
        }
        if self.pending_consensus_key.is_some() {
            return Err(ValidatorRecordError::PendingKeyAlreadyScheduled);
        }
        if self.pending_endpoint.is_some() {
            return Err(ValidatorRecordError::PendingEndpointAlreadyScheduled);
        }
        let mut next = self.clone();
        next.owner_nonce = next
            .owner_nonce
            .checked_add(1)
            .ok_or(ValidatorRecordError::OwnerNonceOverflow)?;
        next.pending_consensus_key = Some(PendingConsensusKey::new(
            public_key,
            endpoint,
            activate_after_epoch,
        ));
        Ok(next)
    }

    pub fn schedule_endpoint_update(
        &self,
        expected_owner_nonce: u64,
        endpoint: ValidatorOverlayEndpoint,
        activate_after_epoch: u64,
    ) -> Result<Self, ValidatorRecordError> {
        self.require_owner_nonce(expected_owner_nonce)?;
        if self.lifecycle != ValidatorLifecycle::Eligible {
            return Err(ValidatorRecordError::LifecycleTransition);
        }
        if endpoint == self.endpoint {
            return Err(ValidatorRecordError::RepeatedPendingEndpoint);
        }
        if self.pending_consensus_key.is_some() {
            return Err(ValidatorRecordError::PendingKeyAlreadyScheduled);
        }
        if self.pending_endpoint.is_some() {
            return Err(ValidatorRecordError::PendingEndpointAlreadyScheduled);
        }

        let mut next = self.clone();
        next.owner_nonce = next
            .owner_nonce
            .checked_add(1)
            .ok_or(ValidatorRecordError::OwnerNonceOverflow)?;
        next.pending_endpoint = Some(PendingEndpoint::new(endpoint, activate_after_epoch)?);
        Ok(next)
    }

    pub fn schedule_commission(
        &self,
        expected_owner_nonce: u64,
        commission_bps: u16,
        activate_after_epoch: u64,
        admission_policy: StakeAdmissionPolicy,
    ) -> Result<Self, ValidatorRecordError> {
        self.require_owner_nonce(expected_owner_nonce)?;
        if self.lifecycle != ValidatorLifecycle::Eligible {
            return Err(ValidatorRecordError::LifecycleTransition);
        }
        if !admission_policy.valid_validator_commission_bps(commission_bps) {
            return Err(ValidatorRecordError::CommissionBps);
        }
        if commission_bps == self.commission_bps {
            return Err(ValidatorRecordError::RepeatedPendingCommission);
        }
        if self.pending_commission.is_some() {
            return Err(ValidatorRecordError::PendingCommissionAlreadyScheduled);
        }

        let mut next = self.clone();
        next.owner_nonce = next
            .owner_nonce
            .checked_add(1)
            .ok_or(ValidatorRecordError::OwnerNonceOverflow)?;
        next.pending_commission = Some(PendingCommission::new(
            commission_bps,
            activate_after_epoch,
        )?);
        Ok(next)
    }

    /// Promotes a key exactly at its scheduled finalized epoch boundary.
    pub fn activate_pending_consensus_key(
        &self,
        activation_epoch: u64,
    ) -> Result<Option<Self>, ValidatorRecordError> {
        let Some(pending) = self.pending_consensus_key.as_ref() else {
            return Ok(None);
        };
        if pending.activate_after_epoch < activation_epoch {
            return Err(ValidatorRecordError::StalePendingKey);
        }
        if pending.activate_after_epoch > activation_epoch {
            return Ok(None);
        }

        let mut next = self.clone();
        next.consensus_public_key = pending.public_key;
        next.endpoint = pending.endpoint.clone();
        next.consensus_key_version = next
            .consensus_key_version
            .checked_add(1)
            .ok_or(ValidatorRecordError::ConsensusKeyVersionOverflow)?;
        next.pending_consensus_key = None;
        next.validate()?;
        Ok(Some(next))
    }

    /// Promotes an endpoint exactly at its scheduled finalized epoch boundary.
    pub fn activate_pending_endpoint(
        &self,
        activation_epoch: u64,
    ) -> Result<Option<Self>, ValidatorRecordError> {
        let Some(pending) = self.pending_endpoint.as_ref() else {
            return Ok(None);
        };
        if pending.activate_after_epoch < activation_epoch {
            return Err(ValidatorRecordError::StalePendingEndpoint);
        }
        if pending.activate_after_epoch > activation_epoch {
            return Ok(None);
        }

        let mut next = self.clone();
        next.endpoint = pending.endpoint.clone();
        next.pending_endpoint = None;
        next.validate()?;
        Ok(Some(next))
    }

    /// Promotes a commission exactly at its scheduled finalized epoch boundary.
    pub fn activate_pending_commission(
        &self,
        activation_epoch: u64,
    ) -> Result<Option<Self>, ValidatorRecordError> {
        let Some(pending) = self.pending_commission else {
            return Ok(None);
        };
        if pending.activate_after_epoch < activation_epoch {
            return Err(ValidatorRecordError::StalePendingCommission);
        }
        if pending.activate_after_epoch > activation_epoch {
            return Ok(None);
        }

        let mut next = self.clone();
        next.commission_bps = pending.commission_bps;
        next.pending_commission = None;
        next.validate()?;
        Ok(Some(next))
    }

    pub fn add_live_position(
        &self,
        live_position_index_root: Hash384,
        maximum_positions: u32,
    ) -> Result<Self, ValidatorRecordError> {
        if maximum_positions == 0 || self.live_position_count >= maximum_positions {
            return Err(ValidatorRecordError::PositionCountLimit);
        }
        if live_position_index_root == Hash384::ZERO {
            return Err(ValidatorRecordError::ZeroLivePositionIndexRoot);
        }
        let mut next = self.clone();
        next.live_position_index_root = live_position_index_root;
        next.live_position_count = next
            .live_position_count
            .checked_add(1)
            .ok_or(ValidatorRecordError::PositionCountOverflow)?;
        Ok(next)
    }

    pub(crate) fn with_last_heartbeat_epoch(mut self, epoch: u64) -> Self {
        self.last_heartbeat_epoch = epoch;
        self
    }

    pub(crate) fn with_eligible_after_epoch(mut self, epoch: u64) -> Self {
        self.eligible_after_epoch = epoch;
        self
    }

    /// Updates the liveness proof once the execution epoch has advanced.
    pub fn record_heartbeat(
        &self,
        expected_consensus_key_version: u64,
        expected_heartbeat_epoch: u64,
        current_epoch: u64,
    ) -> Option<Self> {
        if self.lifecycle != ValidatorLifecycle::Eligible
            || self.consensus_key_version != expected_consensus_key_version
            || self.last_heartbeat_epoch != expected_heartbeat_epoch
            || current_epoch <= expected_heartbeat_epoch
        {
            return None;
        }
        let mut next = self.clone();
        next.last_heartbeat_epoch = current_epoch;
        Some(next)
    }

    /// Records one closed QC-attendance result at most once.
    pub(crate) fn record_attendance(
        &self,
        summary_epoch: u64,
        qualified: bool,
        jail_epochs: u64,
    ) -> Result<Option<Self>, ValidatorRecordError> {
        if summary_epoch == NO_ATTENDANCE_EPOCH {
            return Err(ValidatorRecordError::AttendanceEpochReserved);
        }
        if self.last_attendance_epoch != NO_ATTENDANCE_EPOCH {
            if summary_epoch < self.last_attendance_epoch {
                return Err(ValidatorRecordError::AttendanceEpochRegression);
            }
            if summary_epoch == self.last_attendance_epoch {
                return Ok(None);
            }
        }

        let mut next = self.clone();
        next.last_attendance_epoch = summary_epoch;
        if !qualified {
            let jailed_until_epoch = summary_epoch
                .checked_add(jail_epochs)
                .and_then(|epoch| epoch.checked_add(1))
                .ok_or(ValidatorRecordError::JailEpochOverflow)?;
            next.jailed_until_epoch = next.jailed_until_epoch.max(jailed_until_epoch);
        }
        next.validate()?;
        Ok(Some(next))
    }

    pub fn remove_delegated_position(
        &self,
        live_position_index_root: Hash384,
    ) -> Result<Self, ValidatorRecordError> {
        if self.live_position_count <= 1 {
            return Err(ValidatorRecordError::FinalPositionRemoval);
        }
        if live_position_index_root == Hash384::ZERO {
            return Err(ValidatorRecordError::ZeroLivePositionIndexRoot);
        }
        let mut next = self.clone();
        next.live_position_index_root = live_position_index_root;
        next.live_position_count = next
            .live_position_count
            .checked_sub(1)
            .ok_or(ValidatorRecordError::FinalPositionRemoval)?;
        Ok(next)
    }

    pub const fn validator_id(&self) -> Hash384 {
        self.validator_id
    }

    pub const fn owner_lock(&self) -> SpendLock {
        self.owner_lock
    }

    pub const fn owner_nonce(&self) -> u64 {
        self.owner_nonce
    }

    pub const fn commission_bps(&self) -> u16 {
        self.commission_bps
    }

    pub const fn pending_commission(&self) -> Option<&PendingCommission> {
        self.pending_commission.as_ref()
    }

    pub const fn pending_endpoint(&self) -> Option<&PendingEndpoint> {
        self.pending_endpoint.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn with_pending_commission(
        mut self,
        pending_commission: Option<PendingCommission>,
    ) -> Result<Self, ValidatorRecordError> {
        self.pending_commission = pending_commission;
        self.validate()?;
        Ok(self)
    }

    #[cfg(test)]
    pub(crate) fn with_pending_endpoint(
        mut self,
        pending_endpoint: Option<PendingEndpoint>,
    ) -> Result<Self, ValidatorRecordError> {
        self.pending_endpoint = pending_endpoint;
        self.validate()?;
        Ok(self)
    }

    pub const fn consensus_key_version(&self) -> u64 {
        self.consensus_key_version
    }

    pub const fn last_heartbeat_epoch(&self) -> u64 {
        self.last_heartbeat_epoch
    }

    pub const fn eligible_after_epoch(&self) -> u64 {
        self.eligible_after_epoch
    }

    /// The last closed attendance epoch applied to this record, if any.
    pub const fn last_attendance_epoch(&self) -> Option<u64> {
        if self.last_attendance_epoch == NO_ATTENDANCE_EPOCH {
            None
        } else {
            Some(self.last_attendance_epoch)
        }
    }

    /// The first epoch that is no longer inside this validator's jail term.
    pub const fn jailed_until_epoch(&self) -> u64 {
        self.jailed_until_epoch
    }

    pub const fn consensus_public_key(&self) -> &[u8; MLDSA65_PUBLIC_KEY_BYTES] {
        &self.consensus_public_key
    }

    pub const fn endpoint(&self) -> &ValidatorOverlayEndpoint {
        &self.endpoint
    }

    /// Returns the key committed for an epoch snapshot.
    pub fn consensus_public_key_for_epoch(
        &self,
        epoch: u64,
    ) -> Result<&[u8; MLDSA65_PUBLIC_KEY_BYTES], ValidatorRecordError> {
        Ok(self.consensus_material_for_epoch(epoch)?.0)
    }

    /// Returns the endpoint committed alongside the epoch-effective key.
    pub fn endpoint_for_epoch(
        &self,
        epoch: u64,
    ) -> Result<&ValidatorOverlayEndpoint, ValidatorRecordError> {
        Ok(self.consensus_material_for_epoch(epoch)?.1)
    }

    fn consensus_material_for_epoch(
        &self,
        epoch: u64,
    ) -> Result<(&[u8; MLDSA65_PUBLIC_KEY_BYTES], &ValidatorOverlayEndpoint), ValidatorRecordError>
    {
        let (public_key, endpoint) = match self.pending_consensus_key.as_ref() {
            Some(pending) if pending.activate_after_epoch < epoch => {
                return Err(ValidatorRecordError::StalePendingKey);
            }
            Some(pending) if pending.activate_after_epoch == epoch => {
                (&pending.public_key, &pending.endpoint)
            }
            Some(_) | None => (&self.consensus_public_key, &self.endpoint),
        };
        match self.pending_endpoint.as_ref() {
            Some(pending) if pending.activate_after_epoch < epoch => {
                Err(ValidatorRecordError::StalePendingEndpoint)
            }
            Some(pending) if pending.activate_after_epoch == epoch => {
                Ok((public_key, &pending.endpoint))
            }
            Some(_) | None => Ok((public_key, endpoint)),
        }
    }

    pub const fn self_bond_position_id(&self) -> Hash384 {
        self.self_bond_position_id
    }

    /// Authenticated root of this validator's currently live stake positions.
    pub const fn live_position_index_root(&self) -> Hash384 {
        self.live_position_index_root
    }

    pub const fn live_position_count(&self) -> u32 {
        self.live_position_count
    }

    pub const fn is_eligible(&self) -> bool {
        matches!(self.lifecycle, ValidatorLifecycle::Eligible)
    }

    pub const fn is_live_for_epoch(&self, epoch: u64, heartbeat_grace_epochs: u64) -> bool {
        self.is_eligible()
            && self
                .last_heartbeat_epoch
                .saturating_add(heartbeat_grace_epochs)
                >= epoch
    }

    pub const fn is_jailed_for_epoch(&self, epoch: u64) -> bool {
        epoch < self.jailed_until_epoch
    }

    pub const fn is_active_for_epoch(&self, epoch: u64, heartbeat_grace_epochs: u64) -> bool {
        self.eligible_after_epoch <= epoch
            && self.is_live_for_epoch(epoch, heartbeat_grace_epochs)
            && !self.is_jailed_for_epoch(epoch)
    }

    pub const fn lifecycle(&self) -> ValidatorLifecycle {
        self.lifecycle
    }

    pub const fn penalty_generation(&self) -> u64 {
        self.penalty_generation
    }

    pub const fn pending_consensus_key(&self) -> Option<&PendingConsensusKey> {
        self.pending_consensus_key.as_ref()
    }

    fn require_owner_nonce(&self, expected: u64) -> Result<(), ValidatorRecordError> {
        if self.owner_nonce != expected {
            return Err(ValidatorRecordError::OwnerNonceMismatch);
        }
        Ok(())
    }
}

/// Record decoding only checks the representation bound.  The selected rule
/// set checks the commission range before a record can enter canonical state.
pub(super) const fn valid_record_commission_bps(commission_bps: u16) -> bool {
    commission_bps <= 10_000
}

fn encode_pending_key(pending: Option<&PendingConsensusKey>, encoder: &mut Encoder) {
    match pending {
        Some(pending) => {
            encoder.u8(1);
            encoder.u64(pending.activate_after_epoch);
            encoder.bytes(&pending.public_key);
            encode_endpoint_slot(&pending.endpoint, encoder);
        }
        None => {
            encoder.u8(0);
            encoder.u64(0);
            encoder.bytes(&[0; MLDSA65_PUBLIC_KEY_BYTES]);
            encoder.bytes(&EMPTY_ENDPOINT_SLOT);
        }
    }
}

pub(super) fn decode_pending_key(
    decoder: &mut Decoder<'_>,
) -> Result<Option<PendingConsensusKey>, ValidatorRecordError> {
    let tag = decoder.u8()?;
    let activate_after_epoch = decoder.u64()?;
    let public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES] = decoder.fixed()?;
    match tag {
        0 if activate_after_epoch == 0 && public_key == [0; MLDSA65_PUBLIC_KEY_BYTES] => {
            decode_empty_endpoint_slot(decoder)?;
            Ok(None)
        }
        0 => Err(ValidatorRecordError::NonCanonicalEmptyPendingKey),
        1 => Ok(Some(PendingConsensusKey::new(
            public_key,
            decode_endpoint_slot(decoder)?,
            activate_after_epoch,
        ))),
        _ => Err(ValidatorRecordError::PendingKeyTag),
    }
}

fn encode_pending_commission(pending: Option<PendingCommission>, encoder: &mut Encoder) {
    match pending {
        Some(pending) => {
            encoder.u8(1);
            encoder.u16(pending.commission_bps);
            encoder.u64(pending.activate_after_epoch);
        }
        None => {
            encoder.u8(0);
            encoder.u16(0);
            encoder.u64(0);
        }
    }
}

pub(super) fn decode_pending_commission(
    decoder: &mut Decoder<'_>,
) -> Result<Option<PendingCommission>, ValidatorRecordError> {
    let tag = decoder.u8()?;
    let commission_bps = decoder.u16()?;
    let activate_after_epoch = decoder.u64()?;
    match tag {
        0 if commission_bps == 0 && activate_after_epoch == 0 => Ok(None),
        0 => Err(ValidatorRecordError::NonCanonicalEmptyPendingCommission),
        1 => PendingCommission::new(commission_bps, activate_after_epoch).map(Some),
        _ => Err(ValidatorRecordError::PendingCommissionTag),
    }
}

fn encode_pending_endpoint(pending: Option<&PendingEndpoint>, encoder: &mut Encoder) {
    match pending {
        Some(pending) => {
            encoder.u8(1);
            encoder.u64(pending.activate_after_epoch);
            encode_endpoint_slot(&pending.endpoint, encoder);
        }
        None => {
            encoder.u8(0);
            encoder.u64(0);
            encoder.bytes(&EMPTY_ENDPOINT_SLOT);
        }
    }
}

pub(super) fn decode_pending_endpoint(
    decoder: &mut Decoder<'_>,
) -> Result<Option<PendingEndpoint>, ValidatorRecordError> {
    let tag = decoder.u8()?;
    let activate_after_epoch = decoder.u64()?;
    match tag {
        0 if activate_after_epoch == 0 => {
            decode_empty_endpoint_slot(decoder)?;
            Ok(None)
        }
        0 => Err(ValidatorRecordError::NonCanonicalEmptyPendingEndpoint),
        1 => PendingEndpoint::new(decode_endpoint_slot(decoder)?, activate_after_epoch).map(Some),
        _ => Err(ValidatorRecordError::PendingEndpointTag),
    }
}

fn encode_endpoint_slot(endpoint: &ValidatorOverlayEndpoint, encoder: &mut Encoder) {
    let bytes = endpoint.canonical_bytes();
    debug_assert!(bytes.len() <= MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES);
    encoder.u16(u16::try_from(bytes.len()).expect("validated endpoint length fits u16"));
    encoder.bytes(&bytes);
    encoder.bytes(&EMPTY_ENDPOINT_SLOT[..MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES - bytes.len()]);
}

pub(super) fn decode_endpoint_slot(
    decoder: &mut Decoder<'_>,
) -> Result<ValidatorOverlayEndpoint, ValidatorRecordError> {
    let length = usize::from(decoder.u16()?);
    if length == 0 || length > MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES {
        return Err(ValidatorRecordError::EndpointSlotLength);
    }
    let endpoint = ValidatorOverlayEndpoint::from_canonical_bytes(decoder.bytes(length)?)?;
    if decoder
        .bytes(MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES - length)?
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(ValidatorRecordError::EndpointPadding);
    }
    Ok(endpoint)
}

fn decode_empty_endpoint_slot(decoder: &mut Decoder<'_>) -> Result<(), ValidatorRecordError> {
    if decoder
        .bytes(VALIDATOR_ENDPOINT_SLOT_BYTES)?
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(ValidatorRecordError::NonCanonicalEmptyPendingKeyEndpoint);
    }
    Ok(())
}
