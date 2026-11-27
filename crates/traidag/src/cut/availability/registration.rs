use super::*;

impl AvailabilityAnchors {
    pub fn new(anchors: Vec<AvailabilityAnchor>) -> Result<Self, AvailabilityAnchorError> {
        let mut by_work_ref = BTreeMap::new();
        for anchor in anchors {
            if by_work_ref.insert(anchor.work_ref, anchor).is_some() {
                return Err(AvailabilityAnchorError::DuplicateWorkReference);
            }
        }
        Ok(Self(by_work_ref))
    }

    pub fn get(&self, work_ref: Hash384) -> Option<AvailabilityAnchor> {
        self.0.get(&work_ref).copied()
    }
}

impl AvailabilityQueue {
    pub fn build(
        mut entries: Vec<AvailabilityQueueEntry>,
        limits: AvailabilityQueueLimits,
    ) -> Result<Self, AvailabilityQueueError> {
        entries.sort_unstable_by_key(|entry| entry.canonical_key());
        Self::from_canonical(entries, limits)
    }

    pub fn from_bytes(
        bytes: &[u8],
        limits: AvailabilityQueueLimits,
    ) -> Result<Self, AvailabilityQueueError> {
        if !bytes.len().is_multiple_of(AVAILABILITY_QUEUE_ENTRY_BYTES) {
            return Err(AvailabilityQueueError::WrongQueueLength);
        }
        let count = bytes.len() / AVAILABILITY_QUEUE_ENTRY_BYTES;
        if count
            > usize::try_from(limits.max_entries).map_err(|_| AvailabilityQueueError::EntryLimit)?
        {
            return Err(AvailabilityQueueError::EntryLimit);
        }

        let mut entries = Vec::with_capacity(count);
        for entry in bytes.as_chunks::<AVAILABILITY_QUEUE_ENTRY_BYTES>().0 {
            entries.push(AvailabilityQueueEntry::from_bytes(entry)?);
        }
        Self::from_canonical(entries, limits)
    }

    pub fn load(
        bytes: &[u8],
        limits: AvailabilityQueueLimits,
        expected_root: Hash384,
    ) -> Result<Self, AvailabilityQueueError> {
        let queue = Self::from_bytes(bytes, limits)?;
        if queue.root()? != expected_root {
            return Err(AvailabilityQueueError::RootMismatch);
        }
        Ok(queue)
    }

    pub fn entries(&self) -> &[AvailabilityQueueEntry] {
        &self.0
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for entry in &self.0 {
            bytes.extend_from_slice(&entry.encode());
        }
        bytes
    }

    pub fn usage(&self) -> Result<RegistrationBatchUsage, AvailabilityQueueError> {
        derive_usage(&self.0).map_err(|_| AvailabilityQueueError::Arithmetic)
    }

    pub fn empty_root() -> Hash384 {
        collection_root(AVAILABILITY_QUEUE_ROOT_DOMAIN, &[])
            .expect("the empty availability queue has a fixed root")
    }

    pub fn root(&self) -> Result<Hash384, AvailabilityQueueError> {
        if self.0.is_empty() {
            return Ok(Self::empty_root());
        }
        let entries: Vec<[u8; AVAILABILITY_QUEUE_ENTRY_BYTES]> = self
            .0
            .iter()
            .copied()
            .map(AvailabilityQueueEntry::encode)
            .collect();
        let items: Vec<&[u8]> = entries.iter().map(|entry| entry.as_slice()).collect();
        Ok(collection_root(AVAILABILITY_QUEUE_ROOT_DOMAIN, &items)?)
    }

    pub fn select_registration_candidates(
        &self,
        context: AvailabilitySelectionContext<'_>,
    ) -> Result<AvailabilitySelection, AvailabilitySelectionError> {
        self.select_registration_candidates_with(&[], context)
    }

    /// Candidates from this queue and from `admitted`, the work the cut at this height makes
    /// available, so certified work is registered in the cut that admits it. Admitted entries
    /// passed the admission checks at this height: one that does not fit stays queued, and only
    /// entries of this queue are retired.
    pub fn select_registration_candidates_with(
        &self,
        admitted: &[AvailabilityQueueEntry],
        context: AvailabilitySelectionContext<'_>,
    ) -> Result<AvailabilitySelection, AvailabilitySelectionError> {
        if context.daa.next_finalized_height() != context.height {
            return Err(AvailabilitySelectionError::DaaHeight);
        }
        let mut eligible = Vec::new();
        let mut retired_block_ids = BTreeSet::new();
        let queued_block_ids: BTreeSet<_> = context
            .retained_queue
            .iter()
            .map(|entry| entry.registered().block_id())
            .collect();
        let mut remaining_by_anchor = BTreeMap::new();
        for entry in &self.0 {
            let descriptor = entry.descriptor;
            let anchor = context
                .anchors
                .get(descriptor.work_ref)
                .ok_or(AvailabilitySelectionError::UnknownAnchor)?;
            if !anchor.matches(descriptor) {
                return Err(AvailabilitySelectionError::AnchorMismatch);
            }
            let window_end = anchor
                .anchor_height
                .checked_add(anchor.registration_window_heights)
                .ok_or(AvailabilitySelectionError::RegistrationWindowOverflow)?;
            if context.height > window_end
                || entry.available_at_height >= window_end
                || descriptor.registration_not_before > window_end
                || exceeds_single_registration_capacity(descriptor, context.registration_limits)
                || queued_block_ids.contains(&descriptor.block_id)
            {
                retired_block_ids.insert(descriptor.block_id);
                continue;
            }
            let remaining = *remaining_by_anchor.entry(anchor.anchor_height).or_insert(
                context.daa.remaining_anchor_registration_capacity_for_cut(
                    context.height,
                    anchor.anchor_height,
                )?,
            );
            if remaining == 0 {
                retired_block_ids.insert(descriptor.block_id);
                continue;
            }
            if entry.available_at_height >= context.height
                || context.height <= anchor.anchor_height
                || descriptor.registration_not_before > context.height
            {
                continue;
            }
            eligible.push(*entry);
        }
        let queued: BTreeSet<_> = self
            .0
            .iter()
            .map(|entry| entry.descriptor.block_id)
            .collect();
        for entry in admitted {
            let descriptor = entry.descriptor;
            if entry.available_at_height != context.height {
                return Err(AvailabilitySelectionError::AdmittedHeight);
            }
            if queued.contains(&descriptor.block_id) {
                return Err(AvailabilitySelectionError::AdmittedTwice);
            }
            let anchor = context
                .anchors
                .get(descriptor.work_ref)
                .ok_or(AvailabilitySelectionError::UnknownAnchor)?;
            if !anchor.matches(descriptor) {
                return Err(AvailabilitySelectionError::AnchorMismatch);
            }
            let remaining = *remaining_by_anchor.entry(anchor.anchor_height).or_insert(
                context.daa.remaining_anchor_registration_capacity_for_cut(
                    context.height,
                    anchor.anchor_height,
                )?,
            );
            if remaining == 0
                || context.height <= anchor.anchor_height
                || descriptor.registration_not_before > context.height
            {
                continue;
            }
            eligible.push(*entry);
        }
        eligible.sort_unstable_by_key(|entry| entry.registration_key(context.previous_cut_id));

        let mut candidates = Vec::new();
        let mut usage = empty_usage();
        let mut queued_blocks = u32::try_from(context.retained_queue.len())
            .map_err(|_| AvailabilitySelectionError::Arithmetic)?;
        let mut queued_bytes = context
            .retained_queue
            .iter()
            .try_fold(0_u64, |total, entry| {
                total
                    .checked_add(entry.registered().encoded_bytes())
                    .ok_or(AvailabilitySelectionError::Arithmetic)
            })?;
        let mut selected_by_anchor = BTreeMap::<u64, u32>::new();
        for entry in eligible {
            let anchor_height = entry.descriptor.anchor_height;
            let remaining = *remaining_by_anchor
                .get(&anchor_height)
                .ok_or(AvailabilitySelectionError::UnknownAnchor)?;
            let selected_for_anchor = selected_by_anchor.get(&anchor_height).copied().unwrap_or(0);
            if selected_for_anchor >= remaining {
                if entry.available_at_height < context.height {
                    retired_block_ids.insert(entry.descriptor.block_id);
                }
                continue;
            }
            let next = add_usage(usage, entry.descriptor)?;
            if exceeds_registration_capacity(next, context.registration_limits) {
                continue;
            }
            let next_queue_blocks = queued_blocks
                .checked_add(1)
                .ok_or(AvailabilitySelectionError::Arithmetic)?;
            let next_queue_bytes = queued_bytes
                .checked_add(entry.descriptor.encoded_bytes)
                .ok_or(AvailabilitySelectionError::Arithmetic)?;
            if next_queue_blocks > context.queue_limits.max_entries
                || next_queue_bytes > context.queue_limits.max_encoded_bytes
            {
                continue;
            }
            usage = next;
            queued_blocks = next_queue_blocks;
            queued_bytes = next_queue_bytes;
            selected_by_anchor.insert(
                anchor_height,
                selected_for_anchor
                    .checked_add(1)
                    .ok_or(AvailabilitySelectionError::Arithmetic)?,
            );
            candidates.push(entry);
        }

        Ok(AvailabilitySelection {
            candidates,
            retired_block_ids: retired_block_ids.into_iter().collect(),
            usage,
        })
    }

    pub(super) fn from_canonical(
        entries: Vec<AvailabilityQueueEntry>,
        limits: AvailabilityQueueLimits,
    ) -> Result<Self, AvailabilityQueueError> {
        let queue = Self(entries);
        queue.validate(limits)?;
        Ok(queue)
    }

    pub(super) fn validate(
        &self,
        limits: AvailabilityQueueLimits,
    ) -> Result<(), AvailabilityQueueError> {
        if self.0.len()
            > usize::try_from(limits.max_entries).map_err(|_| AvailabilityQueueError::EntryLimit)?
        {
            return Err(AvailabilityQueueError::EntryLimit);
        }
        let mut blocks = BTreeSet::new();
        for entry in &self.0 {
            if !blocks.insert(entry.descriptor.block_id) {
                return Err(AvailabilityQueueError::DuplicateBlock);
            }
        }
        if self
            .0
            .windows(2)
            .any(|pair| pair[0].canonical_key() > pair[1].canonical_key())
        {
            return Err(AvailabilityQueueError::NonCanonicalOrder);
        }

        let usage = self.usage()?;
        if usage.encoded_bytes > limits.max_encoded_bytes {
            return Err(AvailabilityQueueError::EncodedBytesLimit);
        }
        if usage.logical_mass > limits.max_logical_mass {
            return Err(AvailabilityQueueError::LogicalMassLimit);
        }
        if usage.authorizations > limits.max_authorizations {
            return Err(AvailabilityQueueError::AuthorizationLimit);
        }
        Ok(())
    }
}

impl AvailabilitySelection {
    pub fn candidates(&self) -> &[AvailabilityQueueEntry] {
        &self.candidates
    }

    pub fn retired_block_ids(&self) -> &[Hash384] {
        &self.retired_block_ids
    }

    pub const fn usage(&self) -> RegistrationBatchUsage {
        self.usage
    }
}

pub(in crate::cut) fn empty_usage() -> RegistrationBatchUsage {
    RegistrationBatchUsage {
        blocks: 0,
        encoded_bytes: 0,
        logical_mass: 0,
        authorizations: 0,
    }
}

pub(super) fn derive_usage(
    entries: &[AvailabilityQueueEntry],
) -> Result<RegistrationBatchUsage, AvailabilitySelectionError> {
    let mut usage = empty_usage();
    for entry in entries {
        usage = add_usage(usage, entry.descriptor)?;
    }
    Ok(usage)
}

pub(in crate::cut) fn add_usage(
    usage: RegistrationBatchUsage,
    entry: AvailabilityDescriptor,
) -> Result<RegistrationBatchUsage, AvailabilitySelectionError> {
    Ok(RegistrationBatchUsage {
        blocks: usage
            .blocks
            .checked_add(1)
            .ok_or(AvailabilitySelectionError::Arithmetic)?,
        encoded_bytes: usage
            .encoded_bytes
            .checked_add(entry.encoded_bytes)
            .ok_or(AvailabilitySelectionError::Arithmetic)?,
        logical_mass: usage
            .logical_mass
            .checked_add(entry.logical_mass)
            .ok_or(AvailabilitySelectionError::Arithmetic)?,
        authorizations: usage
            .authorizations
            .checked_add(entry.authorizations)
            .ok_or(AvailabilitySelectionError::Arithmetic)?,
    })
}

pub(in crate::cut) fn exceeds_single_registration_capacity(
    entry: AvailabilityDescriptor,
    limits: RegistrationBatchLimits,
) -> bool {
    limits.blocks == 0
        || entry.encoded_bytes > limits.encoded_bytes
        || entry.logical_mass > limits.logical_mass
        || entry.authorizations > limits.authorizations
}

fn exceeds_registration_capacity(
    usage: RegistrationBatchUsage,
    limits: RegistrationBatchLimits,
) -> bool {
    usage.blocks > limits.blocks
        || usage.encoded_bytes > limits.encoded_bytes
        || usage.logical_mass > limits.logical_mass
        || usage.authorizations > limits.authorizations
}
