use super::layout::{
    decode_anchor_record_at_key, decode_ready_entry, decode_slash_forfeiture_at_key,
    decode_slash_forfeiture_expiry, decode_stake_pool_at_key, member_index_config,
    slash_forfeiture_expiry_key,
};
use super::{SettlementError, SettlementNodeReader, SettlementState, ready_payment_key};
use crate::ordered_index::{OrderedIndex, OrderedIndexValidationLimits};
use crate::patricia::{ValidationLimits, WalkError, WalkLimits};

impl SettlementState {
    /// Verifies only content-addressed structure for the settlement maps and queues.
    pub fn validate_structure<R: SettlementNodeReader>(
        &self,
        reader: &R,
        anchor_limits: ValidationLimits,
        index_limits: OrderedIndexValidationLimits,
    ) -> Result<(), SettlementError> {
        self.anchors().validate(reader, anchor_limits)?;
        self.stake_pools().validate(reader, anchor_limits)?;
        self.slash_forfeitures().validate(reader, anchor_limits)?;
        self.ready_queue()
            .validate_structure(reader, index_limits)?;
        self.slash_forfeiture_expiry()
            .validate_structure(reader, index_limits)?;
        Ok(())
    }

    /// Verifies records, cursors, member sets, and ready-queue accounting.
    pub fn validate_records<R: SettlementNodeReader>(
        &self,
        reader: &R,
        anchor_limits: ValidationLimits,
        index_limits: OrderedIndexValidationLimits,
    ) -> Result<(), SettlementError> {
        self.validate_structure(reader, anchor_limits, index_limits)?;

        let expected_anchors = self
            .next_anchor_to_schedule()
            .checked_sub(self.next_anchor_to_close())
            .ok_or(SettlementError::ScheduleOrder)?;
        let expected_anchors =
            usize::try_from(expected_anchors).map_err(|_| SettlementError::OpenAnchorLimit)?;
        let max_open = self.limits().max_open_anchors() as usize;
        let result = self.anchors().visit_leaves(
            reader,
            WalkLimits::new(anchor_limits.max_nodes, max_open),
            |key, value| {
                let record = decode_anchor_record_at_key(key, value)?;
                if !record.is_open()
                    || record.anchor_height() < self.next_anchor_to_close()
                    || record.anchor_height() >= self.next_anchor_to_schedule()
                    || record.member_count() > self.limits().max_members_per_anchor()
                {
                    return Err(SettlementError::AnchorMapValue);
                }
                let members = OrderedIndex::from_root(member_index_config(), record.member_root())?;
                members.validate_structure(reader, index_limits)?;
                let page = members.prefix_page(
                    reader,
                    &[],
                    self.limits().max_members_per_anchor() as usize,
                )?;
                if page.has_more()
                    || page.entries().len() != record.member_count() as usize
                    || page
                        .entries()
                        .iter()
                        .any(|entry| entry.key().len() != 48 || !entry.value().is_empty())
                {
                    return Err(SettlementError::MemberIndex);
                }
                Ok(())
            },
        );
        let stats = match result {
            Ok(stats) => stats,
            Err(WalkError::Map(error)) => return Err(error.into()),
            Err(WalkError::Visitor(error)) => return Err(error),
        };
        if stats.leaf_count() != expected_anchors {
            return Err(SettlementError::AnchorMapValue);
        }

        self.validate_ready_queue(reader)?;
        self.validate_slash_forfeitures(reader, anchor_limits, index_limits)?;
        self.validate_stake_pools(reader, anchor_limits)?;
        Ok(())
    }

    fn validate_ready_queue<R: SettlementNodeReader>(
        &self,
        reader: &R,
    ) -> Result<(), SettlementError> {
        let expected = self.ready_payment_count() as usize;
        let mut cursor = Vec::new();
        let mut seen = 0_usize;
        loop {
            let page = self.ready_queue().page_from(reader, &cursor, 256)?;
            for entry in page.entries() {
                let payment = decode_ready_entry(entry.key(), entry.value())?;
                if ready_payment_key(payment.readiness_height(), payment.block_id()) != entry.key()
                {
                    return Err(SettlementError::ReadyKey);
                }
                seen += 1;
                if seen > expected {
                    return Err(SettlementError::ReadyQueueCount);
                }
            }
            let Some(last) = page.entries().last().filter(|_| page.has_more()) else {
                break;
            };
            cursor = strict_successor(last.key()).ok_or(SettlementError::ReadyQueueCount)?;
        }
        (seen == expected)
            .then_some(())
            .ok_or(SettlementError::ReadyQueueCount)
    }

    fn validate_stake_pools<R: SettlementNodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), SettlementError> {
        let record = self.record();
        let expected = record.open_stake_pool_count() as usize;
        let pools = self.stake_pools();
        if expected == 0 {
            return pools
                .is_empty()
                .then_some(())
                .ok_or(SettlementError::StakePoolCount);
        }
        if expected > limits.max_nodes {
            return Err(SettlementError::StakePoolCount);
        }
        let result = pools.visit_leaves(
            reader,
            WalkLimits::new(limits.max_nodes, expected),
            |key, value| {
                let pool = decode_stake_pool_at_key(key, value)?;
                if (pool.is_open() && pool.interval() != record.next_interval_to_close())
                    || (!pool.is_open() && pool.interval() >= record.next_interval_to_close())
                {
                    return Err(SettlementError::StakePoolLifecycle);
                }
                Ok(())
            },
        );
        let stats = match result {
            Ok(stats) => stats,
            Err(WalkError::Map(error)) => return Err(error.into()),
            Err(WalkError::Visitor(error)) => return Err(error),
        };
        (stats.leaf_count() == expected)
            .then_some(())
            .ok_or(SettlementError::StakePoolCount)
    }

    fn validate_slash_forfeitures<R: SettlementNodeReader>(
        &self,
        reader: &R,
        anchor_limits: ValidationLimits,
        index_limits: OrderedIndexValidationLimits,
    ) -> Result<(), SettlementError> {
        let expected = self.slash_forfeiture_count() as usize;
        if expected > anchor_limits.max_nodes || expected > index_limits.max_nodes {
            return Err(SettlementError::SlashForfeitureCount);
        }
        let map = self.slash_forfeitures();
        let expiry = self.slash_forfeiture_expiry();
        if expected == 0 {
            return (map.is_empty() && expiry.is_empty())
                .then_some(())
                .ok_or(SettlementError::SlashForfeitureCount);
        }
        let result = map.visit_leaves(
            reader,
            WalkLimits::new(anchor_limits.max_nodes, expected),
            |key, value| {
                let record = decode_slash_forfeiture_at_key(key, value)?;
                let expiry_key =
                    slash_forfeiture_expiry_key(record.retire_height(), record.validator_id());
                let entry = expiry
                    .get(reader, &expiry_key)?
                    .ok_or(SettlementError::SlashForfeitureExpiry)?;
                if !entry.value().is_empty() {
                    return Err(SettlementError::SlashForfeitureExpiry);
                }
                Ok(())
            },
        );
        let stats = match result {
            Ok(stats) => stats,
            Err(WalkError::Map(error)) => return Err(error.into()),
            Err(WalkError::Visitor(error)) => return Err(error),
        };
        if stats.leaf_count() != expected {
            return Err(SettlementError::SlashForfeitureCount);
        }

        let mut cursor = Vec::new();
        let mut seen = 0_usize;
        loop {
            let remaining = expected
                .checked_sub(seen)
                .ok_or(SettlementError::SlashForfeitureCount)?;
            if remaining == 0 {
                if expiry.page_from(reader, &cursor, 1)?.entries().is_empty() {
                    return Ok(());
                }
                return Err(SettlementError::SlashForfeitureCount);
            }
            let page = expiry.page_from(reader, &cursor, remaining.min(256))?;
            if page.entries().is_empty() {
                return Err(SettlementError::SlashForfeitureCount);
            }
            for entry in page.entries() {
                let (retire_height, validator_id) =
                    decode_slash_forfeiture_expiry(entry.key(), entry.value())?;
                let record = self
                    .slash_forfeiture(reader, validator_id)?
                    .ok_or(SettlementError::SlashForfeitureExpiry)?;
                if record.retire_height() != retire_height {
                    return Err(SettlementError::SlashForfeitureExpiry);
                }
                seen = seen
                    .checked_add(1)
                    .ok_or(SettlementError::SlashForfeitureCount)?;
            }
            if !page.has_more() {
                return (seen == expected)
                    .then_some(())
                    .ok_or(SettlementError::SlashForfeitureCount);
            }
            if seen == expected {
                return Err(SettlementError::SlashForfeitureCount);
            }
            cursor = strict_successor(page.entries().last().expect("nonempty expiry page").key())
                .ok_or(SettlementError::SlashForfeitureCount)?;
        }
    }
}

fn strict_successor(key: &[u8]) -> Option<Vec<u8>> {
    let mut next = key.to_vec();
    for index in (0..next.len()).rev() {
        if next[index] != u8::MAX {
            next[index] += 1;
            for byte in &mut next[index + 1..] {
                *byte = 0;
            }
            return Some(next);
        }
    }
    None
}
