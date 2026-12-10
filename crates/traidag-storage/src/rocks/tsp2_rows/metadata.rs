use super::*;
use crate::rocks::ReadView;
use crate::{CutExecutionRecord, MAX_CUT_EXECUTION_WORK_IDS, RawCertifiedCutRecord};

impl TraiDagStore {
    /// Retained item IDs/classes checked against the certified private execution ID.
    /// Canonical frame bytes are intentionally a separate, shorter-lived query.
    pub fn retained_tsp2_cut_items(
        &self,
        height: u64,
        rules: RuleSchedule,
    ) -> Result<Tsp2CutItems, Tsp2RowError> {
        self.cut_items_in(&self.read_view(), height, rules)
    }

    /// Reads the finalized head, history floor and items from one snapshot.
    /// Returns `None` outside the retained range.
    pub fn retained_tsp2_cut_items_held(
        &self,
        genesis: GenesisDescriptor,
        height: u64,
        rules: RuleSchedule,
    ) -> Result<Option<Tsp2CutItems>, Tsp2RowError> {
        let view = self.read_view();
        let mut reads = rocksdb::ReadOptions::default();
        view.apply(&mut reads);
        let head = self.checked_head_with(genesis, rules, &reads)?;
        let floor = self.read_compact_history_floor_with(&reads)?;
        if height > head.height() || height < floor {
            return Ok(None);
        }
        self.cut_items_in(&view, height, rules).map(Some)
    }

    fn cut_items_in(
        &self,
        view: &ReadView<'_>,
        height: u64,
        rules: RuleSchedule,
    ) -> Result<Tsp2CutItems, Tsp2RowError> {
        if height == 0 {
            return Ok(Tsp2CutItems::default());
        }
        let malformed = || Tsp2RowError::Malformed(height);
        let read = |column, key: &[u8]| self.get_value_uncached(column, key, Some(view));
        let cut_id = read(schema::CF_CUT_HEIGHT, &height.to_be_bytes())?.ok_or_else(malformed)?;
        let marker = read(schema::CF_VERIFIED_FINALITY, &cut_id)?.ok_or_else(malformed)?;
        let head = FinalizedHead::decode_record(&marker).map_err(|_| malformed())?;
        if head.height() != height
            || head.chain_id() != self.identity.chain_id()
            || cut_id.as_slice() != head.cut_id().as_bytes()
        {
            return Err(malformed());
        }
        let cut = read(schema::CF_CUT, &cut_id)?.ok_or_else(malformed)?;
        let cut = RawCertifiedCutRecord::decode_with_limits(
            &cut,
            rules.widest_committee_limits().max_active_validators,
            rules.widest().availability_batch_limits(),
            Some(head.cut_id()),
        )
        .map_err(|_| malformed())?;
        let execution = read(schema::CF_CUT_EXECUTION, &cut_id)?.ok_or_else(malformed)?;
        let execution = CutExecutionRecord::decode_for_finalized_cut(
            &execution,
            head,
            cut.candidate().commitment(),
            MAX_CUT_EXECUTION_WORK_IDS,
        )
        .map_err(|_| malformed())?;
        let items = read(schema::CF_TSP2_CUT_ITEMS, &height.to_be_bytes())?
            .map(|bytes| Tsp2CutItems::from_bytes(&bytes).map_err(|_| malformed()))
            .transpose()?
            .unwrap_or_default();
        let actual = items
            .registrations()
            .iter()
            .copied()
            .chain(items.statements().iter().map(|statement| statement.digest))
            .collect::<Vec<_>>();
        if actual != execution.private_batch() {
            return Err(malformed());
        }
        Ok(items)
    }
}
