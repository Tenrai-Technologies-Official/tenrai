use super::{error::Failure, state::ApiState};
use crate::chain::bootstrap::ChainStore;
use axum::{Json, extract::State};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::Arc,
};
use tenrai_client_api::{ApiVersion, Hash384Hex, ValidatorUptime, ValidatorUptimeList};
use tenrai_primitives::{
    Hash384,
    params::node::{VALIDATOR_UPTIME_CUTS, VALIDATOR_UPTIME_READS},
};
use tenrai_traidag_storage::FinalizedStateView;

/// Certificate signers of recent cuts, kept between requests so each finalized cut is read once.
#[derive(Default)]
pub(crate) struct UptimeWindow {
    cuts: BTreeMap<u64, Signed>,
    committees: BTreeMap<u64, Arc<Vec<Hash384>>>,
}

struct Signed {
    epoch: u64,
    signers: Vec<u32>,
}

pub(crate) async fn uptime(
    State(state): State<ApiState>,
) -> Result<Json<ValidatorUptimeList>, Failure> {
    let window = Arc::clone(&state.uptime);
    let list = state
        .stake_query(move |chain| {
            let mut window = window.lock().map_err(|_| Failure::internal())?;
            let head = window.refresh(&chain)?;
            let interval = chain
                .rules()
                .at(head)
                .operating_work()
                .rate()
                .target_cut_interval_millis();
            Ok(window.report(head, interval))
        })
        .await?;
    Ok(Json(list))
}

impl UptimeWindow {
    /// Reads missing cuts newest first, `VALIDATOR_UPTIME_READS` at most, so the window stays one run up to the head.
    fn refresh(&mut self, chain: &ChainStore) -> Result<u64, Failure> {
        let view = chain
            .store()
            .finalized_state(chain.genesis(), chain.rules())
            .map_err(|_| Failure::internal())?;
        let head = view.head().height();
        let floor = head.saturating_sub(VALIDATOR_UPTIME_CUTS - 1).max(1);
        self.cuts
            .retain(|height, _| (floor..=head).contains(height));
        let mut budget = VALIDATOR_UPTIME_READS;
        let mut height = head;
        while height >= floor && budget > 0 {
            if !self.cuts.contains_key(&height) {
                budget -= 1;
                let Some(signers) = chain
                    .store()
                    .certificate_signers_at(chain.rules(), height)
                    .map_err(|_| Failure::internal())?
                else {
                    break;
                };
                let epoch = chain
                    .rules()
                    .at(height)
                    .epoch_rules()
                    .epoch_at_finalized_height(height);
                self.committee(&view, epoch)?;
                self.cuts.insert(height, Signed { epoch, signers });
            }
            height -= 1;
        }
        let epochs = self.cuts.values().map(|cut| cut.epoch).collect::<Vec<_>>();
        self.committees.retain(|epoch, _| epochs.contains(epoch));
        Ok(head)
    }

    fn committee(&mut self, view: &FinalizedStateView<'_>, epoch: u64) -> Result<(), Failure> {
        if let Entry::Vacant(slot) = self.committees.entry(epoch) {
            let committee = view
                .committee_for_epoch(epoch)
                .map_err(|_| Failure::internal())?;
            let members = committee
                .active()
                .iter()
                .map(|member| member.validator_id)
                .collect();
            slot.insert(Arc::new(members));
        }
        Ok(())
    }

    fn report(&self, head: u64, target_cut_interval_millis: u32) -> ValidatorUptimeList {
        let mut from = head.saturating_add(1);
        while from > 1 && self.cuts.contains_key(&(from - 1)) {
            from -= 1;
        }
        let mut rows = BTreeMap::<Hash384, ValidatorUptime>::new();
        for height in from..=head {
            let Some(cut) = self.cuts.get(&height) else {
                continue;
            };
            let Some(members) = self.committees.get(&cut.epoch) else {
                continue;
            };
            for (index, validator) in members.iter().enumerate() {
                let row = rows.entry(*validator).or_insert_with(|| ValidatorUptime {
                    validator_id: Hash384Hex::new(*validator),
                    committee_cuts: 0,
                    signed_cuts: 0,
                    first_signed_height: None,
                    last_signed_height: None,
                });
                row.committee_cuts += 1;
                if u32::try_from(index).is_ok_and(|index| cut.signers.binary_search(&index).is_ok())
                {
                    row.signed_cuts += 1;
                    row.first_signed_height.get_or_insert(height);
                    row.last_signed_height = Some(height);
                }
            }
        }
        ValidatorUptimeList {
            api_version: ApiVersion::V1,
            finalized_height: head,
            from_height: from.min(head),
            cuts: u32::try_from(head.saturating_add(1) - from).unwrap_or(u32::MAX),
            target_cut_interval_millis,
            validators: rows.into_values().collect(),
        }
    }
}

#[cfg(test)]
#[path = "tests/uptime.rs"]
mod tests;
