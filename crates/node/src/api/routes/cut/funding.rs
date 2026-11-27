use super::Failure;
use crate::chain::bootstrap::ChainStore;
use tenrai_primitives::Hash384;
use tenrai_traidag_storage::{FinalizedTransactionRecord, PrivateFundingFacts};

#[expect(
    clippy::large_enum_variant,
    reason = "one item at a time on its way into a response"
)]
pub(super) enum Item {
    Work(FinalizedTransactionRecord),
    Private(PrivateFundingFacts),
}

impl Item {
    fn id(&self) -> Hash384 {
        match self {
            Self::Work(record) => record.transaction_id(),
            Self::Private(facts) => facts.transaction().body().transaction_id(),
        }
    }
}

pub(crate) fn require_retained(chain: &ChainStore, height: u64) -> Result<(), Failure> {
    let floor = chain
        .store()
        .retained_compact_history_floor(chain.genesis())
        .map_err(|_| Failure::internal())?;
    if height < floor {
        return Err(Failure::not_held(
            "the transactions of this cut are outside retained history",
        ));
    }
    Ok(())
}

pub(super) fn page(
    chain: &ChainStore,
    height: u64,
    after: Option<Hash384>,
    limit: usize,
) -> Result<(Vec<Item>, Option<Hash384>), Failure> {
    require_retained(chain, height)?;
    let work = chain
        .store()
        .finalized_transaction_locations_at_height(height, after, limit)
        .map_err(|_| Failure::internal())?;
    let private = chain
        .store()
        .private_funding_at_height(height, chain.rules())
        .map_err(|_| Failure::internal())?;
    let mut items = work
        .records()
        .iter()
        .copied()
        .map(Item::Work)
        .chain(
            private
                .into_iter()
                .map(Item::Private)
                .filter(|item| after.is_none_or(|cursor| item.id() > cursor)),
        )
        .collect::<Vec<_>>();
    items.sort_by_key(Item::id);
    if items.windows(2).any(|pair| pair[0].id() >= pair[1].id()) {
        return Err(Failure::internal());
    }
    let more = items.len() > limit || work.next_after().is_some();
    items.truncate(limit);
    let next = more.then(|| items.last().map(Item::id)).flatten();
    Ok((items, next))
}
