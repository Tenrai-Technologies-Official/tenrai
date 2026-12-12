//! Resumable moving walks and finite history ranges; durable state never publishes partial balances.
use super::*;
pub(crate) trait OutputSink {
    fn reset(&mut self) -> Result<(), AddressOutputsError>;
    fn put(&mut self, row: &UtxoRecord) -> Result<(), AddressOutputsError>;
    fn remove(&mut self, point: &OutPointDto) -> Result<(), AddressOutputsError>;
    fn progress(&self) -> Option<ReadProgress> {
        None
    }
    async fn reset_walk(&mut self) -> Result<(), AddressOutputsError> {
        self.reset()
    }
    async fn checkpoint(
        &mut self,
        _phase: Option<ReadProgress>,
        _head: Option<u64>,
    ) -> Result<(), AddressOutputsError> {
        Ok(())
    }
    async fn maintain(
        &mut self,
        _source: &impl OutputSource,
        _target: u64,
        _budget: &mut u64,
    ) -> Result<(), AddressOutputsError> {
        Ok(())
    }
}
const CHECKPOINT_PAGES: usize = 64;
pub(crate) async fn read_into(
    source: &impl OutputSource,
    address: &str,
    _lock: SpendLock,
    network: Network,
    sink: &mut impl OutputSink,
    event_budget: &mut u64,
) -> Result<u64, AddressOutputsError> {
    let mut base = match sink.progress() {
        Some(ReadProgress::Base(base)) => base,
        Some(ReadProgress::Tail(tail)) => {
            let base = tail.base.clone().ok_or(AddressOutputsError::Order)?;
            advance_into(source, address, tail.after, tail.target, sink, event_budget).await?;
            BaseProgress {
                watermark: tail.target,
                ..base
            }
        }
        Some(ReadProgress::Reset { .. }) | None => {
            sink.reset_walk().await?;
            let first = moving_page(source, address, network, None).await?;
            let mut last = None;
            let anchor = first.anchor;
            let more = take(sink, &mut last, first)?.is_some();
            let base = BaseProgress {
                last,
                anchor,
                watermark: anchor.height,
                more,
            };
            sink.checkpoint(Some(ReadProgress::Base(base.clone())), None)
                .await?;
            base
        }
    };
    let mut pages = 0;
    while base.more {
        if crate::stop::stopping() {
            return Err(AddressOutputsError::Stopped);
        }
        let point = base.last.ok_or(AddressOutputsError::Order)?;
        let after = format!(
            "{}{:08x}",
            point.transaction_id.to_hex(),
            point.output_index
        );
        let read = moving_page(source, address, network, Some(&after)).await?;
        if read.anchor.height < base.anchor.height.max(base.watermark) {
            return Err(AddressOutputsError::Backwards);
        }
        if read.anchor.height == base.anchor.height && read.anchor != base.anchor {
            return Err(AddressOutputsError::Order);
        }
        base.anchor = read.anchor;
        base.more = take(sink, &mut base.last, read)?.is_some();
        pages += 1;
        sink.checkpoint(Some(ReadProgress::Base(base.clone())), None)
            .await?;
        if pages >= CHECKPOINT_PAGES || base.anchor.height.saturating_sub(base.watermark) >= 64 {
            advance_into(
                source,
                address,
                base.watermark,
                base.anchor.height,
                sink,
                event_budget,
            )
            .await?;
            base.watermark = base.anchor.height;
            pages = 0;
            sink.maintain(source, base.anchor.height, event_budget)
                .await?;
        }
        tokio::task::yield_now().await;
    }
    let end = base.anchor.height.max(base.watermark);
    advance_into(source, address, base.watermark, end, sink, event_budget).await?;
    sink.checkpoint(None, Some(end)).await?;
    Ok(end)
}
fn take(
    sink: &mut impl OutputSink,
    last: &mut Option<OutPointDto>,
    page: UtxoPage,
) -> Result<Option<String>, AddressOutputsError> {
    if page.utxos.is_empty() && page.next_cursor.is_some() {
        return Err(AddressOutputsError::Order);
    }
    for row in page.utxos {
        if last.is_some_and(|point| row.outpoint <= point) {
            return Err(AddressOutputsError::Order);
        }
        *last = Some(row.outpoint);
        sink.put(&row)?;
    }
    Ok(page.next_cursor.map(UtxoCursor::into_inner))
}
/// Resume exactly the saved finite event range, never a growing remote tip.
pub(crate) async fn advance_into(
    source: &impl OutputSource,
    address: &str,
    after: u64,
    target: u64,
    sink: &mut impl OutputSink,
    budget: &mut u64,
) -> Result<(), AddressOutputsError> {
    if target < after {
        return Err(AddressOutputsError::Backwards);
    }
    if target == after {
        return Ok(());
    }
    let mut tail = match sink.progress() {
        Some(ReadProgress::Tail(tail)) if tail.after == after && tail.target == target => tail,
        progress => TailProgress {
            after,
            target,
            cursor: None,
            previous: None,
            base: progress.and_then(|p| p.base()),
            expected: None,
            more: true,
        },
    };
    while tail.more {
        if crate::stop::stopping() {
            return Err(AddressOutputsError::Stopped);
        }
        let page = match source
            .events_range(
                address,
                after,
                target,
                tail.cursor.as_ref().map(UtxoCursor::as_str),
                MAX_HISTORY_PAGE_LIMIT,
            )
            .await
        {
            Err(ServiceError::Refused {
                status: 404,
                reason: Some(tenrai_client_api::ApiErrorReason::HistoryNotHeld),
                ..
            }) => {
                return Err(AddressOutputsError::HistoryGap);
            }
            result => result?,
        };
        if page.address != address {
            return Err(AddressOutputsError::Foreign);
        }
        if page.history_from > after.saturating_add(1) {
            return Err(AddressOutputsError::HistoryGap);
        }
        if page.indexed_height < target {
            return Err(AddressOutputsError::Backwards);
        }
        if page.events.len() > usize::from(MAX_HISTORY_PAGE_LIMIT)
            || page.events.is_empty() && page.next_cursor.is_some()
        {
            return Err(AddressOutputsError::Order);
        }
        for event in page.events {
            *budget = budget.checked_sub(1).ok_or(AddressOutputsError::Budget)?;
            let key = EventPosition {
                height: event.finalized_height,
                spent: event.kind == AddressEventKind::Spent,
                outpoint: event.outpoint,
            };
            if key.height <= after
                || key.height > target
                || tail.previous.is_some_and(|old| key <= old)
            {
                return Err(AddressOutputsError::Order);
            }
            tail.previous = Some(key);
            match event.kind {
                AddressEventKind::Received => sink.put(&received(&event))?,
                AddressEventKind::Spent => sink.remove(&event.outpoint)?,
            }
        }
        if page.next_cursor.is_some() && page.next_cursor == tail.cursor {
            return Err(AddressOutputsError::Order);
        }
        tail.cursor = page.next_cursor;
        tail.more = tail.cursor.is_some();
        if tail.more {
            sink.checkpoint(Some(ReadProgress::Tail(tail.clone())), None)
                .await?;
        } else if let Some(mut base) = tail.base.take() {
            base.watermark = target;
            sink.checkpoint(Some(ReadProgress::Base(base)), None)
                .await?;
        } else {
            sink.checkpoint(None, Some(target)).await?;
        }
        tokio::task::yield_now().await;
    }
    Ok(())
}
async fn moving_page(
    source: &impl OutputSource,
    address: &str,
    network: Network,
    after: Option<&str>,
) -> Result<UtxoPage, AddressOutputsError> {
    let page = source
        .moving_page(address, after, MAX_UTXO_PAGE_LIMIT)
        .await?;
    page.validate()?;
    if page.address != address || page.network != network {
        return Err(AddressOutputsError::Foreign);
    }
    Ok(page)
}
