//! Complete public record streaming, retaining only the requested local recipient paths.

use crate::private_scan::{HISTORY_HINT, PAGE};
use anyhow::{Context, Result, anyhow, ensure};
use tenrai_primitives::{SPEND_LOCK_BYTES, SpendLock};
use tenrai_traidag::tsp2::{
    Tsp2RecipientRecord,
    wallet::{Tsp2WalletAnchor, Tsp2WalletRecords},
};
use tenrai_wallet::Service;

pub(crate) async fn read_records(
    service: &Service,
    anchor: &Tsp2WalletAnchor,
    owners: &[SpendLock],
) -> Result<Tsp2WalletRecords> {
    let mut selected = Tsp2WalletRecords::new(anchor, owners)?;
    fill_records(service, anchor, &mut selected).await?;
    Ok(selected)
}

pub(crate) async fn fill_records(
    service: &Service,
    anchor: &Tsp2WalletAnchor,
    selected: &mut Tsp2WalletRecords,
) -> Result<()> {
    while let Some(from) = selected.next_index() {
        let page = service
            .private_records(from, PAGE)
            .await
            .context(HISTORY_HINT)?;
        ensure!(
            !page.records.is_empty()
                && page.records.len() <= usize::from(PAGE)
                && page
                    .records
                    .first()
                    .is_some_and(|row| row.record_index == from),
            "the node did not serve the record log from {from}"
        );
        for row in page
            .records
            .into_iter()
            .take_while(|row| u128::from(row.record_index) < anchor.record_count())
        {
            let owner: [u8; SPEND_LOCK_BYTES] = hex::decode(&row.owner)?
                .try_into()
                .map_err(|_| anyhow!("the node served a malformed record owner"))?;
            let owner = SpendLock::from_bytes(owner)?;
            let record = Tsp2RecipientRecord::from_bytes(&hex::decode(&row.record)?)
                .map_err(|error| anyhow!("the node served a malformed record: {error}"))?;
            selected.take(row.record_index, owner, record)?;
        }
    }
    selected.finish(anchor)?;
    Ok(())
}
