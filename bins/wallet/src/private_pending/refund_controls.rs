//! Cancellation stops automatic replay; only a separately verified QC can close its input claim.
use super::*;
use tenrai_wallet::{RefundWatchRecord, SignedRefundWatchRecord};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RefundStop {
    intent: String,
    account: u32,
    pub(crate) attempt: u8,
    pub(crate) transaction: Option<String>,
}
fn key(account: u32, intent: tenrai_primitives::Hash384) -> String {
    let mut bytes = account.to_be_bytes().to_vec();
    bytes.extend_from_slice(intent.as_bytes());
    digest(b"TRAI/WALLET/REFUND-STOP/V1", &bytes)
}
impl Journal<'_> {
    fn decode_refund_stop(
        &self,
        intent: tenrai_primitives::Hash384,
        raw: Option<Vec<u8>>,
    ) -> Result<Option<RefundStop>> {
        let stop = raw
            .map(|value| self.unseal::<RefundStop>(&value, MAX_META))
            .transpose()?;
        if let Some(stop) = &stop {
            ensure!(
                stop.intent == intent.to_hex()
                    && stop.account == self.account
                    && stop.attempt <= tenrai_wallet::MAX_REFUND_WATCH_ATTEMPTS,
                "refund stop belongs to another intent/account"
            );
            if let Some(transaction) = &stop.transaction {
                hash(transaction)?;
            }
        }
        Ok(stop)
    }
    pub(super) fn refund_stop_at(
        &self,
        db: &rusqlite::Connection,
        meta: &Metadata,
        intent: tenrai_primitives::Hash384,
    ) -> Result<Option<RefundStop>> {
        let key = key(self.account, intent);
        let raw = request_index::lookup(db, &meta.root, &key)?
            .map(|commitment| request_index::row(db, &key, &commitment))
            .transpose()?;
        self.decode_refund_stop(intent, raw)
    }
    pub(crate) fn refund_stop(
        &self,
        intent: tenrai_primitives::Hash384,
    ) -> Result<Option<RefundStop>> {
        let key = key(self.account, intent);
        self.aux(&key, &[], &[], |_, _, raw| {
            Ok((self.decode_refund_stop(intent, raw)?, None))
        })
    }
    pub(crate) fn stop_refund_watch(&self, record: &SignedRefundWatchRecord) -> Result<()> {
        record.verify()?;
        ensure!(
            matches!(record.record(), RefundWatchRecord::Cancel { .. }),
            "only owner-signed cancellation stops automatic refunds"
        );
        let intent = record.intent();
        ensure!(
            intent.chain_id == tenrai_primitives::Hash384(*self.key.chain_id())
                && intent.path.account() == self.account,
            "refund cancellation belongs to another operational chain/account"
        );
        let stop = RefundStop {
            intent: intent.intent_id().to_hex(),
            account: self.account,
            attempt: record.record().attempt(),
            transaction: record
                .pending_transaction()?
                .map(|tx| tx.transaction_id().to_hex()),
        };
        let key = key(self.account, intent.intent_id());
        self.aux(&key, &[], &[], |_, _, previous| {
            if let Some(previous) = previous {
                let old: RefundStop = self.unseal(&previous, MAX_META)?;
                ensure!(
                    old.intent == stop.intent && old.account == stop.account,
                    "refund stop identity changed"
                );
                return Ok(((), None));
            }
            Ok(((), Some(self.seal(&stop, MAX_META)?)))
        })
    }
}
