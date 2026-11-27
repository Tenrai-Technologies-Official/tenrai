//! Bounded authenticated closed-receipt pages, independent of active frame count.
use super::*;
pub(crate) struct ReceiptPage {
    pub(crate) entries: Vec<Entry>,
    pub(crate) next_after: Option<String>,
}
impl Journal<'_> {
    pub(crate) fn receipts(&self, after: Option<&str>, limit: u16) -> Result<ReceiptPage> {
        ensure!(
            (1..=64).contains(&limit),
            "private receipt page limit must be between 1 and 64"
        );
        self.with_db(|db, meta| {
            let mut rows = request_index::page(db, &meta.root, after, usize::from(limit) + 1)?;
            let more = rows.len() > usize::from(limit);
            if more {
                rows.pop();
            }
            let next_after = if more {
                rows.last().map(|r| r.0.clone())
            } else {
                None
            };
            let mut entries = Vec::new();
            for (key, expected) in rows {
                let sealed = request_index::row(db, &key, &expected)?;
                let value: serde_json::Value = self.unseal(&sealed, MAX_META)?;
                if value.get("role").and_then(serde_json::Value::as_str) == Some(ROLE) {
                    let entry = self.decode_entry_any(&key, &sealed, &meta)?;
                    if entry.account == self.account && !entry.active() {
                        entries.push(entry);
                    }
                }
            }
            Ok(ReceiptPage {
                entries,
                next_after,
            })
        })
    }
}
