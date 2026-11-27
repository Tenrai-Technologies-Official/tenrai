use crate::output::Doc;
use std::time::Duration;
use tenrai_client_api::TransactionView;
use tenrai_primitives::{Hash384, decode_recipient_payloads, is_messenger_payload};
use tenrai_wallet::{Service, payload_text};

const RETRY_AFTER: Duration = Duration::from_secs(1);

/// The payload of a transaction, the addresses that paid for it and those it paid.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Details {
    pub(crate) payload: Vec<u8>,
    pub(crate) senders: Vec<String>,
    /// Output addresses by index, to name the recipient of each recipient payload.
    pub(crate) outputs: Vec<(u32, String)>,
}

impl Details {
    /// `None` when the payload is not hexadecimal; with `ignore_payloads` it is dropped unread.
    pub(crate) fn of(view: &TransactionView, ignore_payloads: bool) -> Option<Self> {
        let payload = match view.payload_hex.as_deref() {
            Some(text) if !ignore_payloads => hex::decode(text).ok()?,
            _ => Vec::new(),
        };
        let mut senders = Vec::new();
        for input in &view.inputs {
            if let Some(spent) = &input.spends
                && !senders.contains(&spent.address)
            {
                senders.push(spent.address.clone());
            }
        }
        let outputs = view
            .outputs
            .iter()
            .map(|output| (output.index, output.address.clone()))
            .collect();
        Some(Self {
            payload,
            senders,
            outputs,
        })
    }

    /// One row per recipient payload, `protocol/recipient-payloads-v1.md`; none for an ordinary payload.
    fn recipient_payloads(&self) -> Vec<Doc> {
        decode_recipient_payloads(&self.payload)
            .unwrap_or_default()
            .into_iter()
            .map(|entry| {
                let address = self
                    .outputs
                    .iter()
                    .find(|(index, _)| *index == u32::from(entry.output))
                    .map(|(_, address)| address.clone());
                Doc::new()
                    .put("output", entry.output)
                    .put("address", address)
                    .put("payload_hex", hex::encode(&entry.payload))
                    .put(
                        "payload_text",
                        payload_text(&entry.payload).map(str::to_owned),
                    )
            })
            .collect()
    }
}

/// Asks once more after an outage; a busy service is already asked again by `Service`.
pub(crate) async fn read(service: &Service, id: Hash384) -> Option<TransactionView> {
    for attempt in 0..2 {
        match service.transaction(id).await {
            Ok(view) => return Some(view),
            Err(error) if attempt == 0 && error.is_transient() => {
                tokio::time::sleep(RETRY_AFTER).await;
            }
            Err(error) => {
                tracing::debug!("cannot read transaction {}: {error}", id.to_hex());
                return None;
            }
        }
    }
    None
}

/// `payload_read` false means the transaction could not be read: payload and senders are unknown.
/// A payload that gives each recipient its own also lists them in `recipient_payloads`.
/// `payload_ignored` says payloads are switched off, so none is shown whether the transaction has one or not.
/// `messenger` marks a chat message of the web wallet; its frame is not shown.
pub(crate) fn put(row: Doc, details: Option<&Details>, ignore_payloads: bool) -> Doc {
    let payload = details
        .map(|details| details.payload.as_slice())
        .filter(|bytes| !bytes.is_empty() && !ignore_payloads);
    let messenger = payload.is_some_and(is_messenger_payload);
    let payload = payload.filter(|_| !messenger);
    row.put("payload_hex", payload.map(hex::encode))
        .put(
            "payload_text",
            payload.and_then(payload_text).map(str::to_owned),
        )
        .list(
            "recipient_payloads",
            details
                .filter(|_| !ignore_payloads)
                .map_or_else(Vec::new, Details::recipient_payloads),
        )
        .put(
            "senders",
            details.map_or_else(Vec::new, |details| details.senders.clone()),
        )
        .put("payload_read", details.is_some())
        .put("payload_ignored", ignore_payloads)
        .put("messenger", messenger)
}

#[cfg(test)]
mod tests;
