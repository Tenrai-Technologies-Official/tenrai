pub use tenrai_primitives::text::{is_safe_text, is_unsafe_char, printable};

const PREVIEW_HEX_BYTES: usize = 96;
const PREVIEW_TEXT_CHARS: usize = 160;

/// The payload as text when it passes `is_safe_text`; anything else is only shown as hex.
pub fn payload_text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|text| !text.is_empty() && is_safe_text(text))
}

pub fn payload_preview(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "none".to_owned();
    }
    if tenrai_primitives::is_messenger_payload(bytes) {
        return format!("messenger ({} bytes)", bytes.len());
    }
    if let Some(entries) = tenrai_primitives::decode_recipient_payloads(bytes) {
        let entries = entries
            .iter()
            .map(|entry| {
                format!(
                    "output {}: {}",
                    entry.output,
                    payload_preview(&entry.payload)
                )
            })
            .collect::<Vec<_>>();
        return format!(
            "one per recipient ({} bytes); {}",
            bytes.len(),
            entries.join("; ")
        );
    }
    if let Some(text) = payload_text(bytes) {
        let shown = text.chars().take(PREVIEW_TEXT_CHARS).collect::<String>();
        let more = if text.chars().count() > PREVIEW_TEXT_CHARS {
            "…"
        } else {
            ""
        };
        return format!("text ({} bytes): {shown}{more}", bytes.len());
    }
    let shown = hex::encode(&bytes[..bytes.len().min(PREVIEW_HEX_BYTES)]);
    let more = if bytes.len() > PREVIEW_HEX_BYTES {
        "…"
    } else {
        ""
    };
    format!("hex ({} bytes): {shown}{more}", bytes.len())
}

#[cfg(test)]
mod tests;
