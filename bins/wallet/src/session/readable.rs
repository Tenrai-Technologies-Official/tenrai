use crate::output::Doc;

const AMOUNT_WIDTH: usize = 16;

/// The history for reading: what happened on one line, the transaction ID on the next.
pub(crate) fn history(document: &Doc) -> Vec<String> {
    let rows = document.rows("transactions");
    let held_from = document
        .text("history_from")
        .filter(|height| height.as_str() != "0");
    if rows.is_empty() && held_from.is_none() {
        return vec!["  No transactions yet.".to_owned()];
    }
    let mut lines = Vec::with_capacity(rows.len() * 2 + 1);
    for row in rows {
        let amount = row.text("amount").unwrap_or_default();
        lines.push(format!("  {amount:>AMOUNT_WIDTH$} TRAI  {}", happened(row)));
        if let Some(id) = row.text("transaction") {
            lines.push(format!("  {:AMOUNT_WIDTH$}       {id}", ""));
        }
    }
    if let Some(height) = held_from {
        lines.push(format!(
            "  This node holds the history from cut {height} on; older transactions may exist."
        ));
    }
    lines
}

fn happened(row: &Doc) -> String {
    let kind = row.text("kind").unwrap_or_default();
    let mut text = match row.text("status").as_deref() {
        Some("final") => {
            let what = match (kind.as_str(), row.text("sources").as_deref()) {
                ("received", Some("work_reward")) => "mining reward",
                ("received", Some("stake_reward")) => "staking reward",
                ("received", Some("private_exit")) => "received from private",
                ("received", _) => "received",
                ("sent", _) => "sent",
                _ => "moved within this wallet",
            };
            let cut = row.text("height").unwrap_or_default();
            match row.text("confirmations").as_deref() {
                Some("1") => format!("{what}, final in cut {cut}, 1 confirmation"),
                Some(count) => format!("{what}, final in cut {cut}, {count} confirmations"),
                None => format!("{what}, final in cut {cut}"),
            }
        }
        Some("pending") => match row.text("valid_until") {
            Some(cut) => format!("{} pending, valid until cut {cut}", kind.replace('_', " ")),
            None => format!("{} pending", kind.replace('_', " ")),
        },
        Some(status) => format!("incoming, {status}"),
        None => kind,
    };
    if row.text("messenger").as_deref() == Some("yes") {
        text.push_str(", messenger");
    } else if let Some(message) = row.text("payload_text") {
        text.push_str(&format!(", message: {message}"));
    }
    text
}

#[cfg(test)]
mod tests;
