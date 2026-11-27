use clap::ValueEnum;
use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::Value;
use std::{
    io::IsTerminal,
    sync::atomic::{AtomicBool, Ordering},
};
use tenrai_primitives::{format_trai_amount, sha384_domain_hash};
use tenrai_wallet::printable;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub(crate) enum Format {
    Human,
    #[default]
    Text,
    Json,
}

impl Format {
    /// Defaults to human-readable output on a terminal and key-value pairs otherwise.
    pub(crate) fn usual() -> Self {
        if std::io::stdout().is_terminal() {
            Self::Human
        } else {
            Self::Text
        }
    }
}

const WORDS_PER_ROW: usize = 4;

static NOTES_TO_LOG: AtomicBool = AtomicBool::new(false);

const LOG_PAYLOAD_DOMAIN: &[u8] = b"TRAI_WALLET_LOG_PAYLOAD_V1";

/// A recovery phrase as numbered words, four in a row, for writing down.
pub(crate) fn word_rows(phrase: &str) -> Vec<String> {
    let words = phrase.split_whitespace().collect::<Vec<_>>();
    words
        .chunks(WORDS_PER_ROW)
        .enumerate()
        .map(|(row, chunk)| {
            let line = chunk
                .iter()
                .enumerate()
                .map(|(column, word)| {
                    format!("{:>2}. {word:<10}", row * WORDS_PER_ROW + column + 1)
                })
                .collect::<Vec<_>>()
                .join("  ");
            format!("  {}", line.trim_end())
        })
        .collect()
}

pub(crate) fn print_words(phrase: &str) {
    for row in word_rows(phrase) {
        println!("{row}");
    }
}

pub(crate) fn trai(atoms: u128) -> String {
    format_trai_amount(atoms)
}

pub(crate) fn signed_trai(atoms: i128) -> String {
    let sign = if atoms < 0 { "-" } else { "+" };
    format!("{sign}{}", format_trai_amount(atoms.unsigned_abs()))
}

pub(crate) fn duration(millis: u64) -> String {
    let minutes = millis.div_ceil(60_000);
    if minutes <= 1 {
        return "about a minute".to_owned();
    }
    let (days, hours, rest) = (minutes / 1_440, minutes % 1_440 / 60, minutes % 60);
    match (days, hours, rest) {
        (0, 0, rest) => format!("{rest} min"),
        (0, hours, 0) => format!("{hours} h"),
        (0, hours, rest) => format!("{hours} h {rest} min"),
        (days, 0, _) => format!("{days} d"),
        (days, hours, _) => format!("{days} d {hours} h"),
    }
}

#[derive(Clone)]
pub(crate) enum Node {
    Value(Value),
    Doc(Doc),
    List(Vec<Doc>),
}

#[derive(Clone, Default)]
pub(crate) struct Doc(Vec<(&'static str, Node)>);

impl std::fmt::Debug for Doc {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Doc")
            .field("field_count", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl Doc {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn put(mut self, key: &'static str, value: impl Into<Value>) -> Self {
        self.0.push((key, Node::Value(value.into())));
        self
    }

    pub(crate) fn doc(mut self, key: &'static str, value: Doc) -> Self {
        self.0.push((key, Node::Doc(value)));
        self
    }

    pub(crate) fn list(mut self, key: &'static str, items: Vec<Doc>) -> Self {
        self.0.push((key, Node::List(items)));
        self
    }

    pub(crate) fn merge(mut self, other: Doc) -> Self {
        self.0.extend(other.0);
        self
    }

    /// One value as a person reads it; nothing for a missing or empty one.
    pub(crate) fn text(&self, key: &str) -> Option<String> {
        self.0.iter().find_map(|(name, node)| match node {
            Node::Value(Value::Null) => None,
            Node::Value(value) if *name == key => Some(human_scalar(value)),
            _ => None,
        })
    }

    pub(crate) fn rows(&self, key: &str) -> &[Doc] {
        self.0
            .iter()
            .find_map(|(name, node)| match node {
                Node::List(rows) if *name == key => Some(rows.as_slice()),
                _ => None,
            })
            .unwrap_or_default()
    }

    pub(crate) fn human(&self, indent: usize) -> Vec<String> {
        let pad = " ".repeat(indent);
        let width = self
            .0
            .iter()
            .filter(|(_, node)| matches!(node, Node::Value(_) | Node::List(_)))
            .map(|(key, _)| key.len())
            .max()
            .unwrap_or(0);
        let mut lines = Vec::new();
        for (key, node) in &self.0 {
            let label = key.replace('_', " ");
            match node {
                Node::Value(Value::Null) => {}
                Node::Value(value) => {
                    lines.push(format!("{pad}{label:<width$}  {}", human_scalar(value)));
                }
                Node::Doc(doc) => {
                    lines.push(format!("{pad}{label}"));
                    lines.extend(doc.human(indent + 2));
                }
                Node::List(items) if items.is_empty() => {
                    lines.push(format!("{pad}{label:<width$}  none"));
                }
                Node::List(items) => {
                    lines.push(format!("{pad}{label}"));
                    lines.extend(items.iter().map(|item| format!("{pad}  {}", item.inline())));
                }
            }
        }
        lines
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (key, node) in &self.0 {
            match node {
                Node::Value(value) => lines.push(format!("{key}={}", scalar(value))),
                Node::Doc(doc) => lines.extend(
                    doc.0
                        .iter()
                        .map(|(name, node)| format!("{key}.{name}={}", flat(node))),
                ),
                Node::List(items) if items.is_empty() => lines.push(format!("{key}=none")),
                Node::List(items) => {
                    lines.extend(items.iter().map(|item| format!("{key}: {}", item.inline())))
                }
            }
        }
        lines
    }

    pub(crate) fn inline(&self) -> String {
        self.0
            .iter()
            .filter(|(_, node)| !matches!(node, Node::Value(Value::Null)))
            .map(|(name, node)| format!("{name}={}", flat(node)))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// A log form that never includes untrusted transaction payload bytes.
    pub(crate) fn log_inline(&self) -> String {
        self.0
            .iter()
            .filter(|(_, node)| !matches!(node, Node::Value(Value::Null)))
            .map(|(name, node)| format!("{name}={}", log_flat(name, node)))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl Serialize for Doc {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, node) in &self.0 {
            match node {
                Node::Value(value) => map.serialize_entry(key, &clean(value))?,
                Node::Doc(doc) => map.serialize_entry(key, doc)?,
                Node::List(items) => map.serialize_entry(key, items)?,
            }
        }
        map.end()
    }
}

pub(crate) fn print(format: Format, document: &Doc) {
    match format {
        Format::Json => println!("{}", json(document)),
        Format::Text => {
            for line in document.lines() {
                println!("{line}");
            }
        }
        Format::Human => {
            for line in document.human(2) {
                println!("{line}");
            }
        }
    }
}

pub(crate) fn event(format: Format, document: &Doc) {
    match format {
        Format::Json => println!("{}", json(document)),
        Format::Text | Format::Human => println!("{}", document.inline()),
    }
}

pub(crate) fn notes_to_log() {
    NOTES_TO_LOG.store(true, Ordering::Relaxed);
}

pub(crate) fn note(message: &str) {
    let message = printable(message);
    if !NOTES_TO_LOG.load(Ordering::Relaxed) {
        eprintln!("{message}");
    } else if let Some(warning) = message.strip_prefix("WARNING: ") {
        tracing::warn!("{warning}");
    } else {
        tracing::info!("{}", message.strip_prefix("NOTE: ").unwrap_or(&message));
    }
}

/// The error and its causes, each said once: a message that already ends with its cause leaves it out.
pub(crate) fn error_text(error: &anyhow::Error) -> String {
    let mut text = String::new();
    for cause in error.chain() {
        let part = cause.to_string();
        if text.ends_with(&part) {
            continue;
        }
        if !text.is_empty() {
            text.push_str(": ");
        }
        text.push_str(&part);
    }
    text
}

fn json(document: &Doc) -> String {
    serde_json::to_string(document).unwrap_or_else(|_| "{}".to_owned())
}

fn clean(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(printable(text)),
        Value::Array(items) => Value::Array(items.iter().map(clean).collect()),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, field)| (printable(key), clean(field)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn flat(node: &Node) -> String {
    match node {
        Node::Value(value) => scalar(value),
        Node::Doc(doc) => format!("[{}]", doc.inline()),
        Node::List(items) => items
            .iter()
            .map(|item| format!("[{}]", item.inline()))
            .collect::<Vec<_>>()
            .join(","),
    }
}

fn log_flat(name: &str, node: &Node) -> String {
    match node {
        Node::Value(value) if is_payload_field(name) => payload_log_value(name, value),
        Node::Value(value) => scalar(value),
        Node::Doc(doc) => format!("[{}]", doc.log_inline()),
        Node::List(items) => items
            .iter()
            .map(|item| format!("[{}]", item.log_inline()))
            .collect::<Vec<_>>()
            .join(","),
    }
}

fn is_payload_field(name: &str) -> bool {
    matches!(
        name,
        "payload" | "payload_text" | "payload_hex" | "wire_hex"
    )
}

fn payload_log_value(name: &str, value: &Value) -> String {
    if value.is_null() {
        return "none".to_owned();
    }
    let bytes = match value {
        Value::String(text) if name.ends_with("_hex") => {
            hex::decode(text).unwrap_or_else(|_| text.as_bytes().to_vec())
        }
        Value::String(text) => text.as_bytes().to_vec(),
        _ => serde_json::to_vec(value).unwrap_or_default(),
    };
    let digest = sha384_domain_hash(LOG_PAYLOAD_DOMAIN, &[&bytes]);
    format!("redacted(bytes={} sha384={digest})", bytes.len())
}

fn human_scalar(value: &Value) -> String {
    match value {
        Value::String(text) => printable(text),
        Value::Bool(true) => "yes".to_owned(),
        Value::Bool(false) => "no".to_owned(),
        other => scalar(other),
    }
}

fn scalar(value: &Value) -> String {
    match value {
        Value::Null => "none".to_owned(),
        Value::String(text) if text.is_empty() => "\"\"".to_owned(),
        Value::String(text) if text.contains(char::is_whitespace) => {
            format!("\"{}\"", printable(text))
        }
        Value::String(text) => printable(text),
        Value::Array(items) => items.iter().map(scalar).collect::<Vec<_>>().join(","),
        other => printable(&other.to_string()),
    }
}

#[cfg(test)]
mod tests;
