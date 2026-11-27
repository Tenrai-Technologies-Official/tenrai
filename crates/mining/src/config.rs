use serde_json::{Map, Value};
use std::{
    ffi::OsString,
    io::Write,
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read config {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("config {path} is not valid JSON: {source}")]
    Json {
        path: String,
        source: serde_json::Error,
    },
    #[error("config {path} must be a JSON object")]
    Shape { path: String },
    #[error("config option {key} must be text, a number or a list of them")]
    Value { key: String },
    #[error("cannot write config {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
}

pub fn default_path(name: &str) -> Option<PathBuf> {
    Some(std::env::current_exe().ok()?.parent()?.join(name))
}

pub fn create_default(path: &Path, command: &clap::Command) -> std::io::Result<bool> {
    let mut entries = Map::new();
    for arg in command.get_arguments() {
        let Some(long) = arg.get_long() else {
            continue;
        };
        if arg.is_hide_set() || matches!(long, "config" | "help" | "version") {
            continue;
        }
        let value = if !arg.get_action().takes_values() {
            Value::Bool(false)
        } else if arg.get_env().is_some() {
            Value::Null
        } else {
            let mut defaults: Vec<Value> = arg
                .get_default_values()
                .iter()
                .map(|value| Value::String(value.to_string_lossy().into_owned()))
                .collect();
            match defaults.len() {
                0 => Value::Null,
                1 => defaults.remove(0),
                _ => Value::Array(defaults),
            }
        };
        entries.insert(long.to_owned(), value);
    }
    let text = serde_json::to_string_pretty(&Value::Object(entries))? + "\n";
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => {
            file.write_all(text.as_bytes())?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
    }
}

/// Puts the file's options in front of the command line, so a later command-line value wins.
pub fn merge(args: Vec<OsString>, path: &Path) -> Result<Vec<OsString>, ConfigError> {
    let mut merged = args[..args.len().min(1)].to_vec();
    merged.extend(file_args(path)?);
    merged.extend(args.into_iter().skip(1));
    Ok(merged)
}

/// Sets one option in the file and keeps the others, so the next start needs no command line.
pub fn set(path: &Path, key: &str, value: &str) -> Result<(), ConfigError> {
    let label = path.display().to_string();
    let mut entries = match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(Value::Object(entries)) => entries,
            Ok(_) => return Err(ConfigError::Shape { path: label }),
            Err(source) => {
                return Err(ConfigError::Json {
                    path: label,
                    source,
                });
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Map::new(),
        Err(source) => {
            return Err(ConfigError::Read {
                path: label,
                source,
            });
        }
    };
    entries.insert(key.to_owned(), Value::String(value.to_owned()));
    let text = serde_json::to_string_pretty(&Value::Object(entries)).map_err(|source| {
        ConfigError::Json {
            path: label.clone(),
            source,
        }
    })? + "\n";
    std::fs::write(path, text).map_err(|source| ConfigError::Write {
        path: label,
        source,
    })
}

/// Turns `{"long-option": value}` into `--long-option value`; `true` is a bare switch.
pub fn file_args(path: &Path) -> Result<Vec<OsString>, ConfigError> {
    let label = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: label.clone(),
        source,
    })?;
    let value = serde_json::from_str(&text).map_err(|source| ConfigError::Json {
        path: label.clone(),
        source,
    })?;
    let Value::Object(entries) = value else {
        return Err(ConfigError::Shape { path: label });
    };
    let mut args = Vec::new();
    for (key, value) in entries {
        let flag = OsString::from(format!("--{key}"));
        let values = match value {
            Value::Bool(true) => Vec::new(),
            Value::Bool(false) | Value::Null => continue,
            Value::Array(items) => items,
            other => vec![other],
        };
        if values.is_empty() {
            args.push(flag.clone());
        }
        for value in values {
            let text = match value {
                Value::String(text) => text,
                Value::Number(number) => number.to_string(),
                _ => return Err(ConfigError::Value { key }),
            };
            args.extend([flag.clone(), text.into()]);
        }
    }
    Ok(args)
}

#[cfg(test)]
#[path = "tests/config.rs"]
mod tests;
