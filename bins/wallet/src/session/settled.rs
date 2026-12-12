use anyhow::{Context, Result};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write as _},
    path::PathBuf,
};
use tenrai_primitives::Hash384;
use tenrai_wire::OutPoint;

/// Maximum number of settled inputs retained for activity classification.
const MAX_SETTLED_SPENDS: usize = 65_536;
const FORMAT: &str = "tenrai settled spends 1";
/// Minimum size before compacting the log.
const REWRITE_FLOOR: u64 = 1 << 20;
/// Rewrite from memory when pending records reach this size.
const MAX_UNWRITTEN: usize = 8 << 20;

/// Own finalized spends awaiting observation by the address index.
#[derive(Default)]
pub(crate) struct SettledSpends {
    points: BTreeSet<OutPoint>,
    log: Option<Log>,
}

impl SettledSpends {
    /// Without a usable log the list is kept in memory only.
    pub(crate) fn open(vault: &std::path::Path, account: u32, chain: Hash384) -> Self {
        match Log::open(vault.as_os_str(), account, chain) {
            Ok((log, points)) => Self {
                points,
                log: Some(log),
            },
            Err(error) => {
                tracing::warn!(
                    "settled spends of account {account} stay in memory only: {error:#}"
                );
                Self::default()
            }
        }
    }

    /// Removes an observed input from the settled-spend set.
    pub(crate) fn take(&mut self, point: &OutPoint) -> bool {
        let taken = self.points.remove(point);
        if taken && let Some(log) = &mut self.log {
            log.note(b'-', point);
        }
        taken
    }

    pub(crate) fn settle(&mut self, points: impl IntoIterator<Item = OutPoint>) {
        if self.points.len() > MAX_SETTLED_SPENDS {
            self.points.clear();
            if let Some(log) = &mut self.log {
                log.clear();
            }
        }
        for point in points {
            if self.points.insert(point)
                && let Some(log) = &mut self.log
            {
                log.note(b'+', &point);
            }
        }
    }

    /// Appends pending records and retries failed saves on the next call.
    pub(crate) fn save(&mut self) {
        let Some(log) = &mut self.log else {
            return;
        };
        match log.save(&self.points) {
            Ok(()) => log.failing = false,
            Err(error) => {
                if !log.failing {
                    tracing::warn!("cannot keep the settled spends beside the vault: {error:#}");
                }
                log.failing = true;
                log.stale = true;
                log.unwritten.clear();
            }
        }
    }
}

struct Log {
    path: PathBuf,
    lock: PathBuf,
    header: String,
    unwritten: String,
    /// The next save rewrites the log from memory.
    stale: bool,
    failing: bool,
    floor: u64,
    limit: u64,
}

impl Log {
    fn open(vault: &OsStr, account: u32, chain: Hash384) -> Result<(Self, BTreeSet<OutPoint>)> {
        let chain = chain.to_hex();
        let base = suffixed(vault, &format!(".settled-{account}-{}", &chain[..16]));
        let mut log = Self {
            path: suffixed(base.as_os_str(), ".log"),
            lock: suffixed(base.as_os_str(), ".lock"),
            header: format!("{FORMAT} {chain}\n"),
            unwritten: String::new(),
            stale: false,
            failing: false,
            floor: REWRITE_FLOOR,
            limit: REWRITE_FLOOR,
        };
        let _held = log.hold()?;
        let bytes = match fs::read(&log.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", log.path.display()));
            }
        };
        let (points, whole) = replay(&bytes, &log.header);
        if whole {
            log.limit = log.limit(bytes.len() as u64);
        } else {
            log.rewrite(&points)?;
        }
        Ok((log, points))
    }

    /// Serializes log writes across wallet processes.
    fn hold(&self) -> Result<File> {
        let file = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.lock)
            .with_context(|| format!("cannot open {}", self.lock.display()))?;
        file.lock()
            .with_context(|| format!("cannot lock {}", self.lock.display()))?;
        Ok(file)
    }

    fn note(&mut self, kind: u8, point: &OutPoint) {
        if self.stale {
            return;
        }
        if self.unwritten.len() >= MAX_UNWRITTEN {
            self.unwritten.clear();
            self.stale = true;
            return;
        }
        push(&mut self.unwritten, kind, point);
    }

    fn clear(&mut self) {
        self.unwritten.clear();
        self.unwritten.push_str("*\n");
    }

    fn save(&mut self, points: &BTreeSet<OutPoint>) -> Result<()> {
        if self.unwritten.is_empty() && !self.stale {
            return Ok(());
        }
        let _held = self.hold()?;
        if self.stale {
            self.rewrite(points)?;
            self.stale = false;
            self.unwritten.clear();
            return Ok(());
        }
        let mut file = private_options()
            .append(true)
            .create(true)
            .open(&self.path)
            .with_context(|| format!("cannot open {}", self.path.display()))?;
        let length = file.metadata()?.len();
        let mut text = String::with_capacity(self.header.len() + self.unwritten.len());
        if length == 0 {
            text.push_str(&self.header);
        }
        text.push_str(&self.unwritten);
        file.write_all(text.as_bytes())
            .with_context(|| format!("cannot append to {}", self.path.display()))?;
        drop(file);
        self.unwritten.clear();
        if length + text.len() as u64 > self.limit {
            let bytes = fs::read(&self.path)
                .with_context(|| format!("cannot read {}", self.path.display()))?;
            let (live, _) = replay(&bytes, &self.header);
            self.rewrite(&live)?;
        }
        Ok(())
    }

    fn rewrite(&mut self, points: &BTreeSet<OutPoint>) -> Result<()> {
        let mut text = String::with_capacity(self.header.len() + points.len() * 104);
        text.push_str(&self.header);
        for point in points {
            push(&mut text, b'+', point);
        }
        let staging = suffixed(self.path.as_os_str(), ".tmp");
        let written = private_options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&staging)
            .and_then(|mut file| {
                file.write_all(text.as_bytes())
                    .and_then(|()| file.sync_all())
            })
            .and_then(|()| tenrai_platform::put_file_atomically(&staging, &self.path));
        if let Err(error) = written {
            let _ = fs::remove_file(&staging);
            return Err(error).with_context(|| format!("cannot rewrite {}", self.path.display()));
        }
        self.limit = self.limit(text.len() as u64);
        Ok(())
    }

    fn limit(&self, length: u64) -> u64 {
        length.saturating_mul(2).max(self.floor)
    }
}

/// Replays valid records and reports whether the log was complete.
fn replay(bytes: &[u8], header: &str) -> (BTreeSet<OutPoint>, bool) {
    let mut points = BTreeSet::new();
    if bytes.is_empty() {
        return (points, true);
    }
    let Some(body) = bytes.strip_prefix(header.as_bytes()) else {
        return (points, false);
    };
    let mut whole = true;
    for line in body.split_inclusive(|byte| *byte == b'\n') {
        let Some(line) = line.strip_suffix(b"\n") else {
            whole = false;
            break;
        };
        if line == b"*" {
            points.clear();
            continue;
        }
        match record(line) {
            Some((b'+', point)) => {
                points.insert(point);
            }
            Some((_, point)) => {
                points.remove(&point);
            }
            None => whole = false,
        }
    }
    if points.len() > MAX_SETTLED_SPENDS {
        points.clear();
        whole = false;
    }
    (points, whole)
}

fn record(line: &[u8]) -> Option<(u8, OutPoint)> {
    let (&kind, rest) = line.split_first()?;
    if kind != b'+' && kind != b'-' {
        return None;
    }
    let (id, index) = std::str::from_utf8(rest).ok()?.split_once(':')?;
    let output_index = index
        .parse::<u32>()
        .ok()
        .filter(|value| value.to_string() == index)?;
    let transaction_id = Hash384::from_hex(id).ok()?;
    Some((
        kind,
        OutPoint {
            transaction_id,
            output_index,
        },
    ))
}

fn push(text: &mut String, kind: u8, point: &OutPoint) {
    let _ = writeln!(
        text,
        "{}{}:{}",
        char::from(kind),
        point.transaction_id.to_hex(),
        point.output_index
    );
}

fn suffixed(base: &OsStr, suffix: &str) -> PathBuf {
    let mut name = base.to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(unix)]
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

#[cfg(not(unix))]
fn private_options() -> OpenOptions {
    OpenOptions::new()
}

#[cfg(test)]
mod tests;
