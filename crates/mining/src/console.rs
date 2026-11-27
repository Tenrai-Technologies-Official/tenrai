use std::{
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Mutex,
    time::Duration,
};
pub use tenrai_platform::hold_window;
use tracing_subscriber::{
    EnvFilter, fmt, fmt::time::ChronoLocal, fmt::writer::BoxMakeWriter, layer::SubscriberExt,
    util::SubscriberInitExt,
};

pub const TALLY_EVERY: Duration = Duration::from_secs(5);
/// A log file this large moves to `<name>.old`, so a long run keeps at most twice this on disk.
const LOG_FILE_BYTES: u64 = 64 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finds {
    Blocks,
    Shares,
}

/// Sums up finds so a busy rig logs one line every few seconds instead of one per find.
pub struct Tally {
    finds: Finds,
    counts: Mutex<Counts>,
}

#[derive(Default)]
struct Counts {
    accepted: u64,
    rejected: u64,
    stale: u64,
    blocks: u64,
    heights: Option<(u64, u64)>,
    reason: Option<String>,
}

impl Tally {
    pub fn new(finds: Finds) -> Self {
        Self {
            finds,
            counts: Mutex::new(Counts::default()),
        }
    }

    pub const fn finds(&self) -> Finds {
        self.finds
    }

    pub fn accepted(&self, block: bool, height: Option<u64>) {
        self.update(|counts| {
            counts.accepted += 1;
            counts.blocks += u64::from(block);
            if let Some(height) = height {
                let (low, high) = counts.heights.unwrap_or((height, height));
                counts.heights = Some((low.min(height), high.max(height)));
            }
        });
    }

    pub fn rejected(&self, reason: String) {
        self.update(|counts| {
            counts.rejected += 1;
            counts.reason = Some(reason);
        });
    }

    pub fn stale(&self) {
        self.update(|counts| counts.stale += 1);
    }

    /// Logs and resets; silent when nothing came in.
    pub fn log(&self) {
        match self.take() {
            Some((true, line)) => tracing::warn!("{line}"),
            Some((false, line)) => tracing::info!("{line}"),
            None => {}
        }
    }

    fn take(&self) -> Option<(bool, String)> {
        let counts = std::mem::take(&mut *self.counts.lock().ok()?);
        let found = counts.accepted + counts.rejected + counts.stale;
        if found == 0 {
            return None;
        }
        let heights = match counts.heights {
            Some((low, high)) if low == high => format!(" at height {low}"),
            Some((low, high)) => format!(" at heights {low}-{high}"),
            None => String::new(),
        };
        let mut parts = vec![format!("{} accepted{heights}", counts.accepted)];
        if counts.rejected > 0 {
            let reason = counts.reason.unwrap_or_default();
            parts.push(format!("{} rejected ({reason})", counts.rejected));
        }
        if counts.stale > 0 {
            parts.push(format!("{} stale", counts.stale));
        }
        if self.finds == Finds::Shares && counts.blocks > 0 {
            parts.push(plural(counts.blocks, "block"));
        }
        let noun = match self.finds {
            Finds::Blocks => "block",
            Finds::Shares => "share",
        };
        let line = format!(
            "{} in the last {}s: {}",
            plural(found, noun),
            TALLY_EVERY.as_secs(),
            parts.join(", ")
        );
        Some((counts.rejected > 0, line))
    }

    fn update(&self, change: impl FnOnce(&mut Counts)) {
        if let Ok(mut counts) = self.counts.lock() {
            change(&mut counts);
        }
    }
}

fn plural(count: u64, noun: &str) -> String {
    match count {
        1 => format!("1 {noun}"),
        count => format!("{count} {noun}s"),
    }
}

/// Ends a start the command line or the config file stopped. Help and the version print and
/// succeed; an error keeps a window of its own open until Enter.
pub fn usage_exit(error: &clap::Error) -> ExitCode {
    let _ = error.print();
    if error.use_stderr() {
        hold_window();
    }
    ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(1))
}

/// Ends a run that failed: a window of its own stays open until Enter, so the reason is read.
pub fn failure_exit() -> ExitCode {
    hold_window();
    ExitCode::FAILURE
}

pub struct LogOptions<'a> {
    pub targets: &'a [&'a str],
    pub debug: bool,
    pub color: bool,
    pub file: Option<&'a Path>,
    pub stderr: bool,
}

/// `RUST_LOG`, when set, replaces the filter built from `targets` and `debug`.
pub fn init(options: LogOptions<'_>) -> io::Result<()> {
    let level = if options.debug { "debug" } else { "info" };
    let directives = options
        .targets
        .iter()
        .fold(String::from("warn"), |all, target| {
            format!("{all},{target}={level}")
        });
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(directives));
    let terminal = if options.stderr {
        io::stderr().is_terminal()
    } else {
        io::stdout().is_terminal()
    };
    let color = options.color && terminal && enable_ansi();
    let writer = if options.stderr {
        BoxMakeWriter::new(io::stderr)
    } else {
        BoxMakeWriter::new(io::stdout)
    };
    let console = fmt::layer()
        .with_target(options.debug)
        .with_timer(timer(options.debug))
        .with_ansi(color)
        .with_writer(writer);
    let file = match options.file {
        Some(path) => Some(
            fmt::layer()
                .with_ansi(false)
                .with_timer(timer(options.debug))
                .with_writer(Mutex::new(RotatingFile::open(path, LOG_FILE_BYTES)?)),
        ),
        None => None,
    };
    tracing_subscriber::registry()
        .with(filter)
        .with(console)
        .with(file)
        .try_init()
        .map_err(io::Error::other)
}

struct RotatingFile {
    path: PathBuf,
    file: Option<File>,
    written: u64,
    limit: u64,
}

impl RotatingFile {
    fn open(path: &Path, limit: u64) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let written = file.metadata()?.len();
        Ok(Self {
            path: path.to_path_buf(),
            file: Some(file),
            written,
            limit,
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        drop(self.file.take());
        let mut old = self.path.clone().into_os_string();
        old.push(".old");
        let _ = fs::remove_file(&old);
        fs::rename(&self.path, &old)?;
        self.file = Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?,
        );
        self.written = 0;
        Ok(())
    }
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written.saturating_add(buf.len() as u64) > self.limit
            && self.written > 0
            && let Err(error) = self.rotate()
        {
            eprintln!("cannot rotate {}: {error}", self.path.display());
        }
        if self.file.is_none() {
            self.file = Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)?,
            );
        }
        let file = self.file.as_mut().expect("opened above");
        let written = file.write(buf)?;
        self.written = self.written.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().map_or(Ok(()), File::flush)
    }
}

/// Debug logs carry milliseconds, which is what the order of events within a cut needs.
fn timer(debug: bool) -> ChronoLocal {
    let format = if debug {
        "%Y-%m-%d %H:%M:%S%.3f"
    } else {
        "%Y-%m-%d %H:%M:%S"
    };
    ChronoLocal::new(format.into())
}

/// Switches the Windows console to ANSI escapes; false when it cannot show colours.
#[cfg(windows)]
pub fn enable_ansi() -> bool {
    nu_ansi_term::enable_ansi_support().is_ok()
}

#[cfg(not(windows))]
pub fn enable_ansi() -> bool {
    true
}

#[cfg(test)]
#[path = "tests/console.rs"]
mod tests;
