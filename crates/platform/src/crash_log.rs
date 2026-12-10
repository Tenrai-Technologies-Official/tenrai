use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::Path,
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

static CRASH_FILE: OnceLock<File> = OnceLock::new();

/// Records panic details and native aborts in `path`. The first call selects the log file.
pub fn record_crashes(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    if CRASH_FILE.set(file).is_err() {
        return Ok(());
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let mut at = [0u8; 23];
        let at = utc_now(&mut at);
        let thread = std::thread::current();
        let backtrace = std::backtrace::Backtrace::force_capture();
        record(
            format!(
                "{} panic in thread {}: {info}\n{backtrace}\n",
                String::from_utf8_lossy(at),
                thread.name().unwrap_or("unnamed")
            )
            .as_bytes(),
        );
        previous(info);
    }));
    catch_native_abort();
    Ok(())
}

fn record(bytes: &[u8]) {
    if let Some(mut file) = CRASH_FILE.get() {
        let _ = file.write_all(bytes);
        let _ = file.sync_data();
    }
}

/// Writes from a stack buffer to avoid allocation in the signal handler.
extern "C" fn on_native_abort(_signal: i32) {
    const TEXT: &[u8] = b" abort from native code (SIGABRT)\n";
    let mut line = [0u8; 23 + TEXT.len()];
    let length = utc_now(&mut line[..23]).len();
    line[length..length + TEXT.len()].copy_from_slice(TEXT);
    record(&line[..length + TEXT.len()]);
}

#[cfg(unix)]
fn catch_native_abort() {
    // SAFETY: the handler uses a stack buffer and a file opened before registration.
    unsafe {
        libc::signal(
            libc::SIGABRT,
            on_native_abort as extern "C" fn(i32) as libc::sighandler_t,
        );
    }
}

#[cfg(windows)]
fn catch_native_abort() {
    const SIGABRT: i32 = 22;
    unsafe extern "C" {
        fn signal(signal: i32, handler: usize) -> usize;
    }
    // SAFETY: the C runtime calls the handler on the aborting thread before the process ends.
    unsafe {
        signal(SIGABRT, on_native_abort as extern "C" fn(i32) as usize);
    }
}

#[cfg(not(any(unix, windows)))]
fn catch_native_abort() {}

/// "YYYY-MM-DD HH:MM:SS UTC" for the current time, written into `buffer`.
fn utc_now(buffer: &mut [u8]) -> &[u8] {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    utc(seconds, buffer)
}

fn utc(seconds: u64, buffer: &mut [u8]) -> &[u8] {
    let days = seconds / 86_400;
    let time = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let mut text = [0u8; 23];
    let fields = [
        (0, 4, year),
        (5, 2, month),
        (8, 2, day),
        (11, 2, time / 3_600),
        (14, 2, time / 60 % 60),
        (17, 2, time % 60),
    ];
    text.copy_from_slice(b"0000-00-00 00:00:00 UTC");
    for (start, width, value) in fields {
        let mut value = value;
        for position in (start..start + width).rev() {
            text[position] = b'0' + (value % 10) as u8;
            value /= 10;
        }
    }
    let length = text.len().min(buffer.len());
    buffer[..length].copy_from_slice(&text[..length]);
    &buffer[..length]
}

/// Year, month and day of a day count since 1970-01-01 (proleptic Gregorian calendar).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let of_era = shifted - era * 146_097;
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let day_of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
#[path = "tests/crash_log.rs"]
mod tests;
