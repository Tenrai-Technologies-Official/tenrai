use std::io;

/// Waits for Ctrl+C or Ctrl+Break. Clears the inherited Windows Ctrl+C ignore flag.
#[cfg(windows)]
pub async fn stop_requested() -> io::Result<()> {
    accept_ctrl_c();
    let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = ctrl_break.recv() => Ok(()),
    }
}

#[cfg(unix)]
/// Waits for Ctrl+C or SIGTERM.
pub async fn stop_requested() -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        _ = terminate.recv() => Ok(()),
    }
}

#[cfg(not(any(windows, unix)))]
pub async fn stop_requested() -> io::Result<()> {
    tokio::signal::ctrl_c().await
}

#[cfg(windows)]
fn accept_ctrl_c() {
    // SAFETY: a null handler with FALSE only clears the process flag that ignores Ctrl+C.
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(None, 0);
    }
}

#[cfg(test)]
#[path = "tests/stop_signal.rs"]
mod tests;
