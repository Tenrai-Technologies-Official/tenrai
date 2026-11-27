use std::io::{self, IsTerminal};

/// Whether this program has its console window to itself, as after a double click. Such a
/// window closes with the program, and a start error would never be read.
#[cfg(windows)]
pub fn owns_console_window() -> bool {
    let mut attached = [0_u32; 2];
    // SAFETY: the buffer holds the two entries the call may write.
    let count = unsafe {
        windows_sys::Win32::System::Console::GetConsoleProcessList(attached.as_mut_ptr(), 2)
    };
    count == 1
}

#[cfg(not(windows))]
pub fn owns_console_window() -> bool {
    false
}

/// Waits for Enter before a window of its own closes, so the last lines can be read.
pub fn hold_window() {
    if io::stdin().is_terminal() && io::stdout().is_terminal() && owns_console_window() {
        println!("\nPress Enter to close this window.");
        let _ = io::stdin().read_line(&mut String::new());
    }
}
