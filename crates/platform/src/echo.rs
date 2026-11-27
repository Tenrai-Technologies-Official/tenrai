use std::io;

/// Runs `read` with terminal echo off, for typing secrets.
pub fn without_echo<T>(read: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let _guard = Guard::off();
    read()
}

#[cfg(windows)]
struct Guard(Option<(windows_sys::Win32::Foundation::HANDLE, u32)>);

#[cfg(windows)]
impl Guard {
    fn off() -> Self {
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut mode = 0;
        if unsafe { GetConsoleMode(handle, &mut mode) } == 0
            || unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) } == 0
        {
            return Self(None);
        }
        Self(Some((handle, mode)))
    }
}

#[cfg(windows)]
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some((handle, mode)) = self.0 {
            unsafe { windows_sys::Win32::System::Console::SetConsoleMode(handle, mode) };
        }
    }
}

#[cfg(unix)]
struct Guard(Option<libc::termios>);

#[cfg(unix)]
impl Guard {
    fn off() -> Self {
        let mut terminal = unsafe { std::mem::zeroed::<libc::termios>() };
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut terminal) } != 0 {
            return Self(None);
        }
        let saved = terminal;
        terminal.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &terminal) } != 0 {
            return Self(None);
        }
        Self(Some(saved))
    }
}

#[cfg(unix)]
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(saved) = self.0 {
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &saved) };
        }
    }
}

#[cfg(not(any(unix, windows)))]
struct Guard;

#[cfg(not(any(unix, windows)))]
impl Guard {
    fn off() -> Self {
        Self
    }
}
