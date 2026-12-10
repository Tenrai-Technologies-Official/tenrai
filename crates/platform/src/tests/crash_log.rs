use super::*;
use std::process::{Command, ExitStatus};

const CHILD: &str = "TENRAI_CRASH_LOG_CHILD";
const FILE: &str = "TENRAI_CRASH_LOG_FILE";

#[test]
fn utc_names_the_calendar_day() {
    for (seconds, text) in [
        (0, "1970-01-01 00:00:00 UTC"),
        (951_782_400, "2000-02-29 00:00:00 UTC"),
        (1_796_833_165, "2026-12-09 16:19:25 UTC"),
        (4_102_444_799, "2099-12-31 23:59:59 UTC"),
    ] {
        let mut buffer = [0u8; 23];
        assert_eq!(utc(seconds, &mut buffer), text.as_bytes());
    }
}

/// Child process used to trigger a panic or abort.
#[test]
fn crash_child() {
    let Ok(how) = std::env::var(CHILD) else {
        return;
    };
    let path = std::env::var_os(FILE).expect("the parent names a crash file");
    record_crashes(Path::new(&path)).unwrap();
    match how.as_str() {
        "panic" => {
            let crasher = std::thread::Builder::new()
                .name("crasher".into())
                .spawn(|| panic!("the crash log test panics"))
                .unwrap();
            assert!(crasher.join().is_err());
        }
        "abort" => std::process::abort(),
        other => panic!("unknown crash {other}"),
    }
}

fn child(how: &str) -> (ExitStatus, String) {
    let path = std::env::temp_dir().join(format!(
        "tenrai-platform-crash-{how}-{}.log",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "crash_log::tests::crash_child",
            "--test-threads=1",
        ])
        .env(CHILD, how)
        .env(FILE, &path)
        .status()
        .unwrap();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    (status, text)
}

#[test]
fn a_panic_is_recorded_with_its_thread_message_and_place() {
    let (status, text) = child("panic");
    assert!(status.success(), "{status}");
    assert!(text.contains(" UTC panic in thread crasher: "), "{text}");
    assert!(text.contains("the crash log test panics"), "{text}");
    assert!(text.contains("crash_log.rs"), "{text}");
}

#[cfg(unix)]
#[test]
fn an_abort_from_native_code_is_recorded() {
    let (status, text) = child("abort");
    assert!(!status.success(), "{status}");
    assert!(
        text.ends_with(" UTC abort from native code (SIGABRT)\n"),
        "{text}"
    );
}
