use super::*;
use std::io::Cursor;
const CHILD_MODE: &str = "TENRAI_PROVER_PIPE_FIXTURE";

// Subprocess entry point for the prover tests.
#[test]
fn child() {
    let Some(mode) = std::env::var_os(CHILD_MODE) else {
        return;
    };
    match mode.to_str().unwrap() {
        "echo" => {
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input).unwrap();
            std::io::stdout().write_all(b"fixture-proof").unwrap();
        }
        "stdout" => std::io::stdout().write_all(&vec![b'o'; 65536]).unwrap(),
        "stderr" => std::io::stderr()
            .write_all(&vec![b'e'; MAX_STDERR + 4096])
            .unwrap(),
        "refuse" => {
            eprintln!("sensitive-note-secret-do-not-log");
            std::process::exit(2);
        }
        "blocked" => thread::sleep(Duration::from_secs(60)),
        _ => panic!("unexpected child fixture"),
    }
}
fn command(mode: &str) -> Process {
    let mut command = Process::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "private::prover::tests::child", "--nocapture"])
        .env(CHILD_MODE, mode);
    command
}
#[test]
fn bounded_reader_never_collects_more_than_limit_plus_sentinel() {
    assert_eq!(bounded_read(Cursor::new([1; 20]), 7).unwrap(), vec![1; 8]);
    assert_eq!(bounded_read(Cursor::new([1; 3]), 7).unwrap(), vec![1; 3]);
}
#[test]
fn real_child_input_output_are_drained_together() {
    let out = run(
        &mut command("echo"),
        &vec![b'i'; MAX_INPUT],
        4096,
        Duration::from_secs(10),
    )
    .unwrap();
    assert!(
        out.windows(b"fixture-proof".len())
            .any(|w| w == b"fixture-proof")
    );
}
#[test]
fn stdout_overflow_kills_and_reaps_physical_child() {
    assert!(run(&mut command("stdout"), b"", 1024, Duration::from_secs(10)).is_err());
}
#[test]
fn diagnostic_flood_and_nonzero_exit_are_redacted() {
    let error = run(&mut command("stderr"), b"", 4096, Duration::from_secs(10)).unwrap_err();
    assert!(!format!("{error:#}").contains("eeeeeeee"));
    let error = run(&mut command("refuse"), b"", 4096, Duration::from_secs(10)).unwrap_err();
    assert!(!format!("{error:#}").contains("sensitive-note-secret"));
}
#[test]
fn blocked_stdin_is_also_subject_to_child_timeout() {
    let start = Instant::now();
    // Exceed the pipe buffer while the child leaves stdin unread.
    let error = run(
        &mut command("blocked"),
        &vec![b's'; MAX_INPUT],
        4096,
        Duration::from_millis(200),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("time limit"));
    assert!(start.elapsed() < Duration::from_secs(10));
}
#[test]
fn oversized_secret_input_refuses_before_spawning() {
    assert!(
        run(
            &mut Process::new("missing-fixture-prover"),
            &vec![0; MAX_INPUT + 1],
            4096,
            Duration::from_secs(1)
        )
        .is_err()
    );
}
