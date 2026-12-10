use super::*;

const CHILD: &str = "TENRAI_STOP_SIGNAL_CHILD";

/// Child process that waits for a shutdown signal.
#[test]
fn stop_child() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let stop = stop_requested();
        tokio::pin!(stop);
        // The first poll installs the handlers; only then may the parent signal.
        assert!(
            tokio::time::timeout(std::time::Duration::ZERO, &mut stop)
                .await
                .is_err()
        );
        println!("ready");
        stop.await.unwrap();
        println!("stopped");
    });
}

#[cfg(unix)]
#[test]
fn sigterm_and_sigint_end_the_wait() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    for signal in [libc::SIGTERM, libc::SIGINT] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "stop_signal::tests::stop_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // The test harness writes the test name on the same line before the child prints.
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert!(lines.by_ref().any(|line| line.unwrap().ends_with("ready")));
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        // SAFETY: the pid names the child this test spawned and still waits for.
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
        assert!(
            lines.any(|line| line.unwrap().ends_with("stopped")),
            "signal {signal}"
        );
        assert!(child.wait().unwrap().success(), "signal {signal}");
    }
}
