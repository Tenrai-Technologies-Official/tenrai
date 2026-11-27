//! Bounded pipe handling for the trusted local prover executable.
use super::*;
use std::{
    io::{Read, Write},
    process::{Child, Command as Process, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
};
use zeroize::Zeroizing;

const MAX_INPUT: usize = 1 << 20;
const MAX_STDERR: usize = 8 << 10;
const DEFAULT_TIMEOUT_SECS: u64 = 600;

pub(super) fn prover(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_owned());
    }
    if let Some(path) = std::env::var_os("TENRAI_TSP2_PROVER") {
        return Ok(PathBuf::from(path));
    }
    let name = if cfg!(windows) {
        "tenrai-tsp2-prove.exe"
    } else {
        "tenrai-tsp2-prove"
    };
    let beside = std::env::current_exe()?.with_file_name(name);
    ensure!(
        beside.is_file(),
        "the native prover {name} is not beside this program; name it with --prover"
    );
    Ok(beside)
}

/// No secret input or arbitrary prover diagnostic is included in an error.
pub(super) fn prove(path: &Path, input: &str) -> Result<Vec<u8>> {
    ensure!(input.len() <= MAX_INPUT, "the prover input exceeds 1 MiB");
    let timeout = match std::env::var("TENRAI_TSP2_PROVER_TIMEOUT_SECS") {
        Ok(text) => {
            let value = text.parse::<u64>().context("invalid prover timeout")?;
            ensure!(
                (1..=3600).contains(&value),
                "the prover timeout must be from 1 to 3600 seconds"
            );
            Duration::from_secs(value)
        }
        Err(std::env::VarError::NotPresent) => Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        Err(_) => bail!("invalid prover timeout"),
    };
    output::note("proving with the local prover");
    tokio::task::block_in_place(|| {
        let mut command = Process::new(path);
        run(
            &mut command,
            input.as_bytes(),
            Tsp2Profile::release().max_proof_bytes() as usize,
            timeout,
        )
    })
}

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        // Reap the prover even if the owning operation fails or is cancelled.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

enum Event {
    Input(bool),
    Output(std::io::Result<Vec<u8>>),
    Diagnostics(std::io::Result<usize>),
}

fn bounded_read(reader: impl Read, cap: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(cap.min(8192));
    reader.take(cap as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn run(
    command: &mut Process,
    input: &[u8],
    max_proof: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    ensure!(input.len() <= MAX_INPUT, "the prover input exceeds 1 MiB");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = Running(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("the local prover does not start")?,
    );
    let mut stdin = child
        .0
        .stdin
        .take()
        .context("the prover has no input pipe")?;
    let stdout = child
        .0
        .stdout
        .take()
        .context("the prover has no output pipe")?;
    let stderr = child
        .0
        .stderr
        .take()
        .context("the prover has no diagnostic pipe")?;
    let secret = Zeroizing::new(input.to_vec());
    // The scoped workers bound memory and stay alive until their I/O completes.
    // The configured prover runs with the wallet's local permissions.
    thread::scope(|scope| {
        let (sender, events) = mpsc::sync_channel(3);
        let sent = sender.clone();
        scope.spawn(move || {
            let _ = sent.send(Event::Input(stdin.write_all(&secret).is_ok()));
        });
        let sent = sender.clone();
        scope.spawn(move || {
            let _ = sent.send(Event::Output(bounded_read(stdout, max_proof)));
        });
        scope.spawn(move || {
            // Drain a bounded diagnostic prefix and discard it.
            let mut reader = stderr.take(MAX_STDERR as u64 + 1);
            let mut bytes = Zeroizing::new([0u8; 1024]);
            let result = (|| {
                let mut count = 0;
                loop {
                    let n = reader.read(&mut *bytes)?;
                    if n == 0 {
                        break;
                    }
                    count += n;
                }
                Ok(count)
            })();
            let _ = sender.send(Event::Diagnostics(result));
        });
        supervise(&mut child.0, events, max_proof, timeout)
    })
}

fn supervise(
    child: &mut Child,
    events: Receiver<Event>,
    max_proof: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("prover deadline overflow")?;
    let mut proof = None;
    let mut received = 0;
    let outcome = loop {
        let now = Instant::now();
        if now >= deadline {
            break Err(anyhow!("the local prover exceeded its time limit"));
        }
        match events.recv_timeout((deadline - now).min(Duration::from_millis(20))) {
            Ok(event) => {
                received += 1;
                match event {
                    Event::Input(true) => {}
                    Event::Input(false) => {
                        break Err(anyhow!("the local prover refused its input"));
                    }
                    Event::Output(Ok(bytes)) if bytes.len() <= max_proof => proof = Some(bytes),
                    Event::Output(Ok(_)) => {
                        break Err(anyhow!("the local prover output exceeds the proof limit"));
                    }
                    Event::Output(Err(_)) => {
                        break Err(anyhow!("the local prover output could not be read"));
                    }
                    Event::Diagnostics(Ok(bytes)) if bytes <= MAX_STDERR => {}
                    Event::Diagnostics(Ok(_)) => {
                        break Err(anyhow!("the local prover diagnostic limit was exceeded"));
                    }
                    Event::Diagnostics(Err(_)) => {
                        break Err(anyhow!("the local prover diagnostics could not be read"));
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) if received < 3 => {
                break Err(anyhow!("a local prover pipe worker stopped"));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => thread::sleep(Duration::from_millis(1)),
        }
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                break Err(anyhow!(
                    "the local prover refused the request; diagnostics redacted"
                ));
            }
            Ok(Some(_)) if received == 3 => {
                break proof
                    .take()
                    .filter(|p| !p.is_empty())
                    .context("the local prover returned no proof");
            }
            Ok(_) => {}
            Err(_) => break Err(anyhow!("the local prover could not be reaped")),
        }
    };
    if outcome.is_err() {
        let _ = child.kill();
    }
    // Reap the prover before joining its pipe readers.
    child
        .wait()
        .context("the local prover could not be reaped")?;
    outcome
}

#[cfg(test)]
mod tests;
