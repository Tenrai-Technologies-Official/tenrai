//! Read one prover input from stdin and write its encoded proof to stdout.
//! Pass the input through a pipe. Exit codes are 0 for success, 1 for refusal,
//! 2 for a read failure and 3 for a write failure.

use std::io::{Read, Write};
use std::process::ExitCode;

use zeroize::Zeroize;

/// A prover input is about 65 KB; anything larger than this is not one.
const MAX_INPUT_BYTES: u64 = 1 << 20;

fn main() -> ExitCode {
    let mut input = Vec::new();
    let read = std::io::stdin()
        .take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut input);
    if read.is_err() || input.len() as u64 > MAX_INPUT_BYTES {
        input.zeroize();
        eprintln!("the prover input is unreadable or larger than 1 MiB");
        return ExitCode::from(2);
    }
    let result = tenrai_tsp2_prover::prove(&input);
    input.zeroize();
    match result {
        Ok(proof) => {
            let mut out = std::io::stdout().lock();
            if out.write_all(&proof).and_then(|()| out.flush()).is_err() {
                return ExitCode::from(3);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}
