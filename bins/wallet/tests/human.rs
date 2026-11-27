#[allow(
    dead_code,
    unused_imports,
    reason = "This test target uses a subset of the shared wallet fixtures."
)]
mod support;

use std::{
    path::Path,
    process::{Command, Output},
};
use support::Scratch;

/// The fake node serves the development network.
const NETWORK: [&str; 2] = ["--network", "development"];

/// Runs the wallet with its profile folder inside the scratch folder.
async fn wallet(scratch: &Scratch, arguments: &[&str]) -> Output {
    let profile = scratch.file("profile");
    let mut arguments = arguments
        .iter()
        .map(|value| (*value).to_owned())
        .collect::<Vec<_>>();
    let manifest = scratch.file("manifest.json");
    if manifest.exists() {
        arguments.extend([
            "--genesis-manifest".to_owned(),
            manifest.display().to_string(),
        ]);
    }
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_tenrai-wallet"))
            .args(&arguments)
            .args(NETWORK)
            .env("LOCALAPPDATA", &profile)
            .env("HOME", &profile)
            .env_remove("TENRAI_WALLET_PASSWORD")
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn printed(output: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

async fn succeeded(scratch: &Scratch, arguments: &[&str]) -> (String, String) {
    let output = wallet(scratch, arguments).await;
    let (stdout, stderr) = printed(&output);
    assert!(output.status.success(), "{arguments:?}: {stderr}{stdout}");
    (stdout, stderr)
}

fn field(text: &str, key: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no {key} in {text}"))
        .to_owned()
}

fn default_wallet(scratch: &Scratch) -> std::path::PathBuf {
    let folder = if cfg!(windows) { "Tenrai" } else { ".tenrai" };
    scratch
        .file("profile")
        .join(folder)
        .join("wallet")
        .join("development")
        .join("wallet.vault")
}

fn beside(file: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_runs_without_naming_a_file_a_password_or_a_node() {
    let scratch = Scratch::new("zero");
    let missing = wallet(&scratch, &["balance"]).await;
    assert!(!missing.status.success());
    let (_, complaint) = printed(&missing);
    assert!(complaint.contains("there is no wallet at"), "{complaint}");
    assert!(complaint.contains("tenrai-wallet init"), "{complaint}");

    let (created, _) = succeeded(&scratch, &["init", "--generate-password"]).await;
    let file = default_wallet(&scratch);
    assert_eq!(field(&created, "wallet_file"), file.display().to_string());
    assert!(file.is_file());
    assert!(beside(&file, ".pass").is_file());
    assert_eq!(field(&created, "recovery_phrase").split(' ').count(), 24);
    let again = wallet(&scratch, &["init", "--generate-password"]).await;
    assert!(!again.status.success(), "a wallet file is never replaced");

    let address = field(&created, "first_address.address");
    let fake = support::start_real(31, &scratch, (address.clone(), 5_000_000_000)).await;
    std::fs::write(
        beside(&file, ".settings.json"),
        format!(r#"{{"service":"{}"}}"#, fake.url),
    )
    .unwrap();
    let (balance, _) = succeeded(&scratch, &["balance"]).await;
    assert_eq!(field(&balance, "balance"), "50.00000000");
    let (receive, _) = succeeded(&scratch, &["receive"]).await;
    assert_eq!(field(&receive, "address"), address);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_reads_a_short_review_and_the_transaction_id() {
    let scratch = Scratch::new("human");
    let (created, _) = succeeded(
        &scratch,
        &["init", "--generate-password", "--output", "human"],
    )
    .await;
    assert!(created.contains("wallet file"), "{created}");
    assert!(created.contains("Write these 24 words down"), "{created}");
    assert!(
        created.contains(" 1. ") && created.contains("24. "),
        "{created}"
    );
    assert!(!created.contains("recovery_phrase"), "{created}");

    let (first, _) = succeeded(&scratch, &["address"]).await;
    let fake = support::start_real(32, &scratch, (field(&first, "address"), 5_000_000_000)).await;
    let (recipient, _) = succeeded(&scratch, &["address", "--account", "3"]).await;
    let recipient = field(&recipient, "address");
    let send = [
        "send",
        "--output",
        "human",
        "--service",
        fake.url.as_str(),
        "--to",
        recipient.as_str(),
        "--amount",
        "1.5",
    ];

    let mut rehearsal = send.to_vec();
    rehearsal.push("--dry-run");
    let (review, note) = succeeded(&scratch, &rehearsal).await;
    assert!(note.contains("Nothing was submitted"), "{note}");
    assert!(fake.shared.submitted.lock().unwrap().is_empty());

    let (sent, _) = succeeded(&scratch, &send).await;
    assert!(
        sent.ends_with("Submitted.\n") || sent.ends_with("Submitted.\r\n"),
        "{sent}"
    );
    assert_eq!(fake.shared.submitted.lock().unwrap().len(), 1);
    for shown in [&review, &sent] {
        for row in [
            "type",
            "Payment",
            "verification words",
            "fee",
            "total",
            "transaction",
        ] {
            assert!(shown.contains(row), "{row} is missing in {shown}");
        }
        assert!(shown.contains(&recipient), "{shown}");
        assert!(shown.contains("1.50000000"), "{shown}");
        for noise in ["mass", "wire", "inputs", "valid until"] {
            assert!(!shown.contains(noise), "{noise} is shown in {shown}");
        }
    }
}
