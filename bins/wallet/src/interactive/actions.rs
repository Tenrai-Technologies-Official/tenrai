use super::{Open, path, prompt, prompt::Stop};
use crate::{
    Submit, connect, follow, live,
    output::{self, Doc, Format, trai},
    proof,
    session::{self, Session},
    staking::{
        self, DEFAULT_CONSENSUS_KEY_INDEX, DEFAULT_ROTATION_KEY_INDEX,
        DEFAULT_VALIDATOR_COMMISSION_BPS, Leave,
    },
    transfer,
};
use anyhow::Result;
use std::path::Path;
use tenrai_primitives::params::wallet::{MAX_TRACKED_ADDRESSES, RESCAN_DEPTH};

const HUMAN: Format = Format::Human;

fn payload() -> Result<Vec<u8>> {
    match prompt::optional("Message to attach, or hex: followed by raw bytes (Enter for none)")? {
        None => Ok(Vec::new()),
        Some(text) => match text.strip_prefix("hex:") {
            Some(bytes) => transfer::payload(Some(bytes.trim()), None),
            None => transfer::payload(None, Some(&text)),
        },
    }
}

fn submit() -> Result<Submit> {
    Ok(Submit {
        fee: prompt::with_default(
            "Fee: minimum, normal, priority or an amount in TRAI",
            "normal",
        )?,
        dry_run: false,
        wait: prompt::yes_no("Wait until the transaction is final", true)?,
        confirm: true,
        compound_first: true,
    })
}

pub(super) async fn main(open: &mut Open, key: &str) -> Result<()> {
    match key {
        "1" => {
            open.refresh().await?;
            output::print(HUMAN, &open.session.balance_doc(true)?);
            Ok(())
        }
        "2" => session::receive(&mut open.session, true, HUMAN).await,
        "3" => {
            let label =
                prompt::optional("Label, such as a name or invoice number (Enter for none)")?;
            let operation = open.session.begin(false).await?;
            session::new_address(&mut open.session, &operation, label, true, HUMAN).await
        }
        "4" => send(&mut open.session).await,
        "5" => send_many(&mut open.session).await,
        "6" => {
            let limit = prompt::number("How many transactions", "25")?;
            session::history(&mut open.session, limit, HUMAN).await
        }
        "7" => {
            let to = prompt::required("Address that receives everything")?;
            let submit = submit()?;
            let operation = open.session.begin(true).await?;
            transfer::sweep(
                &mut open.session,
                &operation,
                Some(&to),
                None,
                &submit,
                HUMAN,
            )
            .await
        }
        "8" => {
            let submit = submit()?;
            let operation = open.session.begin(true).await?;
            transfer::sweep(&mut open.session, &operation, None, None, &submit, HUMAN).await
        }
        "9" => {
            let id = prompt::required("Transaction ID")?;
            let wait = prompt::yes_no("Wait until it is final", false)?;
            follow::status(
                &open.session.service,
                &id,
                wait,
                open.session.ignore_payloads,
                HUMAN,
            )
            .await
        }
        _ => Ok(()),
    }
}

async fn send(session: &mut Session) -> Result<()> {
    println!("Available: {} TRAI", trai(session.available()?));
    let to = prompt::required("Recipient address or payment URI")?;
    let amount = prompt::required("Amount in TRAI")?;
    let payload = payload()?;
    let submit = submit()?;
    let operation = session.begin(true).await?;
    let options = transfer::PaymentOptions {
        payload,
        request: None,
        subtract_fee: false,
    };
    transfer::send(session, &operation, &to, &amount, options, &submit, HUMAN).await
}

async fn send_many(session: &mut Session) -> Result<()> {
    println!("Available: {} TRAI", trai(session.available()?));
    let mut recipients = Vec::new();
    loop {
        let number = recipients.len() + 1;
        let Some(address) =
            prompt::optional(&format!("Recipient {number} address (Enter when done)"))?
        else {
            break;
        };
        let amount = prompt::required(&format!("Amount for recipient {number} in TRAI"))?;
        recipients.push(format!("{address}={amount}"));
    }
    if recipients.is_empty() {
        return Err(Stop::Cancelled.into());
    }
    let payload = payload()?;
    let submit = submit()?;
    let operation = session.begin(true).await?;
    let options = transfer::PaymentOptions {
        payload,
        request: None,
        subtract_fee: false,
    };
    transfer::send_many(session, &operation, &recipients, options, &submit, HUMAN).await
}

pub(super) async fn watch(session: Session) -> (Session, Result<()>) {
    println!("Showing payments as they arrive. Press Ctrl+C to return to the menu.");
    live::watch(session, HUMAN).await
}

pub(super) async fn staking(open: &mut Open, key: &str) -> Result<()> {
    let session = &mut open.session;
    match key {
        "1" => staking::positions(session, HUMAN).await,
        "2" => staking::validators(&session.service, HUMAN).await,
        "3" => {
            let validator = prompt::required("Validator ID")?;
            let amount = prompt::required("Amount to stake in TRAI")?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            staking::stake(session, &operation, &validator, &amount, &submit, HUMAN).await
        }
        "4" | "5" => {
            let leave = if key == "4" {
                Leave::Unbond
            } else {
                Leave::Withdraw
            };
            let position = prompt::required("Position ID")?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            staking::leave(session, &operation, &position, leave, &submit, HUMAN).await
        }
        "6" => {
            let position = prompt::required("Position ID")?;
            let to = prompt::required("New reward address")?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            staking::reward_address(session, &operation, &position, &to, &submit, HUMAN).await
        }
        "7" => {
            let amount = prompt::required("Self-bond in TRAI")?;
            let commission_bps = prompt::number(
                "Commission in basis points (0-1000, step 10)",
                &DEFAULT_VALIDATOR_COMMISSION_BPS.to_string(),
            )?;
            let index = prompt::number(
                "Reserved consensus key index",
                &DEFAULT_CONSENSUS_KEY_INDEX.to_string(),
            )?;
            let endpoint = prompt::required("Validator overlay endpoint hex from the node")?;
            let reward = prompt::optional("Reward address (Enter for the owner address)")?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            staking::register(
                session,
                &operation,
                staking::Registration {
                    amount: &amount,
                    commission_bps,
                    consensus_key_index: index,
                    overlay_endpoint_hex: &endpoint,
                    reward_address: reward.as_deref(),
                },
                &submit,
                HUMAN,
            )
            .await
        }
        "8" => {
            let validator = prompt::required("Validator ID")?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            staking::validator_exit(session, &operation, &validator, &submit, HUMAN).await
        }
        "9" => {
            let validator = prompt::required("Validator ID")?;
            let index = prompt::number(
                "Unused reserved key index for the new key",
                &DEFAULT_ROTATION_KEY_INDEX.to_string(),
            )?;
            let endpoint = prompt::required("Validator overlay endpoint hex from the node")?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            staking::rotate(
                session, &operation, &validator, index, &endpoint, &submit, HUMAN,
            )
            .await
        }
        "10" => {
            let index = prompt::number(
                "Reserved consensus key index",
                &DEFAULT_CONSENSUS_KEY_INDEX.to_string(),
            )?;
            let file = path("File for the encrypted validator key")?;
            let password = crate::secrets::choose_password()?;
            staking::export_validator_key(
                session.wallet.get()?,
                session.account.account(),
                index,
                &file,
                password.as_bytes(),
                HUMAN,
            )
        }
        "11" => {
            let validator = prompt::required("Validator ID")?;
            let commission_bps = prompt::number(
                "Commission in basis points (0-1000, step 10)",
                &DEFAULT_VALIDATOR_COMMISSION_BPS.to_string(),
            )?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            staking::schedule_commission(
                session,
                &operation,
                &validator,
                commission_bps,
                &submit,
                HUMAN,
            )
            .await
        }
        "12" => {
            let validator = prompt::required("Validator ID")?;
            let index = prompt::number(
                "Reserved consensus key index",
                &DEFAULT_CONSENSUS_KEY_INDEX.to_string(),
            )?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            staking::heartbeat(session, &operation, &validator, index, &submit, HUMAN).await
        }
        "13" => {
            let validator = prompt::required("Validator ID")?;
            let index = prompt::number(
                "Active reserved consensus key index",
                &DEFAULT_CONSENSUS_KEY_INDEX.to_string(),
            )?;
            let endpoint =
                prompt::required("Replacement validator overlay endpoint hex from the node")?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            staking::update_endpoint(
                session, &operation, &validator, index, &endpoint, &submit, HUMAN,
            )
            .await
        }
        _ => Ok(()),
    }
}

pub(super) async fn tools(open: &mut Open, key: &str) -> Result<()> {
    let session = &mut open.session;
    match key {
        "1" => {
            output::print(
                HUMAN,
                &Doc::new().list("addresses", session.address_rows(None, false)),
            );
            Ok(())
        }
        "2" => {
            let address = prompt::required("Receive address")?;
            let label = prompt::optional("Label (Enter to remove it)")?;
            let address =
                transfer::recipient(&address, session.network())?.to_text(session.network());
            let operation = session.begin(false).await?;
            session.set_label(&address, label, &operation)?;
            println!("Saved.");
            Ok(())
        }
        "3" => session::outputs(session, None, None, HUMAN),
        "4" => {
            let since = prompt::number("Finalized height to start after", "0")?;
            session::received(session, since, false, HUMAN).await
        }
        "5" => {
            let depth = loop {
                let depth: u32 = prompt::number(
                    "Addresses to check past the last used one",
                    &RESCAN_DEPTH.to_string(),
                )?;
                if (1..=MAX_TRACKED_ADDRESSES).contains(&(depth as usize)) {
                    break depth;
                }
                println!("Enter a number from 1 to {MAX_TRACKED_ADDRESSES}.");
            };
            let added = session.rescan(depth).await?;
            println!(
                "Rescan finished; {} more addresses are tracked.",
                added.len()
            );
            Ok(())
        }
        "6" => {
            let account = prompt::number("Account number", &session.account.account().to_string())?;
            println!("Scanning account {account} ...");
            session.switch(account).await
        }
        "7" => {
            output::print(HUMAN, &connect::describe(&session.service, &session.info));
            Ok(())
        }
        "8" => {
            if prompt::required("Type SHOW to display the recovery phrase")? != "SHOW" {
                return Err(Stop::Cancelled.into());
            }
            output::print_words(&session.wallet.get()?.recovery_phrase()?);
            Ok(())
        }
        "9" => super::start::export_vault(session.wallet.get()?),
        "10" => {
            let account = session.account.account();
            let fresh = prompt::yes_no(
                "Use a fresh address for every payment and its change? More privacy, higher fees",
                session.fresh_addresses(),
            )?;
            session.set_fresh_addresses(fresh)?;
            println!(
                "{}",
                if fresh {
                    format!(
                        "Account {account} now takes change and new payments on fresh addresses."
                    )
                } else {
                    format!("Account {account} now keeps payments and change on its main address.")
                }
            );
            Ok(())
        }
        "11" => {
            let service = super::start::choose_service(&open.file)?;
            let connected = super::start::reach(&service, &open.file).await?;
            open.session.reconnect(connected).await?;
            super::start::remember(&open.file, &service)?;
            println!("Connected to {}.", open.session.service.key());
            Ok(())
        }
        "12" => {
            let text = match prompt::optional(
                "Address or payment URI (Enter for this wallet's receive address)",
            )? {
                Some(text) => text,
                None => session.receive_address()?.address,
            };
            proof::address_words(&text, HUMAN)
        }
        "13" => {
            let request = path("Proof request file from the verifier")?;
            let out = path("File to write the proof to")?;
            proof::prove_confirmed(session, &request, &out)
        }
        "14" => {
            let file = path("Address proof file")?;
            let request = prompt::optional("Request file it should answer (Enter to skip)")?;
            proof::verify_files(&file, request.as_deref().map(Path::new), HUMAN)
        }
        "15" => {
            println!("Burned coins leave the supply for good; nobody can recover them.");
            println!("Available: {} TRAI", trai(session.available()?));
            let amount = prompt::required("Amount to burn in TRAI")?;
            let submit = submit()?;
            let operation = session.begin(true).await?;
            transfer::burn(session, &operation, &amount, None, true, &submit, HUMAN).await
        }
        _ => Ok(()),
    }
}
