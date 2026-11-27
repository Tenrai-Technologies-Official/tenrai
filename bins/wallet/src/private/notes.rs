use super::*;
use crate::private_pending::{Entry, Journal, Kind, PublicInput, Request as PrivateRequest};

pub(super) use super::prover::{prove, prover};

/// The coins an ENTER spends, by the rule every wallet shares, and what they hold beyond `needed`.
fn select_coins(coins: Vec<Coin>, needed: u128) -> Result<(Vec<Coin>, u128)> {
    let amounts: Vec<u128> = coins.iter().map(|coin| coin.amount).collect();
    match tsp2_select_enter_coins(&amounts, needed) {
        Ok((chosen, rest)) => {
            let mut selected: Vec<_> = chosen.into_iter().map(|index| coins[index]).collect();
            selected.sort_unstable_by_key(|coin| coin.outpoint);
            Ok((selected, rest))
        }
        Err(Tsp2SelectionProblem::NotEnough) => bail!(
            "not enough spendable funds: {} available, {} needed",
            trai(
                amounts
                    .iter()
                    .try_fold(0u128, |sum, value| sum.checked_add(*value))
                    .context("available ENTER total overflow")?
            ),
            trai(needed)
        ),
        Err(_) => bail!(
            "no {TSP2_MAX_ENTER_INPUTS} coins cover {} with a note of at least {} left over; compound them first",
            trai(needed),
            trai(TSP2_MINIMUM_NOTE_VALUE_ATOMS),
        ),
    }
}

fn amount_of(text: &str) -> Result<u128> {
    let amount =
        parse_trai_amount(text.trim()).map_err(|_| anyhow!("the amount is not a TRAI amount"))?;
    ensure!(
        amount >= TSP2_MINIMUM_NOTE_VALUE_ATOMS,
        "a note holds at least {}",
        trai(TSP2_MINIMUM_NOTE_VALUE_ATOMS)
    );
    Ok(amount)
}

/// The record paths of `owners` at the anchor, each of which must be registered.
async fn paths_of(
    wallet: &PrivateWallet,
    scan: &mut Scan,
    anchored: &mut Anchored,
    owners: &[SpendLock],
    private: bool,
) -> Result<Vec<Tsp2RecipientPath>> {
    let mut records = read_records(&wallet.service, &anchored.anchor, owners).await?;
    loop {
        // The initial global registry prefix can outlive an entire signed validity window.
        let fresh = scan.anchor(&wallet.service, &wallet.account).await?;
        ensure!(
            fresh.rules_hash == anchored.rules_hash,
            "private rules changed during recipient recovery; retry with the current rules"
        );
        if fresh
            .anchor
            .height()
            .saturating_sub(anchored.anchor.height())
            <= TSP2_STATEMENT_VALIDITY_CUTS / 4
        {
            break;
        }
        *anchored = if private {
            scan.refresh(&wallet.service, &wallet.account).await?
        } else {
            fresh
        };
        records.retarget(&anchored.anchor, owners)?;
        super::records::fill_records(&wallet.service, &anchored.anchor, &mut records).await?;
    }
    owners
        .iter()
        .map(|owner| {
            records.path(*owner, &anchored.anchor)?.ok_or_else(|| {
                anyhow!(
                    "{} has no private account yet; it must run private register",
                    private_address(*owner),
                )
            })
        })
        .collect()
}

pub(super) async fn enter(
    online: &Online,
    trust: &Trust,
    proving: &Proving,
    amount: &str,
    to: Option<&str>,
    format: Format,
) -> Result<()> {
    let operation = OperationLock::acquire(&online.vault.file)?;
    let mut session = Session::open_for_operation(online, &operation).await?;
    let wallet = PrivateWallet::of(&session)?;
    proving
        .scope
        .check(&wallet, proving.request_id.as_deref())?;
    let coins = session.spendable()?;
    let document = enter_notes(
        &wallet,
        &proving.making(trust),
        Signer::Held(&mut session, &operation),
        coins,
        amount,
        to,
    )
    .await?;
    output::print(format, &document);
    Ok(())
}

/// An ENTER of `amount` TRAI from these coins, to `to` or this wallet.
pub(crate) async fn enter_notes(
    wallet: &PrivateWallet,
    making: &Making<'_>,
    mut signer: Signer<'_>,
    spendable: Vec<Coin>,
    amount: &str,
    to: Option<&str>,
) -> Result<Doc> {
    let account = &wallet.account;
    let amount = amount_of(amount)?;
    let recipient = match to {
        Some(text) => transfer::recipient(text, wallet.network)?.lock(),
        None => account.owner(),
    };
    let request = PrivateRequest {
        kind: Kind::Enter,
        destination: Address::new(recipient).to_text(wallet.network),
        amount,
        leaves: Vec::new(),
    };
    let id = Journal::request_id(making.request_id)?;
    let mut scan = wallet.scan(making.trust)?;
    let journal = submissions::journal(wallet)?;
    if let Some(entry) = journal.find(&id, &request)? {
        return submissions::submit_entry(wallet, making, &mut scan, &journal, entry).await;
    }
    let profile = require_usable(
        &wallet.service.private_status().await?,
        making.accept_unreviewed,
    )?;
    let path = prover(making.prover)?;
    let fee = profile.transfer_fee_atoms();
    let needed = amount.checked_add(fee).context("amount and fee overflow")?;
    let (coins, rest) = select_coins(spendable, needed)?;
    let inputs: Vec<_> = coins
        .iter()
        .map(|coin| (coin.outpoint, coin.amount))
        .collect();

    let mut anchored = scan.anchor(&wallet.service, account).await?;
    let paths = paths_of(
        wallet,
        &mut scan,
        &mut anchored,
        &[recipient, account.owner()],
        false,
    )
    .await?;
    let values = tsp2_enter_note_values(amount, rest, recipient == account.owner());
    let notes: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(index, value)| (if index == 0 { &paths[0] } else { &paths[1] }, *value))
        .collect();
    let height = anchored.anchor.height();
    let prepared = anchored.anchor.prepare_enter(
        profile.suite(),
        &profile.schedule_bytes(),
        &Tsp2EnterPlan {
            inputs: &inputs,
            notes: &notes,
            valid_from_height: height.checked_add(1).context("validity height overflow")?,
            valid_until_height: height
                .checked_add(TSP2_STATEMENT_VALIDITY_CUTS)
                .context("validity height overflow")?,
        },
        &mut OsRng,
    )?;
    let manifest = wallet.service.manifest().await?;
    let limits = manifest.wire_limits()?;
    let body = prepared.transaction_body(manifest.ledger_rules_hash.hash(), limits)?;
    let intent = Entry::intent(
        id.clone(),
        &request,
        prepared.statement_digest(),
        body.valid_from_height(),
        body.valid_until_height(),
        coins
            .iter()
            .map(|c| PublicInput {
                transaction: c.outpoint.transaction_id.to_hex(),
                index: c.outpoint.output_index,
                amount: c.amount,
            })
            .collect(),
        Vec::new(),
        amount,
        fee,
    )?;
    wallet.signing_permit.check()?;
    let transaction = signer
        .reserve_and_sign(intent, &journal, body, &coins, limits)
        .await.with_context(||format!("private request {id} may retain a pre-frame source intent; inspect private pending before retrying"))?;
    let proof = submissions::proved(&path, prepared.prover_input(), &journal, &id)?;
    let frame = prepared.frame(transaction, proof)?;
    let trust = wallet.trust;
    let entry = journal.persist_frame(&id, &frame, trust).with_context(|| {
        format!("retain private request ID {id}; its frame commit may be uncertain")
    })?;
    submissions::submit_entry(wallet, making, &mut scan, &journal, entry).await
}

pub(super) async fn send(
    online: &Online,
    trust: &Trust,
    proving: &Proving,
    to: &str,
    amount: &str,
    format: Format,
) -> Result<()> {
    let session = Session::open(online).await?;
    let wallet = PrivateWallet::of(&session)?;
    proving
        .scope
        .check(&wallet, proving.request_id.as_deref())?;
    let document = transfer_notes(&wallet, &proving.making(trust), to, amount).await?;
    output::print(format, &document);
    Ok(())
}

/// A transfer of `amount` TRAI from two notes to a private address.
pub(crate) async fn transfer_notes(
    wallet: &PrivateWallet,
    making: &Making<'_>,
    to: &str,
    amount: &str,
) -> Result<Doc> {
    let account = &wallet.account;
    let amount = amount_of(amount)?;
    let receiver = transfer::recipient(to, wallet.network)?.lock();
    let request = PrivateRequest {
        kind: Kind::Transfer,
        destination: Address::new(receiver).to_text(wallet.network),
        amount,
        leaves: Vec::new(),
    };
    let id = Journal::request_id(making.request_id)?;
    let mut scan = wallet.scan(making.trust)?;
    let journal = submissions::journal(wallet)?;
    if let Some(entry) = journal.find(&id, &request)? {
        return submissions::submit_entry(wallet, making, &mut scan, &journal, entry).await;
    }
    let profile = require_usable(
        &wallet.service.private_status().await?,
        making.accept_unreviewed,
    )?;
    let path = prover(making.prover)?;
    let fee = profile.transfer_fee_atoms();
    let mut anchored = scan.refresh(&wallet.service, account).await?;
    let paths = paths_of(
        wallet,
        &mut scan,
        &mut anchored,
        &[account.owner(), receiver],
        true,
    )
    .await?;
    let needed = amount.checked_add(fee).context("amount and fee overflow")?;
    let reserved = journal.reserved_leaves()?;
    let sources = scan.select_transfer(account, needed, &reserved).await?;
    scan.load_sources(account, &anchored.anchor, &sources)
        .await?;
    let notes = scan.notes();
    let height = anchored.anchor.height();
    let prepared = notes.prepare_transfer(
        account,
        &anchored.anchor,
        profile.suite(),
        &profile.schedule_bytes(),
        &Tsp2TransferPlan {
            sources,
            sender: &paths[0],
            receiver: &paths[1],
            amount_atoms: amount,
            valid_from_height: height.checked_add(1).context("validity height overflow")?,
            valid_until_height: height
                .checked_add(TSP2_STATEMENT_VALIDITY_CUTS)
                .context("validity height overflow")?,
        },
        &mut OsRng,
    )?;
    let intent = Entry::intent(
        id.clone(),
        &request,
        prepared.statement_digest(),
        height.checked_add(1).context("validity height overflow")?,
        prepared.valid_until_height(),
        Vec::new(),
        sources.to_vec(),
        amount,
        fee,
    )?;
    wallet.signing_permit.check()?;
    journal.prepare(intent)?;
    let proof = submissions::proved(&path, prepared.prover_input(), &journal, &id)?;
    let frame = prepared.artifact(proof)?;
    let trust = wallet.trust;
    let entry = journal.persist_frame(&id, &frame, trust).with_context(|| {
        format!("retain private request ID {id}; its frame commit may be uncertain")
    })?;
    submissions::submit_entry(wallet, making, &mut scan, &journal, entry).await
}

pub(super) async fn exit(
    online: &Online,
    trust: &Trust,
    proving: &Proving,
    to: &str,
    leaves: &[u64],
    format: Format,
) -> Result<()> {
    let session = Session::open(online).await?;
    let wallet = PrivateWallet::of(&session)?;
    proving
        .scope
        .check(&wallet, proving.request_id.as_deref())?;
    let document = exit_notes(&wallet, &proving.making(trust), to, leaves).await?;
    output::print(format, &document);
    Ok(())
}

/// An EXIT of one or two whole notes to a transparent address, less the fee.
pub(crate) async fn exit_notes(
    wallet: &PrivateWallet,
    making: &Making<'_>,
    to: &str,
    leaves: &[u64],
) -> Result<Doc> {
    ensure!(
        (1..=2).contains(&leaves.len()),
        "an EXIT needs one or two distinct notes"
    );
    let mut leaves = leaves.to_vec();
    leaves.sort_unstable();
    ensure!(
        leaves.windows(2).all(|p| p[0] < p[1]),
        "duplicate EXIT source"
    );
    let account = &wallet.account;
    let destination = transfer::recipient(to, wallet.network)?.lock();
    let request = PrivateRequest {
        kind: Kind::Exit,
        destination: Address::new(destination).to_text(wallet.network),
        amount: 0,
        leaves: leaves.clone(),
    };
    let id = Journal::request_id(making.request_id)?;
    let mut scan = wallet.scan(making.trust)?;
    let journal = submissions::journal(wallet)?;
    if let Some(entry) = journal.find(&id, &request)? {
        return submissions::submit_entry(wallet, making, &mut scan, &journal, entry).await;
    }
    let reserved = journal.reserved_leaves()?;
    ensure!(
        !leaves.iter().any(|leaf| reserved.contains(leaf)),
        "another private request already reserves an EXIT source"
    );
    let profile = require_usable(
        &wallet.service.private_status().await?,
        making.accept_unreviewed,
    )?;
    let path = prover(making.prover)?;
    let fee = profile.transfer_fee_atoms();
    let mut anchored = scan.refresh(&wallet.service, account).await?;
    let paths = paths_of(wallet, &mut scan, &mut anchored, &[account.owner()], true).await?;
    scan.load_sources(account, &anchored.anchor, &leaves)
        .await?;
    let notes = scan.notes();
    let mut total = 0_u128;
    for leaf in &leaves {
        let note = notes
            .note(*leaf)
            .ok_or_else(|| anyhow!("this wallet holds no unspent note at leaf {leaf}"))?;
        total = total
            .checked_add(note.value_atoms())
            .context("private note total overflow")?;
    }
    let paid = total
        .checked_sub(fee)
        .filter(|paid| *paid > 0)
        .ok_or_else(|| {
            anyhow!(
                "the notes hold {}, which does not cover the fee of {}",
                trai(total),
                trai(fee)
            )
        })?;
    let height = anchored.anchor.height();
    let prepared = notes.prepare_exit(
        account,
        &anchored.anchor,
        profile.suite(),
        &profile.schedule_bytes(),
        &Tsp2ExitPlan {
            sources: &leaves,
            sender: &paths[0],
            destination,
            valid_from_height: height.checked_add(1).context("validity height overflow")?,
            valid_until_height: height
                .checked_add(TSP2_STATEMENT_VALIDITY_CUTS)
                .context("validity height overflow")?,
        },
        &mut OsRng,
    )?;
    let prefix = prepared.statement().prefix();
    let intent = Entry::intent(
        id.clone(),
        &request,
        prepared.statement_digest(),
        prefix.valid_from_height,
        prefix.valid_until_height,
        Vec::new(),
        leaves,
        paid,
        fee,
    )?;
    wallet.signing_permit.check()?;
    journal.prepare(intent)?;
    let proof = submissions::proved(&path, prepared.prover_input(), &journal, &id)?;
    let frame = prepared.frame(proof)?;
    let trust = wallet.trust;
    let entry = journal.persist_frame(&id, &frame, trust).with_context(|| {
        format!("retain private request ID {id}; its frame commit may be uncertain")
    })?;
    submissions::submit_entry(wallet, making, &mut scan, &journal, entry).await
}
