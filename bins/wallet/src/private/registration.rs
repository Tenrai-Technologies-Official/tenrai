//! Explicit authorization export and atomic, fee-capped self or sponsored registration.
use super::*;
use tenrai_traidag::tsp2::wallet::{
    Tsp2RegistrationFundingCoin, Tsp2RegistrationFundingPlan, Tsp2RegistrationPlanError,
};
use tenrai_traidag::tsp2::{
    TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES, Tsp2RecipientRegistryAuthorization,
    registration_funding::tsp2_registration_funding_rules_digest,
};
use tenrai_traidag::{FeeRules, LedgerRules, PaymentRules};
use tenrai_wallet::{AddressBranch, Sent, sign_private_registration_funding};

#[cfg(test)]
#[path = "registration_tests.rs"]
mod tests;

#[derive(Clone, Debug, Args)]
pub(crate) struct RegistrationOptions {
    /// Maximum total registration fee in TRAI. Required before any coins are signed.
    #[arg(long, value_name = "TRAI")]
    pub(crate) max_fee: String,
    /// Sponsor this owner's exported authorization instead of registering this account.
    #[arg(long, value_name = "HEX")]
    pub(crate) owner_authorization: Option<String>,
    /// Export the signed frame without broadcasting; inputs remain reserved until certified closure.
    #[arg(long)]
    pub(crate) dry_run: bool,
    /// Wait for the funding transaction to finalize.
    #[arg(long)]
    pub(crate) wait: bool,
}

pub(crate) struct RegistrationContext {
    authorization: Tsp2RecipientRegistryAuthorization,
    rules: PaymentRules,
    params_hash: Hash384,
    height: u64,
    maximum_fee_atoms: u128,
    already_registered: bool,
    trust: tenrai_traidag::TrustedGenesisFinalityBundle,
    finality: tenrai_traidag::FinalityTracker,
}

#[expect(
    clippy::large_enum_variant,
    reason = "one value a registration, sent right after it is prepared"
)]
pub(crate) enum PreparedRegistration {
    Already(SpendLock),
    Funding {
        sent: Sent,
        maximum_fee_atoms: u128,
        dry_run: bool,
        trust: tenrai_traidag::TrustedGenesisFinalityBundle,
        finality: tenrai_traidag::FinalityTracker,
    },
}

/// This only exports a signed owner authorization. It cannot select or spend sponsor coins.
pub(crate) async fn authorize_account(
    wallet: &PrivateWallet,
    trust: &Trust,
    accept_unreviewed: bool,
) -> Result<Doc> {
    require_usable(&wallet.service.private_status().await?, accept_unreviewed)?;
    let anchored = wallet
        .scan(trust)?
        .anchor(&wallet.service, &wallet.account)
        .await?;
    let mut randomness = [0; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
    OsRng.fill_bytes(&mut randomness);
    let authorization = wallet
        .account
        .registration(anchored.rules_hash, randomness)?;
    Ok(Doc::new()
        .put("private_address", private_address(authorization.owner()))
        .put("owner_authorization", hex::encode(authorization.encode()))
        .put(
            "authorization_id",
            hex::encode(authorization.id().as_bytes()),
        )
        .put("rules_hash", hex::encode(anchored.rules_hash.as_bytes())))
}

impl RegistrationContext {
    /// Authenticate the owner record and public pricing context before the sponsor session locks.
    pub(crate) async fn load(
        wallet: &PrivateWallet,
        trust: &Trust,
        accept_unreviewed: bool,
        options: &RegistrationOptions,
    ) -> Result<Self> {
        let maximum_fee_atoms = parse_fee_limit(&options.max_fee)?;
        let status = wallet.service.private_status().await?;
        require_usable(&status, accept_unreviewed)?;
        let funding_rule = status
            .fees
            .registration
            .as_ref()
            .ok_or_else(|| anyhow!("the node does not publish funded registration rules"))?;
        ensure!(
            funding_rule.rules_digest
                == hex::encode(tsp2_registration_funding_rules_digest().as_bytes()),
            "the node uses registration funding rules this wallet does not support"
        );
        let mut scan = wallet.scan(trust)?;
        let mut anchored = scan.anchor(&wallet.service, &wallet.account).await?;
        let authorization = match options.owner_authorization.as_deref() {
            Some(text) => decode_authorization(text)?,
            None => {
                let mut randomness = [0; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
                OsRng.fill_bytes(&mut randomness);
                wallet
                    .account
                    .registration(anchored.rules_hash, randomness)?
            }
        };
        authorization.verify_for(wallet.chain_id, anchored.rules_hash)?;
        let mut records =
            read_records(&wallet.service, &anchored.anchor, &[authorization.owner()]).await?;
        loop {
            let fresh = scan.anchor(&wallet.service, &wallet.account).await?;
            authorization.verify_for(wallet.chain_id, fresh.rules_hash)?;
            if fresh
                .anchor
                .height()
                .saturating_sub(anchored.anchor.height())
                <= TSP2_STATEMENT_VALIDITY_CUTS / 4
            {
                break;
            }
            anchored = fresh;
            records.retarget(&anchored.anchor, &[authorization.owner()])?;
            super::records::fill_records(&wallet.service, &anchored.anchor, &mut records).await?;
        }
        let already_registered = records.holds(authorization.owner(), &anchored.anchor)?;
        if already_registered {
            let path = records
                .path(authorization.owner(), &anchored.anchor)?
                .ok_or_else(|| anyhow!("the verified recipient record is missing"))?;
            ensure!(
                path.record() == authorization.record(),
                "the owner has another registered record"
            );
        }
        let manifest = wallet.service.manifest().await?;
        let checked = tenrai_wallet::Rules::from_manifest(&manifest)?;
        ensure!(
            checked.chain_id() == wallet.chain_id
                && manifest.params_hash.hash() == anchored.rules_hash,
            "registration manifest and verified private anchor name different rules"
        );
        let ledger = LedgerRules::new(
            manifest.wire_limits()?,
            manifest.mass_rules()?,
            FeeRules {
                minimum_fee_per_mass: manifest.minimum_fee_per_mass.atoms(),
            },
        )?;
        ensure!(
            ledger.hash() == checked.rules_hash(),
            "registration ledger rules do not match"
        );
        Ok(Self {
            authorization,
            rules: PaymentRules::new(wallet.chain_id, checked.protocol_version(), ledger)?,
            params_hash: anchored.rules_hash,
            height: anchored.anchor.height(),
            maximum_fee_atoms,
            already_registered,
            trust: wallet.trust,
            finality: scan.finality(),
        })
    }

    /// Reserve the exact complete frame on disk before the caller can publish it.
    pub(crate) async fn prepare(
        self,
        session: &mut Session,
        options: &RegistrationOptions,
    ) -> Result<PreparedRegistration> {
        ensure!(
            session.chain_id() == self.rules.chain_id(),
            "the sponsor changed networks"
        );
        session.trust_registrations(self.trust)?;
        let operation = session.begin(true).await?;
        if self.already_registered {
            return Ok(PreparedRegistration::Already(self.authorization.owner()));
        }
        for pending in session.waiting() {
            if let Some(frame) = pending.registration_frame()?
                && frame.authorization().owner() == self.authorization.owner()
            {
                ensure!(
                    frame.authorization().record() == self.authorization.record()
                        && frame.authorization().rules_hash() == self.params_hash,
                    "another pending registration reserves coins for this owner; inspect pending first"
                );
                ensure!(
                    pending.fee <= self.maximum_fee_atoms,
                    "the pending registration fee exceeds this request's maximum"
                );
                return Ok(PreparedRegistration::Funding {
                    sent: pending.clone(),
                    maximum_fee_atoms: self.maximum_fee_atoms,
                    dry_run: options.dry_run,
                    trust: self.trust,
                    finality: self.finality,
                });
            }
        }
        let permit = session.wallet.permit()?;
        let change = session.change_target()?;
        let mut available = session.spendable()?;
        available.sort_unstable_by(|left, right| {
            right
                .amount
                .cmp(&left.amount)
                .then(left.outpoint.cmp(&right.outpoint))
        });
        let maximum_inputs =
            tenrai_traidag::tsp2::registration_frame::TSP2_REGISTRATION_MAX_INPUTS as usize;
        let mut selected = Vec::new();
        let mut plan = None;
        let from = self
            .height
            .checked_add(1)
            .ok_or_else(|| anyhow!("registration height overflow"))?;
        let until = self
            .height
            .checked_add(TSP2_STATEMENT_VALIDITY_CUTS)
            .ok_or_else(|| anyhow!("registration expiry overflow"))?;
        for coin in available.into_iter().take(maximum_inputs) {
            selected.push(coin);
            let funding_coins = selected
                .iter()
                .map(|coin| {
                    Ok(Tsp2RegistrationFundingCoin {
                        outpoint: coin.outpoint,
                        amount_atoms: coin.amount,
                        lock: coin.lock,
                        public_key: session.wallet.get()?.public_key_at(coin.path)?.to_bytes(),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            match Tsp2RegistrationFundingPlan::new(
                self.authorization.clone(),
                self.params_hash,
                self.rules,
                funding_coins,
                change.lock,
                from,
                until,
                self.maximum_fee_atoms,
            ) {
                Ok(value) => {
                    plan = Some(value);
                    break;
                }
                Err(Tsp2RegistrationPlanError::Insufficient) => (),
                Err(error) => return Err(error.into()),
            }
        }
        let plan =
            plan.ok_or_else(|| anyhow!("no eight spendable coins cover the registration fee"))?;
        selected.sort_unstable_by_key(|coin| coin.outpoint);
        session.verify_public_coins(&selected).await?;
        let funding = sign_private_registration_funding(
            plan.body().clone(),
            &selected,
            session.wallet.get()?,
            self.rules.ledger().transaction_limits(),
        )?;
        let change_index =
            (change.path.branch() == AddressBranch::Change).then_some(change.path.index());
        let sent = Sent::funded_registration(
            &plan,
            funding,
            session.account.account(),
            session.network(),
            change_index,
            crate::session::now_millis(),
        )?;
        permit.check()?;
        session.remember(vec![sent.clone()], &operation)?;
        Ok(PreparedRegistration::Funding {
            sent,
            maximum_fee_atoms: self.maximum_fee_atoms,
            dry_run: options.dry_run,
            trust: self.trust,
            finality: self.finality,
        })
    }
}

fn parse_fee_limit(text: &str) -> Result<u128> {
    let maximum =
        parse_trai_amount(text.trim()).map_err(|_| anyhow!("max_fee is not a TRAI amount"))?;
    ensure!(
        maximum > 0,
        "registration requires an explicit positive max_fee"
    );
    Ok(maximum)
}

fn decode_authorization(text: &str) -> Result<Tsp2RecipientRegistryAuthorization> {
    ensure!(
        text.len() == TSP2_RECIPIENT_REGISTRY_AUTHORIZATION_BYTES * 2,
        "owner_authorization must be the fixed canonical owner authorization"
    );
    Ok(Tsp2RecipientRegistryAuthorization::from_bytes(
        &hex::decode(text)?,
    )?)
}

pub(crate) async fn publish_registration(
    wallet: &PrivateWallet,
    prepared: PreparedRegistration,
    wait: bool,
) -> Result<Doc> {
    let service = &wallet.service;
    let (sent, maximum_fee_atoms, dry_run, trust, finality) = match prepared {
        PreparedRegistration::Funding {
            sent,
            maximum_fee_atoms,
            dry_run,
            trust,
            finality,
        } => (sent, maximum_fee_atoms, dry_run, trust, finality),
        PreparedRegistration::Already(owner) => {
            return Ok(Doc::new()
                .put("private_address", private_address(owner))
                .put("registered", true));
        }
    };
    let frame = sent
        .registration_frame()?
        .ok_or_else(|| anyhow!("the registration frame is missing"))?;
    let mut document = Doc::new()
        .put(
            "private_address",
            private_address(frame.authorization().owner()),
        )
        .put(
            "transaction_id",
            hex::encode(sent.transaction_id.as_bytes()),
        )
        .put("frame_id", hex::encode(frame.id().as_bytes()))
        .put("fee", trai(sent.fee))
        .put("max_fee", trai(maximum_fee_atoms))
        .put(
            "change",
            trai(
                frame
                    .funding()
                    .body()
                    .outputs()
                    .iter()
                    .try_fold(0_u128, |total, output| total.checked_add(output.amount))
                    .ok_or_else(|| anyhow!("change overflow"))?,
            ),
        );
    wallet.signing_permit.check()?;
    if dry_run {
        return Ok(document
            .put("dry_run", true)
            .put("frame_hex", hex::encode(&sent.wire)));
    }
    // The sealed global journal owns the original even when the POST response is lost or rejected.
    match service.submit_signed_object_once(&sent).await {
        Ok(id) => {
            if id != sent.transaction_id {
                return Err(anyhow!("the node acknowledged another funding transaction")
                    .context(transfer::OutcomeUnknown));
            }
            document = document.put("submission", "pooled");
        }
        Err(error) => {
            if !wait {
                return Err(anyhow::Error::from(error).context(transfer::OutcomeUnknown));
            }
            document = document.put("submission", "unknown");
        }
    }
    if !wait {
        return Ok(document.put("registered", false));
    }
    let deadline = Instant::now() + WAIT;
    let mut public = tenrai_wallet::PublicSendVerifier::from_finality(trust, finality)?;
    let mut verification = tenrai_wallet::RegistrationExecutionVerifier::from_public(&public);
    loop {
        let mut budget = tenrai_wallet::FinalityPollBudget::default();
        let proof = async {
            let info = tokio::time::timeout(budget.remaining(), service.info())
                .await
                .map_err(|_| {
                    anyhow!("current registration head request exceeded its proof budget")
                })??;
            let target = info
                .finalized
                .height
                .max(public.verified_height().unwrap_or(0));
            if public
                .head_with_budget(service, target, &mut budget)
                .await?
                .is_none()
            {
                return Ok(None);
            }
            verification
                .poll_public_with_budget(&mut public, service, &sent, &mut budget)
                .await
                .map_err(anyhow::Error::from)
        }
        .await;
        if let Some(conflict) = public.conflict() {
            let _operation = OperationLock::wait(&wallet.vault_file).await?;
            crate::private_pending::Journal::new(
                &wallet.vault_file,
                wallet.account.account(),
                &wallet.operations_key,
                wallet.journal_poison.clone(),
            )?
            .record_public_conflict(conflict)?;
            return Err(anyhow!(
                "conflicting genuine registration quorum evidence halted this wallet"
            ));
        }
        match proof {
            Ok(Some(closure)) => {
                let _operation = OperationLock::wait(&wallet.vault_file).await?;
                crate::private_pending::Journal::new(
                    &wallet.vault_file,
                    wallet.account.account(),
                    &wallet.operations_key,
                    wallet.journal_poison.clone(),
                )?
                .close_public(&sent, &closure)?;
                return Ok(document
                    .put("registered", true)
                    .put("cut", closure.head().height())
                    .put("execution_verified", true));
            }
            Ok(None) => (),
            Err(error) => tracing::debug!(
                "registration {} stays reserved without execution proof: {error}",
                sent.transaction_id.to_hex()
            ),
        }
        if Instant::now() >= deadline {
            return Err(anyhow!(
                "registration funding {} has no certified closure; its original remains reserved",
                hex::encode(sent.transaction_id.as_bytes())
            )
            .context(transfer::OutcomeUnknown));
        }
        tokio::time::sleep(POLL).await;
    }
}

pub(super) async fn register(
    online: &Online,
    trust: &Trust,
    review: &Review,
    options: &RegistrationOptions,
    format: Format,
) -> Result<()> {
    let mut session = Session::open(online).await?;
    let wallet = PrivateWallet::of(&session)?;
    let context =
        RegistrationContext::load(&wallet, trust, review.accept_unreviewed, options).await?;
    let prepared = context.prepare(&mut session, options).await?;
    let document = publish_registration(&wallet, prepared, options.wait).await?;
    output::print(format, &document);
    Ok(())
}

pub(super) async fn authorize(
    online: &Online,
    trust: &Trust,
    review: &Review,
    format: Format,
) -> Result<()> {
    let session = Session::open(online).await?;
    let document = authorize_account(
        &PrivateWallet::of(&session)?,
        trust,
        review.accept_unreviewed,
    )
    .await?;
    output::print(format, &document);
    Ok(())
}
