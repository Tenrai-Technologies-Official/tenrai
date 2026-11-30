use super::*;

impl Session {
    pub(crate) fn pending_conflicts(
        &self,
        point: OutPoint,
        except: Option<Hash384>,
    ) -> Result<bool> {
        self.ensure_private_journal_ready()?;
        if self.private_points.contains(&point) {
            return Ok(true);
        }
        if self
            .outbox
            .pending_spenders(self.chain_id(), point)
            .iter()
            .any(|id| Some(*id) != except)
        {
            return Ok(true);
        }
        Ok(false)
    }

    pub(crate) fn spending_reservations(&self) -> BTreeSet<OutPoint> {
        let mut reserved = self.reserved();
        reserved.extend(self.outbox.pending_compound_outputs(self.chain_id()));
        reserved
    }

    /// The finalized balance less what pending sends hold back.
    pub(crate) fn available(&self) -> Result<u128> {
        self.ensure_public_coins_current()?;
        let held_back = self.spending_reservations().into_iter().try_fold(
            0_u128,
            |total, point| -> Result<u128> {
                let amount = self
                    .account
                    .holding(point)?
                    .map_or(0, |holding| holding.coin.amount);
                total
                    .checked_add(amount)
                    .ok_or_else(|| anyhow!("reserved balance overflow"))
            },
        )?;
        self.account
            .total()?
            .checked_sub(held_back)
            .ok_or_else(|| anyhow!("reserved balance exceeds the complete account balance"))
    }

    pub(crate) async fn registered_account_locks(&self) -> BTreeSet<SpendLock> {
        let addresses = self.account.addresses();
        let Ok(registered) = self.service.registered_key_addresses(&addresses).await else {
            return BTreeSet::new();
        };
        registered
            .into_iter()
            .filter_map(|address| self.account.owned(&address).map(|owned| owned.lock))
            .collect()
    }

    pub(crate) async fn registered_spend_locks(&self, coins: &[Coin]) -> BTreeSet<SpendLock> {
        let addresses = coins
            .iter()
            .map(|coin| coin.lock)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|lock| (Address::new(lock).to_text(self.network()), lock))
            .collect::<BTreeMap<_, _>>();
        let requested = addresses.keys().cloned().collect::<Vec<_>>();
        let Ok(registered) = self.service.registered_key_addresses(&requested).await else {
            return BTreeSet::new();
        };
        registered
            .into_iter()
            .filter_map(|address| addresses.get(&address).copied())
            .collect()
    }

    /// Never an address read in part: change sent there would land among outputs the wallet does not read.
    pub(crate) fn change_target(&self) -> Result<Owned> {
        let target = if self.book.fresh_addresses(self.account.account()) {
            let waiting = self
                .outbox
                .highest_change_index(self.chain_id(), self.account.account());
            self.account.next_change(self.wallet.get()?, waiting)?
        } else {
            self.account.main(self.wallet.get()?)?
        };
        if self.account.crowded().contains(&target.address)
            && let Some(readable) = self.account.readable()
        {
            return Ok(readable.clone());
        }
        Ok(target)
    }

    /// Seal the full original batch and global claims before updating its advisory display cache.
    pub(crate) fn remember(&mut self, sent: Vec<Sent>, _operation: &OperationLock) -> Result<()> {
        self.reload_outbox()?;
        let public = sent.clone();
        if !public.is_empty() {
            self.seal_public_artifacts(&public)?;
        }
        let mut next = self.outbox.clone();
        for item in sent {
            next.add(item)?;
        }
        if let Err(error) = next.save(&self.outbox_path) {
            self.poison_public();
            return Err(cache_unsaved(error));
        }
        self.outbox = next;
        Ok(())
    }

    /// Rebuilds reservations from archived signed objects before any retry can
    /// leave this process. Conflicting metadata or another spender fails closed.
    pub(crate) fn recover_prepared(
        &mut self,
        sent: Vec<Sent>,
        _operation: &OperationLock,
    ) -> Result<()> {
        self.reload_outbox()?;
        let intent = self
            .public_state
            .intent
            .clone()
            .ok_or_else(|| anyhow!("recovery requires its exact sealed request context"))?;
        self.with_public_journal(|journal|{
            let committed=journal.public_request_recovery(&intent.request,&intent.fingerprint)?
                .ok_or_else(||anyhow!("the authenticated request disappeared"))?;
            for original in &sent{
                original.request_artifact()?;
                anyhow::ensure!(committed.iter().any(|entry|matches!(entry,crate::private_pending::PublicRecovery::Active(active)if active==original)),
                    "recovery cannot invent, change, or reactivate an original request artifact");
            }
            journal.reserve_public(&sent)
        })?;
        let mut next = self.outbox.clone();
        for original in sent {
            next.add(original)?;
        }
        if let Err(error) = next.save(&self.outbox_path) {
            self.poison_public();
            return Err(cache_unsaved(error));
        }
        self.outbox = next;
        Ok(())
    }

    pub(crate) fn receive_address(&mut self) -> Result<Owned> {
        let account = self.account.account();
        if !self.book.fresh_addresses(account) {
            return Ok(self
                .account
                .track(self.wallet.get()?, AddressBranch::Receive, 0)?);
        }
        let fresh = self.account.next_receive(
            self.wallet.get()?,
            &self.incoming,
            self.book.issued(account),
        )?;
        Ok(self.account.track(
            self.wallet.get()?,
            AddressBranch::Receive,
            fresh.path.index(),
        )?)
    }

    pub(crate) fn fresh_addresses(&self) -> bool {
        self.book.fresh_addresses(self.account.account())
    }

    pub(crate) fn set_fresh_addresses(&mut self, fresh: bool) -> Result<()> {
        let _operation = OperationLock::acquire(&self.vault_file)?;
        self.book.reload()?;
        self.book.set_fresh_addresses(self.account.account(), fresh);
        self.book.save()
    }

    /// Never returns an address an earlier call returned.
    pub(crate) fn issue_address(
        &mut self,
        label: Option<String>,
        _operation: &OperationLock,
    ) -> Result<Owned> {
        if let Some(label) = &label {
            check_label(label)?;
        }
        self.book.reload()?;
        let account = self.account.account();
        let index = match self
            .account
            .last_used(AddressBranch::Receive)
            .max(self.book.issued(account))
        {
            Some(last) => last
                .checked_add(1)
                .ok_or_else(|| anyhow!("this account has no receive addresses left"))?,
            None => 0,
        };
        let owned = self
            .account
            .track(self.wallet.get()?, AddressBranch::Receive, index)?;
        self.book.issue(account, index, label);
        self.book.save()?;
        Ok(owned)
    }

    pub(crate) fn set_label(
        &mut self,
        address: &str,
        label: Option<String>,
        _operation: &OperationLock,
    ) -> Result<()> {
        if let Some(label) = &label {
            check_label(label)?;
        }
        let path = match self.account.owned(address) {
            Some(owned) if owned.path.branch() == AddressBranch::Receive => owned.path,
            Some(_) => bail!("only receive addresses carry labels"),
            None => bail!("{address} is not an address of this account"),
        };
        self.book.reload()?;
        self.book.set_label(path.account(), path.index(), label);
        self.book.save()
    }

    pub(crate) fn label(&self, owned: &Owned) -> Option<&str> {
        (owned.path.branch() == AddressBranch::Receive)
            .then(|| self.book.label(owned.path.account(), owned.path.index()))
            .flatten()
    }

    pub(crate) fn address_label(&self, address: &str) -> Option<&str> {
        self.account
            .owned(address)
            .and_then(|owned| self.label(owned))
    }

    pub(crate) fn owned_address(&self, owned: &Owned) -> Doc {
        let address = Address::new(owned.lock);
        Doc::new()
            .put("address", owned.address.clone())
            .put("payment_uri", address.to_payment_uri(self.network()))
            .put(
                "verification_words",
                crate::proof::words(&address, self.network()),
            )
            .put("account", owned.path.account())
            .put("branch", branch_name(owned.path.branch()))
            .put("index", owned.path.index())
            .put("label", self.label(owned).map(str::to_owned))
    }
}

/// Still valid, unknown to the node, and not sent again within the last `RESEND_UNKNOWN`.
pub(super) fn due_resends<'a>(
    waiting: impl Iterator<Item = &'a Sent>,
    unknown: &BTreeSet<Hash384>,
    tip: u64,
    resent: &BTreeMap<Hash384, Instant>,
    now: Instant,
) -> Vec<&'a Sent> {
    waiting
        .filter(|sent| {
            unknown.contains(&sent.transaction_id)
                && tip < sent.valid_until
                && !sent.wire.is_empty()
                && resent
                    .get(&sent.transaction_id)
                    .is_none_or(|at| now.duration_since(*at) >= RESEND_UNKNOWN)
        })
        .collect()
}

pub(crate) fn announce(done: &[(Sent, Settlement)]) {
    for (sent, outcome) in done {
        let id = sent.transaction_id.to_hex();
        match outcome {
            Settlement::Finalized => output::note(&format!("NOTE: {} {id} is final.", sent.kind)),
            Settlement::Expired => output::note(&format!(
                "NOTE: {} {id} expired without being included; its outputs are spendable again.",
                sent.kind
            )),
            Settlement::Unknown => output::note(&format!(
                "NOTE: {} {id} is closed after certified expiry; its historical payment outcome remains unknown.",
                sent.kind
            )),
        }
    }
}

pub(crate) const fn settlement_name(outcome: Settlement) -> &'static str {
    match outcome {
        Settlement::Finalized => "final",
        Settlement::Expired => "expired",
        Settlement::Unknown => "unknown",
    }
}

/// The originals are sealed before their display cache, so a send whose cache failed to save may
/// still go out: its caller must recover it, not plan another payment.
fn cache_unsaved(error: impl Into<anyhow::Error>) -> anyhow::Error {
    error.into().context(crate::transfer::OutcomeUnknown)
}

pub(crate) fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
