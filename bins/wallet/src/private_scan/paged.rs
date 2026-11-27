//! Node I/O and durable checkpoint ordering for the shared bounded private inventory.
use super::*;
use tenrai_traidag::tsp2::wallet::{
    Tsp2InventoryBinding, Tsp2InventoryRequest, Tsp2InventoryTree, Tsp2PagedRefresh,
    Tsp2PagedRequest, tsp2_inventory_page_children,
};

impl Scan {
    pub(crate) async fn refresh(
        &mut self,
        service: &Service,
        account: &Tsp2WalletAccount,
    ) -> Result<Anchored> {
        let mut history_restarts = 0;
        let mut next_anchor = None;
        loop {
            let mut refresh = match self.pending.take() {
                Some(refresh) => refresh,
                None => {
                    let anchored = match next_anchor.take() {
                        Some(anchor) => anchor,
                        None => self.anchor(service, account).await?,
                    };
                    let refresh = Tsp2PagedRefresh::start(
                        anchored.anchor,
                        self.state.inventory(),
                        self.force_rescan,
                        &mut OsRng,
                    )?;
                    self.force_rescan = false;
                    refresh
                }
            };
            self.collect(account, Some(&refresh)).await?;
            let mut restart = false;
            while let Some(request) = refresh.next(account, &mut OsRng)? {
                match request {
                    Tsp2PagedRequest::Checkpoint => {
                        let checkpoint =
                            refresh.seal_checkpoint(self.state.finality(), account, &mut OsRng)?;
                        self.state.set_checkpoint(checkpoint)?;
                        self.state.observe_head(refresh.anchor());
                        self.save(account)?;
                        self.scratch.retain(refresh.scratch_generation())?;
                        self.collect(account, Some(&refresh)).await?;
                        refresh.checkpoint_written()?;
                    }
                    Tsp2PagedRequest::ScratchRead { generation, page } => {
                        let bytes = self.scratch.read(generation, page)?;
                        refresh.take_scratch_read(account, &bytes)?;
                    }
                    Tsp2PagedRequest::ScratchWrite { generation, page } => {
                        self.scratch.write(
                            generation,
                            page,
                            refresh.scratch_write_bytes(account, &mut OsRng)?,
                        )?;
                        refresh.scratch_written()?;
                    }
                    Tsp2PagedRequest::Local(Tsp2InventoryRequest::Read { id }) => {
                        let bytes = self.inventory.read(id)?;
                        refresh.take_read(account, id, &bytes)?;
                    }
                    Tsp2PagedRequest::Local(Tsp2InventoryRequest::Write { id }) => {
                        self.inventory.write(id, refresh.write_bytes(id)?)?;
                        refresh.written(id)?;
                    }
                    Tsp2PagedRequest::Notes { from } => {
                        let page = match service.private_notes(from, PAGE).await {
                            Ok(page) => page,
                            Err(error) if not_held(&error) => {
                                let records = super::super::private::read_records(
                                    service,
                                    refresh.anchor(),
                                    &[account.owner()],
                                )
                                .await
                                .context(HISTORY_HINT)?;
                                refresh
                                    .unpublished(account, &records)
                                    .context(HISTORY_HINT)?;
                                continue;
                            }
                            Err(error) => return Err(error).context(HISTORY_HINT),
                        };
                        ensure!(
                            page.notes.len() <= usize::from(PAGE),
                            "private note page exceeds its limit"
                        );
                        let rows = page
                            .notes
                            .into_iter()
                            .map(|row| {
                                Ok(Tsp2ServedNote {
                                    leaf_index: row.leaf_index,
                                    entry: hex::decode(&row.entry)?,
                                    capsule: hex::decode(&row.capsule)?,
                                })
                            })
                            .collect::<Result<Vec<_>>>()?;
                        refresh.take_notes(account, &rows)?;
                    }
                    Tsp2PagedRequest::Keys { at_height, after } => {
                        let page = match service
                            .private_nullifier_keys(at_height, after, PAGE)
                            .await
                        {
                            Ok(page) => page,
                            Err(error) if not_held(&error) => {
                                ensure!(
                                    history_restarts < 1,
                                    "node cannot serve complete private recovery keys; use a synchronized full or pruned node"
                                );
                                restart = true;
                                break;
                            }
                            Err(error) => return Err(error).context(HISTORY_HINT),
                        };
                        ensure!(
                            page.keys.len() <= usize::from(PAGE),
                            "private key page exceeds its limit"
                        );
                        let keys = page
                            .keys
                            .into_iter()
                            .map(|key| key.hash())
                            .collect::<Vec<_>>();
                        refresh.take_keys(
                            page.at_height,
                            &keys,
                            page.next.map(|key| key.hash()),
                        )?;
                    }
                    Tsp2PagedRequest::Proof {
                        from_height,
                        at_height,
                        root,
                    } => {
                        match service
                            .private_nullifier_update(from_height, at_height, root)
                            .await
                        {
                            Ok(page) => {
                                refresh.take_proof(&hex::decode(&page.proof)?, page.next_height)?
                            }
                            Err(error) if not_held(&error) => refresh.proof_unavailable()?,
                            Err(error) => return Err(error.into()),
                        }
                    }
                }
                tokio::task::yield_now().await;
            }
            if restart {
                // Reauthenticate the head when the cached target falls below the key floor.
                history_restarts += 1;
                self.state.restart()?;
                self.save(account)?;
                self.scratch.retain(None)?;
                continue;
            }
            let (anchor, inventory) = refresh.finish()?;
            self.state.adopt_inventory(&anchor, inventory)?;
            self.save(account)?;
            self.scratch.retain(None)?;
            self.collect(account, None).await?;
            self.floor = self.floor.max(anchor.height());
            // Refresh finality after a cold scan to choose a current validity window.
            let fresh = self.anchor(service, account).await?;
            let margin = tenrai_traidag::tsp2::wallet::TSP2_STATEMENT_VALIDITY_CUTS / 4;
            if fresh.anchor.height().saturating_sub(anchor.height()) > margin
                || fresh.rules_hash != anchor.rules_hash()
                || fresh.anchor.finalized_head().protocol_version()
                    != anchor.finalized_head().protocol_version()
            {
                next_anchor = Some(fresh);
                continue;
            }
            return Ok(Anchored {
                rules_hash: anchor.rules_hash(),
                anchor,
            });
        }
    }

    async fn collect(
        &mut self,
        account: &Tsp2WalletAccount,
        paged: Option<&Tsp2PagedRefresh>,
    ) -> Result<()> {
        let mut states = vec![self.state.inventory()];
        if let Some(paged) = paged {
            states.push(paged.working_inventory());
            if let Some(base) = paged.proof_base() {
                states.push(base);
            }
        }
        let mut roots = std::collections::BTreeSet::new();
        let mut notes = 0_u128;
        for state in states {
            notes = notes
                .checked_add(u128::from(state.note_count()))
                .context("inventory count overflow")?;
            for (tree, id) in state.object_roots() {
                roots.insert((tree as u8, state.binding().generation(), id));
            }
        }
        let budget = 4_194_304_u128
            .checked_add(
                notes
                    .checked_mul(24_576)
                    .context("inventory budget overflow")?,
            )
            .context("inventory budget overflow")?;
        if !self.inventory.gc_active()? && u128::from(self.inventory.usage()?.1) <= budget {
            return Ok(());
        }
        let token = self
            .sealed_token
            .context("inventory roots have not been committed")?;
        let roots: Vec<_> = roots.into_iter().collect();
        self.inventory.begin_gc(token, &roots)?;
        loop {
            let pending = self.inventory.pending_gc()?;
            if pending.is_empty() {
                break;
            }
            for (tree, generation, id) in pending {
                let tree = match tree {
                    1 => Tsp2InventoryTree::Notes,
                    2 => Tsp2InventoryTree::Nullifiers,
                    3 => Tsp2InventoryTree::Values,
                    4 => Tsp2InventoryTree::Witnesses,
                    _ => bail!("invalid inventory tree"),
                };
                let bytes = self.inventory.read(id)?;
                let children = tsp2_inventory_page_children(
                    Tsp2InventoryBinding::from_generation(generation),
                    account,
                    tree,
                    id,
                    &bytes,
                )?;
                self.inventory
                    .mark_gc(tree as u8, generation, id, &children)?;
            }
            tokio::task::yield_now().await;
        }
        while !self.inventory.sweep_gc(token)? {
            tokio::task::yield_now().await;
        }
        Ok(())
    }
}
