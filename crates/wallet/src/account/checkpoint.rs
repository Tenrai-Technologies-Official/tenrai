//! Authenticated local cache completeness is advisory; certified input proofs remain mandatory.
use super::*;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tenrai_auth::WalletCoinCacheKey;
use tenrai_primitives::sha384_domain_hash;
use tenrai_traidag::TrustedGenesisFinalityBundle;

const DOMAIN: &str = "TRAI/NATIVE/ADVISORY-COIN-CHECKPOINT/1";
#[cfg(test)]
thread_local! {
    /// Tests that exercise fills set their own threshold; every other test keeps the plain path.
    pub(in crate::account) static FILL_FROM_ROWS_FOR_TEST: std::cell::Cell<u64> =
        const { std::cell::Cell::new(u64::MAX) };
    /// The fewest unsealed changes before a seal inside a fill.
    pub(in crate::account) static FILL_SEAL_LEAST_FOR_TEST: std::cell::Cell<u64> =
        const { std::cell::Cell::new(64) };
}

/// Minimum size before an address walk can switch to a bulk fill.
#[cfg(not(test))]
fn fill_from_rows() -> u64 {
    100_000
}

#[cfg(test)]
fn fill_from_rows() -> u64 {
    FILL_FROM_ROWS_FOR_TEST.with(std::cell::Cell::get)
}

/// Maximum unsealed changes during a bulk fill.
fn fill_seal_after(rows: u64) -> u64 {
    #[cfg(test)]
    let least = FILL_SEAL_LEAST_FOR_TEST.with(std::cell::Cell::get);
    #[cfg(not(test))]
    let least = 1_000_000;
    (rows / 8).max(least)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    vault_id: String,
    wallet_id: String,
    chain_id: String,
    genesis_id: String,
    account: u32,
}

pub(super) struct Retained {
    scope: Scope,
    key: Arc<WalletCoinCacheKey>,
    updating: bool,
    phases: BTreeMap<String, crate::address_outputs::ReadProgress>,
    pages: u32,
    /// The account as of this process's last commit of the store.
    committed: Option<Box<Committed>>,
    /// Why this process last replaced the cache, if it did.
    replaced: Option<String>,
    /// Outputs the store held when the current update began; only a read that grows it a lot fills.
    begun_with: u64,
}

/// Account state that can be restored after a storage rollback.
struct Committed {
    owned: BTreeMap<String, Owned>,
    active: BTreeSet<String>,
    last_receive: Option<u32>,
    last_change: Option<u32>,
    totals: checked_totals::CheckedTotals,
    crowded: Vec<String>,
    synced: BTreeMap<String, u64>,
    indexed_height: u64,
    phases: BTreeMap<String, crate::address_outputs::ReadProgress>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddressRow {
    address: String,
    branch: u8,
    index: u32,
    active: bool,
    head: Option<u64>,
    atoms: String,
    count: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Completed {
    domain: String,
    scope: Scope,
    indexed_height: u64,
    last_receive: Option<u32>,
    last_change: Option<u32>,
    addresses: Vec<AddressRow>,
    digest: String,
    count: u64,
    complete: bool,
    phases: BTreeMap<String, crate::address_outputs::ReadProgress>,
}

impl Scope {
    fn new(
        wallet: &Wallet,
        vault: &Path,
        trust: TrustedGenesisFinalityBundle,
        account: u32,
    ) -> Result<Self, AccountError> {
        let canonical = std::fs::canonicalize(vault)?;
        if !canonical.is_file() {
            return Err(AccountError::InventoryIncomplete);
        }
        let vault_id = sha384_domain_hash(
            b"TRAI/WALLET/ADVISORY-VAULT/1",
            &[canonical.as_os_str().as_encoded_bytes()],
        )
        .to_hex();
        let wallet_id = sha384_domain_hash(
            b"TRAI/WALLET/FULL-PUBLIC-IDENTITY/1",
            &[wallet.public_key().as_bytes()],
        )
        .to_hex();
        Ok(Self {
            vault_id,
            wallet_id,
            chain_id: trust.rules().chain_id().to_hex(),
            genesis_id: trust.descriptor().genesis_id().to_hex(),
            account,
        })
    }
    fn namespace(&self) -> Result<Hash384, AccountError> {
        Ok(sha384_domain_hash(
            b"TRAI/WALLET/ADVISORY-CACHE-SCOPE/1",
            &[&serde_json::to_vec(self)?],
        ))
    }
}

impl Account {
    /// Attach immediately after discovery, before the first coin refresh. No raw secret is exported.
    pub async fn retain_cache(
        &mut self,
        wallet: &Wallet,
        service: &Service,
        vault: &Path,
        trust: &TrustedGenesisFinalityBundle,
    ) -> Result<bool, AccountError> {
        if self.ready || self.checkpoint.is_some() || self.holdings.len()? != 0 {
            return Err(AccountError::InventoryIncomplete);
        }
        let service_trust = service.trust().ok_or(AccountError::UntrustedService)?;
        if service_trust.chain_id != trust.rules().chain_id()
            || service_trust.network.address_network() != self.network
            || trust.rules().network().address_network() != self.network
        {
            return Err(AccountError::UtxoNetwork);
        }
        let scope = Scope::new(wallet, vault, *trust, self.account)?;
        let key = Arc::new(wallet.coin_cache_key(
            trust.rules().chain_id(),
            trust.descriptor().genesis_id(),
            self.account,
        )?);
        let holdings = inventory::Inventory::retained(scope.namespace()?, Arc::clone(&key))?;
        self.attach_retained(wallet, scope, key, holdings).await
    }
    async fn attach_retained(
        &mut self,
        wallet: &Wallet,
        scope: Scope,
        key: Arc<WalletCoinCacheKey>,
        holdings: inventory::Inventory,
    ) -> Result<bool, AccountError> {
        self.holdings = holdings;
        self.checkpoint = Some(Retained {
            scope,
            key,
            updating: false,
            phases: BTreeMap::new(),
            pages: 0,
            committed: None,
            replaced: None,
            begun_with: 0,
        });
        let restored = match self.restore_cache(Some(wallet)).await {
            Ok(()) => {
                self.prepare_row_hashes().await;
                true
            }
            Err(unusable) if invalid_cache(&unusable.error) => {
                // This namespace is expendable; the operational journal is never touched.
                if !self.holdings.is_new()? {
                    self.names.clear();
                    self.replace_unusable_cache(&unusable)?;
                }
                false
            }
            Err(unusable) => return Err(unusable.into_error("reading the retained coin cache")),
        };
        self.ready = false;
        Ok(restored)
    }

    /// Prepares row hashes for migration. An interrupted migration keeps the existing commitments.
    async fn prepare_row_hashes(&self) {
        let started = std::time::Instant::now();
        match self.holdings.build_row_hashes().await {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::warn!(
                    "building the row-hash table of account {} ended after {} s and goes on at the next start: {error}",
                    self.account,
                    started.elapsed().as_secs()
                );
                return;
            }
        }
        let built = started.elapsed();
        match self.holdings.check_row_hashes().await {
            Ok(Some(true)) => tracing::info!(
                "the row-hash table of account {} matches every outpoint, amount and row of its cache (built in {} s, compared in {} s); the next update switches the cache to row hashes",
                self.account,
                built.as_secs(),
                (started.elapsed() - built).as_secs()
            ),
            Ok(Some(false)) => tracing::warn!(
                "the row-hash table of account {} does not match the rows of its cache; it was dropped and the next start builds it again",
                self.account
            ),
            Ok(None) => {}
            Err(error) => tracing::warn!(
                "comparing the row-hash table of account {} with its rows failed and is done again at the next start: {error}",
                self.account
            ),
        }
    }

    async fn restore_cache(&mut self, wallet: Option<&Wallet>) -> Result<(), Unusable> {
        // A fill resumes from its last seal; what it changed since is undone and read again.
        let undone = self
            .holdings
            .undo_fill()
            .await
            .because("undoing the unsealed part of a fill")?;
        if undone > 0 {
            tracing::info!(
                "undid {undone} unsealed changes of an interrupted fill of account {}",
                self.account
            );
        }
        let retained = self
            .checkpoint
            .as_ref()
            .ok_or_else(|| Unusable::incomplete("no retained cache is attached"))?;
        let sealed = self
            .holdings
            .saved_checkpoint_bytes()
            .because("reading the sealed checkpoint")?
            .ok_or_else(|| Unusable::incomplete("the cache holds no sealed checkpoint"))?;
        let raw = retained.key.open(&sealed).map_err(|_| {
            Unusable::incomplete("the sealed checkpoint does not open with this wallet's cache key")
        })?;
        let completed: Completed = serde_json::from_slice(&raw)
            .map_err(|_| Unusable::incomplete("the sealed checkpoint does not decode"))?;
        if completed.domain != DOMAIN {
            return Err(Unusable::incomplete(
                "the sealed checkpoint has another format",
            ));
        }
        if completed.scope != retained.scope {
            return Err(Unusable::incomplete(
                "the sealed checkpoint belongs to another vault, wallet, chain or account",
            ));
        }
        if completed.addresses.len() > MAX_TRACKED_ADDRESSES || completed.addresses.is_empty() {
            return Err(Unusable::incomplete(
                "the sealed checkpoint lists no addresses or too many",
            ));
        }
        if completed.phases.len() > MAX_TRACKED_ADDRESSES {
            return Err(Unusable::incomplete(
                "the sealed checkpoint lists too many interrupted reads",
            ));
        }
        if completed.complete && !completed.phases.is_empty() {
            return Err(Unusable::incomplete(
                "a complete checkpoint still lists interrupted reads",
            ));
        }
        let expected_digest = Hash384::from_hex(&completed.digest)
            .map_err(|_| Unusable::incomplete("the sealed root digest is malformed"))?;
        if expected_digest.to_hex() != completed.digest {
            return Err(Unusable::incomplete(
                "the sealed root digest is not canonical",
            ));
        }
        let mut expected = BTreeMap::new();
        let mut previous = None;
        for row in &completed.addresses {
            let address = &row.address;
            if completed.complete && row.head != Some(completed.indexed_height) {
                return Err(Unusable::incomplete(format!(
                    "{address} was not read up to the checkpoint height {}",
                    completed.indexed_height
                )));
            }
            if row.head.is_some_and(|head| head > completed.indexed_height) {
                return Err(Unusable::incomplete(format!(
                    "{address} was read beyond the checkpoint height {}",
                    completed.indexed_height
                )));
            }
            if address.len() > 128 {
                return Err(Unusable::incomplete(
                    "an address in the sealed checkpoint is too long",
                ));
            }
            if previous
                .as_ref()
                .is_some_and(|name: &String| name >= address)
            {
                return Err(Unusable::incomplete(
                    "the addresses of the sealed checkpoint are out of order",
                ));
            }
            let branch = match row.branch {
                0 => AddressBranch::Receive,
                1 => AddressBranch::Change,
                _ => {
                    return Err(Unusable::incomplete(format!(
                        "{address} has an unknown branch"
                    )));
                }
            };
            match wallet {
                Some(wallet) => {
                    let owned = self
                        .at(wallet, branch, row.index)
                        .because("deriving an address of the sealed checkpoint")?;
                    if owned.address != *address {
                        return Err(Unusable::incomplete(format!(
                            "{address} does not derive from this wallet at its index"
                        )));
                    }
                    if !self.owned.contains_key(address) {
                        self.derive(wallet, branch, row.index)
                            .because("deriving an address of the sealed checkpoint")?;
                    }
                }
                None => {
                    let owned = self.owned.get(address).ok_or_else(|| {
                        Unusable::incomplete(format!("{address} is not owned by this account"))
                    })?;
                    if owned.path.branch() != branch || owned.path.index() != row.index {
                        return Err(Unusable::incomplete(format!(
                            "{address} has another derivation path"
                        )));
                    }
                }
            }
            let atoms = row.atoms.parse::<u128>().map_err(|_| {
                Unusable::incomplete(format!("the balance of {address} is malformed"))
            })?;
            if atoms.to_string() != row.atoms {
                return Err(Unusable::incomplete(format!(
                    "the balance of {address} is not canonical"
                )));
            }
            expected.insert(address.clone(), (atoms, row.count));
            previous = Some(address.clone());
        }
        for (address, phase) in &completed.phases {
            if !expected.contains_key(address) {
                return Err(Unusable::incomplete(format!(
                    "an interrupted read names {address}, which the checkpoint does not list"
                )));
            }
            if phase.upper_height() > completed.indexed_height {
                return Err(Unusable::incomplete(format!(
                    "the interrupted read of {address} reaches beyond the checkpoint height"
                )));
            }
            phase.validate().map_err(|_| {
                Unusable::incomplete(format!("the interrupted read of {address} is inconsistent"))
            })?;
        }
        for row in &completed.addresses {
            if row.head.is_none() && row.count > 0 && !completed.phases.contains_key(&row.address) {
                return Err(Unusable::incomplete(format!(
                    "{} holds outputs but was neither read nor being read",
                    row.address
                )));
            }
        }
        for (branch, last) in [(0, completed.last_receive), (1, completed.last_change)] {
            if last.is_some_and(|last| {
                !completed
                    .addresses
                    .iter()
                    .any(|row| row.branch == branch && row.index == last)
            }) {
                return Err(Unusable::incomplete(
                    "the last receive or change index is not among the addresses",
                ));
            }
        }
        let mut totals = checked_totals::CheckedTotals::default();
        let mut stray = None;
        let verified = self
            .holdings
            .verify_hash_rows(|holding| {
                let address = holding.address.as_ref();
                let Some(owned) = self.owned.get(address) else {
                    stray = Some(format!(
                        "a cached row belongs to {address}, which this account does not own"
                    ));
                    return Err(AccountError::InventoryIncomplete);
                };
                if !expected.contains_key(address) {
                    stray = Some(format!(
                        "a cached row belongs to {address}, which the checkpoint does not list"
                    ));
                    return Err(AccountError::InventoryIncomplete);
                }
                if holding.coin.path != owned.path || holding.coin.lock != owned.lock {
                    stray = Some(format!(
                        "a cached row of {address} has another path or lock"
                    ));
                    return Err(AccountError::InventoryIncomplete);
                }
                if holding.created_height > completed.indexed_height {
                    stray = Some(format!(
                        "a cached row of {address} was created after the checkpoint height"
                    ));
                    return Err(AccountError::InventoryIncomplete);
                }
                let old = totals.get(address).copied().unwrap_or_default();
                totals.insert(
                    address.to_string(),
                    (
                        old.0
                            .checked_add(holding.coin.amount)
                            .ok_or(AccountError::Arithmetic)?,
                        old.1.checked_add(1).ok_or(AccountError::Arithmetic)?,
                    ),
                )
            })
            .await;
        let commitment = verified.map_err(|error| match stray.take() {
            Some(reason) => Unusable::new(reason, error),
            None => Unusable::new(
                format!("the cached rows do not match their bucket and group commitments: {error}"),
                error,
            ),
        })?;
        let (digest, count) = (commitment.digest, commitment.count);
        if digest != expected_digest || count != completed.count {
            return Err(Unusable::incomplete(format!(
                "the cached rows ({count} outputs) do not match the sealed root over {} outputs",
                completed.count
            )));
        }
        for (address, value) in &expected {
            if totals.get(address).copied().unwrap_or_default() != *value {
                return Err(Unusable::incomplete(format!(
                    "the cached rows of {address} do not add up to its sealed balance"
                )));
            }
            totals
                .insert(address.clone(), *value)
                .because("checking the sealed balances")?;
        }
        if totals.outputs() != count {
            return Err(Unusable::incomplete(
                "the address balances do not add up to the sealed count",
            ));
        }
        self.totals = totals;
        self.synced = completed
            .addresses
            .iter()
            .filter_map(|row| row.head.map(|head| (row.address.clone(), head)))
            .collect();
        self.active.extend(
            completed
                .addresses
                .iter()
                .filter(|row| row.active)
                .map(|row| row.address.clone()),
        );
        self.last_receive = self.last_receive.max(completed.last_receive);
        self.last_change = self.last_change.max(completed.last_change);
        self.indexed_height = completed.indexed_height;
        self.checkpoint
            .as_mut()
            .ok_or_else(|| Unusable::incomplete("no retained cache is attached"))?
            .phases = completed.phases;
        Ok(())
    }

    /// Never deletes row by row: the cache file is replaced and every address is read again.
    /// The account forgets the old cache first, so a failed replacement leaves no stale balance.
    fn replace_unusable_cache(&mut self, unusable: &Unusable) -> Result<(), AccountError> {
        tracing::warn!(
            "the retained coin cache of account {} cannot be used: {}; it is replaced by an empty cache and every address is read again",
            self.account,
            unusable.reason
        );
        self.ready = false;
        self.totals.clear();
        self.synced.clear();
        self.crowded.clear();
        if let Some(retained) = self.checkpoint.as_mut() {
            retained.phases.clear();
            retained.committed = None;
            retained.updating = false;
            retained.pages = 0;
            retained.replaced = Some(unusable.reason.clone());
        }
        self.holdings.replace_retained()
    }

    /// Why this process last replaced its retained cache.
    #[cfg(test)]
    pub(in crate::account) fn replaced_because(&self) -> Option<&str> {
        self.checkpoint.as_ref()?.replaced.as_deref()
    }

    pub(in crate::account) async fn begin_cache_update(&mut self) -> Result<(), AccountError> {
        self.ready = false;
        if self.checkpoint.is_none() {
            return Ok(());
        }
        if self.holdings.replacing()? {
            self.replace_unusable_cache(&Unusable::incomplete(
                "an earlier replacement of the cache did not finish",
            ))?;
        }
        let updating = self
            .checkpoint
            .as_ref()
            .is_some_and(|retained| retained.updating);
        let interrupted = self.holdings.begin_checkpoint()?;
        if interrupted || updating {
            // Reuse memory only when the sealed checkpoint and stored root agree.
            let committed = self
                .checkpoint
                .as_mut()
                .and_then(|retained| retained.committed.take());
            let taken_back = match committed {
                Some(committed) => self.take_back(*committed)?,
                None => false,
            };
            if !taken_back {
                self.restore_or_replace().await?;
            }
            self.spent.clear();
        }
        let committed = Box::new(self.committed());
        let begun_with = self.holdings.len()?;
        let retained = self
            .checkpoint
            .as_mut()
            .ok_or(AccountError::InventoryIncomplete)?;
        retained.updating = true;
        retained.pages = 0;
        retained.committed = Some(committed);
        retained.begun_with = begun_with;
        let started = std::time::Instant::now();
        match self.holdings.activate_row_hashes()? {
            inventory::Switch::Nothing => {}
            inventory::Switch::Switched => tracing::info!(
                "the coin cache of account {} switches to row hashes with this update ({} ms)",
                self.account,
                started.elapsed().as_millis()
            ),
            inventory::Switch::Kept(error) => tracing::warn!(
                "the coin cache of account {} keeps its row-content commitments; switching to row hashes failed and is tried again after the next start: {error}",
                self.account
            ),
        }
        Ok(())
    }

    async fn restore_or_replace(&mut self) -> Result<(), AccountError> {
        match self.restore_cache(None).await {
            Ok(()) => Ok(()),
            Err(unusable) if invalid_cache(&unusable.error) => {
                if self.holdings.is_new()? {
                    // Nothing was ever kept: the update goes on in its open transaction.
                    self.totals.clear();
                    self.synced.clear();
                    self.crowded.clear();
                    if let Some(retained) = self.checkpoint.as_mut() {
                        retained.phases.clear();
                    }
                    return Ok(());
                }
                self.replace_unusable_cache(&unusable)?;
                self.holdings.begin_checkpoint()?;
                Ok(())
            }
            Err(unusable) => Err(unusable.into_error("reading the retained coin cache")),
        }
    }

    fn committed(&self) -> Committed {
        Committed {
            owned: self.owned.clone(),
            active: self.active.clone(),
            last_receive: self.last_receive,
            last_change: self.last_change,
            totals: self.totals.clone(),
            crowded: self.crowded.clone(),
            synced: self.synced.clone(),
            indexed_height: self.indexed_height,
            phases: self
                .checkpoint
                .as_ref()
                .map(|retained| retained.phases.clone())
                .unwrap_or_default(),
        }
    }

    /// Restores the committed state if it matches the store.
    fn take_back(&mut self, committed: Committed) -> Result<bool, AccountError> {
        if !self.store_describes(&committed)? {
            return Ok(false);
        }
        self.owned = committed.owned;
        self.active = committed.active;
        self.last_receive = committed.last_receive;
        self.last_change = committed.last_change;
        self.totals = committed.totals;
        self.crowded = committed.crowded;
        self.synced = committed.synced;
        self.indexed_height = committed.indexed_height;
        self.checkpoint
            .as_mut()
            .ok_or(AccountError::InventoryIncomplete)?
            .phases = committed.phases;
        Ok(true)
    }

    /// Whether the sealed checkpoint and the root commitment in the store match `committed`.
    fn store_describes(&self, committed: &Committed) -> Result<bool, AccountError> {
        let retained = self
            .checkpoint
            .as_ref()
            .ok_or(AccountError::InventoryIncomplete)?;
        let Some(sealed) = self.holdings.saved_checkpoint_bytes()? else {
            return Ok(false);
        };
        let Ok(raw) = retained.key.open(&sealed) else {
            return Ok(false);
        };
        let Ok(completed) = serde_json::from_slice::<Completed>(&raw) else {
            return Ok(false);
        };
        let stored = self.holdings.root_commitment()?;
        let indexed_height = committed
            .indexed_height
            .max(
                committed
                    .phases
                    .values()
                    .map(crate::address_outputs::ReadProgress::upper_height)
                    .max()
                    .unwrap_or(0),
            )
            .max(committed.synced.values().copied().max().unwrap_or(0));
        if completed.domain != DOMAIN
            || completed.scope != retained.scope
            || Hash384::from_hex(&completed.digest).ok() != Some(stored.digest)
            || completed.count != stored.count
            || stored.count != committed.totals.outputs()
            || stored.atoms != committed.totals.total()
            || completed.indexed_height != indexed_height
            || completed.phases != committed.phases
        {
            return Ok(false);
        }
        for row in &completed.addresses {
            let total = committed
                .totals
                .get(&row.address)
                .copied()
                .unwrap_or_default();
            if !committed.owned.contains_key(&row.address)
                || row.head != committed.synced.get(&row.address).copied()
                || row.active != committed.active.contains(&row.address)
                || row.atoms != total.0.to_string()
                || row.count != total.1
            {
                return Ok(false);
            }
        }
        // An address derived after the commit has no head and no coins yet.
        let listed = completed
            .addresses
            .iter()
            .map(|row| row.address.as_str())
            .collect::<BTreeSet<_>>();
        Ok(committed.owned.keys().all(|address| {
            listed.contains(address.as_str())
                || (!committed.synced.contains_key(address)
                    && committed.totals.get(address).is_none())
        }))
    }

    pub(in crate::account) async fn finish_cache_update(&mut self) -> Result<(), AccountError> {
        self.persist_checkpoint(true).await
    }
    async fn persist_checkpoint(&mut self, complete: bool) -> Result<(), AccountError> {
        let Some(retained) = self.checkpoint.as_ref() else {
            return Ok(());
        };
        if complete && !retained.phases.is_empty() {
            return Err(AccountError::InventoryIncomplete);
        }
        if self.holdings.filling()? {
            if complete {
                self.finish_fill().await?;
            } else if self.holdings.unsealed_changes()? < fill_seal_after(self.holdings.len()?) {
                // Between seals a fill commits its rows with their undo records and keeps the last seal.
                self.holdings.commit_fill_chunk()?;
                let committed = Box::new(self.committed());
                let retained = self
                    .checkpoint
                    .as_mut()
                    .ok_or(AccountError::InventoryIncomplete)?;
                retained.updating = false;
                retained.committed = Some(committed);
                return Ok(());
            } else {
                self.holdings.seal_fill_point().await?;
            }
        }
        self.seal(complete).await?;
        let (walking, begun_with) = self.checkpoint.as_ref().map_or((false, 0), |retained| {
            (!retained.phases.is_empty(), retained.begun_with)
        });
        let rows = self.holdings.len()?;
        // Switch only at a sealed checkpoint and only after substantial growth in this update.
        if !complete
            && walking
            && !self.holdings.filling()?
            && rows.saturating_sub(begun_with) >= fill_from_rows().max(rows / 4)
        {
            self.holdings.enter_fill()?;
            tracing::info!(
                "the coin cache of account {} holds {} outputs and goes on as a fill; its ordered indexes are built once at the end",
                self.account,
                self.holdings.len()?
            );
        }
        Ok(())
    }

    /// Seals the fill, then rebuilds each ordered index in its own transaction.
    async fn finish_fill(&mut self) -> Result<(), AccountError> {
        self.holdings.seal_fill_point().await?;
        self.seal(false).await?;
        self.holdings.build_ordered_indexes().await?;
        self.holdings.end_fill()?;
        self.holdings.begin_checkpoint()?;
        let retained = self
            .checkpoint
            .as_mut()
            .ok_or(AccountError::InventoryIncomplete)?;
        retained.updating = true;
        retained.pages = 0;
        Ok(())
    }

    /// Seals the store as it stands in the open update and commits it.
    async fn seal(&mut self, complete: bool) -> Result<(), AccountError> {
        let Some(retained) = self.checkpoint.as_ref() else {
            return Ok(());
        };
        let (commitment, _work) = self.holdings.flush_hash_index().await?;
        let (digest, count) = (commitment.digest, commitment.count);
        if commitment.atoms != self.totals.total() || count != self.totals.outputs() {
            return Err(AccountError::InventoryIncomplete);
        }
        let mut addresses = Vec::with_capacity(self.owned.len());
        for (address, owned) in &self.owned {
            let head = self.synced.get(address).copied();
            let expected = self.address_total(address);
            if complete && head != Some(self.indexed_height) {
                return Err(AccountError::InventoryIncomplete);
            }
            addresses.push(AddressRow {
                address: address.clone(),
                branch: u8::from(owned.path.branch() == AddressBranch::Change),
                index: owned.path.index(),
                active: self.active.contains(address),
                head,
                atoms: expected.0.to_string(),
                count: expected.1,
            });
        }
        let completed = Completed {
            domain: DOMAIN.into(),
            scope: retained.scope.clone(),
            indexed_height: self
                .indexed_height
                .max(
                    retained
                        .phases
                        .values()
                        .map(crate::address_outputs::ReadProgress::upper_height)
                        .max()
                        .unwrap_or(0),
                )
                .max(self.synced.values().copied().max().unwrap_or(0)),
            last_receive: self.last_receive,
            last_change: self.last_change,
            addresses,
            digest: digest.to_hex(),
            count,
            complete,
            phases: retained.phases.clone(),
        };
        let bytes = serde_json::to_vec(&completed)?;
        if bytes.len() + 40 > inventory::checkpoint::MAX_SEALED {
            return Err(AccountError::InventoryIncomplete);
        }
        let sealed = retained
            .key
            .seal(&bytes, &mut OsRng)
            .map_err(|_| AccountError::InventoryIncomplete)?;
        self.holdings.commit_progress(&sealed, complete)?;
        // Taken right after the commit: a later failure rolls the store back to exactly this.
        let committed = Box::new(self.committed());
        let retained = self
            .checkpoint
            .as_mut()
            .ok_or(AccountError::InventoryIncomplete)?;
        retained.updating = false;
        retained.committed = Some(committed);
        Ok(())
    }
}

/// Why a retained cache was not restored; `invalid_cache` decides whether it is replaced.
struct Unusable {
    reason: String,
    error: AccountError,
}

impl Unusable {
    fn new(reason: impl Into<String>, error: AccountError) -> Self {
        Self {
            reason: reason.into(),
            error,
        }
    }

    fn incomplete(reason: impl Into<String>) -> Self {
        Self::new(reason, AccountError::InventoryIncomplete)
    }

    /// A store failure keeps the cache; it is reported with its reason.
    fn into_error(self, doing: &str) -> AccountError {
        tracing::warn!("{doing} failed and the cache is kept: {}", self.reason);
        self.error
    }
}

trait Because<T> {
    fn because(self, doing: &str) -> Result<T, Unusable>;
}

impl<T, E: Into<AccountError>> Because<T> for Result<T, E> {
    fn because(self, doing: &str) -> Result<T, Unusable> {
        self.map_err(|error| {
            let error = error.into();
            Unusable::new(format!("{doing}: {error}"), error)
        })
    }
}

fn invalid_cache(error: &AccountError) -> bool {
    match error {
        AccountError::InventoryIncomplete
        | AccountError::Arithmetic
        | AccountError::Wallet(WalletError::DerivationPath)
        | AccountError::InventoryCodec(_) => true,
        AccountError::Inventory(rusqlite::Error::SqliteFailure(error, _)) => !matches!(
            error.code,
            rusqlite::ErrorCode::DiskFull
                | rusqlite::ErrorCode::OperationInterrupted
                | rusqlite::ErrorCode::SystemIoFailure
                | rusqlite::ErrorCode::DatabaseBusy
                | rusqlite::ErrorCode::DatabaseLocked
                | rusqlite::ErrorCode::ReadOnly
                | rusqlite::ErrorCode::CannotOpen
                | rusqlite::ErrorCode::OutOfMemory
        ),
        AccountError::Inventory(_) => true,
        _ => false,
    }
}

mod progress;
#[cfg(test)]
mod tests;
