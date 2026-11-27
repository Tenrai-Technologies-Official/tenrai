//! Authenticated local cache completeness is advisory; certified input proofs remain mandatory.
use super::*;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tenrai_auth::WalletCoinCacheKey;
use tenrai_primitives::sha384_domain_hash;
use tenrai_traidag::TrustedGenesisFinalityBundle;

const DOMAIN: &str = "TRAI/NATIVE/ADVISORY-COIN-CHECKPOINT/1";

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
        });
        let restored = match self.restore_cache(Some(wallet)).await {
            Ok(()) => true,
            Err(error) if invalid_cache(&error) => {
                // This namespace is expendable; the operational journal is never touched.
                self.holdings.discard_checkpoint().await?;
                self.totals.clear();
                self.synced.clear();
                self.names.clear();
                self.crowded.clear();
                false
            }
            Err(error) => return Err(error),
        };
        self.ready = false;
        Ok(restored)
    }

    async fn restore_cache(&mut self, wallet: Option<&Wallet>) -> Result<(), AccountError> {
        let retained = self
            .checkpoint
            .as_ref()
            .ok_or(AccountError::InventoryIncomplete)?;
        let sealed = self
            .holdings
            .saved_checkpoint_bytes()?
            .ok_or(AccountError::InventoryIncomplete)?;
        let raw = retained
            .key
            .open(&sealed)
            .map_err(|_| AccountError::InventoryIncomplete)?;
        let completed: Completed =
            serde_json::from_slice(&raw).map_err(|_| AccountError::InventoryIncomplete)?;
        if completed.domain != DOMAIN
            || completed.scope != retained.scope
            || completed.addresses.len() > MAX_TRACKED_ADDRESSES
            || completed.addresses.is_empty()
            || completed.phases.len() > MAX_TRACKED_ADDRESSES
            || completed.complete && !completed.phases.is_empty()
        {
            return Err(AccountError::InventoryIncomplete);
        }
        let expected_digest =
            Hash384::from_hex(&completed.digest).map_err(|_| AccountError::InventoryIncomplete)?;
        if expected_digest.to_hex() != completed.digest {
            return Err(AccountError::InventoryIncomplete);
        }
        let mut expected = BTreeMap::new();
        let mut previous = None;
        for row in &completed.addresses {
            if completed.complete && row.head != Some(completed.indexed_height)
                || row.head.is_some_and(|head| head > completed.indexed_height)
                || row.address.len() > 128
                || previous
                    .as_ref()
                    .is_some_and(|name: &String| name >= &row.address)
            {
                return Err(AccountError::InventoryIncomplete);
            }
            let branch = match row.branch {
                0 => AddressBranch::Receive,
                1 => AddressBranch::Change,
                _ => return Err(AccountError::InventoryIncomplete),
            };
            match wallet {
                Some(wallet) => {
                    let owned = self.at(wallet, branch, row.index)?;
                    if owned.address != row.address {
                        return Err(AccountError::InventoryIncomplete);
                    }
                    if !self.owned.contains_key(&row.address) {
                        self.derive(wallet, branch, row.index)?;
                    }
                }
                None => {
                    let owned = self
                        .owned
                        .get(&row.address)
                        .ok_or(AccountError::InventoryIncomplete)?;
                    if owned.path.branch() != branch || owned.path.index() != row.index {
                        return Err(AccountError::InventoryIncomplete);
                    }
                }
            }
            let atoms = row
                .atoms
                .parse::<u128>()
                .map_err(|_| AccountError::InventoryIncomplete)?;
            if atoms.to_string() != row.atoms {
                return Err(AccountError::InventoryIncomplete);
            }
            expected.insert(row.address.clone(), (atoms, row.count));
            previous = Some(row.address.clone());
        }
        for (address, phase) in &completed.phases {
            if !expected.contains_key(address) || phase.upper_height() > completed.indexed_height {
                return Err(AccountError::InventoryIncomplete);
            }
            phase
                .validate()
                .map_err(|_| AccountError::InventoryIncomplete)?;
        }
        for row in &completed.addresses {
            if row.head.is_none() && row.count > 0 && !completed.phases.contains_key(&row.address) {
                return Err(AccountError::InventoryIncomplete);
            }
        }
        for (branch, last) in [(0, completed.last_receive), (1, completed.last_change)] {
            if last.is_some_and(|last| {
                !completed
                    .addresses
                    .iter()
                    .any(|row| row.branch == branch && row.index == last)
            }) {
                return Err(AccountError::InventoryIncomplete);
            }
        }
        let mut totals = checked_totals::CheckedTotals::default();
        let commitment = self
            .holdings
            .verify_hash_rows(|holding| {
                let owned = self
                    .owned
                    .get(holding.address.as_ref())
                    .ok_or(AccountError::InventoryIncomplete)?;
                if !expected.contains_key(holding.address.as_ref())
                    || holding.coin.path != owned.path
                    || holding.coin.lock != owned.lock
                    || holding.created_height > completed.indexed_height
                {
                    return Err(AccountError::InventoryIncomplete);
                }
                let old = totals
                    .get(holding.address.as_ref())
                    .copied()
                    .unwrap_or_default();
                totals.insert(
                    holding.address.to_string(),
                    (
                        old.0
                            .checked_add(holding.coin.amount)
                            .ok_or(AccountError::Arithmetic)?,
                        old.1.checked_add(1).ok_or(AccountError::Arithmetic)?,
                    ),
                )
            })
            .await?;
        let (digest, count) = (commitment.digest, commitment.count);
        if digest != expected_digest || count != completed.count {
            return Err(AccountError::InventoryIncomplete);
        }
        for (address, value) in &expected {
            if totals.get(address).copied().unwrap_or_default() != *value {
                return Err(AccountError::InventoryIncomplete);
            }
            totals.insert(address.clone(), *value)?;
        }
        if totals.outputs() != count {
            return Err(AccountError::InventoryIncomplete);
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
            .ok_or(AccountError::InventoryIncomplete)?
            .phases = completed.phases;
        Ok(())
    }

    pub(in crate::account) async fn begin_cache_update(&mut self) -> Result<(), AccountError> {
        self.ready = false;
        let Some(retained) = self.checkpoint.as_ref() else {
            return Ok(());
        };
        let updating = retained.updating;
        let interrupted = self.holdings.begin_checkpoint()?;
        if interrupted || updating {
            match self.restore_cache(None).await {
                Ok(()) => {}
                Err(error) if invalid_cache(&error) => {
                    self.holdings.discard_checkpoint().await?;
                    self.holdings.begin_checkpoint()?;
                    self.totals.clear();
                    self.synced.clear();
                    self.crowded.clear();
                    self.checkpoint
                        .as_mut()
                        .ok_or(AccountError::InventoryIncomplete)?
                        .phases
                        .clear();
                }
                Err(error) => return Err(error),
            }
            self.spent.clear();
        }
        let retained = self
            .checkpoint
            .as_mut()
            .ok_or(AccountError::InventoryIncomplete)?;
        retained.updating = true;
        retained.pages = 0;
        Ok(())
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
        self.checkpoint
            .as_mut()
            .ok_or(AccountError::InventoryIncomplete)?
            .updating = false;
        Ok(())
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
