//! Persist the authenticated scan under the account key. Resume from the sealed
//! state using `Tsp2ScanRefresh`. `--rescan` or an unreadable file starts a full scan.

use crate::{home, net, output, store};
use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Args;
use rand_core::{OsRng, RngCore};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use tenrai_client_api::Network as ClientNetwork;
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_traidag::tsp2::wallet::{
    TSP2_PAGED_WALLET_MAX_STATE, Tsp2PagedWalletState, Tsp2ScanFreshness, Tsp2ScanRefresh,
    Tsp2ScanRequest, Tsp2ServedAnchor, Tsp2ServedNote, Tsp2WalletAccount, Tsp2WalletAnchor,
    Tsp2WalletNotes,
};
use tenrai_traidag::{
    Network, TrustedGenesisFinalityBundle, compiled_trusted_genesis_finality_bundle,
};
use tenrai_wallet::{Service, ServiceError};

mod inventory_store;
mod local_queries;
mod local_store;
mod paged;
mod private_pending;

/// The most rows a node serves in one page.
pub(crate) const PAGE: u16 = 512;
const HISTORY_HINT: &str = "this node does not hold the complete private recovery log; use a synchronized full or pruned node";
const LARGEST_MANIFEST_BYTES: usize = 16 << 20;
const LARGEST_STATE_BYTES: usize = TSP2_PAGED_WALLET_MAX_STATE;
const MARK_NAME_DOMAIN: &[u8] = b"TRAI/WALLET/PRIVATE-SCAN-MARK";

#[derive(Args, Clone, Debug, Default)]
pub(crate) struct Trust {
    /// Genesis manifest of a test network, from which this wallet then checks finality; mainnet's
    /// trust root is built in
    #[arg(skip)]
    genesis_manifest: Option<PathBuf>,
}

static CHOSEN_GENESIS: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
pub(crate) fn choose_manifest(path: Option<PathBuf>) -> Result<()> {
    if let Some(path) = path {
        CHOSEN_GENESIS
            .set(fs::canonicalize(path)?)
            .map_err(|_| anyhow!("trusted Genesis was already selected for this process"))?;
    }
    Ok(())
}

pub(crate) fn trust_root(trust: &Trust, chain_id: Hash384) -> Result<TrustedGenesisFinalityBundle> {
    let bundle = match trust
        .genesis_manifest
        .as_ref()
        .or_else(|| CHOSEN_GENESIS.get())
    {
        Some(_) if net::chosen() == ClientNetwork::Mainnet => {
            bail!("mainnet's trust root is built in; --genesis-manifest is for test networks")
        }
        Some(path) => {
            let manifest =
                store::read_bounded(path, LARGEST_MANIFEST_BYTES, "the genesis manifest")?;
            TrustedGenesisFinalityBundle::from_test_network_manifest(&manifest)
                .with_context(|| format!("{} is no usable genesis manifest", path.display()))?
        }
        None => {
            let network = Network::parse(net::name())
                .ok_or_else(|| anyhow!("{} is no network of this build", net::name()))?;
            compiled_trusted_genesis_finality_bundle(network).with_context(|| {
                format!(
                    "{} has no trust root in this build; name its genesis manifest with --genesis-manifest",
                    net::name()
                )
            })?
        }
    };
    ensure!(
        bundle.rules().chain_id() == chain_id,
        "the node serves another chain than this wallet's genesis describes"
    );
    Ok(bundle)
}

/// Beside the wallet file, per chain and account.
fn state_path(wallet_file: &Path, chain_id: Hash384, account: u32) -> PathBuf {
    let chain = hex::encode(&chain_id.as_bytes()[..8]);
    home::beside(wallet_file, &format!(".private-{chain}-{account}.scan"))
}

/// Apart from the state, so that putting an older copy of the wallet folder back shows.
fn mark_path(wallet_file: &Path, state_file: &Path) -> PathBuf {
    let absolute = fs::canonicalize(wallet_file).unwrap_or_else(|_| wallet_file.to_owned());
    let name = sha384_domain_hash(
        MARK_NAME_DOMAIN,
        &[
            absolute.as_os_str().as_encoded_bytes(),
            state_file.as_os_str().as_encoded_bytes(),
        ],
    );
    let file = format!("{}.mark", hex::encode(&name.as_bytes()[..16]));
    match home::private_marks_directory() {
        Some(directory) => directory.join(file),
        None => home::beside(state_file, ".mark"),
    }
}

/// Replaces `path` whole: a crash leaves the old file or the new one.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut random = [0; 16];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| anyhow!("system randomness is unavailable"))?;
    let mut staged = path.as_os_str().to_owned();
    staged.push(format!(".{}.new", hex::encode(random)));
    let staged = PathBuf::from(staged);
    let result = (|| -> Result<()> {
        let mut file = tenrai_platform::create_private_file(&staged)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        tenrai_platform::put_private_file_atomically(&staged, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result.with_context(|| format!("cannot write {}", path.display()))
}

/// The node holds no such rows or state, which is no fault: another way or node may.
fn not_held(error: &ServiceError) -> bool {
    matches!(error, ServiceError::Refused { status: 404, .. })
}

pub(crate) fn history_error(error: ServiceError) -> anyhow::Error {
    let absent = not_held(&error);
    let error = anyhow::Error::new(error);
    if absent {
        error.context(HISTORY_HINT)
    } else {
        error
    }
}

/// A finalized cut this wallet verified, with what it commits.
pub(crate) struct Anchored {
    pub(crate) anchor: Tsp2WalletAnchor,
    pub(crate) rules_hash: Hash384,
}

pub(crate) struct Scan {
    genesis_id: Hash384,
    state: Tsp2PagedWalletState,
    scratch: local_store::LocalStore,
    inventory: inventory_store::InventoryStore,
    pending: Option<tenrai_traidag::tsp2::wallet::Tsp2PagedRefresh>,
    force_rescan: bool,
    sealed_token: Option<Hash384>,
    path: PathBuf,
    mark: PathBuf,
    /// Minimum head height accepted from the service.
    floor: u64,
    /// The cut the mark names, when the state on disk was older than it.
    rolled_back: Option<u64>,
}

impl Scan {
    /// Its anchor was verified from the selected trust root, including restored sealed progress.
    pub(crate) fn finality(&self) -> tenrai_traidag::FinalityTracker {
        *self.state.finality()
    }
    /// The saved state of `account`, or a new one. `rescan` keeps only the verified finality.
    pub(crate) fn open(
        vault_file: &Path,
        chain_id: Hash384,
        account: &Tsp2WalletAccount,
        trust: &Trust,
        rescan: bool,
    ) -> Result<Self> {
        let bundle = trust_root(trust, chain_id)?;
        Self::open_trusted(vault_file, chain_id, account, bundle, rescan)
    }
    pub(crate) fn open_trusted(
        vault_file: &Path,
        chain_id: Hash384,
        account: &Tsp2WalletAccount,
        bundle: TrustedGenesisFinalityBundle,
        rescan: bool,
    ) -> Result<Self> {
        ensure!(
            bundle.rules().chain_id() == chain_id,
            "private scan trusted root names another chain"
        );
        let path = state_path(vault_file, chain_id, account.account());
        let mark = mark_path(vault_file, &path);
        // The same lease protects metadata, scratch runs and immutable inventory objects.
        let scratch = local_store::LocalStore::open(&home::beside(&path, ".local"))?;
        let saved = match store::read_bounded(&path, LARGEST_STATE_BYTES, "private scan metadata") {
            Ok(bytes) => Some(bytes),
            Err(_error) if !path.try_exists()? => None,
            Err(error) => return Err(error),
        };
        let mut state = match saved.as_deref() {
            Some(bytes) => match Tsp2PagedWalletState::unseal(bundle, account, bytes) {
                Ok(state) => state,
                Err(error) => {
                    output::note(&format!(
                        "private scan metadata is unusable ({error}); rebuilding authenticated history"
                    ));
                    Tsp2PagedWalletState::new(bundle, &mut OsRng)?
                }
            },
            None => Tsp2PagedWalletState::new(bundle, &mut OsRng)?,
        };
        let mut floor = 0;
        let mut rolled_back = None;
        if let Ok(saved) = store::read_bounded(&mark, 48, "private scan freshness mark")
            && let Tsp2ScanFreshness::RolledBack { height } = state.freshness(account, &saved)
        {
            output::note(&format!(
                "WARNING: the saved private state is older than this wallet last wrote (it had verified cut {height}); reading on from it and proving every step"
            ));
            floor = height;
            rolled_back = Some(height);
            state.retain_verified_floor(height);
        }
        if rescan {
            floor = floor.max(state.checked_height());
            state.restart()?;
        }
        let pending = state
            .checkpoint()
            .map(|bytes| {
                tenrai_traidag::tsp2::wallet::Tsp2PagedRefresh::from_checkpoint(
                    bundle, account, bytes,
                )
            })
            .transpose()?
            .map(|(finality, paged)| {
                if finality.anchor().head().height() > state.finality().anchor().head().height() {
                    *state.finality_mut() = finality;
                }
                state.observe_head(paged.anchor());
                paged
            });
        let retained = pending
            .as_ref()
            .and_then(|paged| paged.scratch_generation());
        let inventory =
            inventory_store::InventoryStore::open(&home::beside(&path, ".inventory.local"))?;
        let sealed_token = saved
            .as_deref()
            .map(|bytes| sha384_domain_hash(b"TRAI/WALLET/INVENTORY-GC/TOKEN", &[bytes]));
        let mut scan = Self {
            genesis_id: bundle.descriptor().genesis_id(),
            state,
            scratch,
            inventory,
            pending,
            force_rescan: rescan,
            sealed_token,
            path,
            mark,
            floor,
            rolled_back,
        };
        // Publish rescan/checkpoint decisions before removing any obsolete scratch generation.
        scan.save(account)?;
        scan.scratch.retain(retained)?;
        Ok(scan)
    }

    pub(crate) const fn genesis_id(&self) -> Hash384 {
        self.genesis_id
    }
    pub(crate) const fn notes(&self) -> &Tsp2WalletNotes {
        self.state.notes()
    }

    pub(crate) const fn rolled_back(&self) -> Option<u64> {
        self.rolled_back
    }

    /// Writes the state, then its mark. A crash between the two leaves a mark older than the state,
    /// which is no alarm.
    pub(crate) fn save(&mut self, account: &Tsp2WalletAccount) -> Result<()> {
        let sealed = self.state.seal(account, &mut OsRng)?;
        write_atomic(&self.path, &sealed)?;
        self.sealed_token = Some(sha384_domain_hash(
            b"TRAI/WALLET/INVENTORY-GC/TOKEN",
            &[&sealed],
        ));
        write_atomic(&self.mark, &self.state.mark(account))
    }

    /// The anchor the node serves, once it is proven final and the wallet has seen nothing later.
    pub(crate) async fn anchor(
        &mut self,
        service: &Service,
        account: &Tsp2WalletAccount,
    ) -> Result<Anchored> {
        let refresh = Tsp2ScanRefresh::start_head_only(
            self.state.head_state(),
            self.floor.max(self.state.highest_verified_height()),
        );
        self.run(service, account, refresh).await
    }

    async fn run(
        &mut self,
        service: &Service,
        account: &Tsp2WalletAccount,
        mut refresh: Tsp2ScanRefresh,
    ) -> Result<Anchored> {
        while let Some(request) = refresh.next(self.state.head_state_mut(), account)? {
            self.answer(service, &mut refresh, request).await?;
            if matches!(request, Tsp2ScanRequest::Bridge { .. }) {
                self.save(account)?;
            }
        }
        let anchor = refresh
            .into_anchor()
            .ok_or_else(|| anyhow!("the refresh ended without an anchor"))?;
        self.state.observe_head(&anchor);
        self.save(account)?;
        self.floor = self.floor.max(anchor.height());
        let rules_hash = anchor.rules_hash();
        Ok(Anchored { anchor, rules_hash })
    }

    async fn answer(
        &mut self,
        service: &Service,
        refresh: &mut Tsp2ScanRefresh,
        request: Tsp2ScanRequest,
    ) -> Result<()> {
        let state = self.state.head_state_mut();
        match request {
            Tsp2ScanRequest::Anchor => {
                let served = service.private_anchor().await?;
                refresh.take_anchor(
                    state,
                    Tsp2ServedAnchor {
                        head: hex::decode(&served.head)?,
                        state: hex::decode(&served.state)?,
                        record: hex::decode(&served.record)?,
                        registry: hex::decode(&served.registry)?,
                    },
                )?;
            }
            Tsp2ScanRequest::Bridge { after } => {
                let bridge = service.finality_bridge(&after.encode()).await?;
                refresh.take_bridge(state, &hex::decode(&bridge.bytes)?)?;
            }
            Tsp2ScanRequest::CutProof { height } => {
                let proof = service.finalized_cut_proof(height).await?;
                refresh.take_cut_proof(state, &hex::decode(&proof.proof)?)?;
            }
            _ => bail!("head-only finality requested private history"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_history_response_gets_the_history_hint() {
        for status in [404, 429, 503] {
            let refusal = ServiceError::Refused {
                status,
                message: "private recovery read refused".to_owned(),
                authenticated: true,
                retry_after: None,
                reason: None,
            };
            let service_message = refusal.to_string();
            let error = history_error(refusal);
            assert!(matches!(
                error.downcast_ref::<ServiceError>(),
                Some(ServiceError::Refused { status: actual, .. }) if *actual == status
            ));
            if status == 404 {
                assert_eq!(error.to_string(), HISTORY_HINT);
            } else {
                assert_eq!(error.to_string(), service_message);
            }
        }
    }
}
