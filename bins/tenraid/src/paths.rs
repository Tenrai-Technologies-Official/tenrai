use crate::cli::ChainArgs;
use anyhow::{Context, Result, anyhow, bail};
use std::path::{Path, PathBuf};
use tenrai_node::{
    PeerSnapshotRuntime, PeerSnapshotRuntimeOptions, PublicP2pConfig, StorageConfig, SwarmPeer,
    TraiDagChainStore, TraiDagManifest, TraiDagNetwork, host_key_path, mldsa_identity_path,
    peer_book_path, start_compiled_mainnet_peer_bootstrap, try_start_configured_history_handoff,
    try_start_configured_peer_snapshot, try_start_history_handoff_peer_bootstrap,
};

const DEVELOPMENT_MANIFEST: &[u8] = include_bytes!("../../../config/development.traidag.json");
const MAINNET_MANIFEST: &[u8] = include_bytes!("../../../config/mainnet.traidag.json");

pub(crate) struct Chain {
    pub(crate) manifest: TraiDagManifest,
    pub(crate) network: TraiDagNetwork,
    pub(crate) data_dir: PathBuf,
}

impl Chain {
    pub(crate) fn locate(args: &ChainArgs) -> Result<Self> {
        let manifest = match &args.manifest {
            Some(path) => {
                let bytes = std::fs::read(path)
                    .with_context(|| format!("cannot read manifest {}", path.display()))?;
                TraiDagManifest::from_json(&bytes)
                    .with_context(|| format!("manifest {} is invalid", path.display()))?
            }
            None => TraiDagManifest::from_json(built_in_manifest(
                args.network.unwrap_or(TraiDagNetwork::Mainnet),
            )?)?,
        };
        let network = manifest.network()?;
        if let Some(requested) = args.network
            && requested != network
        {
            bail!(
                "--network {} does not match the {} manifest",
                requested.as_str(),
                network.as_str()
            );
        }
        let data_dir = match &args.data_dir {
            Some(path) => path.clone(),
            None => default_data_dir(network)?,
        };
        Ok(Self {
            manifest,
            network,
            data_dir,
        })
    }

    /// Whether the data directory holds a chain database in any layout.
    pub(crate) fn has_chain_data(&self) -> bool {
        TraiDagChainStore::database_reset_targets(&self.data_dir)
            .iter()
            .any(|path| path.exists())
    }

    pub(crate) fn open(&self, storage: StorageConfig) -> Result<TraiDagChainStore> {
        let (profile, genesis) = self.manifest.build()?;
        Ok(TraiDagChainStore::open_from_genesis(
            &self.data_dir,
            profile,
            genesis,
            storage,
        )?)
    }

    pub(crate) fn has_authorized_history_recovery(&self) -> Result<bool> {
        let (profile, genesis) = self.manifest.build()?;
        Ok(
            TraiDagChainStore::has_authorized_preserved_snapshot_recovery(
                &self.data_dir,
                profile,
                genesis,
            )?,
        )
    }

    pub(crate) async fn start_from_peer_snapshot(
        &self,
        storage: StorageConfig,
        peers: Vec<SwarmPeer>,
        options: PeerSnapshotRuntimeOptions,
    ) -> Result<PeerSnapshotRuntime> {
        let (profile, genesis) = self.manifest.build()?;
        start_compiled_mainnet_peer_bootstrap(
            &self.data_dir,
            profile,
            genesis,
            storage,
            peers,
            options,
        )
        .await
        .context("cannot recover this node from the pinned peer snapshot")
    }

    pub(crate) async fn try_start_from_peer_snapshot(
        &self,
        storage: StorageConfig,
        p2p: &PublicP2pConfig,
        options: PeerSnapshotRuntimeOptions,
    ) -> Result<Option<PeerSnapshotRuntime>> {
        let (profile, genesis) = self.manifest.build()?;
        try_start_configured_peer_snapshot(&self.data_dir, profile, genesis, storage, p2p, options)
            .await
            .context("cannot automatically recover this node from a certified peer snapshot")
    }

    pub(crate) async fn try_start_from_history_recovery_handoff(
        &self,
        storage: StorageConfig,
        p2p: Option<&PublicP2pConfig>,
        options: PeerSnapshotRuntimeOptions,
    ) -> Result<Option<PeerSnapshotRuntime>> {
        let (profile, genesis) = self.manifest.build()?;
        match p2p {
            Some(p2p) => {
                try_start_configured_history_handoff(
                    &self.data_dir,
                    profile,
                    genesis,
                    storage,
                    p2p,
                    options,
                )
                .await
            }
            None => {
                try_start_history_handoff_peer_bootstrap(
                    &self.data_dir,
                    profile,
                    genesis,
                    storage,
                    Vec::new(),
                    options,
                )
                .await
            }
        }
        .context("cannot recover this node from its persisted history handoff")
    }

    /// Validator overlay keys never go: a validator's endpoint is registered on chain.
    pub(crate) fn files(&self, reset: Reset) -> Vec<PathBuf> {
        match reset {
            Reset::Database => TraiDagChainStore::database_reset_targets(&self.data_dir),
            Reset::PeerBook => vec![peer_book_path(&self.data_dir)],
            Reset::Identity => vec![
                host_key_path(&self.data_dir),
                mldsa_identity_path(&self.data_dir),
            ],
        }
    }

    pub(crate) fn reset(&self, reset: Reset) -> Result<Vec<PathBuf>> {
        if reset == Reset::Database {
            return Ok(TraiDagChainStore::reset_database_layout(&self.data_dir)?);
        }
        let mut deleted = Vec::new();
        for path in self.files(reset) {
            let removed = if path.is_dir() {
                std::fs::remove_dir_all(&path)
            } else if path.exists() {
                std::fs::remove_file(&path)
            } else {
                continue;
            };
            removed.with_context(|| {
                format!(
                    "cannot delete {}; is the node still running?",
                    path.display()
                )
            })?;
            deleted.push(path);
        }
        Ok(deleted)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reset {
    Database,
    PeerBook,
    Identity,
}

fn built_in_manifest(network: TraiDagNetwork) -> Result<&'static [u8]> {
    match network {
        TraiDagNetwork::Development => Ok(DEVELOPMENT_MANIFEST),
        TraiDagNetwork::Mainnet => Ok(MAINNET_MANIFEST),
        other => bail!(
            "{} has no built-in genesis manifest; pass --manifest FILE",
            other.as_str()
        ),
    }
}

fn default_data_dir(network: TraiDagNetwork) -> Result<PathBuf> {
    Ok(user_directory()?.join(network.as_str()))
}

#[cfg(windows)]
fn user_directory() -> Result<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(|path| Path::new(&path).join("Tenrai"))
        .ok_or_else(|| anyhow!("LOCALAPPDATA is not set; pass --data-dir"))
}

#[cfg(not(windows))]
fn user_directory() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(|path| Path::new(&path).join(".tenrai"))
        .ok_or_else(|| anyhow!("HOME is not set; pass --data-dir"))
}

pub(crate) fn print_head(label: &str, chain: &TraiDagChainStore) -> Result<()> {
    let head = chain.finalized_head()?;
    println!(
        "{label} chain={} height={} cut={} root={}",
        hex::encode(head.chain_id().as_bytes()),
        head.height(),
        hex::encode(head.cut_id().as_bytes()),
        hex::encode(head.state_root().as_bytes()),
    );
    Ok(())
}

pub(crate) fn print_genesis(chain: &Chain) -> Result<()> {
    let (rules, genesis) = chain.manifest.build()?;
    let descriptor = genesis.descriptor();
    println!("network={}", chain.network.as_str());
    println!("chain_id={}", descriptor.chain_id().to_hex());
    println!("genesis_id={}", descriptor.genesis_id().to_hex());
    println!("params_hash={}", rules.genesis().params_hash().to_hex());
    for upgrade in rules.upgrades() {
        println!(
            "upgrade={} protocol_version={} params_hash={}",
            upgrade.height(),
            upgrade.id().protocol_version,
            upgrade.id().params_hash.to_hex()
        );
    }
    println!(
        "rules_digest={}",
        rules.digest(descriptor.genesis_id()).to_hex()
    );
    Ok(())
}

#[cfg(test)]
#[path = "tests/paths.rs"]
mod tests;
