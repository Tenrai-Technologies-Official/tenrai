//! Small wallet metadata: certified roots, a bounded source window and an opaque restart checkpoint.
use super::inventory_state::Tsp2PagedInventory;
use super::paged_refresh::TSP2_PAGED_REFRESH_MAX_CHECKPOINT;
use super::{
    Tsp2ScanFreshness, Tsp2ScanState, Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError,
    Tsp2WalletNotes,
};
use crate::{Decoder, Encoder, FinalityTracker, TrustedGenesisFinalityBundle};
use rand_core::{CryptoRng, RngCore};
use tenrai_auth::{SEALED_STATE_KEY_BYTES, open_state, seal_state};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-PAGED-STATE/V1";
const HEAD_LIMIT: usize = 32_768;
pub const TSP2_PAGED_WALLET_MAX_STATE: usize = 327_680;
pub struct Tsp2PagedWalletState {
    head: Tsp2ScanState,
    inventory: Tsp2PagedInventory,
    checkpoint: Option<Vec<u8>>,
    revision: u64,
    highest: u64,
    genesis: Hash384,
}
impl Tsp2PagedWalletState {
    pub fn new(
        bundle: TrustedGenesisFinalityBundle,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Self, Tsp2WalletError> {
        Ok(Self {
            head: Tsp2ScanState::new(bundle)?,
            inventory: Tsp2PagedInventory::empty(rng),
            checkpoint: None,
            revision: 0,
            highest: 0,
            genesis: bundle.descriptor().genesis_id(),
        })
    }
    pub const fn head_state(&self) -> &Tsp2ScanState {
        &self.head
    }
    pub fn head_state_mut(&mut self) -> &mut Tsp2ScanState {
        &mut self.head
    }
    pub const fn finality(&self) -> &FinalityTracker {
        self.head.finality()
    }
    pub fn finality_mut(&mut self) -> &mut FinalityTracker {
        self.head.finality_mut()
    }
    pub const fn inventory(&self) -> &Tsp2PagedInventory {
        &self.inventory
    }
    pub const fn notes(&self) -> &Tsp2WalletNotes {
        self.head.notes()
    }
    pub fn notes_mut(&mut self) -> &mut Tsp2WalletNotes {
        self.head.notes_mut()
    }
    pub const fn checked_height(&self) -> u64 {
        self.inventory.verified_height()
    }
    pub const fn highest_verified_height(&self) -> u64 {
        self.highest
    }
    pub fn checkpoint(&self) -> Option<&[u8]> {
        self.checkpoint.as_deref()
    }
    pub fn set_checkpoint(&mut self, bytes: Vec<u8>) -> Result<(), Tsp2WalletError> {
        if bytes.len() < 40 || bytes.len() > TSP2_PAGED_REFRESH_MAX_CHECKPOINT {
            return Err(Tsp2WalletError::MalformedState);
        }
        self.checkpoint = Some(bytes);
        Ok(())
    }
    /// A valid separately stored wallet mark remains a floor across rollback and interrupted recovery.
    pub fn retain_verified_floor(&mut self, height: u64) {
        self.highest = self.highest.max(height);
    }
    pub fn observe_head(&mut self, anchor: &Tsp2WalletAnchor) {
        self.highest = self.highest.max(anchor.height());
    }
    pub fn restart(&mut self) -> Result<(), Tsp2WalletError> {
        self.checkpoint = None;
        *self.head.notes_mut() = Tsp2WalletNotes::from_tree_state(self.inventory.tree.clone())?;
        Ok(())
    }
    pub fn adopt_inventory(
        &mut self,
        anchor: &Tsp2WalletAnchor,
        inventory: Tsp2PagedInventory,
    ) -> Result<(), Tsp2WalletError> {
        if inventory.verified_height() != anchor.height()
            || inventory.tree != *anchor.note_tree_state()
            || inventory.nullifier_root != anchor.permanent_nullifier_root()
            || inventory.verified_height() < self.inventory.verified_height()
        {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        self.head.install_inventory_view(&inventory)?;
        self.inventory = inventory;
        self.checkpoint = None;
        self.observe_head(anchor);
        Ok(())
    }
    pub fn install_source_window(
        &mut self,
        window: Tsp2WalletNotes,
    ) -> Result<(), Tsp2WalletError> {
        if window.notes.len() > 2 || window.tracker.state() != &self.inventory.tree {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        *self.head.notes_mut() = window;
        Ok(())
    }
    pub fn seal(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        if self.head.notes().notes().count() > 2 {
            return Err(Tsp2WalletError::MalformedState);
        }
        self.highest = self
            .highest
            .max(self.head.finality().anchor().head().height());
        let head = self.head.seal(account, rng)?;
        if head.len() > HEAD_LIMIT {
            return Err(Tsp2WalletError::MalformedState);
        }
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or(Tsp2WalletError::MalformedState)?;
        let mut out = Encoder::default();
        out.u16(1);
        out.hash384(self.genesis);
        out.u64(self.revision);
        out.u64(self.highest);
        out.u32(head.len() as u32);
        out.bytes(&head);
        let inventory = self.inventory.encode();
        out.u32(inventory.len() as u32);
        out.bytes(&inventory);
        let checkpoint = self.checkpoint.as_deref().unwrap_or(&[]);
        out.u32(checkpoint.len() as u32);
        out.bytes(checkpoint);
        let plain = Zeroizing::new(out.finish());
        if plain.len() + 40 > TSP2_PAGED_WALLET_MAX_STATE {
            return Err(Tsp2WalletError::MalformedState);
        }
        Ok(seal_state(
            &key(account, self.genesis),
            context(account, self.genesis).as_bytes(),
            &plain,
            rng,
        ))
    }
    pub fn unseal(
        bundle: TrustedGenesisFinalityBundle,
        account: &Tsp2WalletAccount,
        sealed: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        if sealed.len() > TSP2_PAGED_WALLET_MAX_STATE
            || bundle.rules().chain_id() != account.chain_id()
        {
            return Err(Tsp2WalletError::SealedState);
        }
        let genesis = bundle.descriptor().genesis_id();
        let plain = open_state(
            &key(account, genesis),
            context(account, genesis).as_bytes(),
            sealed,
        )
        .ok_or(Tsp2WalletError::SealedState)?;
        let bad = |_| Tsp2WalletError::SealedState;
        let mut input = Decoder::new(&plain);
        if input.u16().map_err(bad)? != 1 || input.hash384().map_err(bad)? != genesis {
            return Err(Tsp2WalletError::SealedState);
        }
        let revision = input.u64().map_err(bad)?;
        let highest = input.u64().map_err(bad)?;
        let count = input.u32().map_err(bad)? as usize;
        if count > HEAD_LIMIT {
            return Err(Tsp2WalletError::SealedState);
        }
        let head = Tsp2ScanState::unseal(bundle, account, input.bytes(count).map_err(bad)?)?;
        let count = input.u32().map_err(bad)? as usize;
        if count > 8192 {
            return Err(Tsp2WalletError::SealedState);
        }
        let inventory = Tsp2PagedInventory::decode(input.bytes(count).map_err(bad)?)?;
        let count = input.u32().map_err(bad)? as usize;
        if count > TSP2_PAGED_REFRESH_MAX_CHECKPOINT {
            return Err(Tsp2WalletError::SealedState);
        }
        let checkpoint = input.bytes(count).map_err(bad)?;
        let checkpoint = if checkpoint.is_empty() {
            None
        } else {
            Some(checkpoint.to_vec())
        };
        input.ensure_finished().map_err(bad)?;
        if head.notes().notes().count() > 2
            || head.checked_height() != inventory.verified_height()
            || head.notes().tracker.state() != &inventory.tree
            || head.nullifier_root() != inventory.nullifier_root
            || highest < inventory.verified_height()
            || highest < head.finality().anchor().head().height()
        {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(Self {
            head,
            inventory,
            checkpoint,
            revision,
            highest,
            genesis,
        })
    }
    pub fn mark(&self, account: &Tsp2WalletAccount) -> [u8; 48] {
        let mut mark = [0; 48];
        mark[..8].copy_from_slice(&self.revision.to_be_bytes());
        mark[8..16].copy_from_slice(&self.highest.to_be_bytes());
        mark[16..].copy_from_slice(&mark_tag(
            account,
            self.genesis,
            self.revision,
            self.highest,
        ));
        mark
    }
    pub fn freshness(&self, account: &Tsp2WalletAccount, mark: &[u8]) -> Tsp2ScanFreshness {
        if mark.len() != 48 {
            return Tsp2ScanFreshness::Unknown;
        }
        let revision = u64::from_be_bytes(mark[..8].try_into().expect("fixed mark revision"));
        let height = u64::from_be_bytes(mark[8..16].try_into().expect("fixed mark height"));
        if mark[16..] != mark_tag(account, self.genesis, revision, height) {
            return Tsp2ScanFreshness::Unknown;
        }
        if self.revision < revision {
            Tsp2ScanFreshness::RolledBack { height }
        } else {
            Tsp2ScanFreshness::Current
        }
    }
}
fn context(account: &Tsp2WalletAccount, genesis: Hash384) -> Hash384 {
    sha384_domain_hash(
        DOMAIN,
        &[
            genesis.as_bytes(),
            account.chain_id().as_bytes(),
            &account.account().to_be_bytes(),
            account.owner().as_bytes(),
        ],
    )
}
fn key(account: &Tsp2WalletAccount, genesis: Hash384) -> Zeroizing<[u8; SEALED_STATE_KEY_BYTES]> {
    let digest = Zeroizing::new(
        sha384_domain_hash(
            DOMAIN,
            &[
                context(account, genesis).as_bytes(),
                account.owner_secret.as_bytes(),
            ],
        )
        .0,
    );
    let mut key = Zeroizing::new([0; SEALED_STATE_KEY_BYTES]);
    key.copy_from_slice(&digest[..SEALED_STATE_KEY_BYTES]);
    key
}
fn mark_tag(account: &Tsp2WalletAccount, genesis: Hash384, revision: u64, height: u64) -> [u8; 32] {
    let digest = sha384_domain_hash(
        DOMAIN,
        &[
            key(account, genesis).as_slice(),
            &revision.to_be_bytes(),
            &height.to_be_bytes(),
        ],
    );
    digest.as_bytes()[..32].try_into().expect("fixed mark tag")
}

#[cfg(test)]
mod tests;
