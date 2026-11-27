//! Small authenticated roots for the encrypted live-note inventory.
use super::inventory_pages::{Tsp2InventoryBinding, Tsp2InventoryCell, Tsp2InventoryTree};
use super::{Tsp2OwnedNote, Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError};
use crate::tsp2::note_tree::{TSP2_NOTE_TREE_STATE_BYTES, Tsp2NoteTreeState};
use crate::tsp2::private_note_log::TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES;
use crate::tsp2::{Tsp2NoteNullifier, Tsp2NullifierKeyRootCheck, Tsp2PrivateNoteLogEntryBytes};
use crate::{Decoder, Encoder};
use rand_core::{CryptoRng, RngCore};
use tenrai_auth::{SEALED_STATE_KEY_BYTES, open_state, seal_state};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use zeroize::Zeroizing;

const CAPSULE_BYTES: usize = 1_420;
const STATE_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-INVENTORY/STATE/V1";
pub const TSP2_INVENTORY_MAX_STATE: usize = 8_192;

#[derive(Clone)]
pub struct Tsp2PagedInventory {
    pub(super) binding: Tsp2InventoryBinding,
    pub(super) roots: [Option<Hash384>; 4],
    pub(super) tree: Tsp2NoteTreeState,
    pub(super) notes: u64,
    pub(super) balance: u128,
    pub(super) verified_height: u64,
    pub(super) nullifier_root: Hash384,
    pub(super) revision: u64,
}
impl Tsp2PagedInventory {
    pub fn empty(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        Self {
            binding: Tsp2InventoryBinding::new(rng),
            roots: [None; 4],
            tree: Tsp2NoteTreeState::empty(),
            notes: 0,
            balance: 0,
            verified_height: 0,
            nullifier_root: crate::tsp2::Tsp2NullifierSet::empty().root(),
            revision: 0,
        }
    }
    pub const fn binding(&self) -> Tsp2InventoryBinding {
        self.binding
    }
    pub const fn note_count(&self) -> u64 {
        self.notes
    }
    pub const fn balance_atoms(&self) -> u128 {
        self.balance
    }
    pub const fn verified_height(&self) -> u64 {
        self.verified_height
    }
    pub fn next_leaf_index(&self) -> u128 {
        self.tree.next_leaf_index()
    }
    pub const fn root(&self, tree: Tsp2InventoryTree) -> Option<Hash384> {
        self.roots[tree as usize - 1]
    }
    pub fn object_roots(&self) -> impl Iterator<Item = (Tsp2InventoryTree, Hash384)> + '_ {
        [
            Tsp2InventoryTree::Notes,
            Tsp2InventoryTree::Nullifiers,
            Tsp2InventoryTree::Values,
            Tsp2InventoryTree::Witnesses,
        ]
        .into_iter()
        .filter_map(|tree| self.root(tree).map(|id| (tree, id)))
    }
    pub fn matches(&self, anchor: &Tsp2WalletAnchor) -> bool {
        self.verified_height == anchor.height()
            && &self.tree == anchor.note_tree_state()
            && self.nullifier_root == anchor.permanent_nullifier_root()
    }
    pub fn finish_full_scan(
        &mut self,
        anchor: &Tsp2WalletAnchor,
        nullifiers: &Tsp2NullifierKeyRootCheck,
    ) -> Result<(), Tsp2WalletError> {
        if &self.tree != anchor.note_tree_state()
            || nullifiers
                .root()
                .map_err(|error| Tsp2WalletError::Nullifiers(error.to_string()))?
                != anchor.permanent_nullifier_root()
            || anchor.height() < self.verified_height
        {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        self.finish_proven_spends(anchor, anchor.permanent_nullifier_root())
    }
    pub(super) fn finish_proven_spends(
        &mut self,
        anchor: &Tsp2WalletAnchor,
        root: Hash384,
    ) -> Result<(), Tsp2WalletError> {
        if &self.tree != anchor.note_tree_state()
            || root != anchor.permanent_nullifier_root()
            || anchor.height() < self.verified_height
        {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        self.verified_height = anchor.height();
        self.nullifier_root = root;
        Ok(())
    }
    pub fn seal(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or(Tsp2WalletError::MalformedState)?;
        let plain = Zeroizing::new(self.encode());
        let sealed = seal_state(&key(account), context(account).as_bytes(), &plain, rng);
        if sealed.len() > TSP2_INVENTORY_MAX_STATE {
            return Err(Tsp2WalletError::MalformedState);
        }
        Ok(sealed)
    }
    pub fn unseal(account: &Tsp2WalletAccount, sealed: &[u8]) -> Result<Self, Tsp2WalletError> {
        if sealed.len() > TSP2_INVENTORY_MAX_STATE {
            return Err(Tsp2WalletError::SealedState);
        }
        let plain = open_state(&key(account), context(account).as_bytes(), sealed)
            .ok_or(Tsp2WalletError::SealedState)?;
        Self::decode(&plain)
    }
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Encoder::default();
        out.u16(1);
        out.hash384(self.binding.generation());
        for root in self.roots {
            out.u8(u8::from(root.is_some()));
            if let Some(root) = root {
                out.hash384(root);
            }
        }
        out.bytes(&self.tree.canonical_bytes());
        out.u64(self.notes);
        out.u128(self.balance);
        out.u64(self.verified_height);
        out.hash384(self.nullifier_root);
        out.u64(self.revision);
        out.finish()
    }
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, Tsp2WalletError> {
        let bad = |_| Tsp2WalletError::SealedState;
        let mut input = Decoder::new(bytes);
        if input.u16().map_err(bad)? != 1 {
            return Err(Tsp2WalletError::SealedState);
        }
        let binding = Tsp2InventoryBinding::from_generation(input.hash384().map_err(bad)?);
        let mut roots = [None; 4];
        for root in &mut roots {
            *root = match input.u8().map_err(bad)? {
                0 => None,
                1 => Some(input.hash384().map_err(bad)?),
                _ => return Err(Tsp2WalletError::SealedState),
            };
        }
        let tree = Tsp2NoteTreeState::from_canonical_bytes(
            input.bytes(TSP2_NOTE_TREE_STATE_BYTES).map_err(bad)?,
        )
        .map_err(|_| Tsp2WalletError::SealedState)?;
        let notes = input.u64().map_err(bad)?;
        let balance = input.u128().map_err(bad)?;
        let verified_height = input.u64().map_err(bad)?;
        let nullifier_root = input.hash384().map_err(bad)?;
        let revision = input.u64().map_err(bad)?;
        input.ensure_finished().map_err(bad)?;
        if u128::from(notes) > tree.next_leaf_index()
            || (notes == 0 && (balance != 0 || roots.iter().any(Option::is_some)))
            || (notes != 0 && (balance == 0 || roots.iter().any(Option::is_none)))
        {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(Self {
            binding,
            roots,
            tree,
            notes,
            balance,
            verified_height,
            nullifier_root,
            revision,
        })
    }
}
fn context(account: &Tsp2WalletAccount) -> Hash384 {
    sha384_domain_hash(
        STATE_DOMAIN,
        &[
            account.chain_id.as_bytes(),
            &account.account.to_be_bytes(),
            account.owner.as_bytes(),
        ],
    )
}
fn key(account: &Tsp2WalletAccount) -> Zeroizing<[u8; SEALED_STATE_KEY_BYTES]> {
    let digest = Zeroizing::new(
        sha384_domain_hash(
            STATE_DOMAIN,
            &[context(account).as_bytes(), account.owner_secret.as_bytes()],
        )
        .0,
    );
    let mut key = Zeroizing::new([0; SEALED_STATE_KEY_BYTES]);
    key.copy_from_slice(&digest[..SEALED_STATE_KEY_BYTES]);
    key
}
pub(super) fn note_cell(note: &Tsp2OwnedNote) -> Result<Tsp2InventoryCell, Tsp2WalletError> {
    if note.capsule_bytes().len() != CAPSULE_BYTES {
        return Err(Tsp2WalletError::MalformedState);
    }
    let mut value = Vec::new();
    value.extend_from_slice(&note.value_atoms().to_be_bytes());
    value.extend_from_slice(note.nullifier().as_hash384().as_bytes());
    value.extend_from_slice(note.entry().canonical_bytes());
    value.extend_from_slice(note.capsule_bytes());
    Ok(Tsp2InventoryCell::new(
        note.leaf_index().to_be_bytes().to_vec(),
        value,
    ))
}
pub(super) fn note_fields(
    cell: &Tsp2InventoryCell,
) -> Result<(u64, u128, Tsp2NoteNullifier), Tsp2WalletError> {
    if cell.key.len() != 8
        || cell.value.len() != 16 + 48 + TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES + CAPSULE_BYTES
    {
        return Err(Tsp2WalletError::SealedState);
    }
    let leaf = u64::from_be_bytes(
        cell.key
            .as_slice()
            .try_into()
            .map_err(|_| Tsp2WalletError::SealedState)?,
    );
    let value = u128::from_be_bytes(
        cell.value[..16]
            .try_into()
            .map_err(|_| Tsp2WalletError::SealedState)?,
    );
    let nullifier = Tsp2NoteNullifier::from_hash384(Hash384(
        cell.value[16..64]
            .try_into()
            .map_err(|_| Tsp2WalletError::SealedState)?,
    ))
    .map_err(|_| Tsp2WalletError::SealedState)?;
    if value == 0 {
        return Err(Tsp2WalletError::SealedState);
    }
    Ok((leaf, value, nullifier))
}
pub(super) fn open_note(
    account: &Tsp2WalletAccount,
    cell: &Tsp2InventoryCell,
) -> Result<Tsp2OwnedNote, Tsp2WalletError> {
    let (leaf, value, nullifier) = note_fields(cell)?;
    let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(
        &cell.value[64..64 + TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES],
    )
    .map_err(|_| Tsp2WalletError::SealedState)?;
    let note = account
        .open_note(
            leaf,
            &entry,
            &cell.value[64 + TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES..],
        )?
        .ok_or(Tsp2WalletError::SealedState)?;
    if note.value_atoms() != value || note.nullifier() != nullifier {
        return Err(Tsp2WalletError::SealedState);
    }
    Ok(note)
}
pub(super) fn value_key(value: u128, leaf: u64) -> Vec<u8> {
    [
        value.to_be_bytes().as_slice(),
        leaf.to_be_bytes().as_slice(),
    ]
    .concat()
}
pub(super) fn watch_key(level: u8, node: u64) -> Vec<u8> {
    [&[level], node.to_be_bytes().as_slice()].concat()
}

/// Decodes a row returned by a locally authenticated Notes-tree query.
pub fn tsp2_inventory_note_value(cell: &Tsp2InventoryCell) -> Result<(u64, u128), Tsp2WalletError> {
    let (leaf, value, _) = note_fields(cell)?;
    Ok((leaf, value))
}

/// The exact public commitment of a locally authenticated inventory note row.
pub fn tsp2_inventory_note_commitment(
    cell: &Tsp2InventoryCell,
) -> Result<Hash384, Tsp2WalletError> {
    note_fields(cell)?;
    let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(
        &cell.value[64..64 + TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES],
    )
    .map_err(|_| Tsp2WalletError::SealedState)?;
    Ok(entry.entry().note_commitment())
}
