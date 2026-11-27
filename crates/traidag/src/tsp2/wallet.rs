//! Wallet-side capsule recovery, membership tracking and local prover input
//! preparation.

use std::collections::BTreeMap;

use tenrai_auth::{
    ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed, MlKem768KeyPair, Tsp2AccountKeys,
};
use tenrai_primitives::{Hash384, SpendLock};
use thiserror::Error;
use zeroize::Zeroizing;

use super::{
    Tsp2NoteCommitmentContext, Tsp2NoteNullifier, Tsp2OwnerAuthorizationSecret,
    Tsp2PrivateNoteLogEntryBytes, Tsp2RecipientRecord, Tsp2RecipientRegistryAuthorization,
    capsule::{Tsp2Capsule, Tsp2CapsuleContext},
    note_opening::TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES,
    note_tree::{Tsp2NoteTreeState, Tsp2NoteTreeTracker},
};

mod item_execution;
mod registration;
pub use item_execution::{Tsp2VerifiedItemExecution, tsp2_verify_item_execution};
pub use registration::{
    Tsp2RegistrationFundingCoin, Tsp2RegistrationFundingPlan, Tsp2RegistrationPlanError,
};
mod candidate_join;
mod candidate_stream;
mod enter;
mod exit;
mod external_sort;
mod historical_recovery;
#[path = "wallet/inventory/change.rs"]
mod inventory_change;
#[path = "wallet/inventory/checkpoint.rs"]
mod inventory_checkpoint;
#[path = "wallet/inventory/delta.rs"]
mod inventory_delta;
#[path = "wallet/inventory/io.rs"]
mod inventory_io;
#[path = "wallet/inventory/pages.rs"]
mod inventory_pages;
#[path = "wallet/inventory/select.rs"]
mod inventory_select;
#[path = "wallet/inventory/spends.rs"]
mod inventory_spends;
#[path = "wallet/inventory/state.rs"]
mod inventory_state;
#[path = "wallet/inventory/tree.rs"]
mod inventory_tree;
#[path = "wallet/inventory/window.rs"]
mod inventory_window;
mod local_pages;
mod records;
mod scan_refresh;
mod scan_state;
mod select;
mod transfer;

pub use enter::{Tsp2EnterPlan, Tsp2PreparedEnter};
pub use exit::{Tsp2ExitPlan, Tsp2PreparedExit};
pub use scan_refresh::{Tsp2ScanRefresh, Tsp2ScanRequest, Tsp2ServedAnchor, Tsp2ServedNote};
pub use scan_state::{
    TSP2_SCAN_MARK_BYTES, Tsp2ScanFreshness, Tsp2ScanState, tsp2_open_sends, tsp2_seal_sends,
};
pub use select::{
    TSP2_MAX_ENTER_INPUTS, TSP2_STATEMENT_VALIDITY_CUTS, Tsp2SelectionProblem,
    tsp2_enter_note_values, tsp2_pick_transfer_notes, tsp2_select_enter_coins,
};
pub use transfer::{Tsp2PreparedTransfer, Tsp2RecipientPath, Tsp2TransferPlan, Tsp2WalletAnchor};

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum Tsp2WalletError {
    #[error("the account keys do not form a recipient record")]
    AccountKeys,
    #[error("the registration could not be signed")]
    Registration,
    #[error("the note-log entry is malformed")]
    MalformedEntry,
    #[error("the capsule is malformed")]
    MalformedCapsule,
    #[error("the note-log entry does not commit to this capsule")]
    CapsuleMismatch,
    #[error("the note opened, but its nullifier could not be derived")]
    Nullifier,
    #[error("the note tree rejected the leaf: {0}")]
    NoteTree(String),
    #[error("the saved wallet state is malformed")]
    MalformedState,
    #[error("the saved wallet state cannot be opened with this account or was changed")]
    SealedState,
    #[error("the finality proof does not hold: {0}")]
    Finality(String),
    #[error("the nullifiers this node serves are not the ones its anchor commits: {0}")]
    Nullifiers(String),
    #[error("{0}")]
    Served(String),
    #[error(
        "this node is at cut {height}, behind cut {verified} which this wallet has verified; try another node"
    )]
    NodeBehind { height: u64, verified: u64 },
    #[error("the anchor this node serves is not the cut it proves final")]
    AnchorNotFinal,
    #[error("the refresh got an answer it did not ask for")]
    OutOfTurn,
    #[error(
        "this node proves no spends from here: it holds neither every row since the start nor the earlier set; read from a synchronized full or pruned node"
    )]
    SpendsUnavailable,
    #[error(
        "this node does not hold the notes from leaf {0}: read them from a synchronized full or pruned node"
    )]
    NotesUnavailable(u64),
    #[error("the anchor data is inconsistent: {0}")]
    Anchor(String),
    #[error("the wallet has scanned the note log to another state than the anchor's")]
    AnchorMismatch,
    #[error("note {0} is not an unspent note of this account")]
    UnknownNote(u64),
    #[error("the recipient path does not verify at the anchor")]
    RecipientPath,
    #[error("the resource schedule is malformed")]
    Schedule,
    #[error("the amounts do not fit: {0}")]
    Amount(&'static str),
    #[error("the transfer could not be built: {0}")]
    Build(String),
}

/// One private account: its registry identity and the keys that open and spend its notes.
pub struct Tsp2WalletAccount {
    account: u32,
    chain_id: Hash384,
    owner: SpendLock,
    record: Tsp2RecipientRecord,
    key_pair: MlKem768KeyPair,
    owner_secret: Tsp2OwnerAuthorizationSecret,
    registration: MlDsa65KeygenSeed,
}

impl core::fmt::Debug for Tsp2WalletAccount {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Tsp2WalletAccount")
            .field("account", &self.account)
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl Tsp2WalletAccount {
    /// The account the keys describe. Its owner lock is the lock of its ML-DSA-65 registration key.
    pub fn new(keys: Tsp2AccountKeys) -> Result<Self, Tsp2WalletError> {
        let account = keys.account();
        let chain_id = Hash384(*keys.chain_id());
        let (key_pair, owner_secret, registration) = keys.into_parts();
        let owner = SpendLock::for_mldsa65(&registration.public_key().to_bytes());
        let owner_secret = Tsp2OwnerAuthorizationSecret::from_bytes(*owner_secret)
            .map_err(|_| Tsp2WalletError::AccountKeys)?;
        let commitment = owner_secret
            .commitment(owner, key_pair.public_key().as_bytes())
            .map_err(|_| Tsp2WalletError::AccountKeys)?;
        let record = Tsp2RecipientRecord::new(key_pair.public_key().to_bytes(), commitment)
            .map_err(|_| Tsp2WalletError::AccountKeys)?;
        Ok(Self {
            account,
            chain_id,
            owner,
            record,
            key_pair,
            owner_secret,
            registration,
        })
    }

    pub const fn account(&self) -> u32 {
        self.account
    }

    pub const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    /// The lock that names this account in the recipient registry.
    pub const fn owner(&self) -> SpendLock {
        self.owner
    }

    /// The record senders seal notes to.
    pub const fn recipient_record(&self) -> &Tsp2RecipientRecord {
        &self.record
    }

    /// The signed publication of this account's record under the rules `rules_hash`.
    pub fn registration(
        &self,
        rules_hash: Hash384,
        signing_randomness: [u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES],
    ) -> Result<Tsp2RecipientRegistryAuthorization, Tsp2WalletError> {
        Tsp2RecipientRegistryAuthorization::sign(
            self.chain_id,
            rules_hash,
            self.record.clone(),
            &self.registration,
            signing_randomness,
        )
        .map_err(|_| Tsp2WalletError::Registration)
    }

    /// Opens the capsule of the note at `leaf_index` if it was sealed to this account. The entry
    /// must commit to the capsule, so a node cannot pair a log entry with another capsule.
    pub fn open_note(
        &self,
        leaf_index: u64,
        entry: &Tsp2PrivateNoteLogEntryBytes,
        capsule: &[u8],
    ) -> Result<Option<Tsp2OwnedNote>, Tsp2WalletError> {
        let log_entry = entry.entry();
        let capsule = Tsp2Capsule::from_canonical_bytes(capsule)
            .map_err(|_| Tsp2WalletError::MalformedCapsule)?;
        let suite = capsule
            .creation_suite_binding_digest()
            .map_err(|_| Tsp2WalletError::MalformedCapsule)?;
        let creation = Tsp2NoteCommitmentContext::from_captured_namespace(self.chain_id, suite)
            .map_err(|_| Tsp2WalletError::MalformedCapsule)?;
        let context = Tsp2CapsuleContext::new(creation, log_entry.note_commitment())
            .map_err(|_| Tsp2WalletError::MalformedEntry)?;
        if capsule
            .digest(context)
            .map_err(|_| Tsp2WalletError::CapsuleMismatch)?
            != log_entry.capsule_digest()
        {
            return Err(Tsp2WalletError::CapsuleMismatch);
        }
        let Ok(opening) = capsule.open(
            context,
            self.owner,
            &self.record,
            &self.key_pair,
            &self.owner_secret,
        ) else {
            return Ok(None);
        };
        let binding = opening
            .nullifier_binding(leaf_index, log_entry.note_commitment())
            .map_err(|_| Tsp2WalletError::Nullifier)?;
        let nullifier = opening
            .nullifier_context()
            .map_err(|_| Tsp2WalletError::Nullifier)?
            .derive(&self.owner_secret, binding)
            .map_err(|_| Tsp2WalletError::Nullifier)?;
        let mut plaintext = Zeroizing::new([0; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES]);
        opening.write_capsule_plaintext(&mut plaintext);
        Ok(Some(Tsp2OwnedNote {
            account: self.account,
            leaf_index,
            value_atoms: opening.value_atoms_for_owner(),
            entry: entry.clone(),
            capsule,
            plaintext,
            nullifier,
        }))
    }
}

/// One unspent note of an account.
pub struct Tsp2OwnedNote {
    account: u32,
    leaf_index: u64,
    value_atoms: u128,
    entry: Tsp2PrivateNoteLogEntryBytes,
    capsule: Tsp2Capsule,
    plaintext: Zeroizing<[u8; TSP2_NOTE_CAPSULE_PLAINTEXT_BYTES]>,
    nullifier: Tsp2NoteNullifier,
}

impl core::fmt::Debug for Tsp2OwnedNote {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Tsp2OwnedNote")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl Tsp2OwnedNote {
    pub const fn account(&self) -> u32 {
        self.account
    }

    pub const fn leaf_index(&self) -> u64 {
        self.leaf_index
    }

    pub const fn value_atoms(&self) -> u128 {
        self.value_atoms
    }

    /// The nullifier the chain publishes when the note is spent.
    pub const fn nullifier(&self) -> Tsp2NoteNullifier {
        self.nullifier
    }

    pub const fn entry(&self) -> &Tsp2PrivateNoteLogEntryBytes {
        &self.entry
    }

    pub const fn capsule_bytes(&self) -> &[u8] {
        self.capsule.canonical_bytes()
    }
}

/// What one account owns: the notes the wallet found and the note tree they are paths in.
pub struct Tsp2WalletNotes {
    tracker: Tsp2NoteTreeTracker,
    notes: BTreeMap<u64, Tsp2OwnedNote>,
}

impl Tsp2WalletNotes {
    /// A wallet that starts reading at the beginning of the note log.
    pub fn empty() -> Self {
        Self {
            tracker: Tsp2NoteTreeTracker::from_state(Tsp2NoteTreeState::empty())
                .expect("the empty note-tree state is valid"),
            notes: BTreeMap::new(),
        }
    }

    /// A wallet created after the note log began: it starts at the note-tree state of the
    /// anchor, so it never holds notes from before.
    pub fn starting_at(anchor: &Tsp2WalletAnchor) -> Self {
        Self {
            tracker: Tsp2NoteTreeTracker::from_state(anchor.note_tree_state().clone())
                .expect("an authenticated anchor holds a valid note-tree state"),
            notes: BTreeMap::new(),
        }
    }

    /// A wallet at a saved note-tree state, before its notes come back.
    fn from_tree_state(state: Tsp2NoteTreeState) -> Result<Self, Tsp2WalletError> {
        Ok(Self {
            tracker: Tsp2NoteTreeTracker::from_state(state)
                .map_err(|_| Tsp2WalletError::MalformedState)?,
            notes: BTreeMap::new(),
        })
    }

    /// Whether this wallet read the note log `anchor` commits, so a node can neither hide a note
    /// nor serve another log.
    pub fn matches(&self, anchor: &Tsp2WalletAnchor) -> bool {
        self.tracker.state() == anchor.note_tree_state()
    }

    /// The index of the next leaf this wallet expects.
    pub fn next_leaf_index(&self) -> u128 {
        self.tracker.state().next_leaf_index()
    }

    /// Reads the next leaf of the finalized note log and keeps it if one of `accounts` owns it.
    /// Returns the found note.
    pub fn scan(
        &mut self,
        accounts: &[&Tsp2WalletAccount],
        entry: &Tsp2PrivateNoteLogEntryBytes,
        capsule: &[u8],
    ) -> Result<Option<&Tsp2OwnedNote>, Tsp2WalletError> {
        let leaf_index = u64::try_from(self.next_leaf_index())
            .map_err(|_| Tsp2WalletError::NoteTree("the note tree is full".to_owned()))?;
        let mut found = None;
        for account in accounts {
            if let Some(note) = account.open_note(leaf_index, entry, capsule)? {
                found = Some(note);
                break;
            }
        }
        let log_entry = entry.entry();
        self.tracker
            .append(
                log_entry.note_commitment(),
                log_entry.capsule_digest(),
                log_entry.creation_lineage().commitment(),
                found.is_some(),
            )
            .map_err(|error| Tsp2WalletError::NoteTree(error.to_string()))?;
        Ok(found.map(|note| &*self.notes.entry(leaf_index).or_insert(note)))
    }

    /// A second authenticated log pass tracks only survivors of a certified local merge join.
    fn scan_selected(
        &mut self,
        account: &Tsp2WalletAccount,
        entry: &Tsp2PrivateNoteLogEntryBytes,
        capsule: &[u8],
        expected: Option<Hash384>,
    ) -> Result<(), Tsp2WalletError> {
        let leaf =
            u64::try_from(self.next_leaf_index()).map_err(|_| Tsp2WalletError::MalformedState)?;
        let found = if let Some(expected) = expected {
            let note = account
                .open_note(leaf, entry, capsule)?
                .ok_or(Tsp2WalletError::SealedState)?;
            if super::Tsp2NullifierKeyRootCheck::key_of(note.nullifier()) != expected {
                return Err(Tsp2WalletError::SealedState);
            }
            Some(note)
        } else {
            None
        };
        let log = entry.entry();
        self.tracker
            .append(
                log.note_commitment(),
                log.capsule_digest(),
                log.creation_lineage().commitment(),
                found.is_some(),
            )
            .map_err(|error| Tsp2WalletError::NoteTree(error.to_string()))?;
        if let Some(note) = found {
            self.notes.insert(leaf, note);
        }
        Ok(())
    }

    /// Drops the notes whose nullifiers the chain published; returns how many were dropped.
    pub fn spend(&mut self, nullifiers: &[Tsp2NoteNullifier]) -> usize {
        let spent: Vec<u64> = self
            .notes
            .values()
            .filter(|note| nullifiers.contains(&note.nullifier))
            .map(|note| note.leaf_index)
            .collect();
        for leaf_index in &spent {
            self.notes.remove(leaf_index);
            self.tracker.forget(*leaf_index);
        }
        spent.len()
    }

    pub fn notes(&self) -> impl Iterator<Item = &Tsp2OwnedNote> {
        self.notes.values()
    }

    pub fn note(&self, leaf_index: u64) -> Option<&Tsp2OwnedNote> {
        self.notes.get(&leaf_index)
    }

    /// Whether exactly these unspent notes of `account` publish the frame's nullifiers.
    pub fn unspent_sources_match(
        &self,
        account: u32,
        leaves: &[u64],
        nullifiers: &[Tsp2NoteNullifier],
    ) -> bool {
        if leaves.is_empty() || leaves.len() > 2 || leaves.len() != nullifiers.len() {
            return false;
        }
        let mut selected = std::collections::BTreeSet::new();
        let mut actual = std::collections::BTreeSet::new();
        for leaf in leaves {
            let Some(note) = self.note(*leaf) else {
                return false;
            };
            if !selected.insert(*leaf)
                || note.account() != account
                || !actual.insert(note.nullifier())
            {
                return false;
            }
        }
        let expected: std::collections::BTreeSet<_> = nullifiers.iter().copied().collect();
        expected.len() == leaves.len() && actual == expected
    }

    /// The value of the unspent notes of `account`.
    pub fn balance_atoms(&self, account: u32) -> u128 {
        self.notes
            .values()
            .filter(|note| note.account == account)
            .map(|note| note.value_atoms)
            .sum()
    }

    pub(crate) const fn tracker(&self) -> &Tsp2NoteTreeTracker {
        &self.tracker
    }
}

#[cfg(test)]
#[path = "wallet/tests.rs"]
mod tests;

pub use historical_recovery::{Tsp2HistoricalRecovery, Tsp2HistoricalRequest};
pub use local_pages::{
    TSP2_LOCAL_SCAN_MAX_SEALED_PAGE, TSP2_LOCAL_SCAN_PAGE_ROWS, Tsp2LocalScanOrder,
    Tsp2LocalScanPage,
};

pub use records::{TSP2_MAX_WALLET_RECORD_TARGETS, Tsp2WalletRecords};

pub use inventory_io::{
    TSP2_INVENTORY_PAGE_ROWS, Tsp2InventoryCommand, Tsp2InventoryOperation, Tsp2InventoryRequest,
    Tsp2InventoryResult, tsp2_inventory_page_children,
};
pub use inventory_pages::{
    TSP2_INVENTORY_MAX_PAGE, Tsp2InventoryBinding, Tsp2InventoryCell, Tsp2InventoryTree,
    tsp2_inventory_page_id,
};

pub use inventory_change::Tsp2InventoryChange;
pub use inventory_state::{TSP2_INVENTORY_MAX_STATE, Tsp2PagedInventory};

pub use inventory_window::Tsp2InventorySourceWindow;

pub use inventory_select::Tsp2InventorySelection;

pub use inventory_checkpoint::{
    TSP2_INVENTORY_MAX_CHECKPOINT, Tsp2InventoryCheckpoint, Tsp2InventoryResume,
};
pub use inventory_spends::{Tsp2InventorySpendRequest, Tsp2InventorySpendScan};

pub use inventory_delta::{Tsp2InventoryDeltaRequest, Tsp2InventorySpendDelta};

mod paged_refresh;
pub use paged_refresh::{TSP2_PAGED_REFRESH_MAX_CHECKPOINT, Tsp2PagedRefresh, Tsp2PagedRequest};

mod paged_state;
pub use paged_state::{TSP2_PAGED_WALLET_MAX_STATE, Tsp2PagedWalletState};

pub use inventory_state::tsp2_inventory_note_value;

pub use inventory_state::tsp2_inventory_note_commitment;
