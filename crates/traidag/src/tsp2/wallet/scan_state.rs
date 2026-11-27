//! Sealed wallet scan state, including note paths, certified anchor and nullifier
//! root. Opening rechecks every saved note. A separate seal marker sets a
//! minimum verified height and detects a restored older scan.

use rand_core::{CryptoRng, RngCore};
use tenrai_auth::{SEALED_STATE_KEY_BYTES, open_state, seal_state};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use zeroize::Zeroizing;

use super::{Tsp2OwnedNote, Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError, Tsp2WalletNotes};
use crate::tsp2::note_tree::{NOTE_TREE_LEVELS, TSP2_NOTE_TREE_STATE_BYTES, Tsp2NoteTreeState};
use crate::tsp2::private_note_log::TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES;
use crate::tsp2::{
    Tsp2NoteNullifier, Tsp2NullifierSet, Tsp2NullifierUpdateProof, Tsp2PrivateNoteLogEntryBytes,
};
use crate::{
    Decoder, FINALIZED_HEAD_RECORD_BYTES, FinalityTracker, FinalizedHead, STATE_COMMITMENT_BYTES,
    StateCommitment, TrustedGenesisFinalityBundle,
};

const MAGIC: &[u8; 8] = b"TRAISCAN";
const FORMAT: u16 = 1;
const HEADER_BYTES: usize = MAGIC.len() + 2;
const KEY_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-SCAN/KEY";
const CONTEXT_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-SCAN/CONTEXT";
const MARK_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-SCAN/MARK";
const SENDS_CONTEXT_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-SENDS/CONTEXT";
const MARK_TAG_BYTES: usize = 32;
/// A mark: the generation and height of the last seal and the account's tag over them.
pub const TSP2_SCAN_MARK_BYTES: usize = 8 + 8 + MARK_TAG_BYTES;

fn seal_key(account: &Tsp2WalletAccount) -> Zeroizing<[u8; SEALED_STATE_KEY_BYTES]> {
    let digest = Zeroizing::new(
        sha384_domain_hash(
            KEY_DOMAIN,
            &[
                account.chain_id.as_bytes(),
                &account.account.to_be_bytes(),
                account.owner_secret.as_bytes(),
            ],
        )
        .0,
    );
    let mut key = Zeroizing::new([0; SEALED_STATE_KEY_BYTES]);
    key.copy_from_slice(&digest[..SEALED_STATE_KEY_BYTES]);
    key
}

fn seal_context(account: &Tsp2WalletAccount) -> Hash384 {
    sha384_domain_hash(
        CONTEXT_DOMAIN,
        &[
            MAGIC,
            &FORMAT.to_be_bytes(),
            account.chain_id.as_bytes(),
            &account.account.to_be_bytes(),
        ],
    )
}

fn sends_context(account: &Tsp2WalletAccount) -> Hash384 {
    sha384_domain_hash(SENDS_CONTEXT_DOMAIN, &[seal_context(account).as_bytes()])
}

/// The statements a wallet has on their way, sealed under the key of its scan state: they name
/// amounts and recipients, which stay on this device.
pub fn tsp2_seal_sends(
    account: &Tsp2WalletAccount,
    plaintext: &[u8],
    rng: &mut (impl CryptoRng + RngCore),
) -> Vec<u8> {
    seal_state(
        &seal_key(account),
        sends_context(account).as_bytes(),
        plaintext,
        rng,
    )
}

/// What [`tsp2_seal_sends`] sealed for this account and chain; any other bytes are refused.
pub fn tsp2_open_sends(
    account: &Tsp2WalletAccount,
    sealed: &[u8],
) -> Result<Vec<u8>, Tsp2WalletError> {
    open_state(
        &seal_key(account),
        sends_context(account).as_bytes(),
        sealed,
    )
    .map(|plaintext| plaintext.to_vec())
    .ok_or(Tsp2WalletError::SealedState)
}

fn mark_tag(account: &Tsp2WalletAccount, generation: u64, height: u64) -> [u8; MARK_TAG_BYTES] {
    let digest = sha384_domain_hash(
        MARK_DOMAIN,
        &[
            seal_key(account).as_slice(),
            seal_context(account).as_bytes(),
            &generation.to_be_bytes(),
            &height.to_be_bytes(),
        ],
    );
    let mut tag = [0; MARK_TAG_BYTES];
    tag.copy_from_slice(&digest.as_bytes()[..MARK_TAG_BYTES]);
    tag
}

/// How a saved state compares with the mark kept apart from it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tsp2ScanFreshness {
    /// The state is the one the mark names, or newer: a run that ended before its mark.
    Current,
    /// The state is older than the wallet last saved, so it was put back. `height` is how far
    /// the wallet had verified: a node behind it cannot be right.
    RolledBack { height: u64 },
    /// There is no mark, or it is not this account's: nothing can be said.
    Unknown,
}

/// The verified finality anchor, the scanned notes and the cut they were last complete for.
pub struct Tsp2ScanState {
    finality: FinalityTracker,
    notes: Tsp2WalletNotes,
    checked_height: u64,
    nullifier_root: Hash384,
    next_spend_height: u64,
    generation: u64,
}

impl Tsp2ScanState {
    /// A wallet that has verified nothing and read nothing.
    pub fn new(bundle: TrustedGenesisFinalityBundle) -> Result<Self, Tsp2WalletError> {
        Ok(Self {
            finality: FinalityTracker::from_trust_root(bundle)
                .map_err(|error| Tsp2WalletError::Finality(error.to_string()))?,
            notes: Tsp2WalletNotes::empty(),
            checked_height: 0,
            nullifier_root: Tsp2NullifierSet::empty().root(),
            next_spend_height: 0,
            generation: 0,
        })
    }

    pub const fn finality(&self) -> &FinalityTracker {
        &self.finality
    }

    pub const fn finality_mut(&mut self) -> &mut FinalityTracker {
        &mut self.finality
    }

    pub const fn notes(&self) -> &Tsp2WalletNotes {
        &self.notes
    }

    pub const fn notes_mut(&mut self) -> &mut Tsp2WalletNotes {
        &mut self.notes
    }

    /// The finalized cut the notes and the spends were last complete for, 0 before the first.
    pub const fn checked_height(&self) -> u64 {
        self.checked_height
    }

    /// Whether the wallet has read the whole note log and every spend from the beginning, in
    /// this run.
    pub fn starts_from_the_beginning(&self) -> bool {
        self.checked_height == 0 && self.notes.next_leaf_index() == 0
    }

    /// The nullifier root the spends read so far lead to. It counts once a finished read matches
    /// a finalized anchor.
    pub const fn nullifier_root(&self) -> Hash384 {
        self.nullifier_root
    }

    /// The height the next page of spends starts at.
    pub const fn next_spend_height(&self) -> u64 {
        self.next_spend_height
    }

    /// Goes on from `anchor` with nothing read before it, for an account that holds no note: no
    /// one could send a note to an account without a record.
    pub(super) fn start_at(&mut self, anchor: &Tsp2WalletAnchor) {
        self.notes = Tsp2WalletNotes::starting_at(anchor);
        self.checked_height = anchor.height();
        self.adopt_spends_of(anchor);
    }

    /// Takes the spends up to `anchor` as read, for a wallet that holds no note they could touch.
    pub(super) fn adopt_spends_of(&mut self, anchor: &Tsp2WalletAnchor) {
        self.nullifier_root = anchor.permanent_nullifier_root();
        self.next_spend_height = anchor.height().saturating_add(1);
    }

    /// Forgets the notes and spends for a full rescan. The verified anchor stays: it does not
    /// depend on them.
    pub fn restart(&mut self) {
        self.notes = Tsp2WalletNotes::empty();
        self.checked_height = 0;
        self.nullifier_root = Tsp2NullifierSet::empty().root();
        self.next_spend_height = 0;
    }

    /// Takes one page of spends from a served proof, on top of the root read so far, and gives its
    /// nullifiers. They count only once the pages reach the root of a finalized cut: a node that
    /// hides a spend, or names one that never happened, gets no further than [`Self::finish`].
    pub(super) fn apply_spend_page(
        &mut self,
        proof: &[u8],
        next_height: u64,
    ) -> Result<Vec<Tsp2NoteNullifier>, Tsp2WalletError> {
        let refused = |error: crate::tsp2::Tsp2NullifierUpdateError| {
            Tsp2WalletError::Nullifiers(error.to_string())
        };
        if next_height < self.next_spend_height {
            return Err(Tsp2WalletError::Nullifiers(
                "the page goes back to an earlier height".to_owned(),
            ));
        }
        let proof = Tsp2NullifierUpdateProof::decode(proof).map_err(refused)?;
        self.nullifier_root = proof.apply(self.nullifier_root).map_err(refused)?;
        self.next_spend_height = next_height;
        Ok(proof.nullifiers().to_vec())
    }

    /// Commits only the locally matched owned nullifiers after the complete sorted stream
    /// rebuilt the exact root of this already authenticated anchor.
    pub(super) fn apply_key_spends(
        &mut self,
        root: Hash384,
        spent: &[Tsp2NoteNullifier],
        anchor: &Tsp2WalletAnchor,
    ) -> Result<(), Tsp2WalletError> {
        if root != anchor.permanent_nullifier_root() {
            return Err(Tsp2WalletError::Nullifiers(
                "the keys do not rebuild the set of the anchor".to_owned(),
            ));
        }
        self.notes.spend(spent);
        self.nullifier_root = root;
        self.next_spend_height = anchor.height().saturating_add(1);
        Ok(())
    }

    /// Takes a finished read: the notes must be the log `anchor` commits and the spends the set it
    /// commits, so a node can hide neither a note nor a spend.
    pub fn finish(&mut self, anchor: &Tsp2WalletAnchor) -> Result<(), Tsp2WalletError> {
        if !self.notes.matches(anchor) {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        if self.nullifier_root != anchor.permanent_nullifier_root() {
            return Err(Tsp2WalletError::Nullifiers(
                "the proven spends do not reach the anchor".to_owned(),
            ));
        }
        self.checked_height = anchor.height();
        self.next_spend_height = anchor.height().saturating_add(1);
        Ok(())
    }

    /// The mark of this state, for a place apart from the sealed state. Only this account can
    /// make one.
    pub fn mark(&self, account: &Tsp2WalletAccount) -> [u8; TSP2_SCAN_MARK_BYTES] {
        let mut mark = [0; TSP2_SCAN_MARK_BYTES];
        mark[..8].copy_from_slice(&self.generation.to_be_bytes());
        mark[8..16].copy_from_slice(&self.checked_height.to_be_bytes());
        mark[16..].copy_from_slice(&mark_tag(account, self.generation, self.checked_height));
        mark
    }

    /// Compares this state with a saved mark.
    pub fn freshness(&self, account: &Tsp2WalletAccount, mark: &[u8]) -> Tsp2ScanFreshness {
        if mark.len() != TSP2_SCAN_MARK_BYTES {
            return Tsp2ScanFreshness::Unknown;
        }
        let generation = u64::from_be_bytes(mark[..8].try_into().expect("fixed mark field"));
        let height = u64::from_be_bytes(mark[8..16].try_into().expect("fixed mark field"));
        if mark[16..] != mark_tag(account, generation, height) {
            return Tsp2ScanFreshness::Unknown;
        }
        if self.generation < generation {
            Tsp2ScanFreshness::RolledBack { height }
        } else {
            Tsp2ScanFreshness::Current
        }
    }

    /// The state encrypted under the account's key, ready for the disk. Each seal starts a new
    /// generation, which [`Self::mark`] then names.
    pub fn seal(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(Tsp2WalletError::MalformedState)?;
        let plaintext = Zeroizing::new(self.encode()?);
        let sealed = seal_state(
            &seal_key(account),
            seal_context(account).as_bytes(),
            &plaintext,
            rng,
        );
        let mut bytes = Vec::with_capacity(HEADER_BYTES + sealed.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&FORMAT.to_be_bytes());
        bytes.extend_from_slice(&sealed);
        Ok(bytes)
    }

    /// The state `seal` wrote for this account and chain. Any other bytes are refused.
    pub fn unseal(
        bundle: TrustedGenesisFinalityBundle,
        account: &Tsp2WalletAccount,
        bytes: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        let (header, sealed) = bytes
            .split_at_checked(HEADER_BYTES)
            .ok_or(Tsp2WalletError::SealedState)?;
        if &header[..MAGIC.len()] != MAGIC || header[MAGIC.len()..] != FORMAT.to_be_bytes() {
            return Err(Tsp2WalletError::SealedState);
        }
        let plaintext = open_state(&seal_key(account), seal_context(account).as_bytes(), sealed)
            .ok_or(Tsp2WalletError::SealedState)?;
        Self::decode(bundle, account, &plaintext)
    }

    fn encode(&self) -> Result<Vec<u8>, Tsp2WalletError> {
        let anchor = self.finality.anchor();
        let tracker = &self.notes.tracker;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(anchor.genesis_id().as_bytes());
        bytes.extend_from_slice(&anchor.head().encode());
        bytes.extend_from_slice(&anchor.state().encode());
        bytes.extend_from_slice(&self.checked_height.to_be_bytes());
        bytes.extend_from_slice(self.nullifier_root.as_bytes());
        bytes.extend_from_slice(&self.next_spend_height.to_be_bytes());
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&tracker.state().canonical_bytes());
        let count =
            u32::try_from(self.notes.notes.len()).map_err(|_| Tsp2WalletError::MalformedState)?;
        bytes.extend_from_slice(&count.to_be_bytes());
        for note in self.notes.notes.values() {
            let siblings = tracker
                .siblings(note.leaf_index)
                .ok_or(Tsp2WalletError::UnknownNote(note.leaf_index))?;
            let capsule = note.capsule_bytes();
            bytes.extend_from_slice(&note.leaf_index.to_be_bytes());
            bytes.extend_from_slice(note.entry.canonical_bytes());
            bytes.extend_from_slice(
                &u32::try_from(capsule.len())
                    .map_err(|_| Tsp2WalletError::MalformedState)?
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(capsule);
            for sibling in siblings {
                bytes.extend_from_slice(sibling.as_bytes());
            }
        }
        Ok(bytes)
    }

    fn decode(
        bundle: TrustedGenesisFinalityBundle,
        account: &Tsp2WalletAccount,
        bytes: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        let malformed = |_| Tsp2WalletError::MalformedState;
        let mut decoder = Decoder::new(bytes);
        let genesis: [u8; 48] = decoder.fixed().map_err(malformed)?;
        if Hash384(genesis) != bundle.descriptor().genesis_id() {
            return Err(Tsp2WalletError::MalformedState);
        }
        let head = FinalizedHead::decode_record(
            decoder
                .bytes(FINALIZED_HEAD_RECORD_BYTES)
                .map_err(malformed)?,
        )
        .map_err(|_| Tsp2WalletError::MalformedState)?
        .into_head();
        let state =
            StateCommitment::from_bytes(decoder.bytes(STATE_COMMITMENT_BYTES).map_err(malformed)?)
                .map_err(|_| Tsp2WalletError::MalformedState)?;
        let finality = FinalityTracker::restored(bundle, head, state)
            .map_err(|error| Tsp2WalletError::Finality(error.to_string()))?;
        let checked_height = decoder.u64().map_err(malformed)?;
        let nullifier_root = Hash384(decoder.fixed().map_err(malformed)?);
        let next_spend_height = decoder.u64().map_err(malformed)?;
        let generation = decoder.u64().map_err(malformed)?;
        let tree = Tsp2NoteTreeState::from_canonical_bytes(
            decoder
                .bytes(TSP2_NOTE_TREE_STATE_BYTES)
                .map_err(malformed)?,
        )
        .map_err(|_| Tsp2WalletError::MalformedState)?;
        let mut notes = Tsp2WalletNotes::from_tree_state(tree)?;
        let count = decoder.u32().map_err(malformed)?;
        let mut last = None;
        for _ in 0..count {
            let leaf_index = decoder.u64().map_err(malformed)?;
            if last.is_some_and(|previous| leaf_index <= previous) {
                return Err(Tsp2WalletError::MalformedState);
            }
            last = Some(leaf_index);
            let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(
                decoder
                    .bytes(TSP2_PRIVATE_NOTE_LOG_ENTRY_BYTES)
                    .map_err(malformed)?,
            )
            .map_err(|_| Tsp2WalletError::MalformedState)?;
            let length = decoder.u32().map_err(malformed)?;
            let capsule = decoder
                .bytes(usize::try_from(length).map_err(|_| Tsp2WalletError::MalformedState)?)
                .map_err(malformed)?;
            let mut siblings = [Hash384::ZERO; NOTE_TREE_LEVELS];
            for sibling in &mut siblings {
                *sibling = Hash384(decoder.fixed().map_err(malformed)?);
            }
            let note: Tsp2OwnedNote = account
                .open_note(leaf_index, &entry, capsule)?
                .ok_or(Tsp2WalletError::MalformedState)?;
            let log_entry = entry.entry();
            notes
                .tracker
                .restore_path(
                    leaf_index,
                    log_entry.note_commitment(),
                    log_entry.capsule_digest(),
                    log_entry.creation_lineage().commitment(),
                    siblings,
                )
                .map_err(|_| Tsp2WalletError::MalformedState)?;
            notes.notes.insert(leaf_index, note);
        }
        decoder
            .ensure_finished()
            .map_err(|_| Tsp2WalletError::MalformedState)?;
        Ok(Self {
            finality,
            notes,
            checked_height,
            nullifier_root,
            next_spend_height,
            generation,
        })
    }
}

#[cfg(test)]
#[path = "scan_state_tests.rs"]
mod tests;

mod paged;
