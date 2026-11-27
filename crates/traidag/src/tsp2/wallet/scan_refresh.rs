//! Private wallet refresh shared by native and browser clients. It checks the
//! certified head, note log and nullifier delta. A failed saved scan is rebuilt
//! once from history.

use rand_core::{CryptoRng, RngCore};
use std::collections::BTreeMap;
use tenrai_primitives::Hash384;

use super::{
    Tsp2HistoricalRecovery, Tsp2HistoricalRequest, Tsp2LocalScanPage, Tsp2ScanState,
    Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError,
};
use crate::tsp2::{
    TSP2_NULLIFIER_UPDATE_MAX_ROWS, Tsp2NoteNullifier, Tsp2NullifierKeyRootCheck,
    Tsp2PrivateNoteLogEntryBytes,
};
use crate::{FinalizedHead, ResolvedFinalizedState, StateCommitment};

/// A proven nullifier costs about as many bytes as this many rows of the full list: its proof
/// takes about 1 KB, a row 48 bytes. Rows win once a gap is that large a share of the history.
const PROOF_COST_IN_ROWS: u128 = 24;
/// A gap up to one page is proven by every node, from the set it holds now.
const ONE_PAGE: u128 = (TSP2_NULLIFIER_UPDATE_MAX_ROWS - 8) as u128;

/// Next request needed to advance a wallet scan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tsp2ScanRequest {
    /// The anchor of the private state.
    Anchor,
    /// The bridge that continues from this verified epoch end.
    Bridge { after: FinalizedHead },
    /// The proof that the cut at this height is final.
    CutProof { height: u64 },
    /// Starts an account-local scratch generation; no remote request.
    LocalStart,
    LocalRead {
        generation: Hash384,
        page: Tsp2LocalScanPage,
    },
    LocalWrite {
        generation: Hash384,
        page: Tsp2LocalScanPage,
    },
    /// The note log from this leaf on.
    Notes { from: u64 },
    /// The next spends, proven on top of `root`.
    SpendProof {
        from_height: u64,
        at_height: u64,
        root: Hash384,
    },
    /// All public hashed nullifier keys at the certified anchor, in strict key order.
    SpendKeys {
        at_height: u64,
        after: Option<Hash384>,
    },
}

pub struct Tsp2ServedAnchor {
    pub head: Vec<u8>,
    pub state: Vec<u8>,
    pub record: Vec<u8>,
    pub registry: Vec<u8>,
}

/// A row of the note log as a node serves it.
pub struct Tsp2ServedNote {
    pub leaf_index: u64,
    pub entry: Vec<u8>,
    pub capsule: Vec<u8>,
}

enum Phase {
    Anchor,
    Bridge { height: u64 },
    CutProof { height: u64 },
    Notes,
    LocalStart,
    Historical,
    SpendProof,
    SpendKeys { after: Option<Hash384> },
    Done,
}

pub struct Tsp2ScanRefresh {
    phase: Phase,
    /// Lowest acceptable height from the wallet's last verified head.
    floor: u64,
    /// Stop at the verified head, for a statement that needs no notes.
    head_only: bool,
    started_empty: bool,
    restarted: bool,
    served: Option<Tsp2ServedAnchor>,
    anchor: Option<Tsp2WalletAnchor>,
    rebuilt: Tsp2NullifierKeyRootCheck,
    historical: Option<Tsp2HistoricalRecovery>,
    unsaved_rows: u64,
    /// The notes this refresh read, the size of the gap since the last check.
    new_notes: u64,
    /// What proven pages named, spent once the pages reach the root of the anchor.
    tentative: Vec<Tsp2NoteNullifier>,
    owned: Option<BTreeMap<Hash384, Tsp2NoteNullifier>>,
    proof_refused: bool,
    keys_refused: bool,
    /// Proven pages moved the root in this refresh, so a root that misses the anchor is theirs.
    pages_taken: bool,
}

fn malformed(what: &str) -> Tsp2WalletError {
    Tsp2WalletError::Served(format!("the node served a malformed {what}"))
}

impl Tsp2ScanRefresh {
    /// A refresh of `state` up to the anchor a node serves. `floor` is the height the wallet knows
    /// it has verified, apart from the state itself.
    pub fn start(state: &Tsp2ScanState, floor: u64) -> Self {
        Self {
            phase: Phase::Anchor,
            floor: floor.max(state.checked_height()),
            head_only: false,
            started_empty: state.starts_from_the_beginning(),
            restarted: false,
            served: None,
            anchor: None,
            rebuilt: Tsp2NullifierKeyRootCheck::default(),
            historical: None,
            unsaved_rows: 0,
            new_notes: 0,
            tentative: Vec::new(),
            owned: None,
            proof_refused: false,
            keys_refused: false,
            pages_taken: false,
        }
    }

    /// A refresh that ends at the verified anchor and reads neither notes nor spends.
    pub fn start_head_only(state: &Tsp2ScanState, floor: u64) -> Self {
        Self {
            head_only: true,
            ..Self::start(state, floor)
        }
    }

    /// The verified anchor, once there is one.
    pub const fn anchor(&self) -> Option<&Tsp2WalletAnchor> {
        self.anchor.as_ref()
    }

    /// Takes the anchor out of a finished refresh.
    pub fn into_anchor(self) -> Option<Tsp2WalletAnchor> {
        self.anchor
    }

    /// How many notes were read since [`Self::note_saved`]: a long first read saves on its way.
    pub const fn unsaved_rows(&self) -> u64 {
        self.unsaved_rows
    }

    pub const fn note_saved(&mut self) {
        self.unsaved_rows = 0;
    }

    /// What is needed next; none when the refresh is done.
    pub fn is_complete(&self) -> bool {
        matches!(self.phase, Phase::Done)
    }

    pub fn next(
        &mut self,
        state: &mut Tsp2ScanState,
        account: &Tsp2WalletAccount,
    ) -> Result<Option<Tsp2ScanRequest>, Tsp2WalletError> {
        if matches!(self.phase, Phase::Historical) {
            let recovery = self.historical.as_mut().ok_or(Tsp2WalletError::OutOfTurn)?;
            let generation = recovery.generation();
            let request = match recovery.next(account)? {
                Some(Tsp2HistoricalRequest::Inventory) => return Err(Tsp2WalletError::OutOfTurn),
                Some(Tsp2HistoricalRequest::Notes { from }) => Tsp2ScanRequest::Notes { from },
                Some(Tsp2HistoricalRequest::Keys { at_height, after }) => {
                    Tsp2ScanRequest::SpendKeys { at_height, after }
                }
                Some(Tsp2HistoricalRequest::Read(page)) => {
                    Tsp2ScanRequest::LocalRead { generation, page }
                }
                Some(Tsp2HistoricalRequest::Write(page)) => {
                    Tsp2ScanRequest::LocalWrite { generation, page }
                }
                None => {
                    let recovery = self.historical.take().ok_or(Tsp2WalletError::OutOfTurn)?;
                    let anchor = self.anchor.as_ref().ok_or(Tsp2WalletError::OutOfTurn)?;
                    *state.notes_mut() = recovery.into_notes()?;
                    state.adopt_spends_of(anchor);
                    state.finish(anchor)?;
                    self.owned = None;
                    self.phase = Phase::Done;
                    return Ok(None);
                }
            };
            return Ok(Some(request));
        }
        if matches!(self.phase, Phase::LocalStart) && state.checked_height() == 0 {
            // Old partially scanned states carried unverified historical owned candidates.
            state.restart();
        }
        Ok(Some(match self.phase {
            Phase::Anchor => Tsp2ScanRequest::Anchor,
            Phase::Bridge { .. } => Tsp2ScanRequest::Bridge {
                after: state.finality().anchor().head(),
            },
            Phase::CutProof { height } => Tsp2ScanRequest::CutProof { height },
            Phase::LocalStart => Tsp2ScanRequest::LocalStart,
            Phase::Notes => Tsp2ScanRequest::Notes {
                from: u64::try_from(state.notes().next_leaf_index())
                    .map_err(|_| Tsp2WalletError::MalformedState)?,
            },
            Phase::SpendProof => Tsp2ScanRequest::SpendProof {
                from_height: state.next_spend_height(),
                at_height: self.target_height()?,
                root: state.nullifier_root(),
            },
            Phase::SpendKeys { after } => Tsp2ScanRequest::SpendKeys {
                at_height: self.target_height()?,
                after,
            },
            Phase::Done => return Ok(None),
            Phase::Historical => return Err(Tsp2WalletError::OutOfTurn),
        }))
    }

    pub fn start_local(
        &mut self,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(), Tsp2WalletError> {
        if !matches!(self.phase, Phase::LocalStart) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let anchor = self.anchor.as_ref().ok_or(Tsp2WalletError::OutOfTurn)?;
        self.historical = Some(Tsp2HistoricalRecovery::new(anchor, rng)?);
        self.phase = Phase::Historical;
        Ok(())
    }

    pub fn take_local_read(
        &mut self,
        account: &Tsp2WalletAccount,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        self.historical
            .as_mut()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .take_read(account, sealed)
    }

    pub fn local_write_bytes(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<&[u8], Tsp2WalletError> {
        self.historical
            .as_mut()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .write_bytes(account, rng)
    }

    pub fn local_written(&mut self) -> Result<(), Tsp2WalletError> {
        self.historical
            .as_mut()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .written()
    }

    pub fn take_anchor(
        &mut self,
        state: &mut Tsp2ScanState,
        served: Tsp2ServedAnchor,
    ) -> Result<(), Tsp2WalletError> {
        let head = decode_head(&served.head)?;
        decode_state(&served.state)?;
        if head.height() < self.floor {
            return Err(Tsp2WalletError::NodeBehind {
                height: head.height(),
                verified: self.floor,
            });
        }
        self.served = Some(served);
        self.towards_head(state, head.height())
    }

    pub fn take_bridge(
        &mut self,
        state: &mut Tsp2ScanState,
        bridge: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        let Phase::Bridge { height } = self.phase else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        state
            .finality_mut()
            .advance(bridge)
            .map_err(|error| Tsp2WalletError::Finality(error.to_string()))?;
        self.towards_head(state, height)
    }

    pub fn take_cut_proof(
        &mut self,
        state: &mut Tsp2ScanState,
        proof: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        if !matches!(self.phase, Phase::CutProof { .. }) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let verified = state
            .finality()
            .verify_cut(proof)
            .map_err(|error| Tsp2WalletError::Finality(error.to_string()))?;
        self.head_verified(state, verified)
    }

    pub fn take_notes(
        &mut self,
        state: &mut Tsp2ScanState,
        account: &Tsp2WalletAccount,
        rows: &[Tsp2ServedNote],
    ) -> Result<(), Tsp2WalletError> {
        if matches!(self.phase, Phase::Historical) {
            return self
                .historical
                .as_mut()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .take_notes(rows);
        }
        if !matches!(self.phase, Phase::Notes) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let count = self.target_note_count()?;
        let mut from = u64::try_from(state.notes().next_leaf_index())
            .map_err(|_| Tsp2WalletError::MalformedState)?;
        if rows.first().is_none_or(|row| row.leaf_index != from) {
            return Err(Tsp2WalletError::Served(format!(
                "the node did not serve the note log from leaf {from}"
            )));
        }
        for row in rows.iter().take_while(|row| row.leaf_index < count) {
            if row.leaf_index != from {
                return Err(Tsp2WalletError::Served(
                    "the node served the note log out of order".to_owned(),
                ));
            }
            let entry = Tsp2PrivateNoteLogEntryBytes::from_canonical_bytes(&row.entry)
                .map_err(|_| malformed("note"))?;
            state.notes_mut().scan(&[account], &entry, &row.capsule)?;
            from += 1;
            self.unsaved_rows += 1;
            self.new_notes += 1;
        }
        if from == count {
            self.towards_spends(state)?;
        }
        Ok(())
    }

    /// The node does not hold the note log from there. An account the anchor holds no record of
    /// has no note, from any node: a sender needs the record to pay it, so it needs none of the
    /// past and goes on from the anchor. Any other has to read them elsewhere, and the refresh
    /// ends with an error, never with a balance that lacks them.
    pub fn notes_refused(
        &mut self,
        state: &mut Tsp2ScanState,
        registered: bool,
    ) -> Result<(), Tsp2WalletError> {
        if !matches!(self.phase, Phase::Notes | Phase::Historical) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let from = u64::try_from(state.notes().next_leaf_index())
            .map_err(|_| Tsp2WalletError::MalformedState)?;
        if registered || state.notes().notes().next().is_some() {
            return Err(Tsp2WalletError::NotesUnavailable(from));
        }
        let anchor = self.anchor.as_ref().ok_or(Tsp2WalletError::OutOfTurn)?;
        state.start_at(anchor);
        self.finish(state)
    }

    /// Takes one page of proven spends. Whatever is wrong with it, the rows decide.
    pub fn take_spend_proof(
        &mut self,
        state: &mut Tsp2ScanState,
        proof: &[u8],
        next_height: Option<u64>,
    ) -> Result<(), Tsp2WalletError> {
        if !matches!(self.phase, Phase::SpendProof) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let target = self.target_height()?;
        let after = target.saturating_add(1);
        let next = next_height.unwrap_or(after);
        if next <= state.next_spend_height() || next > after {
            return self.proof_failed();
        }
        match state.apply_spend_page(proof, next) {
            Ok(spent) => {
                self.pages_taken = true;
                self.prepare_owned(state);
                let owned = self.owned.as_ref().expect("owned keys prepared");
                self.tentative.extend(spent.into_iter().filter(|nullifier| {
                    owned.contains_key(&Tsp2NullifierKeyRootCheck::key_of(*nullifier))
                }));
                self.towards_spends(state)
            }
            Err(_) => self.proof_failed(),
        }
    }

    /// The node cannot prove the spends from there, so every row of the chain must do.
    pub fn spend_proof_refused(&mut self) -> Result<(), Tsp2WalletError> {
        if !matches!(self.phase, Phase::SpendProof) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        self.proof_failed()
    }

    /// The node does not hold every row since the start, as a node that began from a snapshot,
    /// so its proofs must do.
    pub fn spend_keys_refused(&mut self, state: &mut Tsp2ScanState) -> Result<(), Tsp2WalletError> {
        if matches!(self.phase, Phase::Historical) {
            return Err(Tsp2WalletError::SpendsUnavailable);
        }
        if !matches!(self.phase, Phase::SpendKeys { .. }) {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        self.keys_refused = true;
        // An empty inventory can adopt the anchor's spend state directly.
        if state.notes().notes().next().is_none() {
            let anchor = self.anchor.as_ref().ok_or(Tsp2WalletError::OutOfTurn)?;
            state.adopt_spends_of(anchor);
            return self.finish(state);
        }
        if self.proof_refused || state.next_spend_height() == 0 {
            return Err(Tsp2WalletError::SpendsUnavailable);
        }
        self.rebuilt = Tsp2NullifierKeyRootCheck::default();
        self.phase = Phase::SpendProof;
        Ok(())
    }

    /// A page that does not hold proves nothing, and what earlier pages named counts no more.
    fn proof_failed(&mut self) -> Result<(), Tsp2WalletError> {
        self.proof_refused = true;
        if self.keys_refused {
            return Err(Tsp2WalletError::SpendsUnavailable);
        }
        self.read_every_spend()
    }

    fn prepare_owned(&mut self, state: &Tsp2ScanState) {
        if self.owned.is_none() {
            self.owned = Some(
                state
                    .notes()
                    .notes()
                    .map(|note| {
                        let nullifier = note.nullifier();
                        (Tsp2NullifierKeyRootCheck::key_of(nullifier), nullifier)
                    })
                    .collect(),
            );
        }
    }

    /// A page is provisional until the complete stream reaches the certified anchor root.
    pub fn take_spend_keys(
        &mut self,
        state: &mut Tsp2ScanState,
        at_height: u64,
        keys: &[Hash384],
        next: Option<Hash384>,
    ) -> Result<(), Tsp2WalletError> {
        if matches!(self.phase, Phase::Historical) {
            return self
                .historical
                .as_mut()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .take_keys(at_height, keys, next);
        }
        let Phase::SpendKeys { after } = self.phase else {
            return Err(Tsp2WalletError::OutOfTurn);
        };
        if at_height != self.target_height()?
            || keys.len() > TSP2_NULLIFIER_UPDATE_MAX_ROWS
            || keys
                .first()
                .is_some_and(|key| after.is_some_and(|after| *key <= after))
            || next.is_some_and(|next| {
                after.is_some_and(|after| next <= after)
                    || keys.last().is_some_and(|last| next < *last)
            })
        {
            return Err(malformed("sorted nullifier page"));
        }
        let mut candidate = self.rebuilt.clone();
        candidate
            .insert_keys(keys)
            .map_err(|error| Tsp2WalletError::Nullifiers(error.to_string()))?;
        self.prepare_owned(state);
        let matched: Vec<_> = keys
            .iter()
            .filter_map(|key| {
                self.owned
                    .as_ref()
                    .and_then(|owned| owned.get(key))
                    .copied()
            })
            .collect();
        self.rebuilt = candidate;
        self.tentative.extend(matched);
        if let Some(after) = next {
            self.phase = Phase::SpendKeys { after: Some(after) };
            return Ok(());
        }
        let anchor = self.anchor.as_ref().ok_or(Tsp2WalletError::OutOfTurn)?;
        let root = self
            .rebuilt
            .root()
            .map_err(|error| Tsp2WalletError::Nullifiers(error.to_string()))?;
        match state.apply_key_spends(root, &self.tentative, anchor) {
            Ok(()) => {
                self.tentative.clear();
                self.finish(state)
            }
            Err(error) => self.start_over_once(state, error),
        }
    }

    fn target_height(&self) -> Result<u64, Tsp2WalletError> {
        Ok(self
            .anchor
            .as_ref()
            .ok_or(Tsp2WalletError::OutOfTurn)?
            .height())
    }

    fn target_note_count(&self) -> Result<u64, Tsp2WalletError> {
        u64::try_from(
            self.anchor
                .as_ref()
                .ok_or(Tsp2WalletError::OutOfTurn)?
                .note_count(),
        )
        .map_err(|_| Tsp2WalletError::MalformedState)
    }

    /// Bridges first, then the cut's own proof, unless the head is the anchor itself.
    fn towards_head(
        &mut self,
        state: &mut Tsp2ScanState,
        height: u64,
    ) -> Result<(), Tsp2WalletError> {
        let finality = state.finality();
        let finality_failed =
            |error: crate::FinalityTrackerError| Tsp2WalletError::Finality(error.to_string());
        if finality.needs_bridge_for(height).map_err(finality_failed)? {
            self.phase = Phase::Bridge { height };
            return Ok(());
        }
        let anchor = finality.anchor();
        if height == anchor.head().height() {
            let verified =
                ResolvedFinalizedState::new(finality.rules(), anchor.head(), anchor.state())
                    .map_err(|error| Tsp2WalletError::Finality(error.to_string()))?;
            return self.head_verified(state, verified);
        }
        self.phase = Phase::CutProof { height };
        Ok(())
    }

    fn head_verified(
        &mut self,
        state: &mut Tsp2ScanState,
        verified: ResolvedFinalizedState,
    ) -> Result<(), Tsp2WalletError> {
        let served = self.served.take().ok_or(Tsp2WalletError::OutOfTurn)?;
        let head = decode_head(&served.head)?;
        if verified.head() != head || verified.state() != decode_state(&served.state)? {
            return Err(Tsp2WalletError::AnchorNotFinal);
        }
        self.anchor = Some(Tsp2WalletAnchor::new(
            head,
            verified.state(),
            &served.record,
            &served.registry,
        )?);
        if self.head_only {
            self.phase = Phase::Done;
            return Ok(());
        }
        self.towards_notes(state)
    }

    fn towards_notes(&mut self, state: &mut Tsp2ScanState) -> Result<(), Tsp2WalletError> {
        let count = self.target_note_count()?;
        let read = u64::try_from(state.notes().next_leaf_index())
            .map_err(|_| Tsp2WalletError::MalformedState)?;
        if read > count {
            return Err(Tsp2WalletError::Served(
                "this node holds fewer notes than this wallet has read".to_owned(),
            ));
        }
        if state.checked_height() == 0 || count - read > 512 {
            self.phase = Phase::LocalStart;
            return Ok(());
        }
        if read < count {
            self.phase = Phase::Notes;
            return Ok(());
        }
        self.towards_spends(state)
    }

    /// Proven pages from the last check, or every row from the start: whichever costs less, as
    /// long as this node serves it. A gap of one page is proven by every node; a wallet that has
    /// checked nothing yet reads every row.
    fn towards_spends(&mut self, state: &mut Tsp2ScanState) -> Result<(), Tsp2WalletError> {
        let anchor = self.anchor.as_ref().ok_or(Tsp2WalletError::OutOfTurn)?;
        if state.next_spend_height() > anchor.height() {
            if self.pages_taken && state.nullifier_root() != anchor.permanent_nullifier_root() {
                return self.proof_failed();
            }
            return self.finish(state);
        }
        let by_keys = by_keys(
            self.new_notes,
            anchor.note_count(),
            state.next_spend_height(),
            self.proof_refused,
            self.keys_refused,
        );
        if by_keys {
            return self.read_every_spend();
        }
        self.phase = Phase::SpendProof;
        Ok(())
    }

    /// A failed proof may have moved the root; only the rows count from here on.
    fn read_every_spend(&mut self) -> Result<(), Tsp2WalletError> {
        self.pages_taken = false;
        self.tentative.clear();
        self.rebuilt = Tsp2NullifierKeyRootCheck::default();
        self.phase = Phase::SpendKeys { after: None };
        Ok(())
    }

    fn finish(&mut self, state: &mut Tsp2ScanState) -> Result<(), Tsp2WalletError> {
        let anchor = self.anchor.as_ref().ok_or(Tsp2WalletError::OutOfTurn)?;
        if state.nullifier_root() == anchor.permanent_nullifier_root() {
            // Authenticate the pages against the finalized set before marking notes spent.
            let spent = std::mem::take(&mut self.tentative);
            state.notes_mut().spend(&spent);
        }
        match state.finish(anchor) {
            Ok(()) => {
                self.phase = Phase::Done;
                Ok(())
            }
            Err(error) => self.start_over_once(state, error),
        }
    }

    /// What was saved does not lead to the verified cut. It is dropped, once; a read that started
    /// from nothing has nothing to blame but the node.
    fn start_over_once(
        &mut self,
        state: &mut Tsp2ScanState,
        error: Tsp2WalletError,
    ) -> Result<(), Tsp2WalletError> {
        if self.started_empty || self.restarted {
            return Err(error);
        }
        self.restarted = true;
        self.pages_taken = false;
        self.tentative.clear();
        self.rebuilt = Tsp2NullifierKeyRootCheck::default();
        state.restart();
        self.owned = None;
        self.towards_notes(state)
    }
}

/// Whether every row from the start is the way to the spends: for a wallet that has checked none
/// yet, and for a gap that costs more as proven pages, unless the node does not serve one of the
/// two ways.
fn by_keys(
    new_notes: u64,
    total_notes: u128,
    next_spend_height: u64,
    proof_refused: bool,
    keys_refused: bool,
) -> bool {
    if proof_refused || keys_refused {
        return proof_refused;
    }
    let gap = u128::from(new_notes);
    next_spend_height == 0 || (gap > ONE_PAGE && gap * PROOF_COST_IN_ROWS > total_notes)
}

fn decode_head(bytes: &[u8]) -> Result<FinalizedHead, Tsp2WalletError> {
    Ok(FinalizedHead::decode_record(bytes)
        .map_err(|_| malformed("head"))?
        .into_head())
}

fn decode_state(bytes: &[u8]) -> Result<StateCommitment, Tsp2WalletError> {
    StateCommitment::from_bytes(bytes).map_err(|_| malformed("state"))
}

#[cfg(test)]
mod tests;
