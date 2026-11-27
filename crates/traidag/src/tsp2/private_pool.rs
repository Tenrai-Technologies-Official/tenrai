//! Pool for verified private statements and recipient registrations.
//! Check conflicts and resource limits before proofs. Cut validation checks
//! the selected items against the predecessor state.

use std::collections::{BTreeMap, HashMap};

use tenrai_primitives::{Hash384, SpendLock};
use tenrai_tsp2_verifier::Tsp2Verifier;
use tenrai_wire::OutPoint;
use thiserror::Error;

#[cfg(test)]
use super::transition::{Tsp2PreparedBatchError, Tsp2VerifiedTransferWithOutputCapsules};
use super::{
    Tsp2NoteNullifier, Tsp2NullifierSet, Tsp2NullifierSetError, Tsp2NullifierSetNodeReader,
    Tsp2RecipientRegistryNodeReader,
    chain::{Tsp2AdmittedTransfer, Tsp2ArtifactError, Tsp2ChainState, Tsp2ParsedArtifact},
    class_admission::{
        Tsp2AdmittedEnter, Tsp2AdmittedExit, Tsp2AdmittedRegistration, Tsp2TransparentInputs,
    },
    class_frame::{Tsp2EnterFrame, Tsp2ExitFrame},
    cut_items::{Tsp2CutItems, Tsp2ItemId, Tsp2StatementClass, Tsp2StatementId},
    envelope::Tsp2ArtifactFrame,
    profile::Tsp2Profile,
    registration_frame::Tsp2RegistrationFrame,
    transition::{
        VerifiedTsp2Proof,
        verification::{Tsp2ProofVerificationError, Tsp2VerifiedProofCache},
    },
    verifier_input::Tsp2VerifierInstance,
};
use crate::PaymentRules;

mod prepared;
pub use prepared::Tsp2PreparedPoolItem;

mod inventory;
use inventory::*;

/// The budget of one node's pool: statements of every class together, their bytes, and the
/// registrations. TSP-2 statements never enter the general admission queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2PoolLimits {
    pub max_statements: usize,
    pub max_bytes: u64,
    pub max_registrations: usize,
}

/// Admission errors for private statements and registrations.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2PoolError {
    #[error("the TSP-2 statement is already in the pool")]
    Known,
    #[error("a nullifier of the TSP-2 statement is spent by a pooled statement")]
    SpentInPool,
    #[error("a nullifier of the TSP-2 statement is already final")]
    SpentFinal,
    #[error("a private funding input is spent by another pooled item")]
    InputInPool,
    #[error("the TSP-2 pool has no room for another statement")]
    Full,
    /// Its last valid cut has passed, so it can never run.
    #[error("the validity of the TSP-2 statement has ended")]
    Expired,
    #[error("the TSP-2 outputs and their exit destinations do not match")]
    ExitDestinations,
    #[error("the TSP-2 nullifier set could not be read")]
    NullifierSet,
    #[error("the TSP-2 proof was refused: {0}")]
    Verification(String),
    #[error("the owner already has a recipient record")]
    Registered,
    #[error("the finalized recipient registry could not be read: {0}")]
    RegistryState(String),
    #[error("the registration was refused: {0}")]
    Registration(String),
    #[error("the private items of the cut are invalid: {0}")]
    Items(String),
    /// The cut names items this node does not hold yet; it fetches them and tries again.
    #[error("the node does not hold every private item of the cut")]
    Missing(Tsp2CutItems),
    #[error(transparent)]
    Artifact(#[from] Tsp2ArtifactError),
}

impl From<Tsp2NullifierSetError> for Tsp2PoolError {
    fn from(_: Tsp2NullifierSetError) -> Self {
        Self::NullifierSet
    }
}

impl From<Tsp2ProofVerificationError> for Tsp2PoolError {
    fn from(error: Tsp2ProofVerificationError) -> Self {
        Self::Verification(error.to_string())
    }
}

/// One pooled statement and its admission order: the proposer takes the oldest first.
struct Pooled<T> {
    statement: T,
    sequence: u64,
    bytes: u64,
}

/// The statements a cut takes from the pool.
pub struct Tsp2CutSelection<'a> {
    pub transfers: Vec<&'a Tsp2AdmittedTransfer>,
    pub enters: Vec<&'a Tsp2AdmittedEnter>,
    pub exits: Vec<&'a Tsp2AdmittedExit>,
}

impl Tsp2CutSelection<'_> {
    pub fn len(&self) -> usize {
        self.transfers.len() + self.enters.len() + self.exits.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What a cut takes from the pool: its registrations and its statements.
pub struct Tsp2PooledItems<'a> {
    pub registrations: Vec<&'a Tsp2AdmittedRegistration>,
    pub statements: Tsp2CutSelection<'a>,
}

pub struct Tsp2PrivatePool {
    limits: Tsp2PoolLimits,
    bytes: u64,
    next_sequence: u64,
    transfers: BTreeMap<Hash384, Pooled<Tsp2AdmittedTransfer>>,
    enters: BTreeMap<Hash384, Pooled<Tsp2AdmittedEnter>>,
    exits: BTreeMap<Hash384, Pooled<Tsp2AdmittedExit>>,
    /// The pooled spender of every nullifier, transfer or EXIT.
    spenders: HashMap<Tsp2NoteNullifier, Hash384>,
    /// The pooled ENTER or funded registration spending every transparent input.
    enter_inputs: HashMap<OutPoint, Hash384>,
    registrations: BTreeMap<SpendLock, Pooled<Tsp2AdmittedRegistration>>,
    /// The owner of every pooled registration, by the identifier a proposal names it with.
    registration_ids: BTreeMap<Hash384, SpendLock>,
    cache: Tsp2VerifiedProofCache,
}

impl Tsp2PrivatePool {
    pub fn new(limits: Tsp2PoolLimits, cache_capacity: usize) -> Self {
        Self {
            limits,
            bytes: 0,
            next_sequence: 0,
            transfers: BTreeMap::new(),
            enters: BTreeMap::new(),
            exits: BTreeMap::new(),
            spenders: HashMap::new(),
            enter_inputs: HashMap::new(),
            registrations: BTreeMap::new(),
            registration_ids: BTreeMap::new(),
            cache: Tsp2VerifiedProofCache::new(cache_capacity),
        }
    }

    /// Admits one parsed artifact: the anchor is the state it names, `current` the node's head.
    pub fn admit_artifact<R: Tsp2NullifierSetNodeReader>(
        &mut self,
        verifier: &Tsp2Verifier,
        profile: Tsp2Profile,
        artifact: Tsp2ParsedArtifact,
        anchor: &Tsp2ChainState,
        current: &Tsp2ChainState,
        reader: &R,
    ) -> Result<Hash384, Tsp2PoolError> {
        let instance = artifact.instance(profile, anchor)?;
        let frame = artifact.into_frame();
        self.admit(verifier, instance, frame, &current.nullifier_set(), reader)
    }

    /// Admits one ENTER once its cheap checks and then its proof, signatures and inputs passed.
    /// `inputs` is the node's finalized transparent state.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_enter(
        &mut self,
        verifier: &Tsp2Verifier,
        profile: Tsp2Profile,
        frame: Tsp2EnterFrame,
        anchor: &Tsp2ChainState,
        rules: PaymentRules,
        inputs: &impl Tsp2TransparentInputs,
    ) -> Result<Hash384, Tsp2PoolError> {
        let digest = frame.statement().digest();
        if self.contains(digest) {
            return Err(Tsp2PoolError::Known);
        }
        if frame
            .inputs()
            .body()
            .inputs()
            .iter()
            .any(|input| self.enter_inputs.contains_key(input))
        {
            return Err(Tsp2PoolError::InputInPool);
        }
        self.check_budget(frame.canonical_bytes().len() as u64)?;
        let enter = Tsp2AdmittedEnter::admit(frame, verifier, profile, anchor, rules, inputs)?;
        let bytes = enter.frame_bytes().len() as u64;
        for input in enter.inputs() {
            self.enter_inputs.insert(*input, digest);
        }
        let sequence = self.next();
        self.bytes += bytes;
        self.enters.insert(
            digest,
            Pooled {
                statement: enter,
                sequence,
                bytes,
            },
        );
        Ok(digest)
    }

    /// Admits one EXIT once its cheap checks and then its proof passed. `current` is the node's
    /// head, whose nullifier set may be newer than the statement's anchor.
    pub fn admit_exit<R: Tsp2NullifierSetNodeReader>(
        &mut self,
        verifier: &Tsp2Verifier,
        profile: Tsp2Profile,
        frame: Tsp2ExitFrame,
        anchor: &Tsp2ChainState,
        current: &Tsp2ChainState,
        reader: &R,
    ) -> Result<Hash384, Tsp2PoolError> {
        let digest = frame.statement().digest();
        if self.contains(digest) {
            return Err(Tsp2PoolError::Known);
        }
        self.check_nullifiers(
            frame.statement().nullifiers(),
            &current.nullifier_set(),
            reader,
        )?;
        self.check_budget(frame.canonical_bytes().len() as u64)?;
        let exit = Tsp2AdmittedExit::admit(frame, verifier, profile, anchor)?;
        let bytes = exit.frame_bytes().len() as u64;
        for nullifier in exit.nullifiers() {
            self.spenders.insert(*nullifier, digest);
        }
        let sequence = self.next();
        self.bytes += bytes;
        self.exits.insert(
            digest,
            Pooled {
                statement: exit,
                sequence,
                bytes,
            },
        );
        Ok(digest)
    }

    /// Admits an atomic owner authorization and sponsor-funded registration.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_funded_registration<R: Tsp2RecipientRegistryNodeReader>(
        &mut self,
        frame: Tsp2RegistrationFrame,
        rules: PaymentRules,
        height: u64,
        current: &Tsp2ChainState,
        reader: &R,
        inputs: &impl Tsp2TransparentInputs,
    ) -> Result<SpendLock, Tsp2PoolError> {
        let owner = frame.authorization().owner();
        if self.registrations.contains_key(&owner) {
            return Err(Tsp2PoolError::Known);
        }
        if current
            .recipient(reader, owner)
            .map_err(|error| Tsp2PoolError::RegistryState(error.to_string()))?
            .is_some()
        {
            return Err(Tsp2PoolError::Registered);
        }
        if self.registrations.len() >= self.limits.max_registrations {
            return Err(Tsp2PoolError::Full);
        }
        let bytes = frame.canonical_bytes().len() as u64;
        if self.bytes.saturating_add(bytes) > self.limits.max_bytes {
            return Err(Tsp2PoolError::Full);
        }
        if frame
            .funding()
            .body()
            .inputs()
            .iter()
            .any(|input| self.enter_inputs.contains_key(input))
        {
            return Err(Tsp2PoolError::InputInPool);
        }
        let registration = Tsp2AdmittedRegistration::admit_funded(
            frame,
            current.head().chain_id(),
            current.head().params_hash(),
            rules,
            height,
            inputs,
        )
        .map_err(|error| Tsp2PoolError::Registration(error.to_string()))?;
        let sequence = self.next();
        for input in registration.inputs() {
            self.enter_inputs.insert(*input, registration.id());
        }
        self.bytes += bytes;
        self.registration_ids.insert(registration.id(), owner);
        self.registrations.insert(
            owner,
            Pooled {
                statement: registration,
                sequence,
                bytes,
            },
        );
        Ok(owner)
    }

    pub fn contains(&self, statement_digest: Hash384) -> bool {
        self.transfers.contains_key(&statement_digest)
            || self.enters.contains_key(&statement_digest)
            || self.exits.contains_key(&statement_digest)
    }

    pub fn get(&self, statement_digest: Hash384) -> Option<&Tsp2AdmittedTransfer> {
        self.transfers
            .get(&statement_digest)
            .map(|pooled| &pooled.statement)
    }

    pub fn enter(&self, statement_digest: Hash384) -> Option<&Tsp2AdmittedEnter> {
        self.enters
            .get(&statement_digest)
            .map(|pooled| &pooled.statement)
    }

    pub fn exit(&self, statement_digest: Hash384) -> Option<&Tsp2AdmittedExit> {
        self.exits
            .get(&statement_digest)
            .map(|pooled| &pooled.statement)
    }

    /// The transfers a proposer takes for the cut at `height`, oldest first: up to `maximum`, valid
    /// at that height and unspent in `current`.
    pub fn select_for_cut<R: Tsp2NullifierSetNodeReader>(
        &self,
        height: u64,
        maximum: usize,
        current: &Tsp2ChainState,
        reader: &R,
    ) -> Result<Vec<&Tsp2AdmittedTransfer>, Tsp2PoolError> {
        Ok(self
            .select_statements_for_cut(height, maximum, current, reader, |_| false, |_| true)?
            .transfers)
    }

    /// The statements a proposer takes for the cut at `height`, oldest first across every class:
    /// up to `maximum`, valid at that height, unspent in `current`, and for an ENTER only if every
    /// input is `unspent` after the cut's transparent work. Only digests that are `eligible` count:
    /// what the proposer leaves out is its own choice, which no voter checks.
    pub fn select_statements_for_cut<R: Tsp2NullifierSetNodeReader>(
        &self,
        height: u64,
        maximum: usize,
        current: &Tsp2ChainState,
        reader: &R,
        unspent: impl Fn(OutPoint) -> bool,
        eligible: impl Fn(Hash384) -> bool,
    ) -> Result<Tsp2CutSelection<'_>, Tsp2PoolError> {
        enum Candidate<'a> {
            Transfer(&'a Tsp2AdmittedTransfer),
            Enter(&'a Tsp2AdmittedEnter),
            Exit(&'a Tsp2AdmittedExit),
        }
        let mut candidates: Vec<(u64, Candidate<'_>)> = self
            .transfers
            .values()
            .map(|pooled| (pooled.sequence, Candidate::Transfer(&pooled.statement)))
            .chain(
                self.enters
                    .values()
                    .map(|pooled| (pooled.sequence, Candidate::Enter(&pooled.statement))),
            )
            .chain(
                self.exits
                    .values()
                    .map(|pooled| (pooled.sequence, Candidate::Exit(&pooled.statement))),
            )
            .collect();
        candidates.sort_unstable_by_key(|(sequence, _)| *sequence);
        let set = current.nullifier_set();
        // Execute each statement under the predecessor's rules.
        let rules = current.head().rules();
        let executable =
            |made: crate::RuleSetId, valid_from: u64, valid_until: u64, anchor: u64| {
                made == rules && valid_from <= height && height <= valid_until && anchor < height
            };
        let mut selection = Tsp2CutSelection {
            transfers: Vec::new(),
            enters: Vec::new(),
            exits: Vec::new(),
        };
        for (_, candidate) in candidates {
            if selection.len() == maximum {
                break;
            }
            match candidate {
                Candidate::Transfer(transfer) => {
                    if eligible(transfer.statement_digest())
                        && executable(
                            transfer.rules(),
                            transfer.valid_from_height(),
                            transfer.valid_until_height(),
                            transfer.anchor_height(),
                        )
                        && !any_final(&set, reader, &transfer.nullifiers())?
                    {
                        selection.transfers.push(transfer);
                    }
                }
                Candidate::Enter(enter) => {
                    let prefix = enter.statement().prefix();
                    if eligible(enter.statement().digest())
                        && executable(
                            prefix.rules(),
                            prefix.valid_from_height,
                            prefix.valid_until_height,
                            prefix.anchor.height(),
                        )
                        && enter.inputs().iter().all(|input| unspent(*input))
                    {
                        selection.enters.push(enter);
                    }
                }
                Candidate::Exit(exit) => {
                    let prefix = exit.statement().prefix();
                    if eligible(exit.statement().digest())
                        && executable(
                            prefix.rules(),
                            prefix.valid_from_height,
                            prefix.valid_until_height,
                            prefix.anchor.height(),
                        )
                        && !any_final(&set, reader, exit.nullifiers())?
                    {
                        selection.exits.push(exit);
                    }
                }
            }
        }
        Ok(selection)
    }

    /// The registrations a proposer takes for one cut, oldest first: up to `maximum` that are
    /// `eligible` and whose owner has no record at `current`.
    #[allow(clippy::too_many_arguments)]
    pub fn select_registrations<R: Tsp2RecipientRegistryNodeReader>(
        &self,
        maximum: usize,
        height: u64,
        payments: PaymentRules,
        current: &Tsp2ChainState,
        reader: &R,
        eligible: impl Fn(Hash384) -> bool,
        unspent: impl Fn(OutPoint) -> bool,
    ) -> Result<Vec<&Tsp2AdmittedRegistration>, Tsp2PoolError> {
        let mut pooled: Vec<(&SpendLock, &Pooled<Tsp2AdmittedRegistration>)> =
            self.registrations.iter().collect();
        pooled.sort_unstable_by_key(|(_, entry)| entry.sequence);
        let mut selected = Vec::new();
        for (owner, entry) in pooled {
            if selected.len() == maximum {
                break;
            }
            if !entry.statement.runs_with(payments)
                || entry.statement.rules_hash() != current.head().params_hash()
                || !eligible(entry.statement.id())
                || height < entry.statement.valid_from_height()
                || height > entry.statement.valid_until_height()
                || !entry.statement.inputs().iter().all(|input| unspent(*input))
            {
                continue;
            }
            let registered = current
                .recipient(reader, *owner)
                .map_err(|error| Tsp2PoolError::RegistryState(error.to_string()))?
                .is_some();
            if !registered {
                selected.push(&entry.statement);
            }
        }
        Ok(selected)
    }

    /// The items a proposal names, each already verified by this node. The cut that takes them
    /// still checks everything it executes; the error names what the node lacks.
    pub fn named_items(&self, items: &Tsp2CutItems) -> Result<Tsp2PooledItems<'_>, Tsp2PoolError> {
        let mut missing_registrations = Vec::new();
        let mut registrations = Vec::with_capacity(items.registrations().len());
        for id in items.registrations() {
            match self
                .registration_ids
                .get(id)
                .and_then(|owner| self.registrations.get(owner))
            {
                Some(pooled) => registrations.push(&pooled.statement),
                None => missing_registrations.push(*id),
            }
        }
        let mut missing_statements = Vec::new();
        let mut statements = Tsp2CutSelection {
            transfers: Vec::new(),
            enters: Vec::new(),
            exits: Vec::new(),
        };
        for id in items.statements() {
            let held = match id.class {
                Tsp2StatementClass::Transfer => self
                    .get(id.digest)
                    .map(|transfer| statements.transfers.push(transfer)),
                Tsp2StatementClass::Enter => self
                    .enter(id.digest)
                    .map(|enter| statements.enters.push(enter)),
                Tsp2StatementClass::Exit => {
                    self.exit(id.digest).map(|exit| statements.exits.push(exit))
                }
            };
            if held.is_none() {
                missing_statements.push(*id);
            }
        }
        if !missing_registrations.is_empty() || !missing_statements.is_empty() {
            let missing = Tsp2CutItems::new(missing_registrations, missing_statements)
                .map_err(|error| Tsp2PoolError::Items(error.to_string()))?;
            return Err(Tsp2PoolError::Missing(missing));
        }
        Ok(Tsp2PooledItems {
            registrations,
            statements,
        })
    }
}
