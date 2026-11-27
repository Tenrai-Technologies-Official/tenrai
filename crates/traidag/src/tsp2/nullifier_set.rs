//! The permanent set of public nullifiers. A spent note appears here only by its nullifier, never
//! by its leaf index or an arena cell reference.

use std::sync::OnceLock;

use super::Tsp2NoteNullifier;
use crate::patricia::{
    Key, MapError, MapValue, OverlayLimits, PatriciaConfig, PatriciaOverlay, StateMap, StateUpdate,
};
#[cfg(test)]
use crate::patricia::{ValidationLimits, WalkError, WalkLimits};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use thiserror::Error;

/// Domain for the isolated TSP-2 public-nullifier Patricia map.
pub const TSP2_NULLIFIER_SET_MAP_DOMAIN: &[u8] = b"TRAI_TSP2_NULLIFIER_SET_MAP_V4";
/// Domain for a Patricia key derived from one public note nullifier.
pub const TSP2_NULLIFIER_SET_KEY_DOMAIN: &[u8] = b"TRAI_TSP2_NULLIFIER_SET_KEY_V4";
/// Domain for the immutable TSP-2 nullifier-set layout descriptor.
pub const TSP2_NULLIFIER_SET_DESCRIPTOR_DOMAIN: &[u8] = b"TRAI_TSP2_NULLIFIER_SET_DESCRIPTOR_V4";
/// Canonical grammar for the permanent-nullifier set.
pub const TSP2_NULLIFIER_SET_DESCRIPTOR: &[u8] = b"TSP2-NULLIFIER-SET-DESCRIPTOR\x00\
descriptor_version:u16be=1\x00\
map:patricia\x00\
map_domain:TRAI_TSP2_NULLIFIER_SET_MAP_V4\x00\
key:sha384(TRAI_TSP2_NULLIFIER_SET_KEY_V4,typed_note_nullifier_hash384)\x00\
value:exact_marker_u8=1,subtotal_u128=0\x00\
updates:insert-only,permanent,no-remove\x00\
proof:fixed_patricia_configuration\x00\
activation:rules_with_private_transfers\x00";
/// Canonical marker stored for every spent nullifier.
pub const TSP2_NULLIFIER_SET_MARKER: [u8; 1] = [1];
/// Fixed byte width of every nullifier-set leaf value.
pub const TSP2_NULLIFIER_SET_VALUE_BYTES: usize = TSP2_NULLIFIER_SET_MARKER.len();
/// Fixed staging budget for one private-note spend.
pub const TSP2_NULLIFIER_SET_SINGLE_INSERT_LIMITS: Tsp2NullifierSetOverlayLimits =
    Tsp2NullifierSetOverlayLimits {
        max_nodes: 1_024,
        max_changes: 1,
    };

/// Independent map configuration. It is not in `CONSENSUS_MAPS`.
pub const TSP2_NULLIFIER_SET_MAP_CONFIG: PatriciaConfig = PatriciaConfig::new(
    TSP2_NULLIFIER_SET_MAP_DOMAIN,
    TSP2_NULLIFIER_SET_VALUE_BYTES as u32,
);
/// Maximum encoded size of one bounded nullifier-set proof.
#[cfg(test)]
pub const MAX_TSP2_NULLIFIER_SET_PROOF_BYTES: usize =
    TSP2_NULLIFIER_SET_MAP_CONFIG.max_proof_bytes();

/// Returns the stable fingerprint of the TSP-2 nullifier-set grammar.
pub fn tsp2_nullifier_set_descriptor_digest() -> Hash384 {
    static DIGEST: OnceLock<Hash384> = OnceLock::new();
    *DIGEST.get_or_init(|| {
        sha384_domain_hash(
            TSP2_NULLIFIER_SET_DESCRIPTOR_DOMAIN,
            &[TSP2_NULLIFIER_SET_DESCRIPTOR],
        )
    })
}

pub use crate::patricia::NodeReader as Tsp2NullifierSetNodeReader;
#[cfg(test)]
pub use crate::patricia::{
    MemoryNodeStore as Tsp2NullifierSetMemoryNodeStore, Proof as Tsp2NullifierSetProof,
};

pub type Tsp2NullifierSetOverlayLimits = OverlayLimits;

/// A sparse, permanent set of public nullifiers of private transfers.
///
/// There is no remove operation. Once a transfer consumes a note, its nullifier
/// must remain committed forever.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2NullifierSet {
    map: StateMap,
}

impl Tsp2NullifierSet {
    /// Returns the canonical empty set.
    pub fn empty() -> Self {
        Self {
            map: StateMap::new(TSP2_NULLIFIER_SET_MAP_CONFIG),
        }
    }

    /// Reopens the map at an already authenticated TSP-2 nullifier root.
    ///
    /// Callers must obtain `root` from the certified TSP-2 extension; this type
    /// cannot authenticate an arbitrary peer-supplied root by itself.
    pub fn from_root(root: Hash384) -> Self {
        Self {
            map: StateMap::from_root(TSP2_NULLIFIER_SET_MAP_CONFIG, root),
        }
    }

    /// Returns the authenticated root of the permanent nullifier set.
    pub const fn root(&self) -> Hash384 {
        self.map.root()
    }

    /// Checks whether a public nullifier is already permanently present.
    pub fn contains<R: Tsp2NullifierSetNodeReader>(
        &self,
        reader: &R,
        nullifier: Tsp2NoteNullifier,
    ) -> Result<bool, Tsp2NullifierSetError> {
        self.map
            .get(reader, map_key(nullifier)?)?
            .map(|value| decode_marker_value(&value).map(|_| true))
            .transpose()
            .map(|present| present.unwrap_or(false))
    }

    /// Stages exactly one permanent nullifier insertion.
    ///
    /// Active execution must use the same root-bound update in the single
    /// atomic install that applies all other verified TSP-2 effects.
    #[cfg(test)]
    pub fn insert<R: Tsp2NullifierSetNodeReader>(
        &self,
        reader: &R,
        nullifier: Tsp2NoteNullifier,
    ) -> Result<Tsp2NullifierSetUpdate, Tsp2NullifierSetError> {
        let mut overlay = self.overlay(reader, TSP2_NULLIFIER_SET_SINGLE_INSERT_LIMITS)?;
        overlay.insert(nullifier)?;
        overlay.finish()
    }

    /// Opens a bounded overlay for one canonical batch of insertions.
    pub fn overlay<'a, R: Tsp2NullifierSetNodeReader>(
        &'a self,
        reader: &'a R,
        limits: Tsp2NullifierSetOverlayLimits,
    ) -> Result<Tsp2NullifierSetOverlay<'a, R>, Tsp2NullifierSetError> {
        Ok(Tsp2NullifierSetOverlay {
            inner: self.map.overlay_with_limits(reader, limits)?,
        })
    }

    /// Applies a root-bound, insert-only update without persisting staged nodes.
    #[cfg(test)]
    pub fn apply(&self, update: &Tsp2NullifierSetUpdate) -> Result<Self, Tsp2NullifierSetError> {
        Ok(Self {
            map: self.map.apply(&update.inner)?,
        })
    }

    /// Applies an update and writes its validated Patricia nodes to memory.
    #[cfg(test)]
    pub fn apply_to_memory_store(
        &self,
        store: &mut Tsp2NullifierSetMemoryNodeStore,
        update: &Tsp2NullifierSetUpdate,
    ) -> Result<Self, Tsp2NullifierSetError> {
        let next = self.apply(update)?;
        store.apply(&self.map, update.inner.clone())?;
        Ok(next)
    }

    /// Checks Patricia structure under caller-provided bounded walk limits.
    #[cfg(test)]
    pub fn validate_structure<R: Tsp2NullifierSetNodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), Tsp2NullifierSetError> {
        self.map.validate(reader, limits)?;
        Ok(())
    }

    /// What every leaf of this map must hold.
    pub(crate) fn check_leaf(value: &MapValue) -> Result<(), Tsp2NullifierSetError> {
        decode_marker_value(value)
    }

    /// Checks that every reachable leaf holds the marker and zero subtotal.
    #[cfg(test)]
    pub fn validate_values<R: Tsp2NullifierSetNodeReader>(
        &self,
        reader: &R,
        limits: ValidationLimits,
    ) -> Result<(), Tsp2NullifierSetError> {
        let result = self.map.visit_leaves(
            reader,
            WalkLimits::new(limits.max_nodes, limits.max_nodes),
            |_, value| decode_marker_value(value).map(|_| ()),
        );
        match result {
            Ok(_) => Ok(()),
            Err(WalkError::Map(error)) => Err(error.into()),
            Err(WalkError::Visitor(error)) => Err(error),
        }
    }

    /// Produces one bounded membership or absence proof for a nullifier.
    #[cfg(test)]
    pub fn prove<R: Tsp2NullifierSetNodeReader>(
        &self,
        reader: &R,
        nullifier: Tsp2NoteNullifier,
    ) -> Result<Tsp2NullifierSetProof, Tsp2NullifierSetError> {
        Ok(self.map.prove(reader, map_key(nullifier)?)?)
    }

    /// Encodes a proof using this map's fixed configuration.
    #[cfg(test)]
    pub fn encode_proof(proof: &Tsp2NullifierSetProof) -> Vec<u8> {
        proof.encode()
    }

    /// Decodes a proof without accepting sender-controlled bounds.
    #[cfg(test)]
    pub fn decode_proof(bytes: &[u8]) -> Result<Tsp2NullifierSetProof, Tsp2NullifierSetError> {
        Ok(Tsp2NullifierSetProof::decode(
            bytes,
            TSP2_NULLIFIER_SET_MAP_CONFIG,
        )?)
    }

    /// Verifies that this root contains the permanent nullifier marker.
    #[cfg(test)]
    pub fn verify_membership(
        &self,
        nullifier: Tsp2NoteNullifier,
        proof: &Tsp2NullifierSetProof,
    ) -> Result<(), Tsp2NullifierSetError> {
        let subtotal =
            self.map
                .verify(map_key(nullifier)?, Some(&TSP2_NULLIFIER_SET_MARKER), proof)?;
        if subtotal != 0 {
            return Err(Tsp2NullifierSetError::MarkerValue);
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn verify_absence(
        &self,
        nullifier: Tsp2NoteNullifier,
        proof: &Tsp2NullifierSetProof,
    ) -> Result<(), Tsp2NullifierSetError> {
        let subtotal = self.map.verify(map_key(nullifier)?, None, proof)?;
        if subtotal != 0 {
            return Err(Tsp2NullifierSetError::MarkerValue);
        }
        Ok(())
    }

    /// Decodes and verifies a nullifier membership proof.
    #[cfg(test)]
    pub fn verify_membership_bytes(
        &self,
        nullifier: Tsp2NoteNullifier,
        proof_bytes: &[u8],
    ) -> Result<(), Tsp2NullifierSetError> {
        let proof = Self::decode_proof(proof_bytes)?;
        self.verify_membership(nullifier, &proof)
    }

    /// Decodes and verifies a nullifier absence proof.
    #[cfg(test)]
    pub fn verify_absence_bytes(
        &self,
        nullifier: Tsp2NoteNullifier,
        proof_bytes: &[u8],
    ) -> Result<(), Tsp2NullifierSetError> {
        let proof = Self::decode_proof(proof_bytes)?;
        self.verify_absence(nullifier, &proof)
    }
}

impl Default for Tsp2NullifierSet {
    fn default() -> Self {
        Self::empty()
    }
}

/// One bounded, insert-only overlay over the TSP-2 nullifier set.
pub struct Tsp2NullifierSetOverlay<'a, R: Tsp2NullifierSetNodeReader> {
    inner: PatriciaOverlay<'a, R>,
}

impl<R: Tsp2NullifierSetNodeReader> Tsp2NullifierSetOverlay<'_, R> {
    /// Inserts a nullifier exactly once. Any existing value, including the
    /// same marker staged in this overlay, is a deterministic double spend.
    pub fn insert(&mut self, nullifier: Tsp2NoteNullifier) -> Result<(), Tsp2NullifierSetError> {
        let key = map_key(nullifier)?;
        if let Some(existing) = self.inner.get(key)? {
            decode_marker_value(&existing)?;
            return Err(Tsp2NullifierSetError::AlreadySpent);
        }
        self.inner.insert(key, marker_value())?;
        Ok(())
    }

    pub fn finish(self) -> Result<Tsp2NullifierSetUpdate, Tsp2NullifierSetError> {
        Ok(Tsp2NullifierSetUpdate {
            inner: self.inner.finish()?,
        })
    }
}

/// One root-bound insert-only nullifier-set update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tsp2NullifierSetUpdate {
    inner: StateUpdate,
}

impl Tsp2NullifierSetUpdate {
    #[cfg(test)]
    pub const fn base_root(&self) -> Hash384 {
        self.inner.base_root()
    }

    pub const fn root(&self) -> Hash384 {
        self.inner.root()
    }

    /// Streams only the validated content-addressed nodes required by one atomic installer.
    pub(crate) fn storage_nodes(&self) -> impl Iterator<Item = (Hash384, &[u8])> {
        self.inner.nodes()
    }
}

/// Computes the domain-separated Patricia key for a typed public nullifier.
pub fn tsp2_nullifier_set_map_key(nullifier: Tsp2NoteNullifier) -> Hash384 {
    sha384_domain_hash(
        TSP2_NULLIFIER_SET_KEY_DOMAIN,
        &[nullifier.as_hash384().as_bytes()],
    )
}

fn map_key(nullifier: Tsp2NoteNullifier) -> Result<Key, Tsp2NullifierSetError> {
    Ok(*tsp2_nullifier_set_map_key(nullifier).as_bytes())
}

fn marker_value() -> MapValue {
    MapValue::new(TSP2_NULLIFIER_SET_MARKER.to_vec(), 0)
}

fn decode_marker_value(value: &MapValue) -> Result<(), Tsp2NullifierSetError> {
    if value.bytes() != TSP2_NULLIFIER_SET_MARKER || value.subtotal() != 0 {
        return Err(Tsp2NullifierSetError::MarkerValue);
    }
    Ok(())
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum Tsp2NullifierSetError {
    #[error("a TSP-2 private note nullifier is already spent")]
    AlreadySpent,
    #[error("a TSP-2 nullifier-set leaf is not the canonical marker")]
    MarkerValue,
    #[error(transparent)]
    StateMap(#[from] MapError),
}

#[cfg(test)]
mod tests;
