use super::*;
use crate::capsule::witness::TSP2_CAPSULE_DIGEST_DOMAIN;
use crate::hash::sha384::{NoteLeafWitness, note_membership_root_reference};

pub(super) mod vectors;
pub(in crate::relation::source_leaf) use vectors::*;
mod circuit;
