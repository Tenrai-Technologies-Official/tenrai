//! The constraint system of a private transaction.

// Fixed active rows of the direct AIR path.
pub(crate) mod air_layout;
pub(crate) mod anchor;
pub(crate) mod enter;
pub(crate) mod exit;
pub(crate) mod full;
pub(crate) mod grammar;
// A membership segment of eight levels: path nodes and direction bits stay behind blinded link
// commitments.
pub(crate) mod merkle_limbs;
pub(crate) mod merkle_segment_leaf;
// Output note opening and note commitment.
pub(crate) mod output_note_opening;
// Recipient membership, bounded K-PKE and the capsule AEAD in one context, on the same handles.
pub(crate) mod output_recipient_capsule;
// The recipient record and its membership in the record log, from the handles of a note opening.
pub(crate) mod output_recipient_membership;
// Verifier-owned statement and nullifier bytes and their routes into the SHA payloads.
pub(crate) mod public_boundary;
// One context with statement boundary, source paths, outputs, balance and anchor.
pub(crate) mod segmented;
// The spend of one source note.
pub(crate) mod source_leaf;
