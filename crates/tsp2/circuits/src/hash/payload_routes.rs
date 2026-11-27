//! Byte routes of the private SHA-384 payloads. A fixed route grammar keeps a prover from choosing
//! its own list of hash inputs.

use crate::{
    hash::sha384::SHA384_DIGEST_BYTES,
    hash::sha384_batch::{
        SHA512_BLOCK_BYTES, SHA512_ROUNDS, Sha384BatchCall, Sha384BatchCallKind, Sha384BatchPlan,
    },
    relation::air_layout::FullRelationDirectAirLayout,
};

const SHA512_PADDING_PREFIX: usize = 112;

/// The actual relation-cell trace and the tagged copy/permutation argument do not exist yet. This
/// is **not** a semantic producer ID: a later relation must introduce and prove that mapping. It
/// only fixes the SHA consumer location now, so neither a caller nor a prover can later choose a
/// different byte grammar for the same TSP-2 SHA call.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) struct UnresolvedRelationPayloadLocation {
    pub(crate) consumer_selector: u16,
    pub(crate) part: u16,
    pub(crate) byte: u32,
}

/// Static source class for a padded SHA-512 byte. `Self::Fixed` carries a constant.
/// A copy constraint binds each private source to its SHA input position.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) enum ByteOrigin {
    /// Canonical domain framing or SHA-512 padding reconstructed from the
    /// immutable TSP-2 plan.
    Fixed(u8),
    UnresolvedRelationCell(UnresolvedRelationPayloadLocation),
    /// A byte copied from the completed SHA-384 digest of an earlier fixed
    /// call.  Its producer ordinal is part of the static route.
    CallDigest {
        producer_call_ordinal: u16,
        byte: u8,
    },
    /// The current public boundary exposes only its digest, so this route is not proof-bound until
    /// that decoder/public table exists.
    PublicStatement {
        byte: u16,
    },
    /// A byte of one verifier-owned ordered public nullifier.
    PublicNullifier {
        source: u8,
        byte: u8,
    },
}

impl ByteOrigin {
    pub(crate) const fn is_fixed(self) -> bool {
        matches!(self, Self::Fixed(_))
    }
}

/// Locate a byte in `W[0..16]`. SHA-512 parses big-endian words and the direct
/// trace stores little-endian limbs.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) struct CanonicalShaByteRoute {
    pub(crate) call_ordinal: u16,
    pub(crate) compression_block: u16,
    pub(crate) block_byte: u8,
    pub(crate) round_row: usize,
    pub(crate) schedule_le_byte: u8,
    /// Offset in the unpadded domain-hash preimage, if this is not padding.
    pub(crate) preimage_offset: Option<usize>,
    /// Source part and byte offset for payload bytes. Framing and padding have no part locator.
    pub(crate) part: Option<u16>,
    pub(crate) part_offset: Option<u32>,
    pub(crate) origin: ByteOrigin,
}

impl CanonicalShaByteRoute {
    pub(crate) const fn is_payload(&self) -> bool {
        !self.origin.is_fixed()
    }
}

/// One complete canonical map for all TSP-2 SHA-384 call bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CanonicalShaPayloadRoutes {
    active_round_rows: usize,
    routes: Vec<CanonicalShaByteRoute>,
}

impl CanonicalShaPayloadRoutes {
    /// Reconstructs the routes entirely from the immutable fixed TSP-2 plan and layout.
    pub(crate) fn fixed() -> Result<Self, String> {
        let layout = FullRelationDirectAirLayout::fixed()
            .map_err(|error| format!("cannot reconstruct fixed payload layout: {error:?}"))?;
        layout
            .validate()
            .map_err(|error| format!("fixed payload layout is invalid: {error:?}"))?;

        let schema = Self {
            active_round_rows: layout.active_row_count(),
            routes: canonical_routes_for_layout(&layout)?,
        };
        schema.validate()?;
        Ok(schema)
    }

    pub(crate) fn routes(&self) -> &[CanonicalShaByteRoute] {
        &self.routes
    }

    pub(crate) fn payload_routes(&self) -> impl Iterator<Item = &CanonicalShaByteRoute> {
        self.routes.iter().filter(|route| route.is_payload())
    }

    pub(crate) const fn active_round_rows(&self) -> usize {
        self.active_round_rows
    }

    /// Revalidates every route by rebuilding the immutable TSP-2 plan and row layout. Vector
    /// equality is wanted: it detects a gap, duplicate, reordered byte, changed origin,
    /// out-of-range coordinate, cross-call/block route, or padded-tail reference without relying on
    /// any host witness values.
    pub(crate) fn validate(&self) -> Result<(), String> {
        let layout = FullRelationDirectAirLayout::fixed()
            .map_err(|error| format!("cannot reconstruct fixed payload layout: {error:?}"))?;
        layout
            .validate()
            .map_err(|error| format!("fixed payload layout is invalid: {error:?}"))?;
        if self.active_round_rows != layout.active_row_count() {
            return Err("payload route schema has a noncanonical active-row count".into());
        }

        let expected = canonical_routes_for_layout(&layout)?;
        if self.routes != expected {
            return Err("payload route schema differs from the fixed TSP-2 plan and layout".into());
        }
        Ok(())
    }
}

/// Builds the sole insertion-ordered route vector. The loops are call ordinal, then framing/part
/// ordinal, then byte ordinal; no hash table, caller list, time source, or platform-specific
/// enumeration participates.
fn canonical_routes_for_layout(
    layout: &FullRelationDirectAirLayout,
) -> Result<Vec<CanonicalShaByteRoute>, String> {
    let expected_capacity = layout
        .plan()
        .compression_block_count()
        .checked_mul(SHA512_BLOCK_BYTES)
        .ok_or_else(|| "fixed payload route count overflows".to_owned())?;
    let mut routes = Vec::new();
    routes
        .try_reserve_exact(expected_capacity)
        .map_err(|_| "cannot reserve fixed payload routes".to_owned())?;
    for (expected_ordinal, call) in layout.plan().calls().iter().enumerate() {
        if call.ordinal
            != u16::try_from(expected_ordinal)
                .map_err(|_| "fixed TSP-2 call ordinal does not fit u16")?
        {
            return Err("fixed TSP-2 plan call ordinals are not canonical".into());
        }
        append_call_routes(&mut routes, layout, call)?;
    }
    if routes.len() != expected_capacity {
        return Err("fixed TSP-2 route builder did not cover every padded byte".into());
    }
    Ok(routes)
}

fn append_call_routes(
    routes: &mut Vec<CanonicalShaByteRoute>,
    layout: &FullRelationDirectAirLayout,
    call: &Sha384BatchCall,
) -> Result<(), String> {
    let mut preimage_offset = 0_usize;
    let mut padded_offset = 0_usize;

    for byte in u16::try_from(call.domain.len())
        .map_err(|_| "fixed TSP-2 domain length does not fit u16")?
        .to_be_bytes()
    {
        append_fixed_preimage_byte(
            routes,
            layout,
            call,
            &mut padded_offset,
            &mut preimage_offset,
            byte,
        )?;
    }
    for &byte in call.domain {
        append_fixed_preimage_byte(
            routes,
            layout,
            call,
            &mut padded_offset,
            &mut preimage_offset,
            byte,
        )?;
    }
    for byte in u64::try_from(call.part_lengths.len())
        .map_err(|_| "fixed TSP-2 part count does not fit u64")?
        .to_be_bytes()
    {
        append_fixed_preimage_byte(
            routes,
            layout,
            call,
            &mut padded_offset,
            &mut preimage_offset,
            byte,
        )?;
    }
    for (part, &length) in call.part_lengths.iter().enumerate() {
        for byte in u64::try_from(length)
            .map_err(|_| "fixed TSP-2 part length does not fit u64")?
            .to_be_bytes()
        {
            append_fixed_preimage_byte(
                routes,
                layout,
                call,
                &mut padded_offset,
                &mut preimage_offset,
                byte,
            )?;
        }
        for part_offset in 0..length {
            append_payload_preimage_byte(
                routes,
                layout,
                call,
                &mut padded_offset,
                &mut preimage_offset,
                part,
                part_offset,
            )?;
        }
    }
    if preimage_offset != call.preimage_bytes {
        return Err(format!(
            "call {} framing has {preimage_offset} bytes, expected {}",
            call.ordinal, call.preimage_bytes
        ));
    }

    push_route(
        routes,
        layout,
        call,
        padded_offset,
        None,
        None,
        None,
        ByteOrigin::Fixed(0x80),
    )?;
    padded_offset += 1;
    let zero_bytes = (SHA512_PADDING_PREFIX + SHA512_BLOCK_BYTES
        - (padded_offset % SHA512_BLOCK_BYTES))
        % SHA512_BLOCK_BYTES;
    for _ in 0..zero_bytes {
        push_route(
            routes,
            layout,
            call,
            padded_offset,
            None,
            None,
            None,
            ByteOrigin::Fixed(0),
        )?;
        padded_offset += 1;
    }
    let bit_length = u128::try_from(call.preimage_bytes)
        .map_err(|_| "fixed TSP-2 preimage length does not fit u128")?
        .checked_mul(8)
        .ok_or_else(|| "fixed TSP-2 SHA-512 bit length overflows".to_owned())?;
    for byte in bit_length.to_be_bytes() {
        push_route(
            routes,
            layout,
            call,
            padded_offset,
            None,
            None,
            None,
            ByteOrigin::Fixed(byte),
        )?;
        padded_offset += 1;
    }

    let expected_padded = usize::from(call.compression_blocks)
        .checked_mul(SHA512_BLOCK_BYTES)
        .ok_or_else(|| "fixed TSP-2 padded call width overflows".to_owned())?;
    if padded_offset != expected_padded {
        return Err(format!(
            "call {} padded width is {padded_offset}, expected {expected_padded}",
            call.ordinal
        ));
    }
    Ok(())
}

fn append_fixed_preimage_byte(
    routes: &mut Vec<CanonicalShaByteRoute>,
    layout: &FullRelationDirectAirLayout,
    call: &Sha384BatchCall,
    padded_offset: &mut usize,
    preimage_offset: &mut usize,
    value: u8,
) -> Result<(), String> {
    push_route(
        routes,
        layout,
        call,
        *padded_offset,
        Some(*preimage_offset),
        None,
        None,
        ByteOrigin::Fixed(value),
    )?;
    *preimage_offset = preimage_offset
        .checked_add(1)
        .ok_or_else(|| "fixed TSP-2 preimage offset overflows".to_owned())?;
    *padded_offset = padded_offset
        .checked_add(1)
        .ok_or_else(|| "fixed TSP-2 padded offset overflows".to_owned())?;
    Ok(())
}

fn append_payload_preimage_byte(
    routes: &mut Vec<CanonicalShaByteRoute>,
    layout: &FullRelationDirectAirLayout,
    call: &Sha384BatchCall,
    padded_offset: &mut usize,
    preimage_offset: &mut usize,
    part: usize,
    part_offset: usize,
) -> Result<(), String> {
    let origin = payload_origin(layout.plan(), call, part, part_offset)?;
    push_route(
        routes,
        layout,
        call,
        *padded_offset,
        Some(*preimage_offset),
        Some(u16::try_from(part).map_err(|_| "fixed TSP-2 part index does not fit u16")?),
        Some(
            u32::try_from(part_offset)
                .map_err(|_| "fixed TSP-2 part byte offset does not fit u32")?,
        ),
        origin,
    )?;
    *preimage_offset = preimage_offset
        .checked_add(1)
        .ok_or_else(|| "fixed TSP-2 preimage offset overflows".to_owned())?;
    *padded_offset = padded_offset
        .checked_add(1)
        .ok_or_else(|| "fixed TSP-2 padded offset overflows".to_owned())?;
    Ok(())
}

fn push_route(
    routes: &mut Vec<CanonicalShaByteRoute>,
    layout: &FullRelationDirectAirLayout,
    call: &Sha384BatchCall,
    padded_offset: usize,
    preimage_offset: Option<usize>,
    part: Option<u16>,
    part_offset: Option<u32>,
    origin: ByteOrigin,
) -> Result<(), String> {
    let compression_block = padded_offset / SHA512_BLOCK_BYTES;
    let block_byte = padded_offset % SHA512_BLOCK_BYTES;
    let round = block_byte / 8;
    let round_row = call
        .first_round_row
        .checked_add(
            compression_block
                .checked_mul(SHA512_ROUNDS)
                .ok_or_else(|| "fixed TSP-2 SHA-512 row offset overflows".to_owned())?,
        )
        .and_then(|value| value.checked_add(round))
        .ok_or_else(|| "fixed TSP-2 SHA-512 row index overflows".to_owned())?;
    let metadata = layout
        .rows()
        .get(round_row)
        .ok_or_else(|| "fixed TSP-2 payload route points outside active rows".to_owned())?;
    let compression_block_u16 = u16::try_from(compression_block)
        .map_err(|_| "fixed TSP-2 compression block does not fit u16")?;
    let block_byte_u8 =
        u8::try_from(block_byte).map_err(|_| "fixed TSP-2 block byte does not fit u8")?;
    if metadata.call_ordinal() != call.ordinal
        || metadata.compression_block() != compression_block_u16
        || usize::from(metadata.round()) != round
    {
        return Err("fixed TSP-2 payload route crosses a call or block boundary".into());
    }
    routes.push(CanonicalShaByteRoute {
        call_ordinal: call.ordinal,
        compression_block: compression_block_u16,
        block_byte: block_byte_u8,
        round_row,
        schedule_le_byte: u8::try_from(U64_BYTES - 1 - (block_byte % U64_BYTES))
            .expect("one SHA-512 word has eight bytes"),
        preimage_offset,
        part,
        part_offset,
        origin,
    });
    Ok(())
}

const U64_BYTES: usize = 8;

fn payload_origin(
    plan: &Sha384BatchPlan,
    call: &Sha384BatchCall,
    part: usize,
    byte: usize,
) -> Result<ByteOrigin, String> {
    if call.kind == Sha384BatchCallKind::PublicStatement {
        if part != 0 || call.part_lengths.len() != 1 || byte >= call.part_lengths[0] {
            return Err("fixed TSP-2 public statement part grammar is invalid".into());
        }
        return Ok(ByteOrigin::PublicStatement {
            byte: u16::try_from(byte)
                .map_err(|_| "public statement byte offset does not fit u16")?,
        });
    }
    if let Sha384BatchCallKind::TransferIntent = call.kind
        && (10..=11).contains(&part)
    {
        if call.part_lengths.len() != 12
            || call.part_lengths[part] != SHA384_DIGEST_BYTES
            || byte >= SHA384_DIGEST_BYTES
        {
            return Err("fixed TSP-2 public nullifier part grammar is invalid".into());
        }
        return Ok(ByteOrigin::PublicNullifier {
            source: u8::try_from(part - 10)
                .expect("the fixed TSP-2 transfer has two nullifier slots"),
            byte: u8::try_from(byte).map_err(|_| "SHA-384 digest byte offset does not fit u8")?,
        });
    }
    if let Some(producer) = direct_digest_producer(call.kind, part) {
        let producer_call_ordinal = call_ordinal(plan, producer)?;
        if producer_call_ordinal >= call.ordinal {
            return Err("fixed TSP-2 digest route does not point to an earlier call".into());
        }
        if call.part_lengths.get(part).copied() != Some(SHA384_DIGEST_BYTES)
            || byte >= SHA384_DIGEST_BYTES
        {
            return Err("fixed TSP-2 digest route does not cover one SHA-384 digest".into());
        }
        return Ok(ByteOrigin::CallDigest {
            producer_call_ordinal,
            byte: u8::try_from(byte).map_err(|_| "SHA-384 digest byte offset does not fit u8")?,
        });
    }
    Ok(ByteOrigin::UnresolvedRelationCell(
        UnresolvedRelationPayloadLocation {
            consumer_selector: call.kind.selector(),
            part: u16::try_from(part).map_err(|_| "fixed TSP-2 part index does not fit u16")?,
            byte: u32::try_from(byte)
                .map_err(|_| "fixed TSP-2 part byte offset does not fit u32")?,
        },
    ))
}

/// Digest edges whose producer is fixed independently of a private Merkle
/// direction or a relation value. Direction-dependent branch inputs remain
/// relation-cell routes until the typed copy table can constrain that choice.
fn direct_digest_producer(kind: Sha384BatchCallKind, part: usize) -> Option<Sha384BatchCallKind> {
    match kind {
        Sha384BatchCallKind::SourceLeaf { source } => match part {
            2 => Some(Sha384BatchCallKind::SourceOpening { source }),
            4 => Some(Sha384BatchCallKind::SourceLineage { source }),
            _ => None,
        },
        Sha384BatchCallKind::SourceNullifier { source } => match part {
            5 => Some(Sha384BatchCallKind::SourceOpening { source }),
            7 => Some(Sha384BatchCallKind::SourceOwnerAuthorization { source }),
            _ => None,
        },
        Sha384BatchCallKind::SourceRecipientRecordDigest { source } if part == 1 => {
            Some(Sha384BatchCallKind::SourceRecipientMapKey { source })
        }
        Sha384BatchCallKind::OutputNoteId { .. } if part == 1 => {
            Some(Sha384BatchCallKind::TransferIntent)
        }
        Sha384BatchCallKind::OutputOpening { output } if part == 3 => {
            Some(Sha384BatchCallKind::OutputNoteId { output })
        }
        Sha384BatchCallKind::OutputCapsule { output } if part == 4 => {
            Some(Sha384BatchCallKind::OutputOpening { output })
        }
        Sha384BatchCallKind::OutputRecipientRecordDigest { output } if part == 1 => {
            Some(Sha384BatchCallKind::OutputRecipientMapKey { output })
        }
        Sha384BatchCallKind::AnchorPrivateNoteLogState if part == 2 => {
            Some(Sha384BatchCallKind::AnchorNoteTreeState)
        }
        Sha384BatchCallKind::AnchorRecipientRegistryBundle if part == 3 => {
            Some(Sha384BatchCallKind::AnchorRecipientRecordLogState)
        }
        _ => None,
    }
}

fn call_ordinal(plan: &Sha384BatchPlan, kind: Sha384BatchCallKind) -> Result<u16, String> {
    plan.calls()
        .iter()
        .find_map(|call| (call.kind == kind).then_some(call.ordinal))
        .ok_or_else(|| format!("fixed TSP-2 plan is missing digest producer {kind:?}"))
}

#[cfg(test)]
mod tests;
