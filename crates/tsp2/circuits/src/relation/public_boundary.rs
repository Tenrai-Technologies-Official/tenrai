use std::collections::BTreeSet;

use circuits::{
    context::{Context, Var},
    ivalue::IValue,
    ops::eq,
    wrappers::U16Wrapper,
};
#[cfg(test)]
use stwo::core::fields::qm31::QM31;

use crate::{
    balance::LIMBS,
    hash::payload_routes::{ByteOrigin, CanonicalShaPayloadRoutes},
    hash::sha384::{
        Byte, SHA384_DIGEST_BYTES, constant_bytes, constrained_domain_hash_bytes,
        constrained_u16_be_from_bytes, domain_hash_reference, private_bytes,
    },
    hash::sha384_batch::Sha384BatchCallKind,
    relation::air_layout::FullRelationDirectAirLayout,
};
#[cfg(test)]
use circuit_common::N_RESERVED;

const PUBLIC_TRANSFER_STATEMENT_VERSION: u16 = 3;
const PUBLIC_TRANSFER_STATEMENT_DOMAIN: &[u8] = b"TRAI_TSP2_V4_PUBLIC_TRANSFER_STATEMENT_V3";
const PUBLIC_TRANSFER_STATEMENT_BYTES: usize = 700;
const NULLIFIER_SLOTS: usize = 2;
const OUTPUT_SLOTS: usize = 2;
const VALUE_BYTES: usize = 16;
const INTENT_NONCE_BYTES: usize = 32;

const STATEMENT_VERSION_OFFSET: usize = 0;
const PROTOCOL_VERSION_OFFSET: usize = 2;
const CHAIN_ID_OFFSET: usize = 4;
const RULES_HASH_OFFSET: usize = 52;
const SUITE_BINDING_OFFSET: usize = 100;
const RESOURCE_SCHEDULE_DIGEST_OFFSET: usize = 148;
const VALID_FROM_HEIGHT_OFFSET: usize = 196;
const VALID_UNTIL_HEIGHT_OFFSET: usize = 204;
const FEE_OFFSET: usize = 212;
const INTENT_NONCE_OFFSET: usize = 228;
const HISTORIC_ANCHOR_HEIGHT_OFFSET: usize = 260;
const HISTORIC_ANCHOR_CUT_ID_OFFSET: usize = 268;
const HISTORIC_ANCHOR_STATE_ROOT_OFFSET: usize = 316;
const HISTORIC_ANCHOR_PRIVATE_STATE_ROOT_OFFSET: usize = 364;
const NULLIFIER_OFFSET: usize = 412;
const OUTPUT_OFFSET: usize = 508;
const OUTPUT_BYTES: usize = 2 * SHA384_DIGEST_BYTES;

const _: () = assert!(VALUE_BYTES == LIMBS * 2);

const _: () = assert!(STATEMENT_VERSION_OFFSET + 2 == PROTOCOL_VERSION_OFFSET);
const _: () = assert!(PROTOCOL_VERSION_OFFSET + 2 == CHAIN_ID_OFFSET);
const _: () = assert!(CHAIN_ID_OFFSET + SHA384_DIGEST_BYTES == RULES_HASH_OFFSET);
const _: () = assert!(RULES_HASH_OFFSET + SHA384_DIGEST_BYTES == SUITE_BINDING_OFFSET);
const _: () =
    assert!(SUITE_BINDING_OFFSET + SHA384_DIGEST_BYTES == RESOURCE_SCHEDULE_DIGEST_OFFSET);
const _: () =
    assert!(RESOURCE_SCHEDULE_DIGEST_OFFSET + SHA384_DIGEST_BYTES == VALID_FROM_HEIGHT_OFFSET);
const _: () = assert!(VALID_FROM_HEIGHT_OFFSET + 8 == VALID_UNTIL_HEIGHT_OFFSET);
const _: () = assert!(VALID_UNTIL_HEIGHT_OFFSET + 8 == FEE_OFFSET);
const _: () = assert!(FEE_OFFSET + VALUE_BYTES == INTENT_NONCE_OFFSET);
const _: () = assert!(INTENT_NONCE_OFFSET + INTENT_NONCE_BYTES == HISTORIC_ANCHOR_HEIGHT_OFFSET);
const _: () = assert!(HISTORIC_ANCHOR_HEIGHT_OFFSET + 8 == HISTORIC_ANCHOR_CUT_ID_OFFSET);
const _: () = assert!(
    HISTORIC_ANCHOR_CUT_ID_OFFSET + SHA384_DIGEST_BYTES == HISTORIC_ANCHOR_STATE_ROOT_OFFSET
);
const _: () = assert!(
    HISTORIC_ANCHOR_STATE_ROOT_OFFSET + SHA384_DIGEST_BYTES
        == HISTORIC_ANCHOR_PRIVATE_STATE_ROOT_OFFSET
);
const _: () =
    assert!(HISTORIC_ANCHOR_PRIVATE_STATE_ROOT_OFFSET + SHA384_DIGEST_BYTES == NULLIFIER_OFFSET);
const _: () = assert!(NULLIFIER_OFFSET + NULLIFIER_SLOTS * SHA384_DIGEST_BYTES == OUTPUT_OFFSET);
const _: () =
    assert!(OUTPUT_OFFSET + OUTPUT_SLOTS * OUTPUT_BYTES == PUBLIC_TRANSFER_STATEMENT_BYTES);

/// The historic anchor fields which the verifier obtains from the canonical
/// retained statement/envelope boundary, not from a private source witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FullRelationDirectPublicHistoricAnchor {
    pub(crate) height: u64,
    pub(crate) cut_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) state_root: [u8; SHA384_DIGEST_BYTES],
    pub(crate) private_state_root: [u8; SHA384_DIGEST_BYTES],
}

/// All typed, verifier-owned fields that form the fixed TSP-2 public statement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FullRelationDirectPublicBoundaryFields {
    pub(crate) expected_statement_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) protocol_version: u16,
    pub(crate) chain_id: [u8; SHA384_DIGEST_BYTES],
    pub(crate) rules_hash: [u8; SHA384_DIGEST_BYTES],
    pub(crate) suite_binding_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) resource_schedule_digest: [u8; SHA384_DIGEST_BYTES],
    pub(crate) valid_from_height: u64,
    pub(crate) valid_until_height: u64,
    /// Canonical unsigned-128 big-endian fee bytes supplied by the verifier boundary.
    /// Arithmetic/rules validation is elsewhere.
    pub(crate) fee_atoms_be: [u8; VALUE_BYTES],
    pub(crate) intent_nonce: [u8; INTENT_NONCE_BYTES],
    pub(crate) historic_anchor: FullRelationDirectPublicHistoricAnchor,
    /// Fixed source-zero/source-one order. The constructor rejects any
    /// non-strict ordering before it accepts the public boundary.
    pub(crate) ordered_nullifiers: [[u8; SHA384_DIGEST_BYTES]; NULLIFIER_SLOTS],
    pub(crate) output_note_commitments: [[u8; SHA384_DIGEST_BYTES]; OUTPUT_SLOTS],
    pub(crate) output_capsule_digests: [[u8; SHA384_DIGEST_BYTES]; OUTPUT_SLOTS],
}

/// Reconstructed, validated public bytes used by the backend bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FullRelationDirectPublicBoundary {
    bytes: [u8; PUBLIC_TRANSFER_STATEMENT_BYTES],
    statement_digest: [u8; SHA384_DIGEST_BYTES],
    ordered_nullifiers: [[u8; SHA384_DIGEST_BYTES]; NULLIFIER_SLOTS],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FullRelationDirectPublicBoundaryError {
    ZeroPublicNullifier,
    PublicNullifiersNotStrictlyAscending,
    ZeroOutputNoteCommitment,
    ZeroOutputCapsuleDigest,
    StatementDigestMismatch,
}

impl FullRelationDirectPublicBoundary {
    /// Rebuilds the fixed TSP-2 public statement from typed verifier-owned
    /// fields. No raw statement byte string may be substituted here.
    pub(crate) fn from_verifier_fields(
        fields: FullRelationDirectPublicBoundaryFields,
    ) -> Result<Self, FullRelationDirectPublicBoundaryError> {
        if fields
            .ordered_nullifiers
            .contains(&[0; SHA384_DIGEST_BYTES])
        {
            return Err(FullRelationDirectPublicBoundaryError::ZeroPublicNullifier);
        }
        if fields.ordered_nullifiers[0] >= fields.ordered_nullifiers[1] {
            return Err(
                FullRelationDirectPublicBoundaryError::PublicNullifiersNotStrictlyAscending,
            );
        }
        if fields
            .output_note_commitments
            .contains(&[0; SHA384_DIGEST_BYTES])
        {
            return Err(FullRelationDirectPublicBoundaryError::ZeroOutputNoteCommitment);
        }
        if fields
            .output_capsule_digests
            .contains(&[0; SHA384_DIGEST_BYTES])
        {
            return Err(FullRelationDirectPublicBoundaryError::ZeroOutputCapsuleDigest);
        }
        let bytes = canonical_statement_bytes(fields);
        let statement_digest = domain_hash_reference(PUBLIC_TRANSFER_STATEMENT_DOMAIN, &[&bytes]);
        if statement_digest != fields.expected_statement_digest {
            return Err(FullRelationDirectPublicBoundaryError::StatementDigestMismatch);
        }
        Ok(Self {
            bytes,
            statement_digest,
            ordered_nullifiers: fields.ordered_nullifiers,
        })
    }

    pub(crate) const fn bytes(&self) -> &[u8; PUBLIC_TRANSFER_STATEMENT_BYTES] {
        &self.bytes
    }

    pub(crate) const fn statement_digest(&self) -> &[u8; SHA384_DIGEST_BYTES] {
        &self.statement_digest
    }

    pub(crate) fn nullifier(&self, source: usize) -> Option<&[u8; SHA384_DIGEST_BYTES]> {
        self.ordered_nullifiers.get(source)
    }

    fn byte_at_target(&self, target: PublicBoundaryByteTarget) -> u8 {
        match target {
            PublicBoundaryByteTarget::Statement { byte } => self.bytes[usize::from(byte)],
            PublicBoundaryByteTarget::Nullifier { source, byte } => {
                self.ordered_nullifiers[usize::from(source)][usize::from(byte)]
            }
        }
    }
}

/// Share one 700-byte statement allocation. Pack the fee from its big-endian
/// bytes. Bind the reconstructed statement to these same handles and expose its
/// digest for the verifier to check.
pub(crate) struct ConstrainedFullRelationDirectPublicBoundary {
    pub(crate) canonical_statement: Vec<Byte>,
    pub(crate) statement_digest: Vec<Byte>,
    pub(crate) protocol_version: Vec<Byte>,
    pub(crate) chain_id: Vec<Byte>,
    pub(crate) rules_hash: Vec<Byte>,
    pub(crate) suite_binding_digest: Vec<Byte>,
    pub(crate) resource_schedule_digest: Vec<Byte>,
    pub(crate) valid_from_height: Vec<Byte>,
    pub(crate) valid_until_height: Vec<Byte>,
    pub(crate) fee_atoms_be: Vec<Byte>,
    pub(crate) fee_atoms: [U16Wrapper<Var>; LIMBS],
    pub(crate) intent_nonce: Vec<Byte>,
    pub(crate) historic_anchor_height: Vec<Byte>,
    pub(crate) historic_anchor_cut_id: Vec<Byte>,
    pub(crate) historic_anchor_state_root: Vec<Byte>,
    pub(crate) historic_anchor_private_state_root: Vec<Byte>,
    pub(crate) ordered_nullifiers: [Vec<Byte>; NULLIFIER_SLOTS],
    pub(crate) output_note_commitments: [Vec<Byte>; OUTPUT_SLOTS],
    pub(crate) output_capsule_digests: [Vec<Byte>; OUTPUT_SLOTS],
}

fn statement_field(statement: &[Byte], start: usize, len: usize) -> Vec<Byte> {
    let end = start
        .checked_add(len)
        .expect("fixed TSP-2 public-statement field end cannot overflow");
    statement
        .get(start..end)
        .expect("fixed TSP-2 public-statement field is in range")
        .to_vec()
}

fn require_equal_bytes<Value: IValue>(context: &mut Context<Value>, left: &[Byte], right: &[Byte]) {
    assert_eq!(left.len(), right.len());
    for (left_byte, right_byte) in left.iter().zip(right) {
        for (left_bit, right_bit) in left_byte.iter().zip(right_byte) {
            eq(context, *left_bit, *right_bit);
        }
    }
}

/// Constrain the typed statement bytes and their SHA-384 digest. The caller exposes
/// the digest as a public claim against the verifier's authenticated statement.
pub(crate) fn constrain_full_relation_direct_public_boundary_into<Value: IValue>(
    context: &mut Context<Value>,
    boundary: &FullRelationDirectPublicBoundary,
) -> ConstrainedFullRelationDirectPublicBoundary {
    let canonical_statement = private_bytes(context, boundary.bytes());
    let statement_digest = constrained_domain_hash_bytes(
        context,
        PUBLIC_TRANSFER_STATEMENT_DOMAIN,
        &[&canonical_statement],
    );
    let statement_version = statement_field(&canonical_statement, STATEMENT_VERSION_OFFSET, 2);
    let expected_statement_version =
        constant_bytes(context, &PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes());
    require_equal_bytes(context, &statement_version, &expected_statement_version);

    let fee_atoms_be = statement_field(&canonical_statement, FEE_OFFSET, VALUE_BYTES);
    let fee_atoms = std::array::from_fn(|limb| {
        let big_endian_limb = LIMBS - 1 - limb;
        let offset = big_endian_limb * 2;
        let bytes: &[Byte; 2] = fee_atoms_be[offset..offset + 2]
            .try_into()
            .expect("a fixed u128 fee has two bytes per limb");
        constrained_u16_be_from_bytes(context, bytes)
    });

    let ordered_nullifiers = std::array::from_fn(|source| {
        statement_field(
            &canonical_statement,
            NULLIFIER_OFFSET + source * SHA384_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
        )
    });
    let output_note_commitments = std::array::from_fn(|output| {
        statement_field(
            &canonical_statement,
            OUTPUT_OFFSET + output * OUTPUT_BYTES,
            SHA384_DIGEST_BYTES,
        )
    });
    let output_capsule_digests = std::array::from_fn(|output| {
        statement_field(
            &canonical_statement,
            OUTPUT_OFFSET + output * OUTPUT_BYTES + SHA384_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
        )
    });

    let protocol_version = statement_field(&canonical_statement, PROTOCOL_VERSION_OFFSET, 2);
    let chain_id = statement_field(&canonical_statement, CHAIN_ID_OFFSET, SHA384_DIGEST_BYTES);
    let rules_hash = statement_field(&canonical_statement, RULES_HASH_OFFSET, SHA384_DIGEST_BYTES);
    let suite_binding_digest = statement_field(
        &canonical_statement,
        SUITE_BINDING_OFFSET,
        SHA384_DIGEST_BYTES,
    );
    let resource_schedule_digest = statement_field(
        &canonical_statement,
        RESOURCE_SCHEDULE_DIGEST_OFFSET,
        SHA384_DIGEST_BYTES,
    );
    let valid_from_height = statement_field(&canonical_statement, VALID_FROM_HEIGHT_OFFSET, 8);
    let valid_until_height = statement_field(&canonical_statement, VALID_UNTIL_HEIGHT_OFFSET, 8);
    let intent_nonce = statement_field(
        &canonical_statement,
        INTENT_NONCE_OFFSET,
        INTENT_NONCE_BYTES,
    );
    let historic_anchor_height =
        statement_field(&canonical_statement, HISTORIC_ANCHOR_HEIGHT_OFFSET, 8);
    let historic_anchor_cut_id = statement_field(
        &canonical_statement,
        HISTORIC_ANCHOR_CUT_ID_OFFSET,
        SHA384_DIGEST_BYTES,
    );
    let historic_anchor_state_root = statement_field(
        &canonical_statement,
        HISTORIC_ANCHOR_STATE_ROOT_OFFSET,
        SHA384_DIGEST_BYTES,
    );
    let historic_anchor_private_state_root = statement_field(
        &canonical_statement,
        HISTORIC_ANCHOR_PRIVATE_STATE_ROOT_OFFSET,
        SHA384_DIGEST_BYTES,
    );

    ConstrainedFullRelationDirectPublicBoundary {
        canonical_statement,
        statement_digest,
        protocol_version,
        chain_id,
        rules_hash,
        suite_binding_digest,
        resource_schedule_digest,
        valid_from_height,
        valid_until_height,
        fee_atoms_be,
        fee_atoms,
        intent_nonce,
        historic_anchor_height,
        historic_anchor_cut_id,
        historic_anchor_state_root,
        historic_anchor_private_state_root,
        ordered_nullifiers,
        output_note_commitments,
        output_capsule_digests,
    }
}

/// One public byte target, with type/slot preserved so a nullifier byte cannot
/// be silently substituted for an otherwise equal statement byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) enum PublicBoundaryByteTarget {
    Statement { byte: u16 },
    Nullifier { source: u8, byte: u8 },
}

impl PublicBoundaryByteTarget {}

/// The fixed SHA consumer coordinate which receives one public boundary byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) struct FullRelationDirectPublicBoundaryRoute {
    consumer_selector: u16,
    consumer_call_ordinal: u16,
    consumer_compression_block: u16,
    consumer_round: u8,
    consumer_part: u16,
    consumer_part_offset: u32,
    consumer_round_row: usize,
    consumer_schedule_le_byte: u8,
    target: PublicBoundaryByteTarget,
}

impl FullRelationDirectPublicBoundaryRoute {
    pub(crate) const fn target(self) -> PublicBoundaryByteTarget {
        self.target
    }

    pub(crate) const fn consumer_selector(self) -> u16 {
        self.consumer_selector
    }

    pub(crate) const fn consumer_call_ordinal(self) -> u16 {
        self.consumer_call_ordinal
    }

    pub(crate) const fn consumer_compression_block(self) -> u16 {
        self.consumer_compression_block
    }

    pub(crate) const fn consumer_round(self) -> u8 {
        self.consumer_round
    }

    pub(crate) const fn consumer_part(self) -> u16 {
        self.consumer_part
    }

    pub(crate) const fn consumer_part_offset(self) -> u32 {
        self.consumer_part_offset
    }

    pub(crate) const fn consumer_round_row(self) -> usize {
        self.consumer_round_row
    }

    pub(crate) const fn consumer_schedule_le_byte(self) -> u8 {
        self.consumer_schedule_le_byte
    }

    pub(crate) fn value(self, boundary: &FullRelationDirectPublicBoundary) -> u8 {
        boundary.byte_at_target(self.target)
    }
}

/// Static map from each existing `PublicStatement`/`PublicNullifier` payload route to exactly one
/// typed public boundary byte.
///
/// This is schema metadata only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FullRelationDirectPublicBoundaryRoutes {
    routes: Vec<FullRelationDirectPublicBoundaryRoute>,
}

impl FullRelationDirectPublicBoundaryRoutes {
    pub(crate) fn fixed() -> Result<Self, String> {
        let layout = FullRelationDirectAirLayout::fixed().map_err(|error| {
            format!("cannot reconstruct fixed public-boundary layout: {error:?}")
        })?;
        layout
            .validate()
            .map_err(|error| format!("fixed public-boundary layout is invalid: {error:?}"))?;
        let payload_routes = CanonicalShaPayloadRoutes::fixed()?;
        let routes = build_routes(&layout, &payload_routes)?;
        let map = Self { routes };
        map.validate()?;
        Ok(map)
    }

    pub(crate) fn routes(&self) -> &[FullRelationDirectPublicBoundaryRoute] {
        &self.routes
    }

    /// Rebuild-and-compare verification makes a missing, duplicate, reordered
    /// or retargeted public payload coordinate fail closed.
    pub(crate) fn validate(&self) -> Result<(), String> {
        let layout = FullRelationDirectAirLayout::fixed().map_err(|error| {
            format!("cannot reconstruct fixed public-boundary layout: {error:?}")
        })?;
        let payload_routes = CanonicalShaPayloadRoutes::fixed()?;
        let expected = build_routes(&layout, &payload_routes)?;
        if self.routes != expected {
            return Err("public-boundary routes differ from the fixed TSP-2 route grammar".into());
        }
        Ok(())
    }
}

fn canonical_statement_bytes(
    fields: FullRelationDirectPublicBoundaryFields,
) -> [u8; PUBLIC_TRANSFER_STATEMENT_BYTES] {
    let mut bytes = [0_u8; PUBLIC_TRANSFER_STATEMENT_BYTES];
    copy_field(
        &mut bytes,
        STATEMENT_VERSION_OFFSET,
        &PUBLIC_TRANSFER_STATEMENT_VERSION.to_be_bytes(),
    );
    copy_field(
        &mut bytes,
        PROTOCOL_VERSION_OFFSET,
        &fields.protocol_version.to_be_bytes(),
    );
    copy_field(&mut bytes, CHAIN_ID_OFFSET, &fields.chain_id);
    copy_field(&mut bytes, RULES_HASH_OFFSET, &fields.rules_hash);
    copy_field(
        &mut bytes,
        SUITE_BINDING_OFFSET,
        &fields.suite_binding_digest,
    );
    copy_field(
        &mut bytes,
        RESOURCE_SCHEDULE_DIGEST_OFFSET,
        &fields.resource_schedule_digest,
    );
    copy_field(
        &mut bytes,
        VALID_FROM_HEIGHT_OFFSET,
        &fields.valid_from_height.to_be_bytes(),
    );
    copy_field(
        &mut bytes,
        VALID_UNTIL_HEIGHT_OFFSET,
        &fields.valid_until_height.to_be_bytes(),
    );
    copy_field(&mut bytes, FEE_OFFSET, &fields.fee_atoms_be);
    copy_field(&mut bytes, INTENT_NONCE_OFFSET, &fields.intent_nonce);
    copy_field(
        &mut bytes,
        HISTORIC_ANCHOR_HEIGHT_OFFSET,
        &fields.historic_anchor.height.to_be_bytes(),
    );
    copy_field(
        &mut bytes,
        HISTORIC_ANCHOR_CUT_ID_OFFSET,
        &fields.historic_anchor.cut_id,
    );
    copy_field(
        &mut bytes,
        HISTORIC_ANCHOR_STATE_ROOT_OFFSET,
        &fields.historic_anchor.state_root,
    );
    copy_field(
        &mut bytes,
        HISTORIC_ANCHOR_PRIVATE_STATE_ROOT_OFFSET,
        &fields.historic_anchor.private_state_root,
    );
    for (source, nullifier) in fields.ordered_nullifiers.iter().enumerate() {
        copy_field(
            &mut bytes,
            NULLIFIER_OFFSET + source * SHA384_DIGEST_BYTES,
            nullifier,
        );
    }
    for output in 0..OUTPUT_SLOTS {
        let offset = OUTPUT_OFFSET + output * OUTPUT_BYTES;
        copy_field(&mut bytes, offset, &fields.output_note_commitments[output]);
        copy_field(
            &mut bytes,
            offset + SHA384_DIGEST_BYTES,
            &fields.output_capsule_digests[output],
        );
    }
    bytes
}

fn copy_field(bytes: &mut [u8; PUBLIC_TRANSFER_STATEMENT_BYTES], offset: usize, field: &[u8]) {
    let end = offset
        .checked_add(field.len())
        .expect("fixed public-boundary offset cannot overflow");
    bytes[offset..end].copy_from_slice(field);
}

fn build_routes(
    layout: &FullRelationDirectAirLayout,
    payload_routes: &CanonicalShaPayloadRoutes,
) -> Result<Vec<FullRelationDirectPublicBoundaryRoute>, String> {
    if layout.active_row_count() != payload_routes.active_round_rows() {
        return Err("public-boundary routes and fixed layout have different active sizes".into());
    }

    let mut routes =
        Vec::with_capacity(PUBLIC_TRANSFER_STATEMENT_BYTES + NULLIFIER_SLOTS * SHA384_DIGEST_BYTES);
    let mut seen_targets = BTreeSet::new();
    let mut seen_consumers = BTreeSet::new();

    for route in payload_routes.routes() {
        let target = match route.origin {
            ByteOrigin::PublicStatement { byte } => {
                if usize::from(byte) >= PUBLIC_TRANSFER_STATEMENT_BYTES {
                    return Err(
                        "public-statement payload byte is outside the fixed TSP-2 boundary".into(),
                    );
                }
                PublicBoundaryByteTarget::Statement { byte }
            }
            ByteOrigin::PublicNullifier { source, byte } => {
                if usize::from(source) >= NULLIFIER_SLOTS
                    || usize::from(byte) >= SHA384_DIGEST_BYTES
                {
                    return Err(
                        "public-nullifier payload coordinate is outside the fixed TSP-2 boundary"
                            .into(),
                    );
                }
                PublicBoundaryByteTarget::Nullifier { source, byte }
            }
            _ => continue,
        };

        let row = layout
            .rows()
            .get(route.round_row)
            .ok_or_else(|| "public-boundary route points outside active rows".to_owned())?;
        if row.row() != route.round_row
            || row.call_ordinal() != route.call_ordinal
            || row.compression_block() != route.compression_block
            || usize::from(row.round()) >= 16
            || usize::from(route.schedule_le_byte) >= 8
        {
            return Err("public-boundary route is not a canonical initial schedule byte".into());
        }
        let consumer_part = route
            .part
            .ok_or_else(|| "public-boundary route is missing a consumer part".to_owned())?;
        let consumer_part_offset = route
            .part_offset
            .ok_or_else(|| "public-boundary route is missing a consumer part offset".to_owned())?;

        match target {
            PublicBoundaryByteTarget::Statement { byte } => {
                let call = fixed_call(layout, route.call_ordinal)?;
                if row.call_ordinal() != public_statement_call_ordinal(layout)?
                    || call.kind != Sha384BatchCallKind::PublicStatement
                    || call.ordinal != route.call_ordinal
                    || row.call_selector() != call.kind.selector()
                    || call.part_lengths.len() != 1
                    || call.part_lengths[0] != PUBLIC_TRANSFER_STATEMENT_BYTES
                    || consumer_part != 0
                    || consumer_part_offset != u32::from(byte)
                {
                    return Err(
                        "public-statement route has a noncanonical consumer coordinate".into(),
                    );
                }
            }
            PublicBoundaryByteTarget::Nullifier { source, byte } => {
                let call = fixed_call(layout, route.call_ordinal)?;
                if row.call_ordinal() != transfer_intent_call_ordinal(layout)?
                    || call.kind != Sha384BatchCallKind::TransferIntent
                    || call.ordinal != route.call_ordinal
                    || row.call_selector() != call.kind.selector()
                    || call.part_lengths.len() != 12
                    || call.part_lengths[usize::from(10_u8 + source)] != SHA384_DIGEST_BYTES
                    || consumer_part != u16::from(10_u8 + source)
                    || consumer_part_offset != u32::from(byte)
                {
                    return Err(
                        "public-nullifier route has a noncanonical consumer coordinate".into(),
                    );
                }
            }
        }

        let consumer = (
            row.call_ordinal(),
            consumer_part,
            consumer_part_offset,
            route.round_row,
            route.schedule_le_byte,
        );
        if !seen_targets.insert(target) {
            return Err("public-boundary route duplicates a fixed byte target".into());
        }
        if !seen_consumers.insert(consumer) {
            return Err(
                "public-boundary routes collide in one fixed SHA consumer coordinate".into(),
            );
        }
        routes.push(FullRelationDirectPublicBoundaryRoute {
            consumer_selector: fixed_call(layout, route.call_ordinal)?.kind.selector(),
            consumer_call_ordinal: route.call_ordinal,
            consumer_compression_block: route.compression_block,
            consumer_round: row.round(),
            consumer_part,
            consumer_part_offset,
            consumer_round_row: route.round_row,
            consumer_schedule_le_byte: route.schedule_le_byte,
            target,
        });
    }

    if routes.len() != PUBLIC_TRANSFER_STATEMENT_BYTES + NULLIFIER_SLOTS * SHA384_DIGEST_BYTES {
        return Err("public-boundary route count differs from the fixed TSP-2 byte grammar".into());
    }
    for byte in 0..PUBLIC_TRANSFER_STATEMENT_BYTES {
        if !seen_targets.contains(&PublicBoundaryByteTarget::Statement {
            byte: u16::try_from(byte).expect("fixed statement byte fits u16"),
        }) {
            return Err("public-boundary routes omit a canonical statement byte".into());
        }
    }
    for source in 0..NULLIFIER_SLOTS {
        for byte in 0..SHA384_DIGEST_BYTES {
            if !seen_targets.contains(&PublicBoundaryByteTarget::Nullifier {
                source: u8::try_from(source).expect("fixed nullifier source fits u8"),
                byte: u8::try_from(byte).expect("SHA-384 digest byte fits u8"),
            }) {
                return Err("public-boundary routes omit a canonical nullifier byte".into());
            }
        }
    }
    Ok(routes)
}

fn public_statement_call_ordinal(layout: &FullRelationDirectAirLayout) -> Result<u16, String> {
    call_ordinal(layout, Sha384BatchCallKind::PublicStatement)
}

fn transfer_intent_call_ordinal(layout: &FullRelationDirectAirLayout) -> Result<u16, String> {
    call_ordinal(layout, Sha384BatchCallKind::TransferIntent)
}

fn fixed_call(
    layout: &FullRelationDirectAirLayout,
    ordinal: u16,
) -> Result<&crate::hash::sha384_batch::Sha384BatchCall, String> {
    layout
        .plan()
        .calls()
        .get(usize::from(ordinal))
        .ok_or_else(|| "public-boundary call ordinal is outside the fixed plan".to_owned())
}

fn call_ordinal(
    layout: &FullRelationDirectAirLayout,
    expected: Sha384BatchCallKind,
) -> Result<u16, String> {
    layout
        .plan()
        .calls()
        .iter()
        .find_map(|call| (call.kind == expected).then_some(call.ordinal))
        .ok_or_else(|| "fixed TSP-2 plan is missing a required public-boundary call".to_owned())
}

/// Test-only helper for constructing a second valid public instance when a focused direct-component
/// test needs to demonstrate that C0 changes with verifier-owned bytes.
#[cfg(test)]
pub(crate) fn with_recomputed_statement_digest_for_test(
    mut fields: FullRelationDirectPublicBoundaryFields,
) -> FullRelationDirectPublicBoundaryFields {
    let bytes = canonical_statement_bytes(fields);
    fields.expected_statement_digest =
        domain_hash_reference(PUBLIC_TRANSFER_STATEMENT_DOMAIN, &[&bytes]);
    fields
}

#[cfg(test)]
mod tests;
