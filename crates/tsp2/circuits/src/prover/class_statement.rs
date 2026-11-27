//! ENTER and EXIT statement constraints. The domain selects the class and the count
//! byte selects the shape. EXIT commits its nullifiers in ascending order.

use circuits::{
    context::{Context, Var},
    ivalue::IValue,
    wrappers::U16Wrapper,
};

use crate::balance::LIMBS;
use crate::hash::sha384::{
    Byte, SHA384_DIGEST_BYTES, constant_bytes, constrained_domain_hash_bytes,
    constrained_u16_be_from_bytes, domain_hash_reference, private_bytes,
};
use crate::relation::full::{
    FullRelationStatementContext, require_bytes_distinct, require_equal_bytes, value_bytes,
};

pub(crate) const ENTER_STATEMENT_DOMAIN: &[u8] = b"TRAI_TSP2_ENTER_STATEMENT_V1";
pub(crate) const EXIT_STATEMENT_DOMAIN: &[u8] = b"TRAI_TSP2_EXIT_STATEMENT_V1";
const ENTER_INTENT_DOMAIN: &[u8] = b"TRAI_TSP2_ENTER_INTENT_V1";
pub(crate) const CLASS_STATEMENT_VERSION: u16 = 1;
const ENTER_INTENT_VERSION: u16 = 1;
/// A transparent spend lock: profile byte and 40-byte commitment.
pub(crate) const DESTINATION_LOCK_BYTES: usize = 41;
const VALUE_BYTES: usize = 2 * LIMBS;
const DIGEST: usize = SHA384_DIGEST_BYTES;

const PROTOCOL_VERSION: usize = 2;
const CHAIN_ID: usize = PROTOCOL_VERSION + 2;
const RULES_HASH: usize = CHAIN_ID + DIGEST;
const SUITE_BINDING: usize = RULES_HASH + DIGEST;
const RESOURCE_SCHEDULE: usize = SUITE_BINDING + DIGEST;
const VALID_FROM: usize = RESOURCE_SCHEDULE + DIGEST;
const VALID_UNTIL: usize = VALID_FROM + 8;
const FEE: usize = VALID_UNTIL + 8;
const INTENT_NONCE: usize = FEE + VALUE_BYTES;
const ANCHOR_HEIGHT: usize = INTENT_NONCE + 32;
const ANCHOR_PRIVATE_STATE_ROOT: usize = ANCHOR_HEIGHT + 8 + 2 * DIGEST;
/// The shared prefix: version, protocol version, chain ID, rules hash, suite binding, resource
/// schedule, validity heights, fee, intent nonce and anchor.
pub(crate) const PREFIX_BYTES: usize = ANCHOR_PRIVATE_STATE_ROOT + DIGEST;

pub(crate) const ENTERED: usize = PREFIX_BYTES;
pub(crate) const INPUTS_DIGEST: usize = ENTERED + VALUE_BYTES;
pub(crate) const OUTPUT_COUNT: usize = INPUTS_DIGEST + DIGEST;
const ENTER_OUTPUTS: usize = OUTPUT_COUNT + 1;

pub(crate) const AMOUNT: usize = PREFIX_BYTES;
pub(crate) const DESTINATION: usize = AMOUNT + VALUE_BYTES;
pub(crate) const SOURCE_COUNT: usize = DESTINATION + DESTINATION_LOCK_BYTES;
const NULLIFIERS: usize = SOURCE_COUNT + 1;

const _: () = assert!(PREFIX_BYTES == 412);

pub(crate) const fn enter_statement_bytes(outputs: usize) -> usize {
    ENTER_OUTPUTS + outputs * 2 * DIGEST
}

pub(crate) const fn exit_statement_bytes(sources: usize) -> usize {
    NULLIFIERS + sources * DIGEST
}

fn count_byte(count: usize) -> u8 {
    assert!(
        (1..=2).contains(&count),
        "ENTER and EXIT have one or two notes"
    );
    count as u8
}

fn prefix(context: &FullRelationStatementContext, fee: [u16; LIMBS], capacity: usize) -> Vec<u8> {
    let anchor = &context.historic_anchor;
    let mut bytes = Vec::with_capacity(capacity);
    bytes.extend(CLASS_STATEMENT_VERSION.to_be_bytes());
    bytes.extend(context.protocol_version.to_be_bytes());
    for field in [
        &context.chain_id,
        &context.rules_hash,
        &context.suite_binding_digest,
        &context.resource_schedule_digest,
    ] {
        bytes.extend(field);
    }
    bytes.extend(context.valid_from_height.to_be_bytes());
    bytes.extend(context.valid_until_height.to_be_bytes());
    bytes.extend(value_bytes(fee));
    bytes.extend(context.intent_nonce);
    bytes.extend(anchor.height.to_be_bytes());
    for field in [
        &anchor.cut_id,
        &anchor.state_root,
        &anchor.private_state_root,
    ] {
        bytes.extend(field);
    }
    assert_eq!(bytes.len(), PREFIX_BYTES);
    bytes
}

/// The public statement of an ENTER with `OUTPUTS` notes.
#[derive(Clone, Copy)]
pub(crate) struct EnterStatement<const OUTPUTS: usize> {
    pub(crate) context: FullRelationStatementContext,
    pub(crate) fee: [u16; LIMBS],
    /// The sum of the transparent inputs: the notes plus the fee.
    pub(crate) entered: [u16; LIMBS],
    pub(crate) inputs_digest: [u8; DIGEST],
    /// Per output its note commitment and capsule digest.
    pub(crate) outputs: [[[u8; DIGEST]; 2]; OUTPUTS],
}

impl<const OUTPUTS: usize> EnterStatement<OUTPUTS> {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut bytes = prefix(&self.context, self.fee, enter_statement_bytes(OUTPUTS));
        bytes.extend(value_bytes(self.entered));
        bytes.extend(self.inputs_digest);
        bytes.push(count_byte(OUTPUTS));
        for output in &self.outputs {
            bytes.extend(output.as_flattened());
        }
        assert_eq!(bytes.len(), enter_statement_bytes(OUTPUTS));
        bytes
    }

    pub(crate) fn digest(&self) -> [u8; DIGEST] {
        domain_hash_reference(ENTER_STATEMENT_DOMAIN, &[&self.bytes()])
    }

    /// The intent the note IDs are derived from: every field before the outputs.
    pub(crate) fn intent(&self) -> [u8; DIGEST] {
        let bytes = self.bytes();
        domain_hash_reference(
            ENTER_INTENT_DOMAIN,
            &[&ENTER_INTENT_VERSION.to_be_bytes(), &bytes[..ENTER_OUTPUTS]],
        )
    }
}

/// The public statement of an EXIT from `SOURCES` notes.
#[derive(Clone, Copy)]
pub(crate) struct ExitStatement<const SOURCES: usize> {
    pub(crate) context: FullRelationStatementContext,
    pub(crate) fee: [u16; LIMBS],
    /// The value of the transparent output: the notes minus the fee.
    pub(crate) amount: [u16; LIMBS],
    pub(crate) destination: [u8; DESTINATION_LOCK_BYTES],
    /// Strictly ascending.
    pub(crate) nullifiers: [[u8; DIGEST]; SOURCES],
}

impl<const SOURCES: usize> ExitStatement<SOURCES> {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut bytes = prefix(&self.context, self.fee, exit_statement_bytes(SOURCES));
        bytes.extend(value_bytes(self.amount));
        bytes.extend(self.destination);
        bytes.push(count_byte(SOURCES));
        bytes.extend(self.nullifiers.as_flattened());
        assert_eq!(bytes.len(), exit_statement_bytes(SOURCES));
        bytes
    }

    pub(crate) fn digest(&self) -> [u8; DIGEST] {
        domain_hash_reference(EXIT_STATEMENT_DOMAIN, &[&self.bytes()])
    }
}

/// The statement of one ENTER or EXIT as bit-constrained private bytes, hashed in the circuit.
///
/// The bytes are bound to the verifier's statement only through the digest the relation exposes as
/// its public claim; every field is a slice of these same bytes.
pub(crate) struct ConstrainedClassStatement {
    pub(crate) bytes: Vec<Byte>,
    pub(crate) digest: Vec<Byte>,
    pub(crate) fee: [U16Wrapper<Var>; LIMBS],
}

impl ConstrainedClassStatement {
    pub(crate) fn field(&self, offset: usize, len: usize) -> &[Byte] {
        &self.bytes[offset..offset + len]
    }

    pub(crate) fn chain_id(&self) -> &[Byte] {
        self.field(CHAIN_ID, DIGEST)
    }

    pub(crate) fn suite_binding_digest(&self) -> &[Byte] {
        self.field(SUITE_BINDING, DIGEST)
    }

    pub(crate) fn resource_schedule_digest(&self) -> &[Byte] {
        self.field(RESOURCE_SCHEDULE, DIGEST)
    }

    pub(crate) fn intent_nonce(&self) -> &[Byte] {
        self.field(INTENT_NONCE, 32)
    }

    pub(crate) fn anchor_private_state_root(&self) -> &[Byte] {
        self.field(ANCHOR_PRIVATE_STATE_ROOT, DIGEST)
    }

    pub(crate) fn value(&self, offset: usize) -> &[Byte] {
        self.field(offset, VALUE_BYTES)
    }

    pub(crate) fn note_commitment(&self, output: usize) -> &[Byte] {
        self.field(ENTER_OUTPUTS + output * 2 * DIGEST, DIGEST)
    }

    pub(crate) fn capsule_digest(&self, output: usize) -> &[Byte] {
        self.field(ENTER_OUTPUTS + output * 2 * DIGEST + DIGEST, DIGEST)
    }

    pub(crate) fn nullifier(&self, source: usize) -> &[Byte] {
        self.field(NULLIFIERS + source * DIGEST, DIGEST)
    }
}

/// Allocates `statement`, hashes it under `domain`, and requires its version, the count byte at
/// `count_offset` to be `count`, and a fee that is not zero.
pub(crate) fn constrain_class_statement<Value: IValue>(
    context: &mut Context<Value>,
    statement: &[u8],
    domain: &[u8],
    count_offset: usize,
    count: usize,
) -> ConstrainedClassStatement {
    let bytes = private_bytes(context, statement);
    let digest = constrained_domain_hash_bytes(context, domain, &[&bytes]);
    let version = constant_bytes(context, &CLASS_STATEMENT_VERSION.to_be_bytes());
    require_equal_bytes(context, &bytes[..2], &version);
    let count = constant_bytes(context, &[count_byte(count)]);
    require_equal_bytes(context, &bytes[count_offset..count_offset + 1], &count);
    let zero = constant_bytes(context, &[0; VALUE_BYTES]);
    require_bytes_distinct(context, &bytes[FEE..FEE + VALUE_BYTES], &zero);
    let fee = value_limbs(context, &bytes[FEE..FEE + VALUE_BYTES]);
    ConstrainedClassStatement { bytes, digest, fee }
}

/// The limbs of a big-endian `u128` whose bytes are already bit-constrained.
pub(crate) fn value_limbs<Value: IValue>(
    context: &mut Context<Value>,
    bytes: &[Byte],
) -> [U16Wrapper<Var>; LIMBS] {
    assert_eq!(bytes.len(), VALUE_BYTES);
    std::array::from_fn(|limb| {
        let offset = (LIMBS - 1 - limb) * 2;
        let pair: &[Byte; 2] = bytes[offset..offset + 2]
            .try_into()
            .expect("two bytes per limb");
        constrained_u16_be_from_bytes(context, pair)
    })
}

/// A `u128` of zero for a balance side with one value.
pub(crate) fn zero_limbs<Value: IValue>(context: &mut Context<Value>) -> [U16Wrapper<Var>; LIMBS] {
    let zero = context.zero();
    [U16Wrapper::new_unsafe(zero); LIMBS]
}

/// Keeps the first root of a tree and requires every later one to equal it.
pub(crate) fn require_same<Value: IValue>(
    context: &mut Context<Value>,
    first: &mut Option<Vec<Byte>>,
    root: Vec<Byte>,
) {
    match first {
        Some(first) => require_equal_bytes(context, first, &root),
        None => *first = Some(root),
    }
}

/// A statement context of zeros, for circuits built without values.
pub(crate) fn zero_context() -> FullRelationStatementContext {
    FullRelationStatementContext {
        chain_id: [0; DIGEST],
        suite_binding_digest: [0; DIGEST],
        protocol_version: 0,
        rules_hash: [0; DIGEST],
        resource_schedule_digest: [0; DIGEST],
        valid_from_height: 0,
        valid_until_height: 0,
        intent_nonce: [0; 32],
        historic_anchor: crate::relation::full::FullRelationHistoricAnchor {
            height: 0,
            cut_id: [0; DIGEST],
            state_root: [0; DIGEST],
            private_state_root: [0; DIGEST],
        },
    }
}

/// The ENTER intent from the statement's own bytes, with an intent nonce that is not zero.
pub(crate) fn constrain_enter_intent<Value: IValue>(
    context: &mut Context<Value>,
    statement: &ConstrainedClassStatement,
) -> Vec<Byte> {
    let zero = constant_bytes(context, &[0; 32]);
    require_bytes_distinct(context, statement.intent_nonce(), &zero);
    let version = constant_bytes(context, &ENTER_INTENT_VERSION.to_be_bytes());
    constrained_domain_hash_bytes(
        context,
        ENTER_INTENT_DOMAIN,
        &[&version, &statement.bytes[..ENTER_OUTPUTS]],
    )
}

#[cfg(test)]
mod tests;
