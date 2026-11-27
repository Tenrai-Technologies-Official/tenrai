use super::{
    ORDERED_INDEX_BRANCH_DOMAIN, ORDERED_INDEX_LEAF_DOMAIN, ORDERED_INDEX_MAX_TREE_DEPTH,
    OrderedIndex, OrderedIndexEntry, OrderedIndexError, OrderedIndexNodeReader,
};
use std::{collections::BTreeSet, convert::Infallible};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use tenrai_wire::{Decoder, Encoder};

const LEAF_TAG: u8 = 1;
const BRANCH_TAG: u8 = 2;
const LEAF_HEADER_BYTES: usize = 1 + 1 + 2;
const BRANCH_BYTES: usize = 1 + 2 + 48 + 48;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Node {
    Leaf(OrderedIndexEntry),
    Branch(BranchNode),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BranchNode {
    pub(crate) bit: u16,
    pub(crate) left: Hash384,
    pub(crate) right: Hash384,
}

impl Node {
    pub(crate) fn leaf(
        index: &OrderedIndex,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<Self, OrderedIndexError> {
        index.check_key(&key)?;
        index.check_value(&value)?;
        Ok(Self::Leaf(OrderedIndexEntry::new(key, value)))
    }

    pub(crate) fn branch(
        index: &OrderedIndex,
        bit: u16,
        left: Hash384,
        right: Hash384,
    ) -> Result<Self, OrderedIndexError> {
        if bit >= encoded_key_bits(index) || left == Hash384::ZERO || right == Hash384::ZERO {
            return Err(OrderedIndexError::NonCanonicalBranch);
        }
        if left == right || left == index.empty_root() || right == index.empty_root() {
            return Err(OrderedIndexError::NonCanonicalBranch);
        }
        Ok(Self::Branch(BranchNode { bit, left, right }))
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        match self {
            Self::Leaf(entry) => {
                encoder.u8(LEAF_TAG);
                encoder.u8(u8::try_from(entry.key().len()).expect("validated key length"));
                encoder.u16(u16::try_from(entry.value().len()).expect("validated value length"));
                encoder.bytes(entry.key());
                encoder.bytes(entry.value());
            }
            Self::Branch(branch) => {
                encoder.u8(BRANCH_TAG);
                encoder.u16(branch.bit);
                encoder.hash384(branch.left);
                encoder.hash384(branch.right);
            }
        }
        encoder.finish()
    }

    pub(crate) fn id(&self, index: &OrderedIndex) -> Hash384 {
        match self {
            Self::Leaf(entry) => {
                let value_length = u16::try_from(entry.value().len())
                    .expect("validated ordered-index value length")
                    .to_be_bytes();
                let key_commitment = index.key_commitment_unchecked(entry.key());
                sha384_domain_hash(
                    index.config().domain(),
                    &[
                        ORDERED_INDEX_LEAF_DOMAIN,
                        index.config_id().as_bytes(),
                        key_commitment.as_bytes(),
                        &value_length,
                        entry.value(),
                    ],
                )
            }
            Self::Branch(branch) => {
                let bit = branch.bit.to_be_bytes();
                sha384_domain_hash(
                    index.config().domain(),
                    &[
                        ORDERED_INDEX_BRANCH_DOMAIN,
                        index.config_id().as_bytes(),
                        &bit,
                        branch.left.as_bytes(),
                        branch.right.as_bytes(),
                    ],
                )
            }
        }
    }

    pub(crate) fn decode(
        index: &OrderedIndex,
        id: Hash384,
        bytes: &[u8],
    ) -> Result<Self, OrderedIndexError> {
        let max_leaf_bytes = LEAF_HEADER_BYTES
            .checked_add(usize::from(index.config().max_key_bytes()))
            .and_then(|size| size.checked_add(usize::from(index.config().max_value_bytes())))
            .ok_or(OrderedIndexError::NodeTooLarge)?;
        if bytes.len() > max_leaf_bytes.max(BRANCH_BYTES) {
            return Err(OrderedIndexError::NodeTooLarge);
        }

        let mut decoder = Decoder::new(bytes);
        let tag = decoder.u8().map_err(|_| OrderedIndexError::MalformedNode)?;
        let node = match tag {
            LEAF_TAG => Self::decode_leaf(index, &mut decoder)?,
            BRANCH_TAG => Self::decode_branch(index, &mut decoder)?,
            _ => return Err(OrderedIndexError::UnknownNodeKind),
        };
        decoder
            .ensure_finished()
            .map_err(|_| OrderedIndexError::MalformedNode)?;
        if node.encode() != bytes {
            return Err(OrderedIndexError::MalformedNode);
        }
        if node.id(index) != id {
            return Err(OrderedIndexError::NodeHashMismatch);
        }
        Ok(node)
    }

    fn decode_leaf(
        index: &OrderedIndex,
        decoder: &mut Decoder<'_>,
    ) -> Result<Self, OrderedIndexError> {
        let key_length = usize::from(decoder.u8().map_err(|_| OrderedIndexError::MalformedNode)?);
        let value_length = usize::from(
            decoder
                .u16()
                .map_err(|_| OrderedIndexError::MalformedNode)?,
        );
        if key_length > usize::from(index.config().max_key_bytes()) {
            return Err(OrderedIndexError::KeyTooLarge);
        }
        if value_length > usize::from(index.config().max_value_bytes()) {
            return Err(OrderedIndexError::ValueTooLarge);
        }
        let key = decoder
            .bytes(key_length)
            .map_err(|_| OrderedIndexError::MalformedNode)?
            .to_vec();
        let value = decoder
            .bytes(value_length)
            .map_err(|_| OrderedIndexError::MalformedNode)?
            .to_vec();
        Self::leaf(index, key, value)
    }

    fn decode_branch(
        index: &OrderedIndex,
        decoder: &mut Decoder<'_>,
    ) -> Result<Self, OrderedIndexError> {
        let bit = decoder
            .u16()
            .map_err(|_| OrderedIndexError::MalformedNode)?;
        let left = decoder
            .hash384()
            .map_err(|_| OrderedIndexError::MalformedNode)?;
        let right = decoder
            .hash384()
            .map_err(|_| OrderedIndexError::MalformedNode)?;
        Self::branch(index, bit, left, right)
    }
}

pub(crate) fn load_node<R: OrderedIndexNodeReader>(
    index: &OrderedIndex,
    reader: &R,
    id: Hash384,
) -> Result<Node, OrderedIndexError> {
    load_node_with_bytes(index, reader, id).map(|(node, _)| node)
}

fn load_node_with_bytes<R: OrderedIndexNodeReader>(
    index: &OrderedIndex,
    reader: &R,
    id: Hash384,
) -> Result<(Node, Vec<u8>), OrderedIndexError> {
    let bytes = reader
        .read_ordered_index_node(id)?
        .ok_or(OrderedIndexError::MissingNode)?;
    let node = Node::decode(index, id, &bytes)?;
    Ok((node, bytes))
}

/// Prefix-free byte encoding: `1 || byte` for each byte, then a `0` terminator.
pub(crate) fn encoded_key_bit(key: &[u8], bit: u16) -> bool {
    let bit = usize::from(bit);
    let group = bit / 9;
    let offset = bit % 9;
    if group >= key.len() {
        return false;
    }
    if offset == 0 {
        return true;
    }
    (key[group] & (0x80 >> (offset - 1))) != 0
}

pub(crate) fn first_differing_bit(left: &[u8], right: &[u8]) -> Option<u16> {
    for (offset, (&left_byte, &right_byte)) in left.iter().zip(right).enumerate() {
        if left_byte != right_byte {
            let byte_bit = u16::try_from((left_byte ^ right_byte).leading_zeros())
                .expect("u8 leading-zero count fits u16");
            let prefix = u16::try_from(offset).expect("bounded ordered-index key offset") * 9;
            return Some(prefix + 1 + byte_bit);
        }
    }
    if left.len() == right.len() {
        None
    } else {
        Some(u16::try_from(left.len().min(right.len())).expect("bounded key length") * 9)
    }
}

fn encoded_key_bits(index: &OrderedIndex) -> u16 {
    (u16::from(index.config().max_key_bytes()) * 9) + 1
}

pub(crate) struct ValidationState {
    max_nodes: usize,
    seen: BTreeSet<Hash384>,
}

impl ValidationState {
    pub(crate) fn new(max_nodes: usize) -> Self {
        Self {
            max_nodes,
            seen: BTreeSet::new(),
        }
    }

    fn enter(&mut self, id: Hash384) -> Result<(), OrderedIndexError> {
        if !self.seen.insert(id) {
            return Err(OrderedIndexError::RepeatedNode);
        }
        if self.seen.len() > self.max_nodes {
            return Err(OrderedIndexError::ValidationLimit);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum ValidationWalkError<E> {
    Index(OrderedIndexError),
    Visitor(E),
}

pub(crate) struct Bounds {
    min: Vec<u8>,
    max: Vec<u8>,
}

pub(crate) fn validate_subtree<R: OrderedIndexNodeReader>(
    index: &OrderedIndex,
    reader: &R,
    id: Hash384,
    previous_bit: Option<u16>,
    depth: usize,
    state: &mut ValidationState,
) -> Result<Bounds, OrderedIndexError> {
    let mut visit = |_, _| Ok::<(), Infallible>(());
    match visit_subtree(index, reader, id, previous_bit, depth, state, &mut visit) {
        Ok(bounds) => Ok(bounds),
        Err(ValidationWalkError::Index(error)) => Err(error),
        Err(ValidationWalkError::Visitor(never)) => match never {},
    }
}

pub(crate) fn visit_subtree<R, E, F>(
    index: &OrderedIndex,
    reader: &R,
    id: Hash384,
    previous_bit: Option<u16>,
    depth: usize,
    state: &mut ValidationState,
    visit: &mut F,
) -> Result<Bounds, ValidationWalkError<E>>
where
    R: OrderedIndexNodeReader,
    F: FnMut(Hash384, Vec<u8>) -> Result<(), E>,
{
    if depth >= ORDERED_INDEX_MAX_TREE_DEPTH {
        return Err(ValidationWalkError::Index(
            OrderedIndexError::TreeDepthLimit,
        ));
    }
    state.enter(id).map_err(ValidationWalkError::Index)?;
    let (node, bytes) =
        load_node_with_bytes(index, reader, id).map_err(ValidationWalkError::Index)?;
    visit(id, bytes).map_err(ValidationWalkError::Visitor)?;
    match node {
        Node::Leaf(entry) => Ok(Bounds {
            min: entry.key().to_vec(),
            max: entry.key().to_vec(),
        }),
        Node::Branch(branch) => {
            if previous_bit.is_some_and(|previous| branch.bit <= previous) {
                return Err(ValidationWalkError::Index(
                    OrderedIndexError::NonCanonicalBranch,
                ));
            }
            let left = visit_subtree(
                index,
                reader,
                branch.left,
                Some(branch.bit),
                depth + 1,
                state,
                visit,
            )?;
            let right = visit_subtree(
                index,
                reader,
                branch.right,
                Some(branch.bit),
                depth + 1,
                state,
                visit,
            )?;
            if left.max >= right.min {
                return Err(ValidationWalkError::Index(
                    OrderedIndexError::NonCanonicalBranch,
                ));
            }
            if first_differing_bit(&left.min, &right.max) != Some(branch.bit)
                || encoded_key_bit(&left.max, branch.bit)
                || !encoded_key_bit(&right.min, branch.bit)
            {
                return Err(ValidationWalkError::Index(
                    OrderedIndexError::NonCanonicalBranch,
                ));
            }
            Ok(Bounds {
                min: left.min,
                max: right.max,
            })
        }
    }
}
