//! Immutable account-local pages. Only ciphertext hashes appear in the storage interface.
use super::{Tsp2WalletAccount, Tsp2WalletError};
use crate::{Decoder, Encoder};
use rand_core::{CryptoRng, RngCore};
use tenrai_auth::{SEALED_STATE_KEY_BYTES, open_state, seal_state};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use zeroize::{Zeroize, Zeroizing};

pub const TSP2_INVENTORY_MAX_PAGE: usize = 16_384 + 40;
pub(super) const MAX_HEIGHT: u8 = 32;
pub(super) const MAX_CACHED_PAGES: usize = 256;
pub(super) const MAX_VALUE: usize = 2_048;
const KEY_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-INVENTORY/KEY/V1";
const CONTEXT_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-INVENTORY/CONTEXT/V1";
const ID_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-INVENTORY/CIPHERTEXT/V1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Tsp2InventoryTree {
    Notes = 1,
    Nullifiers = 2,
    Values = 3,
    Witnesses = 4,
}

impl Tsp2InventoryTree {
    pub(super) fn key_bytes(self) -> usize {
        match self {
            Self::Notes => 8,
            Self::Nullifiers => 48,
            Self::Values => 24,
            Self::Witnesses => 9,
        }
    }
    pub(super) fn degree(self) -> usize {
        if self == Self::Notes { 4 } else { 16 }
    }
    pub(super) fn max_keys(self) -> usize {
        self.degree() * 2 - 1
    }
    fn from_tag(tag: u8) -> Result<Self, Tsp2WalletError> {
        match tag {
            1 => Ok(Self::Notes),
            2 => Ok(Self::Nullifiers),
            3 => Ok(Self::Values),
            4 => Ok(Self::Witnesses),
            _ => Err(Tsp2WalletError::SealedState),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Tsp2InventoryBinding {
    generation: Hash384,
}

impl Tsp2InventoryBinding {
    pub fn new(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        let mut generation = [0; 48];
        rng.fill_bytes(&mut generation);
        Self {
            generation: Hash384(generation),
        }
    }
    pub const fn generation(self) -> Hash384 {
        self.generation
    }
    pub fn from_generation(generation: Hash384) -> Self {
        Self { generation }
    }
    fn context(self, account: &Tsp2WalletAccount, tree: Tsp2InventoryTree) -> Hash384 {
        sha384_domain_hash(
            CONTEXT_DOMAIN,
            &[
                account.chain_id.as_bytes(),
                &account.account.to_be_bytes(),
                account.owner.as_bytes(),
                self.generation.as_bytes(),
                &[tree as u8],
            ],
        )
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Link {
    Stored(Hash384),
    Planned(usize),
}

#[derive(Clone, Eq, PartialEq)]
pub struct Tsp2InventoryCell {
    pub(super) key: Vec<u8>,
    pub(super) value: Vec<u8>,
}

impl Tsp2InventoryCell {
    pub fn new(key: Vec<u8>, value: Vec<u8>) -> Self {
        Self { key, value }
    }
    pub fn key(&self) -> &[u8] {
        &self.key
    }
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

impl Drop for Tsp2InventoryCell {
    fn drop(&mut self) {
        self.key.zeroize();
        self.value.zeroize();
    }
}

#[derive(Clone)]
pub(super) struct Node {
    pub height: u8,
    pub cells: Vec<Tsp2InventoryCell>,
    pub children: Vec<Link>,
}

impl Node {
    pub fn leaf(cells: Vec<Tsp2InventoryCell>) -> Self {
        Self {
            height: 0,
            cells,
            children: Vec::new(),
        }
    }
    pub fn validate(
        &self,
        tree: Tsp2InventoryTree,
        empty_root: bool,
    ) -> Result<(), Tsp2WalletError> {
        if self.height > MAX_HEIGHT
            || self.cells.len() > tree.max_keys()
            || (!empty_root && self.cells.is_empty())
            || self
                .cells
                .iter()
                .any(|cell| cell.key.len() != tree.key_bytes() || cell.value.len() > MAX_VALUE)
            || self.cells.windows(2).any(|pair| pair[0].key >= pair[1].key)
            || (self.height == 0 && !self.children.is_empty())
            || (self.height != 0 && self.children.len() != self.cells.len() + 1)
        {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(())
    }
    pub fn children_ids(&self) -> Result<Vec<Hash384>, Tsp2WalletError> {
        self.children
            .iter()
            .map(|child| match child {
                Link::Stored(id) => Ok(*id),
                Link::Planned(_) => Err(Tsp2WalletError::MalformedState),
            })
            .collect()
    }
}

pub fn tsp2_inventory_page_id(sealed: &[u8]) -> Result<Hash384, Tsp2WalletError> {
    if sealed.len() < 40 || sealed.len() > TSP2_INVENTORY_MAX_PAGE {
        return Err(Tsp2WalletError::SealedState);
    }
    Ok(sha384_domain_hash(ID_DOMAIN, &[sealed]))
}

fn key(account: &Tsp2WalletAccount) -> Zeroizing<[u8; SEALED_STATE_KEY_BYTES]> {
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

pub(super) fn seal(
    binding: Tsp2InventoryBinding,
    account: &Tsp2WalletAccount,
    tree: Tsp2InventoryTree,
    node: &Node,
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<(Hash384, Vec<u8>), Tsp2WalletError> {
    node.validate(tree, false)?;
    let mut out = Encoder::default();
    out.u16(1);
    out.u8(tree as u8);
    out.u8(node.height);
    out.u16(u16::try_from(node.cells.len()).map_err(|_| Tsp2WalletError::MalformedState)?);
    for cell in &node.cells {
        out.bytes(&cell.key);
        out.u16(u16::try_from(cell.value.len()).map_err(|_| Tsp2WalletError::MalformedState)?);
        out.bytes(&cell.value);
    }
    for id in node.children_ids()? {
        out.hash384(id);
    }
    let plain = Zeroizing::new(out.finish());
    if plain.len() > TSP2_INVENTORY_MAX_PAGE - 40 {
        return Err(Tsp2WalletError::MalformedState);
    }
    let sealed = seal_state(
        &key(account),
        binding.context(account, tree).as_bytes(),
        &plain,
        rng,
    );
    Ok((tsp2_inventory_page_id(&sealed)?, sealed))
}

pub(super) fn open(
    binding: Tsp2InventoryBinding,
    account: &Tsp2WalletAccount,
    tree: Tsp2InventoryTree,
    id: Hash384,
    sealed: &[u8],
) -> Result<Node, Tsp2WalletError> {
    if tsp2_inventory_page_id(sealed)? != id {
        return Err(Tsp2WalletError::SealedState);
    }
    let plain = open_state(
        &key(account),
        binding.context(account, tree).as_bytes(),
        sealed,
    )
    .ok_or(Tsp2WalletError::SealedState)?;
    let bad = |_| Tsp2WalletError::SealedState;
    let mut input = Decoder::new(&plain);
    if input.u16().map_err(bad)? != 1
        || Tsp2InventoryTree::from_tag(input.u8().map_err(bad)?)? != tree
    {
        return Err(Tsp2WalletError::SealedState);
    }
    let height = input.u8().map_err(bad)?;
    let count = usize::from(input.u16().map_err(bad)?);
    if height > MAX_HEIGHT || count == 0 || count > tree.max_keys() {
        return Err(Tsp2WalletError::SealedState);
    }
    let mut cells = Vec::with_capacity(count);
    for _ in 0..count {
        let key = input.bytes(tree.key_bytes()).map_err(bad)?.to_vec();
        let size = usize::from(input.u16().map_err(bad)?);
        if size > MAX_VALUE {
            return Err(Tsp2WalletError::SealedState);
        }
        cells.push(Tsp2InventoryCell {
            key,
            value: input.bytes(size).map_err(bad)?.to_vec(),
        });
    }
    let mut children = Vec::new();
    if height != 0 {
        for _ in 0..=count {
            children.push(Link::Stored(input.hash384().map_err(bad)?));
        }
    }
    input.ensure_finished().map_err(bad)?;
    let node = Node {
        height,
        cells,
        children,
    };
    node.validate(tree, false)?;
    Ok(node)
}
