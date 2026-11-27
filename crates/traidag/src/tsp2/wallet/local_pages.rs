//! Account-local encrypted scratch pages. Page names disclose no note or nullifier coordinate.

use super::{Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError};
use crate::{Decoder, Encoder};
use rand_core::{CryptoRng, RngCore};
use tenrai_auth::{SEALED_STATE_KEY_BYTES, open_state, seal_state};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use zeroize::Zeroizing;

pub const TSP2_LOCAL_SCAN_PAGE_ROWS: usize = 256;
const RECORD_BYTES: usize = 48 + 8;
const HEADER_BYTES: usize = 2 + 2;
pub const TSP2_LOCAL_SCAN_MAX_SEALED_PAGE: usize =
    HEADER_BYTES + TSP2_LOCAL_SCAN_PAGE_ROWS * RECORD_BYTES + 40;
const KEY_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-LOCAL-PAGE/KEY/V1";
const CONTEXT_DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-LOCAL-PAGE/CONTEXT/V1";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Tsp2LocalScanBinding {
    pub(super) anchor: Hash384,
    pub(super) note_root: Hash384,
    pub(super) nullifier_root: Hash384,
    pub(super) generation: Hash384,
}

impl Tsp2LocalScanBinding {
    pub fn new(anchor: &Tsp2WalletAnchor, rng: &mut (impl CryptoRng + RngCore)) -> Self {
        let mut generation = [0; 48];
        rng.fill_bytes(&mut generation);
        Self::at_generation(anchor, Hash384(generation))
    }

    pub const fn generation(&self) -> Hash384 {
        self.generation
    }

    pub(super) fn at_generation(anchor: &Tsp2WalletAnchor, generation: Hash384) -> Self {
        Self {
            anchor: sha384_domain_hash(
                CONTEXT_DOMAIN,
                &[
                    &anchor.height().to_be_bytes(),
                    anchor.rules_hash().as_bytes(),
                    anchor.private_extension_root().as_bytes(),
                ],
            ),
            note_root: anchor.note_tree_root(),
            nullifier_root: anchor.permanent_nullifier_root(),
            generation,
        }
    }

    fn context(self, account: &Tsp2WalletAccount, page: Tsp2LocalScanPage) -> Hash384 {
        sha384_domain_hash(
            CONTEXT_DOMAIN,
            &[
                account.chain_id.as_bytes(),
                &account.account.to_be_bytes(),
                account.owner.as_bytes(),
                self.anchor.as_bytes(),
                self.note_root.as_bytes(),
                self.nullifier_root.as_bytes(),
                self.generation.as_bytes(),
                &[page.order as u8],
                &page.pass.to_be_bytes(),
                &page.index.to_be_bytes(),
            ],
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Tsp2LocalScanOrder {
    Nullifier = 1,
    Leaf = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tsp2LocalScanPage {
    pub order: Tsp2LocalScanOrder,
    pub pass: u16,
    pub index: u64,
}

impl Tsp2LocalScanPage {
    /// A path component under this account's scratch generation, never a private leaf/key.
    pub fn name(self) -> String {
        format!("{}-{}-{}", self.order as u8, self.pass, self.index)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Tsp2LocalScanCandidate {
    pub(super) key: Hash384,
    pub(super) leaf: u64,
}

impl Tsp2LocalScanCandidate {
    pub(super) fn compare(self, other: Self, order: Tsp2LocalScanOrder) -> std::cmp::Ordering {
        match order {
            Tsp2LocalScanOrder::Nullifier => self.key.cmp(&other.key),
            Tsp2LocalScanOrder::Leaf => self.leaf.cmp(&other.leaf),
        }
    }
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

pub(super) fn validate(
    rows: &[Tsp2LocalScanCandidate],
    order: Tsp2LocalScanOrder,
) -> Result<(), Tsp2WalletError> {
    if rows.is_empty()
        || rows.len() > TSP2_LOCAL_SCAN_PAGE_ROWS
        || rows
            .windows(2)
            .any(|pair| !pair[0].compare(pair[1], order).is_lt())
    {
        return Err(Tsp2WalletError::SealedState);
    }
    Ok(())
}

pub(super) fn seal(
    binding: Tsp2LocalScanBinding,
    account: &Tsp2WalletAccount,
    page: Tsp2LocalScanPage,
    rows: &[Tsp2LocalScanCandidate],
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<Vec<u8>, Tsp2WalletError> {
    validate(rows, page.order)?;
    let mut encoder = Encoder::default();
    encoder.u16(1);
    encoder.u16(u16::try_from(rows.len()).map_err(|_| Tsp2WalletError::MalformedState)?);
    for row in rows {
        encoder.hash384(row.key);
        encoder.u64(row.leaf);
    }
    let plain = Zeroizing::new(encoder.finish());
    Ok(seal_state(
        &key(account),
        binding.context(account, page).as_bytes(),
        &plain,
        rng,
    ))
}

pub(super) fn open(
    binding: Tsp2LocalScanBinding,
    account: &Tsp2WalletAccount,
    page: Tsp2LocalScanPage,
    sealed: &[u8],
    expected: usize,
) -> Result<Vec<Tsp2LocalScanCandidate>, Tsp2WalletError> {
    if sealed.len() > TSP2_LOCAL_SCAN_MAX_SEALED_PAGE
        || expected == 0
        || expected > TSP2_LOCAL_SCAN_PAGE_ROWS
    {
        return Err(Tsp2WalletError::SealedState);
    }
    let plain = open_state(
        &key(account),
        binding.context(account, page).as_bytes(),
        sealed,
    )
    .ok_or(Tsp2WalletError::SealedState)?;
    let bad = |_| Tsp2WalletError::SealedState;
    let mut input = Decoder::new(&plain);
    if input.u16().map_err(bad)? != 1 || usize::from(input.u16().map_err(bad)?) != expected {
        return Err(Tsp2WalletError::SealedState);
    }
    let mut rows = Vec::with_capacity(expected);
    for _ in 0..expected {
        rows.push(Tsp2LocalScanCandidate {
            key: input.hash384().map_err(bad)?,
            leaf: input.u64().map_err(bad)?,
        });
    }
    input.ensure_finished().map_err(bad)?;
    validate(&rows, page.order)?;
    Ok(rows)
}

#[cfg(test)]
mod tests;

pub(super) mod checkpoint;
