//! Deterministic linear two-pointer selection over the local encrypted value index.
use super::inventory_io::{
    Tsp2InventoryCommand as Command, Tsp2InventoryOperation as Operation, Tsp2InventoryRequest,
};
use super::inventory_pages::{Tsp2InventoryCell, Tsp2InventoryTree};
use super::inventory_state::Tsp2PagedInventory;
use super::{Tsp2SelectionProblem, Tsp2WalletAccount, Tsp2WalletError};
use crate::tsp2::profile::TSP2_MINIMUM_NOTE_VALUE_ATOMS;
use rand_core::{CryptoRng, RngCore};
use std::collections::VecDeque;
use tenrai_primitives::Hash384;

const RESERVED_LIMIT: usize = 512;
struct Direction {
    reverse: bool,
    after: Option<Vec<u8>>,
    buffered: VecDeque<Tsp2InventoryCell>,
    ended: bool,
}
/// The best pair so far: its total, the leaves of its two notes and their keys.
type BestPair = (u128, [u64; 2], Vec<u8>, Vec<u8>);
pub struct Tsp2InventorySelection {
    state: Tsp2PagedInventory,
    needed: u128,
    threshold: u128,
    reserved: Vec<u64>,
    directions: [Direction; 2],
    active: Option<(usize, Operation)>,
    top: Vec<Tsp2InventoryCell>,
    largest: Option<u128>,
    low: Option<Tsp2InventoryCell>,
    high: Option<Tsp2InventoryCell>,
    best: Option<BestPair>,
    result: Option<Result<([u64; 2], u128), Tsp2SelectionProblem>>,
    initialized: bool,
}
impl Tsp2InventorySelection {
    pub fn new(
        state: &Tsp2PagedInventory,
        needed: u128,
        reserved: &[u64],
    ) -> Result<Self, Tsp2WalletError> {
        if reserved.len() > RESERVED_LIMIT {
            return Err(Tsp2WalletError::MalformedState);
        }
        let threshold =
            needed
                .checked_add(TSP2_MINIMUM_NOTE_VALUE_ATOMS)
                .ok_or(Tsp2WalletError::Amount(
                    "the payment and minimum change overflow",
                ))?;
        let direction = |reverse| Direction {
            reverse,
            after: None,
            buffered: VecDeque::new(),
            ended: false,
        };
        Ok(Self {
            state: state.clone(),
            needed,
            threshold,
            reserved: reserved.to_vec(),
            directions: [direction(false), direction(true)],
            active: None,
            top: Vec::new(),
            largest: None,
            low: None,
            high: None,
            best: None,
            result: None,
            initialized: false,
        })
    }
    pub fn next(
        &mut self,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Option<Tsp2InventoryRequest>, Tsp2WalletError> {
        if self.result.is_some() {
            return Ok(None);
        }
        loop {
            if let Some((side, operation)) = &mut self.active {
                if let Some(request) = operation.next(account, rng)? {
                    return Ok(Some(request));
                }
                let side = *side;
                let (_, operation) = self.active.take().ok_or(Tsp2WalletError::MalformedState)?;
                let cells = operation.finish()?.cells;
                let direction = &mut self.directions[side];
                if cells.len() < 128 {
                    direction.ended = true;
                }
                if let Some(last) = cells.last() {
                    direction.after = Some(last.key.clone());
                }
                for cell in cells {
                    let (_, leaf) = coordinates(&cell)?;
                    if !self.reserved.contains(&leaf) {
                        direction.buffered.push_back(cell);
                    }
                }
            }
            if !self.initialized {
                while self.top.len() < 2 {
                    let Some(cell) = self.directions[1].buffered.pop_front() else {
                        break;
                    };
                    self.top.push(cell);
                }
                if self.top.len() < 2 {
                    if self.directions[1].ended {
                        self.result = Some(Err(Tsp2SelectionProblem::TooFewNotes));
                        return Ok(None);
                    }
                    self.read(1)?;
                    continue;
                }
                let total = coordinates(&self.top[0])?
                    .0
                    .checked_add(coordinates(&self.top[1])?.0)
                    .ok_or(Tsp2WalletError::SealedState)?;
                self.largest = Some(total);
                while let Some(cell) = self.top.pop() {
                    self.directions[1].buffered.push_front(cell);
                }
                self.initialized = true;
            }
            if self.low.is_none() {
                self.low = self.directions[0].buffered.pop_front();
                if self.low.is_none() && !self.directions[0].ended {
                    self.read(0)?;
                    continue;
                }
            }
            if self.high.is_none() {
                self.high = self.directions[1].buffered.pop_front();
                if self.high.is_none() && !self.directions[1].ended {
                    self.read(1)?;
                    continue;
                }
            }
            let pair = self.low.as_ref().zip(self.high.as_ref());
            if pair.is_none_or(|(low, high)| low.key >= high.key) {
                self.result = Some(match self.best.take() {
                    Some((total, sources, _, _)) => Ok((sources, total - self.needed)),
                    None => Err(if self.largest.is_some_and(|total| total < self.needed) {
                        Tsp2SelectionProblem::NotEnough
                    } else {
                        Tsp2SelectionProblem::NoPair
                    }),
                });
                return Ok(None);
            }
            let (low, high) = pair.ok_or(Tsp2WalletError::MalformedState)?;
            let (low_value, low_leaf) = coordinates(low)?;
            let (high_value, high_leaf) = coordinates(high)?;
            let total = low_value
                .checked_add(high_value)
                .ok_or(Tsp2WalletError::SealedState)?;
            if total >= self.threshold {
                let improve = self
                    .best
                    .as_ref()
                    .is_none_or(|(old, _, old_low, old_high)| {
                        (total, &low.key, &high.key) < (*old, old_low, old_high)
                    });
                if improve {
                    self.best = Some((
                        total,
                        [low_leaf, high_leaf],
                        low.key.clone(),
                        high.key.clone(),
                    ));
                }
                self.high = None;
            } else {
                self.low = None;
            }
        }
    }
    fn read(&mut self, side: usize) -> Result<(), Tsp2WalletError> {
        let direction = &self.directions[side];
        self.active = Some((
            side,
            Operation::new(
                self.state.binding,
                Tsp2InventoryTree::Values,
                self.state.root(Tsp2InventoryTree::Values),
                Command::Range {
                    after: direction.after.clone(),
                    reverse: direction.reverse,
                    limit: 128,
                },
            )?,
        ));
        Ok(())
    }
    pub fn take_read(
        &mut self,
        account: &Tsp2WalletAccount,
        id: Hash384,
        sealed: &[u8],
    ) -> Result<(), Tsp2WalletError> {
        self.active
            .as_mut()
            .ok_or(Tsp2WalletError::MalformedState)?
            .1
            .take_read(account, id, sealed)
    }
    pub fn finish(self) -> Result<Result<([u64; 2], u128), Tsp2SelectionProblem>, Tsp2WalletError> {
        self.result.ok_or(Tsp2WalletError::MalformedState)
    }
}
fn coordinates(cell: &Tsp2InventoryCell) -> Result<(u128, u64), Tsp2WalletError> {
    if cell.key.len() != 24 || !cell.value.is_empty() {
        return Err(Tsp2WalletError::SealedState);
    }
    let value = u128::from_be_bytes(
        cell.key[..16]
            .try_into()
            .map_err(|_| Tsp2WalletError::SealedState)?,
    );
    let leaf = u64::from_be_bytes(
        cell.key[16..]
            .try_into()
            .map_err(|_| Tsp2WalletError::SealedState)?,
    );
    if value == 0 {
        return Err(Tsp2WalletError::SealedState);
    }
    Ok((value, leaf))
}

#[cfg(test)]
#[path = "tests/select.rs"]
mod tests;
