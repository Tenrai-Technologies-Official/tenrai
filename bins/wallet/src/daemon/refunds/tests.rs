//! Genuine QC + signed HTTP binding; consensus transition validation is qualified separately.
use super::*;
use crate::session::public_settlement::tests::{fixture::Proofs, harness::Harness};
use tenrai_primitives::{SpendLock, native_hash};
use tenrai_traidag::{UtxoRecord, UtxoSource};
use tenrai_wallet::{DerivationPath, RefundWatchIntent, Rules, Wallet};
use tenrai_wire::OutPoint;
mod fixture;
use fixture::*;
mod cancel;
mod hostile;
mod money;
mod replacements;
