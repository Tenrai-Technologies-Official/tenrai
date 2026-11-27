//! Persist only bounded provisional roots and the resumable encrypted scratch protocol.
use super::super::inventory_checkpoint::{Tsp2InventoryCheckpoint, Tsp2InventoryResume};
use super::*;
use crate::{Decoder, Encoder, FinalityTracker, TrustedGenesisFinalityBundle};
use tenrai_auth::{SEALED_STATE_KEY_BYTES, open_state, seal_state};
use tenrai_primitives::sha384_domain_hash;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-PAGED-REFRESH/CHECKPOINT/V1";
pub const TSP2_PAGED_REFRESH_MAX_CHECKPOINT: usize = 262_144;

impl Tsp2PagedRefresh {
    pub fn seal_checkpoint(
        &self,
        finality: &FinalityTracker,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        if self.failed || !self.checkpoint_requested {
            return Err(Tsp2WalletError::OutOfTurn);
        }
        let (target, scratch) = match &self.phase {
            Phase::Historical(recovery) => {
                if !recovery.checkpoint_ready() {
                    return Err(Tsp2WalletError::OutOfTurn);
                }
                let working = recovery
                    .working_inventory()
                    .ok_or(Tsp2WalletError::OutOfTurn)?;
                (
                    Tsp2InventoryCheckpoint::seal_notes(
                        finality,
                        &self.anchor,
                        &self.committed,
                        working,
                        account,
                        rng,
                    )?,
                    recovery.seal_checkpoint(account, rng)?,
                )
            }
            Phase::Notes {
                state,
                change: None,
            } => (
                Tsp2InventoryCheckpoint::seal_notes(
                    finality,
                    &self.anchor,
                    &self.committed,
                    state,
                    account,
                    rng,
                )?,
                Vec::new(),
            ),
            Phase::Delta(scan) => (
                Tsp2InventoryCheckpoint::seal_delta(
                    finality,
                    &self.anchor,
                    &self.committed,
                    scan,
                    account,
                    rng,
                )?,
                Vec::new(),
            ),
            Phase::Full(scan) => (
                Tsp2InventoryCheckpoint::seal_spends(
                    finality,
                    &self.anchor,
                    &self.committed,
                    scan,
                    account,
                    rng,
                )?,
                Vec::new(),
            ),
            _ => return Err(Tsp2WalletError::OutOfTurn),
        };
        let mut out = Encoder::default();
        out.u16(1);
        out.u32(target.len() as u32);
        out.bytes(&target);
        out.u32(scratch.len() as u32);
        out.bytes(&scratch);
        let plain = Zeroizing::new(out.finish());
        if plain.len() + 40 > TSP2_PAGED_REFRESH_MAX_CHECKPOINT {
            return Err(Tsp2WalletError::MalformedState);
        }
        let genesis = finality.anchor().genesis_id();
        Ok(seal_state(
            &key(account, genesis),
            context(account, genesis).as_bytes(),
            &plain,
            rng,
        ))
    }
    pub fn from_checkpoint(
        bundle: TrustedGenesisFinalityBundle,
        account: &Tsp2WalletAccount,
        sealed: &[u8],
    ) -> Result<(FinalityTracker, Self), Tsp2WalletError> {
        if sealed.len() > TSP2_PAGED_REFRESH_MAX_CHECKPOINT
            || bundle.rules().chain_id() != account.chain_id()
        {
            return Err(Tsp2WalletError::SealedState);
        }
        let genesis = bundle.descriptor().genesis_id();
        let plain = open_state(
            &key(account, genesis),
            context(account, genesis).as_bytes(),
            sealed,
        )
        .ok_or(Tsp2WalletError::SealedState)?;
        let bad = |_| Tsp2WalletError::SealedState;
        let mut input = Decoder::new(&plain);
        if input.u16().map_err(bad)? != 1 {
            return Err(Tsp2WalletError::SealedState);
        }
        let count = input.u32().map_err(bad)? as usize;
        if count > 65_536 {
            return Err(Tsp2WalletError::SealedState);
        }
        let target =
            Tsp2InventoryCheckpoint::open(bundle, account, input.bytes(count).map_err(bad)?)?;
        let count = input.u32().map_err(bad)? as usize;
        if count > 131_072 {
            return Err(Tsp2WalletError::SealedState);
        }
        let scratch = input.bytes(count).map_err(bad)?;
        input.ensure_finished().map_err(bad)?;
        let (finality, anchor, committed, resume) = target.into_parts();
        let phase = if !scratch.is_empty() {
            let Tsp2InventoryResume::Notes(working) = resume else {
                return Err(Tsp2WalletError::SealedState);
            };
            let recovery = Tsp2HistoricalRecovery::from_checkpoint(account, &anchor, scratch)?;
            if recovery
                .working_inventory()
                .is_none_or(|state| state.encode() != working.encode())
            {
                return Err(Tsp2WalletError::SealedState);
            }
            Phase::Historical(Box::new(recovery))
        } else {
            match resume {
                Tsp2InventoryResume::Notes(state) => Phase::Notes {
                    state,
                    change: None,
                },
                Tsp2InventoryResume::Spends(scan) => Phase::Full(Box::new(scan)),
                Tsp2InventoryResume::Delta(scan) => Phase::Delta(Box::new(scan)),
            }
        };
        Ok((
            finality,
            Self {
                anchor,
                committed,
                phase,
                checkpoint_due: false,
                checkpoint_requested: false,
                result: None,
                failed: false,
            },
        ))
    }
}
fn context(account: &Tsp2WalletAccount, genesis: Hash384) -> Hash384 {
    sha384_domain_hash(
        DOMAIN,
        &[
            genesis.as_bytes(),
            account.chain_id().as_bytes(),
            &account.account().to_be_bytes(),
            account.owner().as_bytes(),
        ],
    )
}
fn key(account: &Tsp2WalletAccount, genesis: Hash384) -> Zeroizing<[u8; SEALED_STATE_KEY_BYTES]> {
    let digest = Zeroizing::new(
        sha384_domain_hash(
            DOMAIN,
            &[
                context(account, genesis).as_bytes(),
                account.owner_secret.as_bytes(),
            ],
        )
        .0,
    );
    let mut key = Zeroizing::new([0; SEALED_STATE_KEY_BYTES]);
    key.copy_from_slice(&digest[..SEALED_STATE_KEY_BYTES]);
    key
}
