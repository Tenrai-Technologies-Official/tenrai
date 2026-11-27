//! Account-authenticated restart state at whole public-page boundaries.
use super::inventory_delta::Tsp2InventorySpendDelta;
use super::inventory_spends::Tsp2InventorySpendScan;
use super::inventory_state::Tsp2PagedInventory;
use super::{Tsp2WalletAccount, Tsp2WalletAnchor, Tsp2WalletError};
use crate::tsp2::recipient_registry_bundle::TSP2_RECIPIENT_REGISTRY_BUNDLE_STATE_BYTES;
use crate::tsp2::state_record::TSP2_STATE_RECORD_BYTES;
use crate::{
    Decoder, Encoder, FINALIZED_HEAD_RECORD_BYTES, FinalityTracker, FinalizedHead,
    STATE_COMMITMENT_BYTES, StateCommitment, TrustedGenesisFinalityBundle,
};
use rand_core::{CryptoRng, RngCore};
use tenrai_auth::{SEALED_STATE_KEY_BYTES, open_state, seal_state};
use tenrai_primitives::{Hash384, sha384_domain_hash};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"TRAI/TSP2/WALLET-INVENTORY/CHECKPOINT/V1";
pub const TSP2_INVENTORY_MAX_CHECKPOINT: usize = 65_536;
#[expect(
    clippy::large_enum_variant,
    reason = "one resume point a refresh, replaced as it goes on"
)]
pub enum Tsp2InventoryResume {
    Notes(Tsp2PagedInventory),
    Spends(Tsp2InventorySpendScan),
    Delta(Tsp2InventorySpendDelta),
}
pub struct Tsp2InventoryCheckpoint {
    finality: FinalityTracker,
    anchor: Tsp2WalletAnchor,
    committed: Tsp2PagedInventory,
    resume: Tsp2InventoryResume,
}
impl Tsp2InventoryCheckpoint {
    pub fn seal_notes(
        finality: &FinalityTracker,
        anchor: &Tsp2WalletAnchor,
        committed: &Tsp2PagedInventory,
        working: &Tsp2PagedInventory,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        Self::seal(
            finality,
            anchor,
            committed,
            0,
            &working.encode(),
            working,
            account,
            rng,
        )
    }
    pub fn seal_spends(
        finality: &FinalityTracker,
        anchor: &Tsp2WalletAnchor,
        committed: &Tsp2PagedInventory,
        scan: &Tsp2InventorySpendScan,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        Self::seal(
            finality,
            anchor,
            committed,
            1,
            &scan.checkpoint()?,
            scan.inventory(),
            account,
            rng,
        )
    }
    pub fn seal_delta(
        finality: &FinalityTracker,
        anchor: &Tsp2WalletAnchor,
        committed: &Tsp2PagedInventory,
        scan: &Tsp2InventorySpendDelta,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        Self::seal(
            finality,
            anchor,
            committed,
            2,
            &scan.checkpoint()?,
            scan.inventory(),
            account,
            rng,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn seal(
        finality: &FinalityTracker,
        anchor: &Tsp2WalletAnchor,
        committed: &Tsp2PagedInventory,
        phase: u8,
        payload: &[u8],
        working: &Tsp2PagedInventory,
        account: &Tsp2WalletAccount,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Vec<u8>, Tsp2WalletError> {
        let trusted = finality.anchor();
        let target = anchor.admission.anchor().head();
        if trusted.head().height() > target.height()
            || trusted.head().chain_id() != target.chain_id()
            || target.chain_id() != account.chain_id()
            || committed.verified_height() > anchor.height()
            || working.next_leaf_index() > anchor.note_count()
            || working.verified_height() > anchor.height()
        {
            return Err(Tsp2WalletError::AnchorMismatch);
        }
        let mut out = Encoder::default();
        out.u16(2);
        out.hash384(trusted.genesis_id());
        out.bytes(&trusted.head().encode());
        out.bytes(&trusted.state().encode());
        out.bytes(&target.encode());
        out.bytes(&anchor.finalized_state.encode());
        out.bytes(&anchor.record.canonical_bytes());
        out.bytes(&anchor.registry.canonical_bytes());
        let committed = committed.encode();
        out.u32(committed.len() as u32);
        out.bytes(&committed);
        out.u8(phase);
        out.u32(payload.len() as u32);
        out.bytes(payload);
        let plain = Zeroizing::new(out.finish());
        if plain.len() + 40 > TSP2_INVENTORY_MAX_CHECKPOINT {
            return Err(Tsp2WalletError::MalformedState);
        }
        Ok(seal_state(
            &key(account, trusted.genesis_id()),
            context(account, trusted.genesis_id()).as_bytes(),
            &plain,
            rng,
        ))
    }
    pub fn open(
        bundle: TrustedGenesisFinalityBundle,
        account: &Tsp2WalletAccount,
        sealed: &[u8],
    ) -> Result<Self, Tsp2WalletError> {
        if sealed.len() > TSP2_INVENTORY_MAX_CHECKPOINT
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
        if input.u16().map_err(bad)? != 2 || input.hash384().map_err(bad)? != genesis {
            return Err(Tsp2WalletError::SealedState);
        }
        let head =
            FinalizedHead::decode_record(input.bytes(FINALIZED_HEAD_RECORD_BYTES).map_err(bad)?)
                .map_err(|_| Tsp2WalletError::SealedState)?
                .into_head();
        let state = StateCommitment::from_bytes(input.bytes(STATE_COMMITMENT_BYTES).map_err(bad)?)
            .map_err(|_| Tsp2WalletError::SealedState)?;
        let finality = FinalityTracker::restored(bundle, head, state)
            .map_err(|error| Tsp2WalletError::Finality(error.to_string()))?;
        let target =
            FinalizedHead::decode_record(input.bytes(FINALIZED_HEAD_RECORD_BYTES).map_err(bad)?)
                .map_err(|_| Tsp2WalletError::SealedState)?
                .into_head();
        let target_state =
            StateCommitment::from_bytes(input.bytes(STATE_COMMITMENT_BYTES).map_err(bad)?)
                .map_err(|_| Tsp2WalletError::SealedState)?;
        if target.height() < head.height() || target.chain_id() != head.chain_id() {
            return Err(Tsp2WalletError::SealedState);
        }
        let record = input.bytes(TSP2_STATE_RECORD_BYTES).map_err(bad)?;
        let registry = input
            .bytes(TSP2_RECIPIENT_REGISTRY_BUNDLE_STATE_BYTES)
            .map_err(bad)?;
        let anchor = Tsp2WalletAnchor::new(target, target_state, record, registry)?;
        let count = input.u32().map_err(bad)? as usize;
        if count > 8192 {
            return Err(Tsp2WalletError::SealedState);
        }
        let committed = Tsp2PagedInventory::decode(input.bytes(count).map_err(bad)?)?;
        let phase = input.u8().map_err(bad)?;
        let count = input.u32().map_err(bad)? as usize;
        if count > 40_960 {
            return Err(Tsp2WalletError::SealedState);
        }
        let payload = input.bytes(count).map_err(bad)?;
        let resume = match phase {
            0 => {
                if count > 8192 {
                    return Err(Tsp2WalletError::SealedState);
                }
                let working = Tsp2PagedInventory::decode(payload)?;
                if working.next_leaf_index() > anchor.note_count()
                    || working.verified_height() > anchor.height()
                {
                    return Err(Tsp2WalletError::SealedState);
                }
                Tsp2InventoryResume::Notes(working)
            }
            1 => Tsp2InventoryResume::Spends(Tsp2InventorySpendScan::resume(&anchor, payload)?),
            2 => Tsp2InventoryResume::Delta(Tsp2InventorySpendDelta::resume(&anchor, payload)?),
            _ => return Err(Tsp2WalletError::SealedState),
        };
        input.ensure_finished().map_err(bad)?;
        if committed.verified_height() > anchor.height() {
            return Err(Tsp2WalletError::SealedState);
        }
        Ok(Self {
            finality,
            anchor,
            committed,
            resume,
        })
    }
    pub fn anchor(&self) -> &Tsp2WalletAnchor {
        &self.anchor
    }
    pub fn committed(&self) -> &Tsp2PagedInventory {
        &self.committed
    }
    pub fn working(&self) -> &Tsp2PagedInventory {
        match &self.resume {
            Tsp2InventoryResume::Notes(state) => state,
            Tsp2InventoryResume::Spends(scan) => scan.inventory(),
            Tsp2InventoryResume::Delta(scan) => scan.inventory(),
        }
    }
    pub fn proof_base(&self) -> Option<&Tsp2PagedInventory> {
        match &self.resume {
            Tsp2InventoryResume::Delta(scan) => Some(scan.base()),
            _ => None,
        }
    }
    pub fn into_parts(
        self,
    ) -> (
        FinalityTracker,
        Tsp2WalletAnchor,
        Tsp2PagedInventory,
        Tsp2InventoryResume,
    ) {
        (self.finality, self.anchor, self.committed, self.resume)
    }
}
fn context(account: &Tsp2WalletAccount, genesis: Hash384) -> Hash384 {
    sha384_domain_hash(
        DOMAIN,
        &[
            genesis.as_bytes(),
            account.chain_id.as_bytes(),
            &account.account.to_be_bytes(),
            account.owner.as_bytes(),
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
