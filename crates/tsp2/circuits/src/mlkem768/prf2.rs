//! FIPS 203 `PRF_2` with the nonce schedule of K-PKE.Encrypt: `y` uses 0, 1, 2; `e1` uses 3, 4, 5;
//! `e2` uses 6.

use circuits::{context::Context, ivalue::IValue};

use crate::{
    hash::sha384::{Byte, require_boolean_bytes},
    mlkem768::cbd2_noise::ML_KEM768_CBD2_PRF_BYTES,
    mlkem768::hash_frontend::{
        ML_KEM768_KPKE_COINS_BYTES, absorb_single_rate_block, constant_byte,
        constrain_single_block_keccak_xof_packed, keccak_f1600, lane_byte,
    },
    mlkem768::public_key::ML_KEM768_K,
};

const SHAKE256_RATE_BYTES: usize = 136;
const ML_KEM768_PRF_INPUT_BYTES: usize = ML_KEM768_KPKE_COINS_BYTES + 1;
const ML_KEM768_KPKE_ENCRYPTION_NOISE_PRFS: usize = 2 * ML_KEM768_K + 1;

const _: () = assert!(ML_KEM768_K == 3);
const _: () = assert!(ML_KEM768_PRF_INPUT_BYTES < SHAKE256_RATE_BYTES - 1);
const _: () = assert!(ML_KEM768_CBD2_PRF_BYTES <= SHAKE256_RATE_BYTES);
const _: () = assert!(ML_KEM768_KPKE_ENCRYPTION_NOISE_PRFS == 7);

/// One constrained FIPS `PRF_2(coins, nonce)` result.  `nonce` is retained
/// only to make the handle origin explicit for a subsequent composed leaf.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedMlKem768Prf2Output {
    pub(crate) nonce: Byte,
    pub(crate) bytes: [Byte; ML_KEM768_CBD2_PRF_BYTES],
}

/// Fixed Algorithm 14 nonce schedule, starting at zero.
/// Three calls produce `y`, three produce `e1` and the last produces `e2`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MlKem768KpkeEncryptionNoiseNonceSchedule {
    pub(crate) y: [u8; ML_KEM768_K],
    pub(crate) e1: [u8; ML_KEM768_K],
    pub(crate) e2: u8,
}

pub(crate) const fn mlkem768_kpke_encryption_noise_nonce_schedule()
-> MlKem768KpkeEncryptionNoiseNonceSchedule {
    MlKem768KpkeEncryptionNoiseNonceSchedule {
        y: [0, 1, 2],
        e1: [3, 4, 5],
        e2: 6,
    }
}

/// Seven PRF outputs in K-PKE noise order. Pass their byte handles to CBD2.
#[derive(Clone, Copy)]
pub(crate) struct ConstrainedMlKem768KpkeEncryptionPrf2Outputs {
    pub(crate) y: [ConstrainedMlKem768Prf2Output; ML_KEM768_K],
    pub(crate) e1: [ConstrainedMlKem768Prf2Output; ML_KEM768_K],
    pub(crate) e2: ConstrainedMlKem768Prf2Output,
}

/// Constrain PRF_2 on existing handles. K-PKE uses the wrapper with fixed nonces.
pub(crate) fn constrain_mlkem768_prf2_from_coins_and_nonce<Value: IValue>(
    context: &mut Context<Value>,
    coins: &[Byte; ML_KEM768_KPKE_COINS_BYTES],
    nonce: Byte,
) -> ConstrainedMlKem768Prf2Output {
    require_boolean_bytes(context, coins);
    require_boolean_bytes(context, core::slice::from_ref(&nonce));
    let block = prf2_rate_block(context, coins, nonce);
    let mut state = absorb_single_rate_block(context, &block);
    keccak_f1600(context, &mut state);
    let bytes = std::array::from_fn(|index| lane_byte(state[index / 8], index % 8));
    ConstrainedMlKem768Prf2Output { nonce, bytes }
}

/// Constrains all seven `PRF_2` invocations required before K-PKE.Encrypt's
/// NTT and linear operations, using a fixed FIPS Algorithm 14 nonce schedule.
pub(crate) fn constrain_mlkem768_kpke_encryption_prf2_outputs<Value: IValue>(
    context: &mut Context<Value>,
    coins: &[Byte; ML_KEM768_KPKE_COINS_BYTES],
) -> ConstrainedMlKem768KpkeEncryptionPrf2Outputs {
    let schedule = mlkem768_kpke_encryption_noise_nonce_schedule();
    let nonces = [
        schedule.y[0],
        schedule.y[1],
        schedule.y[2],
        schedule.e1[0],
        schedule.e1[1],
        schedule.e1[2],
        schedule.e2,
    ]
    .map(|nonce| constant_byte(context, nonce));
    let messages: [[Byte; ML_KEM768_PRF_INPUT_BYTES]; 7] = std::array::from_fn(|index| {
        std::array::from_fn(|byte| {
            if byte < ML_KEM768_KPKE_COINS_BYTES {
                coins[byte]
            } else {
                nonces[index]
            }
        })
    });
    let first = constrain_single_block_keccak_xof_packed::<
        SHAKE256_RATE_BYTES,
        ML_KEM768_CBD2_PRF_BYTES,
        4,
        Value,
    >(
        context,
        std::array::from_fn(|lane| messages[lane].as_slice()),
        0x1f,
    );
    let last = constrain_single_block_keccak_xof_packed::<
        SHAKE256_RATE_BYTES,
        ML_KEM768_CBD2_PRF_BYTES,
        3,
        Value,
    >(
        context,
        std::array::from_fn(|lane| messages[lane + 4].as_slice()),
        0x1f,
    );
    let mut outputs = first
        .into_iter()
        .chain(last)
        .enumerate()
        .map(|(index, bytes)| ConstrainedMlKem768Prf2Output {
            nonce: nonces[index],
            bytes: bytes.try_into().expect("fixed PRF2 output width"),
        });
    let y = std::array::from_fn(|_| outputs.next().expect("three y PRFs"));
    let e1 = std::array::from_fn(|_| outputs.next().expect("three e1 PRFs"));
    let e2 = outputs.next().expect("one e2 PRF");
    debug_assert!(outputs.next().is_none());
    ConstrainedMlKem768KpkeEncryptionPrf2Outputs { y, e1, e2 }
}

/// Constructs the single SHAKE256 rate block for `coins || nonce`.
fn prf2_rate_block<Value: IValue>(
    context: &mut Context<Value>,
    coins: &[Byte; ML_KEM768_KPKE_COINS_BYTES],
    nonce: Byte,
) -> [Byte; SHAKE256_RATE_BYTES] {
    let zero = constant_byte(context, 0);
    let mut block = [zero; SHAKE256_RATE_BYTES];
    block[..ML_KEM768_KPKE_COINS_BYTES].copy_from_slice(coins);
    block[ML_KEM768_KPKE_COINS_BYTES] = nonce;
    // SHAKE's domain suffix is 11111b. The final multi-rate padding bit is
    // separate because this fixed 33-byte input is strictly below one rate.
    block[ML_KEM768_PRF_INPUT_BYTES] = constant_byte(context, 0x1f);
    block[SHAKE256_RATE_BYTES - 1] = constant_byte(context, 0x80);
    block
}

#[cfg(test)]
mod tests;
