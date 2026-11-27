//! K-PKE.Encrypt noise: all seven polynomials from one `coins` allocation, through the fixed
//! `PRF_2` schedule and `SamplePolyCBD_2`.

use circuits::{context::Context, ivalue::IValue};

use crate::{
    hash::sha384::Byte,
    mlkem768::cbd2_noise::{
        ConstrainedMlKem768Cbd2Polynomial, constrain_mlkem768_cbd2_noise_from_prf_output,
    },
    mlkem768::hash_frontend::ML_KEM768_KPKE_COINS_BYTES,
    mlkem768::prf2::{
        ConstrainedMlKem768KpkeEncryptionPrf2Outputs,
        constrain_mlkem768_kpke_encryption_prf2_outputs,
    },
    mlkem768::public_key::ML_KEM768_K,
};

/// Three `y` polynomials, three `e1` and one `e2`, with the PRF handles
/// that produced them.
#[derive(Clone, Copy)]
#[expect(
    dead_code,
    reason = "the fields name what the relation binds, for its review"
)]
pub(crate) struct ConstrainedMlKem768KpkeEncryptionNoise {
    pub(crate) prf_outputs: ConstrainedMlKem768KpkeEncryptionPrf2Outputs,
    pub(crate) y: [ConstrainedMlKem768Cbd2Polynomial; ML_KEM768_K],
    pub(crate) e1: [ConstrainedMlKem768Cbd2Polynomial; ML_KEM768_K],
    pub(crate) e2: ConstrainedMlKem768Cbd2Polynomial,
}

/// Derive all seven K-PKE noise polynomials from the fixed `coins` nonce schedule.
pub(crate) fn constrain_mlkem768_kpke_encryption_noise<Value: IValue>(
    context: &mut Context<Value>,
    coins: &[Byte; ML_KEM768_KPKE_COINS_BYTES],
) -> ConstrainedMlKem768KpkeEncryptionNoise {
    let prf_outputs = constrain_mlkem768_kpke_encryption_prf2_outputs(context, coins);
    let y = std::array::from_fn(|index| {
        constrain_mlkem768_cbd2_noise_from_prf_output(context, &prf_outputs.y[index].bytes)
    });
    let e1 = std::array::from_fn(|index| {
        constrain_mlkem768_cbd2_noise_from_prf_output(context, &prf_outputs.e1[index].bytes)
    });
    let e2 = constrain_mlkem768_cbd2_noise_from_prf_output(context, &prf_outputs.e2.bytes);
    ConstrainedMlKem768KpkeEncryptionNoise {
        prf_outputs,
        y,
        e1,
        e2,
    }
}
