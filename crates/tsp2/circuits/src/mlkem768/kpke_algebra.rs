//! FIPS 203 K-PKE.Encrypt algebra on same-context handles: constrained matrix, public key, noise
//! and message, compared to the decoded ciphertext bits.

use circuits::{context::Context, ivalue::IValue};

#[cfg(test)]
use crate::cost_trace::{Reporter as GateCostReporter, report_contiguous_gate_storage};

use crate::{
    mlkem768::ciphertext_compress::constrain_mlkem768_compressed_bits,
    mlkem768::ciphertext_decode::ConstrainedMlKem768CiphertextByteDecode,
    mlkem768::kpke_noise::ConstrainedMlKem768KpkeEncryptionNoise,
    mlkem768::message_poly::ConstrainedMlKem768MessagePolynomial,
    mlkem768::ntt::{Polynomial, ScalarPolynomial, add_polynomials, dot_product, forward, inverse},
    mlkem768::public_key::{ConstrainedMlKem768PublicKey, ML_KEM768_K, ML_KEM768_N},
};

/// Rows are physical rows of `A^T`; entry `[i][j]` is FIPS `A[j][i]`.
pub(crate) type TransposedMatrix = [[ScalarPolynomial; ML_KEM768_K]; ML_KEM768_K];
type Vector = [ScalarPolynomial; ML_KEM768_K];
type ResidueVector = [Polynomial; ML_KEM768_K];

#[derive(Clone, Copy)]
pub(crate) struct ConstrainedKpkeAlgebra {
    pub(crate) u: ResidueVector,
    pub(crate) v: Polynomial,
}

/// Apply FIPS 203 Algorithm 14 to bounded residues modulo `q`.
/// Use the ranges established by SampleNTT, public-key decoding, CBD2 and
/// message conversion.
fn derive_algebra<V: IValue>(
    context: &mut Context<V>,
    matrix_transpose: &TransposedMatrix,
    public_key_ntt: &Vector,
    y: &ResidueVector,
    e1: &ResidueVector,
    e2: Polynomial,
    message: Polynomial,
) -> ConstrainedKpkeAlgebra {
    #[cfg(test)]
    let mut cost_reporter = GateCostReporter::new(context);
    // Record gate counts and allocation capacity separately.
    // This exposes allocation growth under the fixed memory cap
    // without affecting the relation.
    #[cfg(test)]
    report_contiguous_gate_storage("kpke-algebra/pre-y-ntt", context);
    let y_ntt_0 = forward(context, y[0]);
    #[cfg(test)]
    report_contiguous_gate_storage("kpke-algebra/post-y-ntt-0", context);
    let y_ntt_1 = forward(context, y[1]);
    #[cfg(test)]
    report_contiguous_gate_storage("kpke-algebra/post-y-ntt-1", context);
    let y_ntt_2 = forward(context, y[2]);
    #[cfg(test)]
    report_contiguous_gate_storage("kpke-algebra/post-y-ntt-2", context);
    let y_ntt = [y_ntt_0, y_ntt_1, y_ntt_2];
    #[cfg(test)]
    report_contiguous_gate_storage("kpke-algebra/post-y-ntt", context);
    #[cfg(test)]
    cost_reporter.mark("kpke-algebra/y-ntt", context);
    let u = std::array::from_fn(|row| {
        let product = dot_product(context, &matrix_transpose[row], &y_ntt);
        let product = inverse(context, product);
        add_polynomials(context, product, e1[row])
    });
    #[cfg(test)]
    cost_reporter.mark("kpke-algebra/u-vector", context);
    let product = dot_product(context, public_key_ntt, &y_ntt);
    let product = inverse(context, product);
    let with_e2 = add_polynomials(context, product, e2);
    let v = add_polynomials(context, with_e2, message);
    #[cfg(test)]
    cost_reporter.mark("kpke-algebra/v-polynomial", context);
    ConstrainedKpkeAlgebra { u, v }
}

fn bind_ciphertext<V: IValue>(
    context: &mut Context<V>,
    computed: &ConstrainedKpkeAlgebra,
    ciphertext: &ConstrainedMlKem768CiphertextByteDecode,
) {
    #[cfg(test)]
    let mut cost_reporter = GateCostReporter::new(context);
    for row in 0..ML_KEM768_K {
        for index in 0..ML_KEM768_N {
            constrain_mlkem768_compressed_bits(
                context,
                computed.u[row][index],
                &ciphertext.u[row][index],
            );
        }
    }
    for index in 0..ML_KEM768_N {
        constrain_mlkem768_compressed_bits(context, computed.v[index], &ciphertext.v[index]);
    }
    #[cfg(test)]
    cost_reporter.mark("kpke-algebra/ciphertext-compression-bind", context);
}

/// Constrain NTT, polynomial arithmetic and ciphertext equality.
/// The caller derives the matrix from `public_key.rho` and the noise and
/// message from the same encapsulation within this context.
pub(crate) fn constrain_mlkem768_kpke_algebra<V: IValue>(
    context: &mut Context<V>,
    matrix_transpose: &TransposedMatrix,
    public_key: &ConstrainedMlKem768PublicKey,
    noise: &ConstrainedMlKem768KpkeEncryptionNoise,
    message: &ConstrainedMlKem768MessagePolynomial,
    ciphertext: &ConstrainedMlKem768CiphertextByteDecode,
) -> ConstrainedKpkeAlgebra {
    let y = std::array::from_fn(|index| noise.y[index].coefficients);
    let e1 = std::array::from_fn(|index| noise.e1[index].coefficients);
    let computed = derive_algebra(
        context,
        matrix_transpose,
        &public_key.coefficients,
        &y,
        &e1,
        noise.e2.coefficients,
        message.coefficients,
    );
    bind_ciphertext(context, &computed, ciphertext);
    computed
}

#[cfg(test)]
mod tests;
