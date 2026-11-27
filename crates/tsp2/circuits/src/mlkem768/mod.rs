//! ML-KEM-768 encapsulation as a circuit, following FIPS 203.

// SamplePolyCBD_2 from one PRF output.
pub(crate) mod cbd2_noise;
// Compress_4 and Compress_10.
pub(crate) mod ciphertext_compress;
// ByteDecode_10 and ByteDecode_4 over the raw 1,088-byte capsule field.
pub(crate) mod ciphertext_decode;
// The hash front end: binds the recipient public key and the sender seed.
pub(crate) mod hash_frontend;
// K-PKE arithmetic and ciphertext equality.
pub(crate) mod kpke_algebra;
// The fixed K-PKE.Encrypt noise: PRF and CBD2.
pub(crate) mod kpke_noise;

pub(crate) mod matrix_expand;
// The matrix XOF input of the recipient public key's rho.
pub(crate) mod matrix_input;
// Decompress_1(ByteDecode_1(m)) from the encapsulation message.
pub(crate) mod message_poly;
pub(crate) mod modq;
// NTT, inverse NTT and MultiplyNTTs over constrained coefficients.
pub(crate) mod ntt;
// PRF_2 with the fixed nonce schedule of K-PKE.Encrypt.
pub(crate) mod prf2;
// ByteDecode_12 of the recipient public key.
pub(crate) mod public_key;
// SampleNTT over a fixed prefix; unsatisfiable if it holds too few samples.
pub(crate) mod sample_ntt;
// Five consecutive SHAKE128 output blocks for the matrix sampler.
pub(crate) mod shake128_stream;
