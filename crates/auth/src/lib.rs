#![forbid(unsafe_code)]

pub mod address_proof;
pub mod api_envelope;
mod derivation;
mod heartbeat_fee_key;
pub mod messenger;
pub mod mldsa65;
mod mlkem768;
mod sealed_mldsa_key;
pub mod sealed_secret;
mod sealed_state;
mod tsp2_keys;
mod validator_key;
mod verified_signatures;
mod wallet_store;

pub use address_proof::{
    ADDRESS_PROOF_CHALLENGE_BYTES, ADDRESS_PROOF_CONTEXT, ADDRESS_PROOF_DOMAIN, AddressProof,
    AddressProofError, address_proof_message, verify_address_proof,
};
pub use derivation::{
    HARDENED_COMPONENT_LIMIT, MAX_PASSPHRASE_BYTES, Mldsa65DerivationError, Mldsa65DerivationPath,
    WALLET_DERIVATION_VERSION, WalletRoot, derive_mldsa65_keygen_seed, wallet_fingerprint,
};
pub use heartbeat_fee_key::{
    read_heartbeat_fee_key, read_heartbeat_fee_key_file, write_heartbeat_fee_key,
};
pub use mldsa65::{
    ML_DSA65_CONTEXT_MAX_BYTES, ML_DSA65_KEYGEN_SEED_BYTES, ML_DSA65_PUBLIC_KEY_BYTES,
    ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES, MlDsa65KeygenSeed,
    MlDsa65PublicKey, MlDsa65Signature, MlDsa65SigningKey, SigningError, VerificationError,
    signature_checks,
};
pub use mlkem768::{
    ML_KEM768_AEAD_BINDING_BYTES, ML_KEM768_AEAD_MAX_PLAINTEXT_BYTES, ML_KEM768_AEAD_NONCE_BYTES,
    ML_KEM768_AEAD_TAG_BYTES, ML_KEM768_CIPHERTEXT_BYTES, ML_KEM768_PUBLIC_KEY_BYTES,
    MlKem768Ciphertext, MlKem768CiphertextError, MlKem768EncapsulationWitness, MlKem768KeyPair,
    MlKem768PublicKey, MlKem768PublicKeyError, MlKem768SealedPayload, MlKem768SealedPayloadError,
};
pub use sealed_secret::{
    ARGON2ID_ITERATIONS, ARGON2ID_KEY_BYTES, ARGON2ID_MEMORY_KIB, ARGON2ID_PARALLELISM,
    ARGON2ID_SALT_BYTES, MIN_SECRET_PASSWORD_BYTES, SealedSecretError, derive_argon2id_key,
    validate_password,
};
pub use sealed_state::{SEALED_STATE_KEY_BYTES, open_state, seal_state};
pub use tsp2_keys::{
    TSP2_CHAIN_ID_BYTES, TSP2_KEY_DERIVATION_VERSION, TSP2_OWNER_SECRET_BYTES, Tsp2AccountKeys,
    derive_tsp2_account_keys,
};
pub use validator_key::{read_validator_key, read_validator_key_file, write_validator_key};
pub use verified_signatures::{SaltUnavailable, remember_verified_signatures};
pub use wallet_store::{
    WALLET_STORE_ID_BYTES, WALLET_STORE_RECORD_ID_MAX_BYTES, WALLET_STORE_RECORD_MAX_BYTES,
    WALLET_STORE_RECORD_MAX_SEALED_BYTES, WALLET_STORE_RECORD_OVERHEAD_BYTES, WalletCoinCacheKey,
    WalletOperationsKey, WalletStoreRecordError, derive_wallet_coin_cache_key,
    derive_wallet_operations_key, open_wallet_store_record, seal_wallet_store_record,
};

pub use wallet_store::{open_wallet_finality_guard, seal_wallet_finality_guard};
