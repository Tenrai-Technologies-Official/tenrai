#![forbid(unsafe_code)]

pub mod address;
pub mod address_words;
pub mod amount;
pub mod codec;
pub mod hash384;
pub mod lock;
pub mod member_bits;
pub mod messenger;
pub mod miner_tag;
pub mod multisig;
pub mod native_lock;
pub mod net;
pub mod params;
pub mod recipient_payloads;
pub mod text;

pub use address::{
    ADDRESS_FORMAT_VERSION, ADDRESS_PAYLOAD_BYTES, Address, AddressNetwork, AddressParseError,
    NetworkAddress,
};
pub use address_words::{
    ADDRESS_WORD_COUNT, ADDRESS_WORD_LIST_LEN, ADDRESS_WORDS_DOMAIN, address_verification_words,
    address_word_list,
};
pub use amount::{AmountParseError, format_trai_amount, parse_atomic_amount, parse_trai_amount};
pub use codec::{CanonicalDecode, CanonicalEncode, DecodeError};
pub use hash384::{Hash384, Hash384ParseError, sha384_domain_hash};
pub use lock::{
    AuthProfile, MLDSA65_PUBLIC_KEY_BYTES, SPEND_LOCK_BYTES, SPEND_LOCK_COMMITMENT_BYTES,
    SpendLock, SpendLockError, mldsa65_commitment,
};
pub use messenger::{MESSENGER_MARKER, is_messenger_payload};
pub use miner_tag::{MAX_MINER_TAG_BYTES, is_miner_tag};
pub use multisig::{ThresholdDescriptor, ThresholdDescriptorError, ThresholdPolicy};
pub use native_lock::{
    HTLC_PREIMAGE_BYTES, MAX_NATIVE_LOCK_DESCRIPTOR_BYTES, MAX_NATIVE_PREIMAGE_BYTES,
    NATIVE_LOCK_MIN_PROTOCOL_VERSION, NativeBranch, NativeLock, NativeLockError, native_hash,
};
pub use params::rule_set::{RuleSetFormat, RuleSetParameters, RuleSetParametersError};
pub use recipient_payloads::{
    RECIPIENT_PAYLOADS_MARKER, RecipientPayload, RecipientPayloadsError, decode_recipient_payloads,
    encode_recipient_payloads,
};
