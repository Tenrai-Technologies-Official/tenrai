#![forbid(unsafe_code)]

pub mod api;
mod background;
pub mod config;
pub mod console;
mod dataset;
pub mod history;
pub mod node;
pub mod nonce;
pub mod rate;
pub mod stratum;
mod template;
mod tenq;

pub use template::{MiningTemplate, TemplateError, TemplateResponse};
pub use tenq::{
    NONCE_OFFSET, POW_PREIMAGE_BYTES, TenQContext, TenQContextError, TenQMode, epoch_for_height,
    profile_for,
};

pub fn parse_address(value: &str) -> Result<String, String> {
    use tenrai_primitives::AddressParseError;
    let parsed = tenrai_primitives::Address::parse(value).map_err(|error| match error {
        AddressParseError::InvalidEncoding => {
            "a character is wrong or missing: the address checksum does not match".to_owned()
        }
        AddressParseError::Uppercase => "addresses are written in lower case".to_owned(),
        other => other.to_string(),
    })?;
    if parsed.address.lock().auth_profile() == tenrai_primitives::AuthProfile::NativeV1 {
        return Err("mining rewards require a direct or threshold address; native timelock and hashlock addresses are not supported".to_owned());
    }
    Ok(value.to_owned())
}

pub fn verification_words(address: &str) -> Option<String> {
    let parsed = tenrai_primitives::Address::parse(address).ok()?;
    Some(tenrai_primitives::address_verification_words(&parsed.address, parsed.network).join(" "))
}

/// Byte 0 and the tag come first; the rest is random so equal headers never collide.
pub fn fresh_extranonce(tag: &str) -> Result<[u8; 32], tenrai_traidag::MinerTagError> {
    use rand_core::{OsRng, RngCore};
    let mut random = [0_u8; 32];
    OsRng.fill_bytes(&mut random);
    tenrai_traidag::tag_extranonce(tag, random)
}

pub fn parse_tag(value: &str) -> Result<String, tenrai_traidag::MinerTagError> {
    tenrai_traidag::tag_extranonce(value, [0; 32]).map(|_| value.to_owned())
}
