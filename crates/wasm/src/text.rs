use crate::{error::ApiError, manifest::network_name};
use serde::de::DeserializeOwned;
use tenrai_primitives::{
    Address, AddressNetwork, MLDSA65_PUBLIC_KEY_BYTES, SpendLock, params::economics,
};

const MAX_ADDRESS_TEXT_BYTES: usize = 256;
const MAX_PAYMENT_URI_BYTES: usize = 320;
const ATOMS_PER_TRAI: u128 = economics::ATOMS_PER_TRAI as u128;
const FRACTION_DIGITS: usize = economics::DECIMALS as usize;
const MAX_U128_DIGITS: usize = 39;

pub(crate) fn address_from_public_key(
    public_key: &[u8],
    network: &str,
) -> Result<String, ApiError> {
    let network = network_name(network)?;
    let public_key: [u8; MLDSA65_PUBLIC_KEY_BYTES] = public_key
        .try_into()
        .map_err(|_| ApiError::Field("public_key"))?;
    Ok(Address::from_mldsa65_public_key(&public_key).to_text(network))
}

pub(crate) fn burn_address(network: &str) -> Result<String, ApiError> {
    Ok(Address::BURN.to_text(network_name(network)?))
}

pub(crate) fn parse_address(address: &str, network: &str) -> Result<String, ApiError> {
    let network = network_name(network)?;
    lock_for(address, network, "address").map(|lock| Address::new(lock).to_text(network))
}

pub(crate) fn parse_payment_uri(uri: &str, network: &str) -> Result<String, ApiError> {
    let network = network_name(network)?;
    if uri.is_empty() || uri.len() > MAX_PAYMENT_URI_BYTES {
        return Err(ApiError::Field("uri"));
    }
    Address::parse_payment_uri_for_network(uri, network)
        .map(|address| address.to_payment_uri(network))
        .map_err(|_| ApiError::Field("uri"))
}

pub(crate) fn lock_for(
    address: &str,
    network: AddressNetwork,
    field: &'static str,
) -> Result<SpendLock, ApiError> {
    if address.is_empty() || address.len() > MAX_ADDRESS_TEXT_BYTES {
        return Err(ApiError::Field(field));
    }
    Address::parse_for_network(address, network)
        .map(|address| address.lock())
        .map_err(|_| ApiError::Field(field))
}

/// Parses a TRAI amount such as `12.5` into atoms without floating point.
pub(crate) fn parse_amount(amount: &str) -> Result<String, ApiError> {
    let (whole, fraction) = match amount.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (amount, ""),
    };
    if amount.ends_with('.') || fraction.len() > FRACTION_DIGITS {
        return Err(ApiError::Field("amount"));
    }
    let whole = canonical_u128(whole, "amount")?;
    if !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ApiError::Field("amount"));
    }
    let mut padded = fraction.to_owned();
    padded.extend(std::iter::repeat_n('0', FRACTION_DIGITS - fraction.len()));
    let fraction: u128 = padded.parse().map_err(|_| ApiError::Field("amount"))?;
    whole
        .checked_mul(ATOMS_PER_TRAI)
        .and_then(|atoms| atoms.checked_add(fraction))
        .map(|atoms| atoms.to_string())
        .ok_or(ApiError::Range("amount"))
}

pub(crate) fn format_amount(atoms: &str) -> Result<String, ApiError> {
    let atoms = canonical_u128(atoms, "atoms")?;
    Ok(format!(
        "{}.{:08}",
        atoms / ATOMS_PER_TRAI,
        atoms % ATOMS_PER_TRAI
    ))
}

pub(crate) fn canonical_u128(value: &str, field: &'static str) -> Result<u128, ApiError> {
    if value.is_empty()
        || value.len() > MAX_U128_DIGITS
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(ApiError::Decimal(field));
    }
    value.parse().map_err(|_| ApiError::Range(field))
}

pub(crate) fn canonical_u64(value: &str, field: &'static str) -> Result<u64, ApiError> {
    u64::try_from(canonical_u128(value, field)?).map_err(|_| ApiError::Range(field))
}

pub(crate) fn canonical_u32(value: &str, field: &'static str) -> Result<u32, ApiError> {
    u32::try_from(canonical_u128(value, field)?).map_err(|_| ApiError::Range(field))
}

pub(crate) fn lower_hex<const N: usize>(
    value: &str,
    field: &'static str,
) -> Result<[u8; N], ApiError> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ApiError::Field(field));
    }
    let mut bytes = [0_u8; N];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| ApiError::Field(field))?;
    Ok(bytes)
}

pub(crate) fn parse_json<T: DeserializeOwned>(value: &str, maximum: usize) -> Result<T, ApiError> {
    if value.len() > maximum {
        return Err(ApiError::RequestTooLarge);
    }
    serde_json::from_str(value).map_err(|_| ApiError::Json)
}
