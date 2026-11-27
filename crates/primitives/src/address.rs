use crate::{
    codec::{CanonicalDecode, CanonicalEncode, DecodeError, Reader, Writer},
    lock::{MLDSA65_PUBLIC_KEY_BYTES, SPEND_LOCK_BYTES, SpendLock, SpendLockError},
    multisig::ThresholdDescriptor,
    params::network::{
        DEVELOPMENT_ADDRESS_PREFIX, DEVELOPMENT_PAYMENT_SCHEME, MAINNET_ADDRESS_PREFIX,
        MAINNET_PAYMENT_SCHEME, Ports, TESTNET_ADDRESS_PREFIX, TESTNET_PAYMENT_SCHEME,
    },
};
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use thiserror::Error;

pub const ADDRESS_FORMAT_VERSION: u8 = 1;
pub const ADDRESS_PAYLOAD_BYTES: usize = 1 + SPEND_LOCK_BYTES;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AddressNetwork {
    Mainnet,
    Testnet,
    Development,
}

impl AddressNetwork {
    pub const fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => MAINNET_ADDRESS_PREFIX,
            Self::Testnet => TESTNET_ADDRESS_PREFIX,
            Self::Development => DEVELOPMENT_ADDRESS_PREFIX,
        }
    }

    pub const fn payment_scheme(self) -> &'static str {
        match self {
            Self::Mainnet => MAINNET_PAYMENT_SCHEME,
            Self::Testnet => TESTNET_PAYMENT_SCHEME,
            Self::Development => DEVELOPMENT_PAYMENT_SCHEME,
        }
    }

    pub const fn ports(self) -> Ports {
        match self {
            Self::Mainnet => Ports::MAINNET,
            Self::Testnet => Ports::TESTNET,
            Self::Development => Ports::DEVELOPMENT,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Development => "development",
        }
    }

    /// Testnet100 is a testnet here: same addresses, same ports.
    pub fn from_name(value: &str) -> Option<Self> {
        match value {
            "mainnet" => Some(Self::Mainnet),
            "testnet" | "testnet100" => Some(Self::Testnet),
            "development" => Some(Self::Development),
            _ => None,
        }
    }

    fn from_hrp(value: &str) -> Option<Self> {
        match value {
            MAINNET_ADDRESS_PREFIX => Some(Self::Mainnet),
            TESTNET_ADDRESS_PREFIX => Some(Self::Testnet),
            DEVELOPMENT_ADDRESS_PREFIX => Some(Self::Development),
            _ => None,
        }
    }

    fn from_payment_scheme(value: &str) -> Option<Self> {
        match value {
            MAINNET_PAYMENT_SCHEME => Some(Self::Mainnet),
            TESTNET_PAYMENT_SCHEME => Some(Self::Testnet),
            DEVELOPMENT_PAYMENT_SCHEME => Some(Self::Development),
            _ => None,
        }
    }
}

/// A network-independent output destination. The network belongs to its text encoding.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Address(SpendLock);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NetworkAddress {
    pub address: Address,
    pub network: AddressNetwork,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AddressParseError {
    #[error("address must use lower-case bech32m text")]
    Uppercase,
    #[error("address is not valid bech32m")]
    InvalidEncoding,
    #[error("address uses an unknown network prefix")]
    UnknownNetwork,
    #[error("address payload has an invalid length")]
    InvalidPayloadLength,
    #[error("address format version is not supported")]
    UnsupportedFormatVersion,
    #[error("address payload is not canonical")]
    NonCanonical,
    #[error("address contains an invalid spend lock: {0}")]
    InvalidSpendLock(SpendLockError),
    #[error("address does not belong to the requested network")]
    NetworkMismatch,
    #[error("payment URI has an unsupported scheme")]
    InvalidPaymentScheme,
    #[error("payment URI has invalid syntax")]
    InvalidPaymentUri,
}

impl Address {
    /// The address of `SpendLock::BURN`.
    pub const BURN: Self = Self(SpendLock::BURN);

    pub const fn new(lock: SpendLock) -> Self {
        Self(lock)
    }

    pub const fn lock(&self) -> SpendLock {
        self.0
    }

    pub fn from_mldsa65_public_key(public_key: &[u8; MLDSA65_PUBLIC_KEY_BYTES]) -> Self {
        Self(SpendLock::for_mldsa65(public_key))
    }

    pub fn from_threshold_descriptor(descriptor: &ThresholdDescriptor) -> Self {
        Self(SpendLock::for_threshold_mldsa65(descriptor))
    }

    pub fn to_text(self, network: AddressNetwork) -> String {
        let mut payload = [0; ADDRESS_PAYLOAD_BYTES];
        payload[0] = ADDRESS_FORMAT_VERSION;
        payload[1..].copy_from_slice(self.0.as_bytes());

        let hrp = Hrp::parse(network.hrp()).expect("Tenrai network HRPs are valid");
        bech32::encode::<Bech32m>(hrp, &payload)
            .expect("Tenrai address payload fits within the bech32m code length")
    }

    pub fn to_payment_uri(self, network: AddressNetwork) -> String {
        format!("{}:{}", network.payment_scheme(), self.to_text(network))
    }

    pub fn parse(value: &str) -> Result<NetworkAddress, AddressParseError> {
        if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(AddressParseError::Uppercase);
        }

        let checked = CheckedHrpstring::new::<Bech32m>(value)
            .map_err(|_| AddressParseError::InvalidEncoding)?;
        let network = AddressNetwork::from_hrp(checked.hrp().as_str())
            .ok_or(AddressParseError::UnknownNetwork)?;
        let payload: Vec<u8> = checked.byte_iter().collect();
        if payload.len() != ADDRESS_PAYLOAD_BYTES {
            return Err(AddressParseError::InvalidPayloadLength);
        }
        if payload[0] != ADDRESS_FORMAT_VERSION {
            return Err(AddressParseError::UnsupportedFormatVersion);
        }

        let mut lock_bytes = [0; SPEND_LOCK_BYTES];
        lock_bytes.copy_from_slice(&payload[1..]);
        let address =
            Self(SpendLock::from_bytes(lock_bytes).map_err(AddressParseError::InvalidSpendLock)?);

        if address.to_text(network) != value {
            return Err(AddressParseError::NonCanonical);
        }
        Ok(NetworkAddress { address, network })
    }

    pub fn parse_for_network(
        value: &str,
        network: AddressNetwork,
    ) -> Result<Self, AddressParseError> {
        let parsed = Self::parse(value)?;
        if parsed.network != network {
            return Err(AddressParseError::NetworkMismatch);
        }
        Ok(parsed.address)
    }

    pub fn parse_payment_uri(value: &str) -> Result<NetworkAddress, AddressParseError> {
        if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(AddressParseError::Uppercase);
        }
        let (scheme, encoded) = value
            .split_once(':')
            .ok_or(AddressParseError::InvalidPaymentUri)?;
        if encoded.is_empty()
            || encoded.contains(':')
            || encoded.contains('?')
            || encoded.contains('#')
            || encoded.contains('/')
        {
            return Err(AddressParseError::InvalidPaymentUri);
        }

        let expected_network = AddressNetwork::from_payment_scheme(scheme)
            .ok_or(AddressParseError::InvalidPaymentScheme)?;
        let parsed = Self::parse(encoded)?;
        if parsed.network != expected_network {
            return Err(AddressParseError::NetworkMismatch);
        }
        Ok(parsed)
    }

    pub fn parse_payment_uri_for_network(
        value: &str,
        network: AddressNetwork,
    ) -> Result<Self, AddressParseError> {
        let parsed = Self::parse_payment_uri(value)?;
        if parsed.network != network {
            return Err(AddressParseError::NetworkMismatch);
        }
        Ok(parsed.address)
    }
}

impl CanonicalEncode for Address {
    fn encode(&self, writer: &mut Writer) {
        self.0.encode(writer);
    }
}

impl CanonicalDecode for Address {
    fn decode(reader: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self(SpendLock::decode(reader)?))
    }
}

#[cfg(test)]
mod tests;
