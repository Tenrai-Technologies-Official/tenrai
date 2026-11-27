//! Canonical validator-overlay endpoint data.

use crate::{CanonicalDecodeError, Decoder, Encoder};
use thiserror::Error;

pub const MAX_VALIDATOR_OVERLAY_NODE_AUTH_IDENTITY_BYTES: usize = 64;
pub const MAX_VALIDATOR_OVERLAY_PEER_ID_BYTES: usize = 64;
pub const MAX_VALIDATOR_OVERLAY_ROUTES: usize = 4;
pub const MAX_VALIDATOR_OVERLAY_DNS_BYTES: usize = 253;

const ROUTE_IPV4: u8 = 0;
const ROUTE_IPV6: u8 = 1;
const ROUTE_DNS: u8 = 2;
const TRANSPORT_TCP: u8 = 0;
const TRANSPORT_QUIC: u8 = 1;
const MAX_ROUTE_BYTES: usize = 1 + 1 + MAX_VALIDATOR_OVERLAY_DNS_BYTES + 2 + 1;

pub const MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES: usize = 1
    + MAX_VALIDATOR_OVERLAY_NODE_AUTH_IDENTITY_BYTES
    + 1
    + MAX_VALIDATOR_OVERLAY_PEER_ID_BYTES
    + 1
    + MAX_VALIDATOR_OVERLAY_ROUTES * MAX_ROUTE_BYTES;

const _: () = assert!(MAX_VALIDATOR_OVERLAY_ENDPOINT_BYTES <= u16::MAX as usize);

/// A direct transport route committed by a validator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatorOverlayRoute {
    host: ValidatorOverlayHost,
    port: u16,
    transport: ValidatorOverlayTransport,
}

impl ValidatorOverlayRoute {
    pub fn tcp(
        host: ValidatorOverlayHost,
        port: u16,
    ) -> Result<Self, ValidatorOverlayEndpointError> {
        Self::new(host, port, ValidatorOverlayTransport::Tcp)
    }

    pub fn quic(
        host: ValidatorOverlayHost,
        port: u16,
    ) -> Result<Self, ValidatorOverlayEndpointError> {
        Self::new(host, port, ValidatorOverlayTransport::Quic)
    }

    pub fn new(
        host: ValidatorOverlayHost,
        port: u16,
        transport: ValidatorOverlayTransport,
    ) -> Result<Self, ValidatorOverlayEndpointError> {
        let route = Self {
            host,
            port,
            transport,
        };
        route.validate()?;
        Ok(route)
    }

    pub const fn host(&self) -> &ValidatorOverlayHost {
        &self.host
    }

    pub const fn port(&self) -> u16 {
        self.port
    }

    pub const fn transport(&self) -> ValidatorOverlayTransport {
        self.transport
    }

    fn encode(&self, encoder: &mut Encoder) {
        match &self.host {
            ValidatorOverlayHost::Ipv4(address) => {
                encoder.u8(ROUTE_IPV4);
                encoder.bytes(address);
            }
            ValidatorOverlayHost::Ipv6(address) => {
                encoder.u8(ROUTE_IPV6);
                encoder.bytes(address);
            }
            ValidatorOverlayHost::Dns(name) => {
                encoder.u8(ROUTE_DNS);
                encoder.u8(u8::try_from(name.len()).expect("validated DNS length fits one byte"));
                encoder.bytes(name.as_bytes());
            }
        }
        encoder.u16(self.port);
        encoder.u8(self.transport as u8);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, ValidatorOverlayEndpointError> {
        let host = match decoder.u8()? {
            ROUTE_IPV4 => ValidatorOverlayHost::Ipv4(decoder.fixed()?),
            ROUTE_IPV6 => ValidatorOverlayHost::Ipv6(decoder.fixed()?),
            ROUTE_DNS => {
                let length = usize::from(decoder.u8()?);
                if length == 0 || length > MAX_VALIDATOR_OVERLAY_DNS_BYTES {
                    return Err(ValidatorOverlayEndpointError::Dns);
                }
                let name = std::str::from_utf8(decoder.bytes(length)?)
                    .map_err(|_| ValidatorOverlayEndpointError::Dns)?
                    .to_owned();
                ValidatorOverlayHost::Dns(name)
            }
            _ => return Err(ValidatorOverlayEndpointError::Host),
        };
        let port = decoder.u16()?;
        let transport = match decoder.u8()? {
            TRANSPORT_TCP => ValidatorOverlayTransport::Tcp,
            TRANSPORT_QUIC => ValidatorOverlayTransport::Quic,
            _ => return Err(ValidatorOverlayEndpointError::Transport),
        };
        Self::new(host, port, transport)
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        self.encode(&mut encoder);
        encoder.finish()
    }

    fn validate(&self) -> Result<(), ValidatorOverlayEndpointError> {
        if self.port == 0 {
            return Err(ValidatorOverlayEndpointError::Port);
        }
        match &self.host {
            ValidatorOverlayHost::Ipv4(address) => validate_ipv4(*address),
            ValidatorOverlayHost::Ipv6(address) => validate_ipv6(*address),
            ValidatorOverlayHost::Dns(name) => validate_dns(name),
        }
    }
}

/// The host portion of a direct validator-overlay route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ValidatorOverlayHost {
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
    Dns(String),
}

impl ValidatorOverlayHost {
    pub const fn ipv4(address: [u8; 4]) -> Self {
        Self::Ipv4(address)
    }

    pub const fn ipv6(address: [u8; 16]) -> Self {
        Self::Ipv6(address)
    }

    pub fn dns(name: impl Into<String>) -> Result<Self, ValidatorOverlayEndpointError> {
        let host = Self::Dns(name.into());
        if let Self::Dns(name) = &host {
            validate_dns(name)?;
        }
        Ok(host)
    }
}

/// Direct transport used by a validator-overlay route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ValidatorOverlayTransport {
    Tcp = TRANSPORT_TCP,
    Quic = TRANSPORT_QUIC,
}

/// A validator's authenticated finality-overlay identity and direct routes.
///
/// A validator that cannot be reached from outside registers no routes and connects out instead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatorOverlayEndpoint {
    node_auth_identity: Vec<u8>,
    peer_id: Vec<u8>,
    routes: Vec<ValidatorOverlayRoute>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ValidatorOverlayEndpointError {
    #[error("validator node-auth identity is outside its protocol bound")]
    NodeAuthIdentityLength,
    #[error("validator peer identifier is outside its protocol bound")]
    PeerIdLength,
    #[error("validator peer identifier is not canonically encoded")]
    PeerId,
    #[error("validator endpoint has too many routes")]
    RouteCount,
    #[error("validator endpoint route has an invalid host")]
    Host,
    #[error("validator endpoint DNS host is not canonical")]
    Dns,
    #[error("validator endpoint route has an invalid port")]
    Port,
    #[error("validator endpoint route has an unsupported transport")]
    Transport,
    #[error("validator endpoint routes are not in canonical order")]
    RouteOrder,
    #[error(transparent)]
    Decode(#[from] CanonicalDecodeError),
}

impl ValidatorOverlayEndpoint {
    pub fn new(
        node_auth_identity: Vec<u8>,
        peer_id: Vec<u8>,
        routes: Vec<ValidatorOverlayRoute>,
    ) -> Result<Self, ValidatorOverlayEndpointError> {
        let endpoint = Self {
            node_auth_identity,
            peer_id,
            routes,
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    /// Sorts operator-supplied routes before creating their canonical endpoint.
    pub fn canonicalized(
        node_auth_identity: Vec<u8>,
        peer_id: Vec<u8>,
        mut routes: Vec<ValidatorOverlayRoute>,
    ) -> Result<Self, ValidatorOverlayEndpointError> {
        routes.sort_by_key(ValidatorOverlayRoute::canonical_bytes);
        Self::new(node_auth_identity, peer_id, routes)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ValidatorOverlayEndpointError> {
        let mut decoder = Decoder::new(bytes);
        let endpoint = Self::decode(&mut decoder)?;
        decoder.ensure_finished()?;
        Ok(endpoint)
    }

    pub fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(u8::try_from(self.node_auth_identity.len())
            .expect("validated node-auth identity fits one byte"));
        encoder.bytes(&self.node_auth_identity);
        encoder
            .u8(u8::try_from(self.peer_id.len()).expect("validated peer identifier fits one byte"));
        encoder.bytes(&self.peer_id);
        encoder.u8(u8::try_from(self.routes.len()).expect("validated route count fits one byte"));
        for route in &self.routes {
            route.encode(encoder);
        }
    }

    pub fn decode(decoder: &mut Decoder<'_>) -> Result<Self, ValidatorOverlayEndpointError> {
        let node_auth_length = usize::from(decoder.u8()?);
        if node_auth_length == 0
            || node_auth_length > MAX_VALIDATOR_OVERLAY_NODE_AUTH_IDENTITY_BYTES
        {
            return Err(ValidatorOverlayEndpointError::NodeAuthIdentityLength);
        }
        let node_auth_identity = decoder.bytes(node_auth_length)?.to_vec();
        let peer_id_length = usize::from(decoder.u8()?);
        if peer_id_length == 0 || peer_id_length > MAX_VALIDATOR_OVERLAY_PEER_ID_BYTES {
            return Err(ValidatorOverlayEndpointError::PeerIdLength);
        }
        let peer_id = decoder.bytes(peer_id_length)?.to_vec();
        let route_count = usize::from(decoder.u8()?);
        if route_count > MAX_VALIDATOR_OVERLAY_ROUTES {
            return Err(ValidatorOverlayEndpointError::RouteCount);
        }
        let mut routes = Vec::with_capacity(route_count);
        for _ in 0..route_count {
            routes.push(ValidatorOverlayRoute::decode(decoder)?);
        }
        Self::new(node_auth_identity, peer_id, routes)
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        self.encode(&mut encoder);
        encoder.finish()
    }

    pub fn encoded_len(&self) -> usize {
        self.canonical_bytes().len()
    }

    pub fn validate(&self) -> Result<(), ValidatorOverlayEndpointError> {
        if self.node_auth_identity.is_empty()
            || self.node_auth_identity.len() > MAX_VALIDATOR_OVERLAY_NODE_AUTH_IDENTITY_BYTES
        {
            return Err(ValidatorOverlayEndpointError::NodeAuthIdentityLength);
        }
        if self.peer_id.is_empty() || self.peer_id.len() > MAX_VALIDATOR_OVERLAY_PEER_ID_BYTES {
            return Err(ValidatorOverlayEndpointError::PeerIdLength);
        }
        validate_peer_id(&self.peer_id)?;
        if self.routes.len() > MAX_VALIDATOR_OVERLAY_ROUTES {
            return Err(ValidatorOverlayEndpointError::RouteCount);
        }
        let mut previous = None;
        for route in &self.routes {
            route.validate()?;
            let encoded = route.canonical_bytes();
            if previous
                .as_ref()
                .is_some_and(|last: &Vec<u8>| last >= &encoded)
            {
                return Err(ValidatorOverlayEndpointError::RouteOrder);
            }
            previous = Some(encoded);
        }
        Ok(())
    }

    pub fn node_auth_identity(&self) -> &[u8] {
        &self.node_auth_identity
    }

    /// The transport adapter verifies that these bytes decode to its canonical peer ID.
    pub fn peer_id(&self) -> &[u8] {
        &self.peer_id
    }

    pub fn routes(&self) -> &[ValidatorOverlayRoute] {
        &self.routes
    }
}

fn validate_ipv4(address: [u8; 4]) -> Result<(), ValidatorOverlayEndpointError> {
    if address == [0; 4] || address == [255; 4] || (224..=239).contains(&address[0]) {
        return Err(ValidatorOverlayEndpointError::Host);
    }
    Ok(())
}

fn validate_peer_id(bytes: &[u8]) -> Result<(), ValidatorOverlayEndpointError> {
    let (code, code_bytes) = decode_varint(bytes)?;
    let (digest_length, length_bytes) = decode_varint(&bytes[code_bytes..])?;
    let digest_length =
        usize::try_from(digest_length).map_err(|_| ValidatorOverlayEndpointError::PeerId)?;
    let digest = bytes
        .get(code_bytes + length_bytes..)
        .ok_or(ValidatorOverlayEndpointError::PeerId)?;
    if digest.len() != digest_length {
        return Err(ValidatorOverlayEndpointError::PeerId);
    }
    match code {
        0 if (1..=42).contains(&digest_length) => Ok(()),
        0x12 if digest_length == 32 => Ok(()),
        _ => Err(ValidatorOverlayEndpointError::PeerId),
    }
}

fn decode_varint(bytes: &[u8]) -> Result<(u64, usize), ValidatorOverlayEndpointError> {
    let mut value = 0_u64;
    for index in 0..10 {
        let byte = *bytes
            .get(index)
            .ok_or(ValidatorOverlayEndpointError::PeerId)?;
        let payload = u64::from(byte & 0x7f);
        let shift = index * 7;
        if shift == 63 && payload > 1 {
            return Err(ValidatorOverlayEndpointError::PeerId);
        }
        value |= payload << shift;
        if byte & 0x80 == 0 {
            if index != 0 && payload == 0 {
                return Err(ValidatorOverlayEndpointError::PeerId);
            }
            return Ok((value, index + 1));
        }
    }
    Err(ValidatorOverlayEndpointError::PeerId)
}

fn validate_ipv6(address: [u8; 16]) -> Result<(), ValidatorOverlayEndpointError> {
    let ipv4_mapped = address[..10] == [0; 10] && address[10..12] == [0xff, 0xff];
    if address == [0; 16] || address[0] == 0xff || ipv4_mapped {
        return Err(ValidatorOverlayEndpointError::Host);
    }
    Ok(())
}

fn validate_dns(name: &str) -> Result<(), ValidatorOverlayEndpointError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_VALIDATOR_OVERLAY_DNS_BYTES {
        return Err(ValidatorOverlayEndpointError::Dns);
    }
    if name.parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(ValidatorOverlayEndpointError::Dns);
    }

    let mut label_length = 0_usize;
    let mut previous_was_hyphen = false;
    for byte in bytes {
        match *byte {
            b'.' => {
                if label_length == 0 || label_length > 63 || previous_was_hyphen {
                    return Err(ValidatorOverlayEndpointError::Dns);
                }
                label_length = 0;
                previous_was_hyphen = false;
            }
            b'a'..=b'z' | b'0'..=b'9' => {
                label_length += 1;
                previous_was_hyphen = false;
            }
            b'-' if label_length != 0 => {
                label_length += 1;
                previous_was_hyphen = true;
            }
            _ => return Err(ValidatorOverlayEndpointError::Dns),
        }
        if label_length > 63 {
            return Err(ValidatorOverlayEndpointError::Dns);
        }
    }
    if label_length == 0 || previous_was_hyphen {
        return Err(ValidatorOverlayEndpointError::Dns);
    }
    Ok(())
}
