use super::MAX_RECORD_LIFETIME_SECS;
use crate::p2p::node_auth::{NodeAuthenticator, NodeIdentityId};
use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};
use tenrai_auth::{
    ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES, MlDsa65PublicKey, MlDsa65Signature,
};
use tenrai_primitives::{
    Hash384,
    codec::{Reader, Writer},
};

const RECORD_VERSION: u8 = 1;
const SIGNING_CONTEXT: &[u8] = b"TRAI/P2P/VALIDATOR-ADDRESS/1";
pub(crate) const MAX_RECORD_ADDRESSES: usize = 8;
const MAX_ADDRESS_BYTES: usize = 128;
pub(crate) const MAX_RECORD_BYTES: usize = 1
    + 2 * 48
    + 3 * 8
    + ML_DSA65_PUBLIC_KEY_BYTES
    + 1
    + MAX_RECORD_ADDRESSES * (1 + MAX_ADDRESS_BYTES)
    + ML_DSA65_SIGNATURE_BYTES;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AddressRecord {
    chain_id: Hash384,
    validator_id: Hash384,
    sequence: u64,
    issued_at: u64,
    expires_at: u64,
    public_key: Box<[u8; ML_DSA65_PUBLIC_KEY_BYTES]>,
    addresses: Vec<Multiaddr>,
    signature: Box<[u8; ML_DSA65_SIGNATURE_BYTES]>,
}

pub(crate) struct RecordFields {
    pub(crate) chain_id: Hash384,
    pub(crate) validator_id: Hash384,
    pub(crate) sequence: u64,
    pub(crate) issued_at: u64,
    pub(crate) expires_at: u64,
    pub(crate) addresses: Vec<Multiaddr>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AddressKind {
    Direct,
    Circuit(PeerId),
}

/// No DNS names: a record must not make a node resolve one.
pub(crate) fn address_kind(address: &Multiaddr) -> Option<AddressKind> {
    let mut protocols = address.iter();
    match protocols.next()? {
        Protocol::Ip4(ip) if !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() => {}
        Protocol::Ip6(ip) if !ip.is_unspecified() && !ip.is_multicast() => {}
        _ => return None,
    }
    match protocols.next()? {
        Protocol::Tcp(port) if port != 0 => {}
        Protocol::Udp(port) if port != 0 => {
            if !matches!(protocols.next()?, Protocol::QuicV1) {
                return None;
            }
        }
        _ => return None,
    }
    match protocols.next() {
        None => Some(AddressKind::Direct),
        Some(Protocol::P2p(relay)) => match (protocols.next(), protocols.next()) {
            (Some(Protocol::P2pCircuit), None) => Some(AddressKind::Circuit(relay)),
            _ => None,
        },
        Some(_) => None,
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl AddressRecord {
    pub(in crate::p2p) fn sign(
        signer: &NodeAuthenticator,
        fields: RecordFields,
    ) -> io::Result<Self> {
        if !lifetime_is_valid(fields.issued_at, fields.expires_at)
            || !addresses_are_valid(&fields.addresses)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a validator address record needs a short lifetime and at most eight plain addresses",
            ));
        }
        let mut record = Self {
            chain_id: fields.chain_id,
            validator_id: fields.validator_id,
            sequence: fields.sequence,
            issued_at: fields.issued_at,
            expires_at: fields.expires_at,
            public_key: Box::new(signer.public_key()),
            addresses: fields.addresses,
            signature: Box::new([0; ML_DSA65_SIGNATURE_BYTES]),
        };
        let signature = signer
            .sign_statement(&record.body(), SIGNING_CONTEXT)
            .map_err(|error| io::Error::other(error.to_string()))?;
        record.signature = Box::new(signature);
        Ok(record)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = self.body();
        bytes.extend_from_slice(self.signature.as_slice());
        bytes
    }

    pub(crate) fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(malformed());
        }
        let mut reader = Reader::new(bytes);
        if reader.u8().map_err(|_| malformed())? != RECORD_VERSION {
            return Err(malformed());
        }
        let chain_id = Hash384(reader.fixed().map_err(|_| malformed())?);
        let validator_id = Hash384(reader.fixed().map_err(|_| malformed())?);
        let sequence = reader.u64().map_err(|_| malformed())?;
        let issued_at = reader.u64().map_err(|_| malformed())?;
        let expires_at = reader.u64().map_err(|_| malformed())?;
        let public_key = Box::new(reader.fixed().map_err(|_| malformed())?);
        let count = usize::from(reader.u8().map_err(|_| malformed())?);
        if count > MAX_RECORD_ADDRESSES {
            return Err(malformed());
        }
        let mut addresses = Vec::with_capacity(count);
        for _ in 0..count {
            let length = usize::from(reader.u8().map_err(|_| malformed())?);
            let raw = reader.bytes(length).map_err(|_| malformed())?;
            let address = Multiaddr::try_from(raw.to_vec()).map_err(|_| malformed())?;
            addresses.push(address);
        }
        let signature = Box::new(reader.fixed().map_err(|_| malformed())?);
        if !reader.is_empty()
            || !lifetime_is_valid(issued_at, expires_at)
            || !addresses_are_valid(&addresses)
        {
            return Err(malformed());
        }
        Ok(Self {
            chain_id,
            validator_id,
            sequence,
            issued_at,
            expires_at,
            public_key,
            addresses,
            signature,
        })
    }

    pub(crate) fn signature_is_valid(&self) -> bool {
        MlDsa65PublicKey::from_bytes(*self.public_key)
            .verify(
                &self.body(),
                SIGNING_CONTEXT,
                &MlDsa65Signature::from_bytes(*self.signature),
            )
            .is_ok()
    }

    /// ML-DSA signs with fresh randomness, so two signatures of one record differ.
    pub(crate) fn states_the_same(&self, other: &Self) -> bool {
        self.chain_id == other.chain_id
            && self.validator_id == other.validator_id
            && self.sequence == other.sequence
            && self.issued_at == other.issued_at
            && self.expires_at == other.expires_at
            && self.public_key == other.public_key
            && self.addresses == other.addresses
    }

    pub(crate) fn node_identity(&self) -> NodeIdentityId {
        NodeIdentityId::for_public_key(&self.public_key)
    }

    pub(crate) const fn chain_id(&self) -> Hash384 {
        self.chain_id
    }

    pub(crate) const fn validator_id(&self) -> Hash384 {
        self.validator_id
    }

    pub(crate) const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(crate) const fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub(crate) const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub(crate) fn addresses(&self) -> &[Multiaddr] {
        &self.addresses
    }

    fn body(&self) -> Vec<u8> {
        let mut writer = Writer::default();
        writer.u8(RECORD_VERSION);
        writer.bytes(self.chain_id.as_bytes());
        writer.bytes(self.validator_id.as_bytes());
        writer.u64(self.sequence);
        writer.u64(self.issued_at);
        writer.u64(self.expires_at);
        writer.bytes(self.public_key.as_slice());
        writer.u8(u8::try_from(self.addresses.len()).expect("at most eight addresses"));
        for address in &self.addresses {
            let raw = address.to_vec();
            writer.u8(u8::try_from(raw.len()).expect("addresses are checked for length"));
            writer.bytes(&raw);
        }
        writer.finish()
    }
}

fn lifetime_is_valid(issued_at: u64, expires_at: u64) -> bool {
    expires_at > issued_at && expires_at - issued_at <= MAX_RECORD_LIFETIME_SECS
}

fn addresses_are_valid(addresses: &[Multiaddr]) -> bool {
    addresses.len() <= MAX_RECORD_ADDRESSES
        && addresses.iter().enumerate().all(|(index, address)| {
            address.len() <= MAX_ADDRESS_BYTES
                && address_kind(address).is_some()
                && !addresses[..index].contains(address)
        })
}

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "validator address record is malformed",
    )
}

#[cfg(test)]
#[path = "tests/record.rs"]
mod tests;
