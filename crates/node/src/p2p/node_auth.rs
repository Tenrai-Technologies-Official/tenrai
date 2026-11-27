use super::transport::{CHANNEL_BINDING_BYTES, ChannelBinding};
use libp2p::PeerId;
use rand_core::{OsRng, RngCore};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use tenrai_auth::{
    ML_DSA65_PUBLIC_KEY_BYTES, ML_DSA65_SIGNATURE_BYTES, ML_DSA65_SIGNING_RANDOMNESS_BYTES,
    MlDsa65KeygenSeed, MlDsa65PublicKey, MlDsa65Signature, MlDsa65SigningKey,
};
use tenrai_primitives::{Hash384, codec::Writer};

pub const NODE_ID_BYTES: usize = 32;
pub(super) const NODE_AUTH_VERSION: u8 = 1;
pub(super) const NODE_AUTH_NONCE_BYTES: usize = 32;

const NODE_ID_DOMAIN: &[u8] = b"TRAI/P2P/MLDSA65/NODE-ID/1";
const TRANSCRIPT_DOMAIN: &[u8] = b"TRAI/P2P/MLDSA65/AUTH/1";
const SIGNING_CONTEXT: &[u8] = b"TRAI/P2P/NODE-AUTH/1";
const MAX_PEER_ID_BYTES: usize = 64;

/// Stable public fingerprint of an ML-DSA node-authentication key.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NodeIdentityId([u8; NODE_ID_BYTES]);

impl NodeIdentityId {
    pub const fn from_bytes(bytes: [u8; NODE_ID_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(self) -> [u8; NODE_ID_BYTES] {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; NODE_ID_BYTES] {
        &self.0
    }

    pub fn for_public_key(public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES]) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(NODE_ID_DOMAIN);
        hasher.update(public_key);
        let mut reader = hasher.finalize_xof();
        let mut bytes = [0_u8; NODE_ID_BYTES];
        reader.read(&mut bytes);
        Self(bytes)
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum NodeAuthError {
    #[error("operating system randomness is unavailable")]
    Randomness,
    #[error("node-auth signing failed")]
    Signing,
    #[error("node-auth signature is invalid")]
    InvalidSignature,
    #[error("node-auth peer identifier exceeds its canonical limit")]
    PeerIdLength,
}

#[derive(Clone)]
pub(super) struct NodeAuthInit {
    public_key: Box<[u8; ML_DSA65_PUBLIC_KEY_BYTES]>,
    nonce: [u8; NODE_AUTH_NONCE_BYTES],
    signature: Box<[u8; ML_DSA65_SIGNATURE_BYTES]>,
}

#[derive(Clone)]
pub(super) struct NodeAuthChallenge {
    public_key: Box<[u8; ML_DSA65_PUBLIC_KEY_BYTES]>,
    initiator_nonce: [u8; NODE_AUTH_NONCE_BYTES],
    responder_nonce: [u8; NODE_AUTH_NONCE_BYTES],
    signature: Box<[u8; ML_DSA65_SIGNATURE_BYTES]>,
}

#[derive(Clone)]
pub(super) struct NodeAuthFinish {
    initiator_nonce: [u8; NODE_AUTH_NONCE_BYTES],
    responder_nonce: [u8; NODE_AUTH_NONCE_BYTES],
    signature: Box<[u8; ML_DSA65_SIGNATURE_BYTES]>,
}

#[derive(Clone)]
pub(super) struct NodeAuthAck {
    initiator_nonce: [u8; NODE_AUTH_NONCE_BYTES],
    responder_nonce: [u8; NODE_AUTH_NONCE_BYTES],
    signature: Box<[u8; ML_DSA65_SIGNATURE_BYTES]>,
}

/// Hot node-authentication key kept separate from wallet material.
pub(super) struct NodeAuthenticator {
    signing_key: MlDsa65SigningKey,
    public_key: MlDsa65PublicKey,
    identity_id: NodeIdentityId,
}

impl NodeAuthenticator {
    pub(super) fn new(seed: MlDsa65KeygenSeed) -> Self {
        let signing_key = seed.expand();
        let public_key = signing_key.public_key().clone();
        let identity_id = NodeIdentityId::for_public_key(public_key.as_bytes());
        Self {
            signing_key,
            public_key,
            identity_id,
        }
    }

    pub(super) const fn identity_id(&self) -> NodeIdentityId {
        self.identity_id
    }

    pub(super) fn public_key(&self) -> [u8; ML_DSA65_PUBLIC_KEY_BYTES] {
        self.public_key.to_bytes()
    }

    /// Under its own context, apart from the handshake.
    pub(super) fn sign_statement(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA65_SIGNATURE_BYTES], NodeAuthError> {
        let mut randomness = [0_u8; ML_DSA65_SIGNING_RANDOMNESS_BYTES];
        OsRng
            .try_fill_bytes(&mut randomness)
            .map_err(|_| NodeAuthError::Randomness)?;
        self.signing_key
            .sign(message, context, randomness)
            .map(|signature| signature.to_bytes())
            .map_err(|_| NodeAuthError::Signing)
    }

    pub(super) fn create_init(
        &self,
        chain_id: Hash384,
        channel_binding: &ChannelBinding,
        initiator: &PeerId,
        responder: &PeerId,
    ) -> Result<NodeAuthInit, NodeAuthError> {
        let nonce = fresh_nonce()?;
        let transcript = AuthTranscript {
            chain_id,
            channel_binding,
            initiator,
            responder,
            initiator_key: self.public_key.as_bytes(),
            responder_key: None,
            initiator_nonce: nonce,
            responder_nonce: None,
        };
        let message = transcript.encode(Stage::Init)?;
        Ok(NodeAuthInit {
            public_key: Box::new(self.public_key.to_bytes()),
            nonce,
            signature: Box::new(self.sign(&message)?),
        })
    }

    pub(super) fn create_challenge(
        &self,
        chain_id: Hash384,
        channel_binding: &ChannelBinding,
        initiator: &PeerId,
        responder: &PeerId,
        init: &NodeAuthInit,
    ) -> Result<NodeAuthChallenge, NodeAuthError> {
        let responder_nonce = fresh_nonce()?;
        let transcript = AuthTranscript {
            chain_id,
            channel_binding,
            initiator,
            responder,
            initiator_key: init.public_key(),
            responder_key: Some(self.public_key.as_bytes()),
            initiator_nonce: init.nonce,
            responder_nonce: Some(responder_nonce),
        };
        let message = transcript.encode(Stage::Challenge)?;
        Ok(NodeAuthChallenge {
            public_key: Box::new(self.public_key.to_bytes()),
            initiator_nonce: init.nonce,
            responder_nonce,
            signature: Box::new(self.sign(&message)?),
        })
    }

    pub(super) fn create_finish(
        &self,
        chain_id: Hash384,
        channel_binding: &ChannelBinding,
        initiator: &PeerId,
        responder: &PeerId,
        init: &NodeAuthInit,
        challenge: &NodeAuthChallenge,
    ) -> Result<NodeAuthFinish, NodeAuthError> {
        let transcript = AuthTranscript {
            chain_id,
            channel_binding,
            initiator,
            responder,
            initiator_key: init.public_key(),
            responder_key: Some(challenge.public_key()),
            initiator_nonce: init.nonce,
            responder_nonce: Some(challenge.responder_nonce),
        };
        let message = transcript.encode(Stage::Finish)?;
        Ok(NodeAuthFinish {
            initiator_nonce: init.nonce,
            responder_nonce: challenge.responder_nonce,
            signature: Box::new(self.sign(&message)?),
        })
    }

    pub(super) fn create_ack(
        &self,
        chain_id: Hash384,
        channel_binding: &ChannelBinding,
        initiator: &PeerId,
        responder: &PeerId,
        init: &NodeAuthInit,
        challenge: &NodeAuthChallenge,
    ) -> Result<NodeAuthAck, NodeAuthError> {
        let transcript = AuthTranscript {
            chain_id,
            channel_binding,
            initiator,
            responder,
            initiator_key: init.public_key(),
            responder_key: Some(challenge.public_key()),
            initiator_nonce: init.nonce,
            responder_nonce: Some(challenge.responder_nonce),
        };
        let message = transcript.encode(Stage::Ack)?;
        Ok(NodeAuthAck {
            initiator_nonce: init.nonce,
            responder_nonce: challenge.responder_nonce,
            signature: Box::new(self.sign(&message)?),
        })
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; ML_DSA65_SIGNATURE_BYTES], NodeAuthError> {
        self.sign_statement(message, SIGNING_CONTEXT)
    }
}

impl NodeAuthInit {
    pub(super) fn from_wire(
        public_key: [u8; ML_DSA65_PUBLIC_KEY_BYTES],
        nonce: [u8; NODE_AUTH_NONCE_BYTES],
        signature: [u8; ML_DSA65_SIGNATURE_BYTES],
    ) -> Self {
        Self {
            public_key: Box::new(public_key),
            nonce,
            signature: Box::new(signature),
        }
    }

    pub(super) fn public_key(&self) -> &[u8; ML_DSA65_PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    pub(super) const fn nonce(&self) -> [u8; NODE_AUTH_NONCE_BYTES] {
        self.nonce
    }

    pub(super) fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }

    pub(super) fn identity_id(&self) -> NodeIdentityId {
        NodeIdentityId::for_public_key(self.public_key())
    }
}

impl NodeAuthChallenge {
    pub(super) fn from_wire(
        public_key: [u8; ML_DSA65_PUBLIC_KEY_BYTES],
        initiator_nonce: [u8; NODE_AUTH_NONCE_BYTES],
        responder_nonce: [u8; NODE_AUTH_NONCE_BYTES],
        signature: [u8; ML_DSA65_SIGNATURE_BYTES],
    ) -> Self {
        Self {
            public_key: Box::new(public_key),
            initiator_nonce,
            responder_nonce,
            signature: Box::new(signature),
        }
    }

    pub(super) fn public_key(&self) -> &[u8; ML_DSA65_PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    pub(super) const fn initiator_nonce(&self) -> [u8; NODE_AUTH_NONCE_BYTES] {
        self.initiator_nonce
    }

    pub(super) const fn responder_nonce(&self) -> [u8; NODE_AUTH_NONCE_BYTES] {
        self.responder_nonce
    }

    pub(super) fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }

    pub(super) fn identity_id(&self) -> NodeIdentityId {
        NodeIdentityId::for_public_key(self.public_key())
    }
}

impl NodeAuthFinish {
    pub(super) fn from_wire(
        initiator_nonce: [u8; NODE_AUTH_NONCE_BYTES],
        responder_nonce: [u8; NODE_AUTH_NONCE_BYTES],
        signature: [u8; ML_DSA65_SIGNATURE_BYTES],
    ) -> Self {
        Self {
            initiator_nonce,
            responder_nonce,
            signature: Box::new(signature),
        }
    }

    pub(super) const fn initiator_nonce(&self) -> [u8; NODE_AUTH_NONCE_BYTES] {
        self.initiator_nonce
    }

    pub(super) const fn responder_nonce(&self) -> [u8; NODE_AUTH_NONCE_BYTES] {
        self.responder_nonce
    }

    pub(super) fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }
}

impl NodeAuthAck {
    pub(super) fn from_wire(
        initiator_nonce: [u8; NODE_AUTH_NONCE_BYTES],
        responder_nonce: [u8; NODE_AUTH_NONCE_BYTES],
        signature: [u8; ML_DSA65_SIGNATURE_BYTES],
    ) -> Self {
        Self {
            initiator_nonce,
            responder_nonce,
            signature: Box::new(signature),
        }
    }

    pub(super) const fn initiator_nonce(&self) -> [u8; NODE_AUTH_NONCE_BYTES] {
        self.initiator_nonce
    }

    pub(super) const fn responder_nonce(&self) -> [u8; NODE_AUTH_NONCE_BYTES] {
        self.responder_nonce
    }

    pub(super) fn signature(&self) -> &[u8; ML_DSA65_SIGNATURE_BYTES] {
        &self.signature
    }
}

pub(super) fn verify_init(
    chain_id: Hash384,
    channel_binding: &ChannelBinding,
    initiator: &PeerId,
    responder: &PeerId,
    init: &NodeAuthInit,
) -> Result<(), NodeAuthError> {
    let transcript = AuthTranscript {
        chain_id,
        channel_binding,
        initiator,
        responder,
        initiator_key: init.public_key(),
        responder_key: None,
        initiator_nonce: init.nonce,
        responder_nonce: None,
    };
    verify(
        init.public_key(),
        init.signature(),
        Stage::Init,
        &transcript,
    )
}

pub(super) fn verify_challenge(
    chain_id: Hash384,
    channel_binding: &ChannelBinding,
    initiator: &PeerId,
    responder: &PeerId,
    init: &NodeAuthInit,
    challenge: &NodeAuthChallenge,
) -> Result<(), NodeAuthError> {
    if challenge.initiator_nonce != init.nonce {
        return Err(NodeAuthError::InvalidSignature);
    }
    let transcript = AuthTranscript {
        chain_id,
        channel_binding,
        initiator,
        responder,
        initiator_key: init.public_key(),
        responder_key: Some(challenge.public_key()),
        initiator_nonce: init.nonce,
        responder_nonce: Some(challenge.responder_nonce),
    };
    verify(
        challenge.public_key(),
        challenge.signature(),
        Stage::Challenge,
        &transcript,
    )
}

pub(super) fn verify_finish(
    chain_id: Hash384,
    channel_binding: &ChannelBinding,
    initiator: &PeerId,
    responder: &PeerId,
    init: &NodeAuthInit,
    challenge: &NodeAuthChallenge,
    finish: &NodeAuthFinish,
) -> Result<(), NodeAuthError> {
    if finish.initiator_nonce != init.nonce || finish.responder_nonce != challenge.responder_nonce {
        return Err(NodeAuthError::InvalidSignature);
    }
    let transcript = AuthTranscript {
        chain_id,
        channel_binding,
        initiator,
        responder,
        initiator_key: init.public_key(),
        responder_key: Some(challenge.public_key()),
        initiator_nonce: init.nonce,
        responder_nonce: Some(challenge.responder_nonce),
    };
    verify(
        init.public_key(),
        finish.signature(),
        Stage::Finish,
        &transcript,
    )
}

pub(super) fn verify_ack(
    chain_id: Hash384,
    channel_binding: &ChannelBinding,
    initiator: &PeerId,
    responder: &PeerId,
    init: &NodeAuthInit,
    challenge: &NodeAuthChallenge,
    ack: &NodeAuthAck,
) -> Result<(), NodeAuthError> {
    if ack.initiator_nonce != init.nonce || ack.responder_nonce != challenge.responder_nonce {
        return Err(NodeAuthError::InvalidSignature);
    }
    let transcript = AuthTranscript {
        chain_id,
        channel_binding,
        initiator,
        responder,
        initiator_key: init.public_key(),
        responder_key: Some(challenge.public_key()),
        initiator_nonce: init.nonce,
        responder_nonce: Some(challenge.responder_nonce),
    };
    verify(
        challenge.public_key(),
        ack.signature(),
        Stage::Ack,
        &transcript,
    )
}

#[derive(Clone, Copy)]
enum Stage {
    Init = 1,
    Challenge = 2,
    Finish = 3,
    Ack = 4,
}

struct AuthTranscript<'a> {
    chain_id: Hash384,
    channel_binding: &'a ChannelBinding,
    initiator: &'a PeerId,
    responder: &'a PeerId,
    initiator_key: &'a [u8; ML_DSA65_PUBLIC_KEY_BYTES],
    responder_key: Option<&'a [u8; ML_DSA65_PUBLIC_KEY_BYTES]>,
    initiator_nonce: [u8; NODE_AUTH_NONCE_BYTES],
    responder_nonce: Option<[u8; NODE_AUTH_NONCE_BYTES]>,
}

fn verify(
    public_key: &[u8; ML_DSA65_PUBLIC_KEY_BYTES],
    signature: &[u8; ML_DSA65_SIGNATURE_BYTES],
    stage: Stage,
    transcript: &AuthTranscript<'_>,
) -> Result<(), NodeAuthError> {
    let message = transcript.encode(stage)?;
    MlDsa65PublicKey::from_bytes(*public_key)
        .verify(
            &message,
            SIGNING_CONTEXT,
            &MlDsa65Signature::from_bytes(*signature),
        )
        .map_err(|_| NodeAuthError::InvalidSignature)
}

impl AuthTranscript<'_> {
    fn encode(&self, stage: Stage) -> Result<Vec<u8>, NodeAuthError> {
        let mut writer = Writer::default();
        writer.bytes(TRANSCRIPT_DOMAIN);
        writer.u8(NODE_AUTH_VERSION);
        writer.u16(super::P2P_WIRE_VERSION);
        writer.u8(stage as u8);
        writer.bytes(self.chain_id.as_bytes());
        writer.u8(CHANNEL_BINDING_BYTES as u8);
        writer.bytes(self.channel_binding);
        write_peer_id(&mut writer, self.initiator)?;
        write_peer_id(&mut writer, self.responder)?;
        writer.bytes(self.initiator_key);
        match self.responder_key {
            Some(key) => {
                writer.u8(1);
                writer.bytes(key);
            }
            None => writer.u8(0),
        }
        writer.bytes(&self.initiator_nonce);
        match self.responder_nonce {
            Some(nonce) => {
                writer.u8(1);
                writer.bytes(&nonce);
            }
            None => writer.u8(0),
        }
        Ok(writer.finish())
    }
}

fn write_peer_id(writer: &mut Writer, peer_id: &PeerId) -> Result<(), NodeAuthError> {
    let bytes = peer_id.to_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PEER_ID_BYTES {
        return Err(NodeAuthError::PeerIdLength);
    }
    writer.u8(bytes.len() as u8);
    writer.bytes(&bytes);
    Ok(())
}

fn fresh_nonce() -> Result<[u8; NODE_AUTH_NONCE_BYTES], NodeAuthError> {
    let mut nonce = [0_u8; NODE_AUTH_NONCE_BYTES];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| NodeAuthError::Randomness)?;
    Ok(nonce)
}

#[cfg(test)]
#[path = "tests/transport/node_auth.rs"]
mod tests;
