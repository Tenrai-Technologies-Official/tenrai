use super::{
    codec::{read_auth_message, write_auth_message},
    node_auth::{
        NodeAuthError, NodeAuthenticator, NodeIdentityId, verify_ack, verify_challenge,
        verify_finish, verify_init,
    },
    transport::ChannelBinding,
    wire::NodeAuthMessage,
};
use libp2p::{
    PeerId,
    futures::{AsyncRead, AsyncWrite},
};
use std::{collections::HashMap, io, sync::Arc};
use tenrai_auth::MlDsa65KeygenSeed;
use tenrai_primitives::Hash384;

/// Which ML-DSA identity a peer has to prove once TLS named its peer ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Expectation {
    Exactly(NodeIdentityId),
    Anyone,
    Refuse,
}

pub(crate) trait IdentityGate: Send + Sync {
    fn expect(&self, peer: &PeerId) -> Expectation;

    /// Runs after the connection proved `identity`; `false` refuses it.
    fn admit(&self, peer: PeerId, identity: NodeIdentityId) -> bool;
}

/// Only configured peers get through, each with its pinned identity.
pub(crate) struct PinnedPeers(HashMap<PeerId, NodeIdentityId>);

impl PinnedPeers {
    pub(crate) fn new(peers: HashMap<PeerId, NodeIdentityId>) -> Self {
        Self(peers)
    }
}

impl IdentityGate for PinnedPeers {
    fn expect(&self, peer: &PeerId) -> Expectation {
        self.0.get(peer).map_or(Expectation::Refuse, |identity| {
            Expectation::Exactly(*identity)
        })
    }

    fn admit(&self, _: PeerId, _: NodeIdentityId) -> bool {
        true
    }
}

/// ML-DSA authentication of one connection, bound to that connection's TLS session. It runs
/// inside the connection upgrade, so the swarm only ever sees authenticated connections.
#[derive(Clone)]
pub(crate) struct NodeHandshake {
    chain_id: Hash384,
    signer: Arc<NodeAuthenticator>,
    gate: Arc<dyn IdentityGate>,
}

impl NodeHandshake {
    pub(crate) fn new(
        chain_id: Hash384,
        seed: MlDsa65KeygenSeed,
        gate: Arc<dyn IdentityGate>,
    ) -> Self {
        Self {
            chain_id,
            signer: Arc::new(NodeAuthenticator::new(seed)),
            gate,
        }
    }

    pub(crate) fn local_identity(&self) -> NodeIdentityId {
        self.signer.identity_id()
    }

    pub(super) fn with_gate(&self, gate: Arc<dyn IdentityGate>) -> Self {
        Self {
            chain_id: self.chain_id,
            signer: Arc::clone(&self.signer),
            gate,
        }
    }

    /// Also signs the validator's address records.
    pub(super) fn signer(&self) -> Arc<NodeAuthenticator> {
        Arc::clone(&self.signer)
    }

    /// The dialing side opens the exchange.
    pub(crate) async fn run<S>(
        &self,
        stream: &mut S,
        dialer: bool,
        local: PeerId,
        remote: PeerId,
        binding: &ChannelBinding,
    ) -> io::Result<NodeIdentityId>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let expectation = self.gate.expect(&remote);
        if expectation == Expectation::Refuse {
            return Err(refused("this peer is not accepted here"));
        }
        if dialer {
            self.initiate(stream, expectation, local, remote, binding)
                .await
        } else {
            self.respond(stream, expectation, remote, local, binding)
                .await
        }
    }

    fn admit(&self, peer: PeerId, identity: NodeIdentityId) -> io::Result<()> {
        // Certified membership or a pinned endpoint may change while the exchange awaits
        // network traffic. Completion must satisfy the current gate as well as its initial pin.
        check(self.gate.expect(&peer), identity)?;
        if self.gate.admit(peer, identity) {
            Ok(())
        } else {
            Err(refused("the peer's ML-DSA identity is already in use"))
        }
    }

    async fn initiate<S>(
        &self,
        stream: &mut S,
        expectation: Expectation,
        initiator: PeerId,
        responder: PeerId,
        binding: &ChannelBinding,
    ) -> io::Result<NodeIdentityId>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let init = self
            .signer
            .create_init(self.chain_id, binding, &initiator, &responder)
            .map_err(auth_error)?;
        write_auth_message(stream, NodeAuthMessage::Init(init.clone())).await?;
        let NodeAuthMessage::Challenge(challenge) = read_auth_message(stream).await? else {
            return Err(out_of_order());
        };
        let identity = challenge.identity_id();
        check(expectation, identity)?;
        verify_challenge(
            self.chain_id,
            binding,
            &initiator,
            &responder,
            &init,
            &challenge,
        )
        .map_err(auth_error)?;
        let finish = self
            .signer
            .create_finish(
                self.chain_id,
                binding,
                &initiator,
                &responder,
                &init,
                &challenge,
            )
            .map_err(auth_error)?;
        write_auth_message(stream, NodeAuthMessage::Finish(finish)).await?;
        let NodeAuthMessage::Ack(ack) = read_auth_message(stream).await? else {
            return Err(out_of_order());
        };
        verify_ack(
            self.chain_id,
            binding,
            &initiator,
            &responder,
            &init,
            &challenge,
            &ack,
        )
        .map_err(auth_error)?;
        self.admit(responder, identity)?;
        Ok(identity)
    }

    async fn respond<S>(
        &self,
        stream: &mut S,
        expectation: Expectation,
        initiator: PeerId,
        responder: PeerId,
        binding: &ChannelBinding,
    ) -> io::Result<NodeIdentityId>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let NodeAuthMessage::Init(init) = read_auth_message(stream).await? else {
            return Err(out_of_order());
        };
        let identity = init.identity_id();
        check(expectation, identity)?;
        verify_init(self.chain_id, binding, &initiator, &responder, &init).map_err(auth_error)?;
        let challenge = self
            .signer
            .create_challenge(self.chain_id, binding, &initiator, &responder, &init)
            .map_err(auth_error)?;
        write_auth_message(stream, NodeAuthMessage::Challenge(challenge.clone())).await?;
        let NodeAuthMessage::Finish(finish) = read_auth_message(stream).await? else {
            return Err(out_of_order());
        };
        verify_finish(
            self.chain_id,
            binding,
            &initiator,
            &responder,
            &init,
            &challenge,
            &finish,
        )
        .map_err(auth_error)?;
        self.admit(initiator, identity)?;
        let ack = self
            .signer
            .create_ack(
                self.chain_id,
                binding,
                &initiator,
                &responder,
                &init,
                &challenge,
            )
            .map_err(auth_error)?;
        write_auth_message(stream, NodeAuthMessage::Ack(ack)).await?;
        Ok(identity)
    }
}

fn check(expectation: Expectation, identity: NodeIdentityId) -> io::Result<()> {
    match expectation {
        Expectation::Exactly(expected) if expected != identity => {
            Err(refused("the peer proved another ML-DSA identity"))
        }
        Expectation::Refuse => Err(refused("this peer is not accepted here")),
        _ => Ok(()),
    }
}

fn refused(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn out_of_order() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "node-authentication message is out of order",
    )
}

fn auth_error(error: NodeAuthError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
#[path = "tests/transport/handshake.rs"]
mod tests;
