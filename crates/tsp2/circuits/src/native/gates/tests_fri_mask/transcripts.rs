//! The transcripts of the Z4 test: the real one of a proof, recording its challenges, the same
//! challenges again, and a Merkle channel for FRI layers alone.

use std::{marker::PhantomData, sync::Arc};

use stwo::{
    core::{
        channel::{Channel, MerkleChannel},
        fields::qm31::SecureField,
        proof_of_work::GrindOps,
        vcs_lifted::{Hasher, blake2_merkle::Blake2sMerkleHasher},
    },
    prover::backend::{BackendForChannel, simd::SimdBackend},
};

use crate::hash::shake256::{
    Shake256384Channel, Shake256384Hash, Shake256384MerkleChannel, Shake256384MerkleHasher,
};

/// One call of a transcript that hands out challenges.
#[derive(Clone, Debug)]
pub(super) enum Draw {
    Felt(SecureField),
    Felts(Vec<SecureField>),
    Words(Vec<u32>),
}

impl Draw {
    fn kind(&self) -> String {
        match self {
            Self::Felt(_) => "one element".into(),
            Self::Felts(felts) => format!("{} elements", felts.len()),
            Self::Words(words) => format!("{} words", words.len()),
        }
    }
}

/// The SHAKE256 transcript of a real proof, keeping a copy of every challenge it hands out.
#[derive(Clone, Debug, Default)]
pub(super) struct Recording {
    transcript: Shake256384Channel,
    pub(super) draws: Vec<Draw>,
}

impl Channel for Recording {
    const BYTES_PER_HASH: usize = Shake256384Channel::BYTES_PER_HASH;

    fn verify_pow_nonce(&self, n_bits: u32, nonce: u64) -> bool {
        self.transcript.verify_pow_nonce(n_bits, nonce)
    }

    fn mix_u32s(&mut self, data: &[u32]) {
        self.transcript.mix_u32s(data);
    }

    fn mix_felts(&mut self, felts: &[SecureField]) {
        self.transcript.mix_felts(felts);
    }

    fn mix_u64(&mut self, value: u64) {
        self.transcript.mix_u64(value);
    }

    fn draw_secure_felt(&mut self) -> SecureField {
        let felt = self.transcript.draw_secure_felt();
        self.draws.push(Draw::Felt(felt));
        felt
    }

    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        let felts = self.transcript.draw_secure_felts(n_felts);
        self.draws.push(Draw::Felts(felts.clone()));
        felts
    }

    fn draw_u32s(&mut self) -> Vec<u32> {
        let words = self.transcript.draw_u32s();
        self.draws.push(Draw::Words(words.clone()));
        words
    }
}

impl GrindOps<Recording> for SimdBackend {
    fn grind(channel: &Recording, pow_bits: u32) -> u64 {
        <SimdBackend as GrindOps<Shake256384Channel>>::grind(&channel.transcript, pow_bits)
    }
}

#[derive(Default)]
pub(super) struct RecordingMerkleChannel;

impl MerkleChannel for RecordingMerkleChannel {
    type C = Recording;
    type H = Shake256384MerkleHasher;

    fn mix_hash(channel: &mut Recording, hash: Shake256384Hash) {
        Shake256384MerkleChannel::mix_hash(&mut channel.transcript, hash);
    }
}

impl BackendForChannel<RecordingMerkleChannel> for SimdBackend {}

/// The challenges of a recorded transcript again, in their order: what is mixed changes nothing
/// and every proof of work passes.
#[derive(Clone, Debug, Default)]
pub(super) struct Replay {
    draws: Arc<Vec<Draw>>,
    next: usize,
}

impl Replay {
    pub(super) fn new(draws: Vec<Draw>) -> Self {
        Self {
            draws: Arc::new(draws),
            next: 0,
        }
    }

    fn take(&mut self) -> Draw {
        let draw = self
            .draws
            .get(self.next)
            .cloned()
            .expect("the proof drew no further challenge");
        self.next += 1;
        draw
    }

    pub(super) fn remaining(&self) -> usize {
        self.draws.len() - self.next
    }
}

impl Channel for Replay {
    const BYTES_PER_HASH: usize = Shake256384Channel::BYTES_PER_HASH;

    fn verify_pow_nonce(&self, _n_bits: u32, _nonce: u64) -> bool {
        true
    }

    fn mix_u32s(&mut self, _data: &[u32]) {}

    fn mix_felts(&mut self, _felts: &[SecureField]) {}

    fn mix_u64(&mut self, _value: u64) {}

    fn draw_secure_felt(&mut self) -> SecureField {
        match self.take() {
            Draw::Felt(felt) => felt,
            other => panic!("the proof drew {} where one element is drawn", other.kind()),
        }
    }

    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        match self.take() {
            Draw::Felts(felts) if felts.len() == n_felts => felts,
            other => panic!(
                "the proof drew {} where {n_felts} elements are drawn",
                other.kind()
            ),
        }
    }

    fn draw_u32s(&mut self) -> Vec<u32> {
        match self.take() {
            Draw::Words(words) => words,
            other => panic!("the proof drew {} where words are drawn", other.kind()),
        }
    }
}

/// FRI layers under a fast hash: the hash decides no field value that FRI reveals.
pub(super) struct FriOnly<C>(PhantomData<C>);

impl<C> Default for FriOnly<C> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<C: Channel> MerkleChannel for FriOnly<C> {
    type C = C;
    type H = Blake2sMerkleHasher;

    fn mix_hash(_channel: &mut C, _hash: <Blake2sMerkleHasher as Hasher>::Hash) {}
}
