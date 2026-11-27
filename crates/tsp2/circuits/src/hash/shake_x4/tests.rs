use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

use super::*;

fn reference(message: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut xof = Shake256::default();
    xof.update(message);
    let mut output = [0; DIGEST_BYTES];
    xof.finalize_xof().read(&mut output);
    output
}

fn bytes(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed | 1;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Every length around the block boundaries, and every split of the input between the single
/// state and the batch.
#[test]
fn digests_equal_plain_shake256() {
    for length in (0..300).chain([407, 408, 409, 544, 545, 1000]) {
        let messages: [Vec<u8>; WAYS] =
            std::array::from_fn(|way| bytes(way as u64 * 7 + length as u64 + 1, length));
        for split in [0, 1, 3, 8, 51, 135, 136, 137]
            .into_iter()
            .filter(|split| *split <= length)
        {
            let singles: [ShakeState; WAYS] = std::array::from_fn(|way| {
                let mut state = ShakeState::default();
                state.absorb(&messages[way][..split]);
                state
            });
            let mut batch = ShakeBatch::new(singles.each_ref());
            batch.absorb(std::array::from_fn(|way| &messages[way][split..]));
            let digests = batch.finish();
            for way in 0..WAYS {
                assert_eq!(
                    digests[way],
                    reference(&messages[way]),
                    "length {length}, split {split}"
                );
                let mut single = singles[way];
                single.absorb(&messages[way][split..]);
                assert_eq!(
                    single.finish(),
                    reference(&messages[way]),
                    "length {length}, split {split}"
                );
            }
        }
    }
}

#[test]
fn both_permutations_agree() {
    let mut vectorized = Lanes4([[0; WAYS]; LANES]);
    for (lane, values) in vectorized.0.iter_mut().enumerate() {
        *values = std::array::from_fn(|way| {
            let seed = (lane * 31 + way * 7 + 1) as u64;
            u64::from_le_bytes(bytes(seed, 8).try_into().expect("eight bytes"))
        });
    }
    let mut each = vectorized.clone();
    permute_x4(&mut vectorized);
    permute_x4_each(&mut each);
    assert_eq!(vectorized.0, each.0);
}

#[test]
fn nonce_batches_match_single_digests() {
    for prefix in [0, 1, 7, 8, 49, 97, 120, 127] {
        let message = bytes(prefix as u64 + 3, prefix);
        let mut state = ShakeState::default();
        state.absorb(&message);
        let batch = NonceBatch::new(&state);
        for bits in [0, 1, 4, 9] {
            let nonces: [u64; WAYS] =
                std::array::from_fn(|way| 0x0123_4567_89ab_cdef_u64.wrapping_mul(way as u64 + 1));
            let found = batch.matches(nonces, bits);
            for way in 0..WAYS {
                let mut full = message.clone();
                full.extend_from_slice(&nonces[way].to_le_bytes());
                let digest = reference(&full);
                let low = u128::from_le_bytes(digest[..16].try_into().expect("sixteen bytes"));
                assert_eq!(
                    found[way],
                    low.trailing_zeros() >= bits,
                    "prefix {prefix}, bits {bits}, way {way}"
                );
            }
        }
    }
}
