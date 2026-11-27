use super::*;

mod compress;
mod limbs;

fn candidate_word(context: &mut Context<QM31>, value: u64) -> PackedWord {
    let bits = word_from_bytes(&private_bytes(context, &value.to_be_bytes()));
    packed_word_from_bits(context, bits)
}

fn decode_word(context: &FinalizedContext<QM31>, word: Word) -> u64 {
    word.into_iter().fold(0_u64, |value, bit| {
        let limbs = context.get(bit).to_m31_array();
        assert_eq!(limbs[1], M31::from(0));
        assert_eq!(limbs[2], M31::from(0));
        assert_eq!(limbs[3], M31::from(0));
        assert!(limbs[0] == M31::from(0) || limbs[0] == M31::from(1));
        (value << 1) | u64::from(limbs[0] == M31::from(1))
    })
}
