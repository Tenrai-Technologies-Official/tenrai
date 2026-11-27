pub const MAX_MINER_TAG_BYTES: usize = 20;
const PUNCTUATION: &[u8] = b" ._-/:+@#()!";

/// Letters, digits, spaces and `. _ - / : + @ # ( ) !`, no space at either end; nothing that can form markup.
pub fn is_miner_tag(tag: &[u8]) -> bool {
    !tag.is_empty()
        && tag.len() <= MAX_MINER_TAG_BYTES
        && tag.first() != Some(&b' ')
        && tag.last() != Some(&b' ')
        && tag
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || PUNCTUATION.contains(byte))
}
