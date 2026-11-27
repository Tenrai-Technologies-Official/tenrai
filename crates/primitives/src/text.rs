use unicode_normalization::char::{is_combining_mark, is_public_assigned};

const MAX_STACKED_MARKS: usize = 7;

/// Controls, direction and format marks, invisible fillers, tags and private use; U+FE0E/FE0F stay for emoji.
pub const fn is_unsafe_char(character: char) -> bool {
    matches!(
        character,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{ad}'
            | '\u{34f}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{e000}'..='\u{f8ff}'
            | '\u{fdd0}'..='\u{fdef}'
            | '\u{fe00}'..='\u{fe0d}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{fffe}'..='\u{ffff}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
            | '\u{f0000}'..='\u{10ffff}'
    )
}

pub fn printable(text: &str) -> String {
    text.chars()
        .map(|character| {
            if is_unsafe_char(character) {
                '\u{fffd}'
            } else {
                character
            }
        })
        .collect()
}

/// The web wallet's `isSafeText`: no unsafe or unassigned character and no pile of 8 marks.
pub fn is_safe_text(text: &str) -> bool {
    let characters = text.chars().collect::<Vec<_>>();
    let mut stacked = 0_usize;
    for (index, &character) in characters.iter().enumerate() {
        let joiner = character == ZERO_WIDTH_JOINER && joins_emoji(&characters, index);
        if (is_unsafe_char(character) && !joiner) || !is_public_assigned(character) {
            return false;
        }
        stacked = if is_combining_mark(character) {
            stacked + 1
        } else {
            0
        };
        if stacked > MAX_STACKED_MARKS {
            return false;
        }
    }
    true
}

const ZERO_WIDTH_JOINER: char = '\u{200d}';

/// A joiner between two emoji, as in a woman technologist, makes one picture and hides no text.
fn joins_emoji(characters: &[char], index: usize) -> bool {
    let before = characters[..index]
        .iter()
        .rev()
        .find(|character| !matches!(character, '\u{fe0f}' | '\u{1f3fb}'..='\u{1f3ff}'));
    before.is_some_and(|character| is_pictograph(*character))
        && characters
            .get(index + 1)
            .is_some_and(|character| is_pictograph(*character))
}

/// The blocks emoji come from, a little wider than Unicode's Extended_Pictographic.
const fn is_pictograph(character: char) -> bool {
    matches!(
        character,
        '\u{a9}'
            | '\u{ae}'
            | '\u{203c}'
            | '\u{2049}'
            | '\u{2122}'
            | '\u{2139}'
            | '\u{2194}'..='\u{2bff}'
            | '\u{3030}'
            | '\u{303d}'
            | '\u{3297}'
            | '\u{3299}'
            | '\u{1f000}'..='\u{1faff}'
            | '\u{1fc00}'..='\u{1fffd}'
    )
}
