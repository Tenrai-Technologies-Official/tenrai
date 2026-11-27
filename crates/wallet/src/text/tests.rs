use super::*;

#[test]
fn terminal_escapes_and_direction_marks_never_reach_the_screen() {
    assert_eq!(printable("ok\u{1b}[31mred"), "ok\u{fffd}[31mred");
    assert_eq!(printable("a\u{202e}b\u{2066}c"), "a\u{fffd}b\u{fffd}c");
    assert_eq!(printable("dtrai1plain"), "dtrai1plain");
}

#[test]
fn invisible_and_private_characters_are_unsafe() {
    for text in [
        "a\u{e0041}b",
        "soft\u{ad}hyphen",
        "line\u{2028}break",
        "hidden\u{fe00}",
        "private\u{e000}",
        "filler\u{3164}",
        "\u{fff9}note",
    ] {
        assert!(text.chars().any(is_unsafe_char), "{text:?}");
        assert!(
            payload_preview(text.as_bytes()).starts_with("hex "),
            "{text:?}"
        );
    }
    assert!(!"❤\u{fe0f} ok".chars().any(is_unsafe_char));
    assert!(payload_preview("❤\u{fe0f}".as_bytes()).starts_with("text "));
}

#[test]
fn clean_text_payloads_are_shown_as_text() {
    assert_eq!(payload_preview(b""), "none");
    assert_eq!(
        payload_preview("invoice 42 ✓".as_bytes()),
        "text (14 bytes): invoice 42 ✓"
    );
}

#[test]
fn payloads_per_recipient_are_shown_per_output() {
    let payload = hex::decode("005452500100000452656e7403000200ff").unwrap();
    assert_eq!(
        payload_preview(&payload),
        "one per recipient (17 bytes); output 0: text (4 bytes): Rent; output 3: hex (2 bytes): 00ff"
    );
}

#[test]
fn anything_else_is_shown_as_bounded_hexadecimal() {
    assert_eq!(payload_preview(b"\x1b[2J"), "hex (4 bytes): 1b5b324a");
    assert_eq!(payload_preview(&[0xff, 0xfe]), "hex (2 bytes): fffe");
    assert_eq!(
        payload_preview("x\u{202e}y".as_bytes()),
        "hex (5 bytes): 78e280ae79"
    );
    let long = payload_preview(&[0_u8; 200]);
    assert!(long.starts_with("hex (200 bytes): "));
    assert!(long.ends_with('…'));
    assert_eq!(
        long.chars().filter(|character| *character == '0').count(),
        2 + 192
    );
}

#[test]
fn text_follows_the_web_wallet_rule() {
    assert!(is_safe_text("invoice 42 ✓ ❤\u{fe0f}"));
    assert!(is_safe_text(&format!("e{}", "\u{301}".repeat(7))));
    assert!(!is_safe_text(&format!("e{}", "\u{301}".repeat(8))));
    assert!(!is_safe_text("unassigned \u{2fffd}"));
    assert!(!is_safe_text("bell \u{7}"));
    assert_eq!(payload_text("order 17".as_bytes()), Some("order 17"));
    assert_eq!(payload_text(b""), None);
    assert_eq!(payload_text(&[0xff]), None);
    assert_eq!(payload_text(b"\x1b[2J"), None);
    let zalgo = format!("z{}", "\u{336}".repeat(12));
    assert!(payload_preview(zalgo.as_bytes()).starts_with("hex "));
}

#[test]
fn long_text_is_cut_at_a_character_boundary() {
    let text = "é".repeat(200);
    let preview = payload_preview(text.as_bytes());
    assert!(preview.starts_with("text (400 bytes): "));
    assert!(preview.ends_with('…'));
}

#[test]
fn a_messenger_frame_previews_as_a_message_not_as_hex() {
    let frame = hex::decode("0054524d0103aabbccddeeff0011").unwrap();
    assert_eq!(payload_preview(&frame), "messenger (14 bytes)");
}

#[test]
fn a_joiner_counts_only_between_two_emoji() {
    for emoji in [
        "\u{1f469}\u{200d}\u{1f4bb}",
        "\u{1f469}\u{1f3fd}\u{200d}\u{1f4bb}",
        "\u{1f3f3}\u{fe0f}\u{200d}\u{1f308}",
        "\u{1f469}\u{200d}\u{2764}\u{fe0f}\u{200d}\u{1f468}",
    ] {
        assert!(is_safe_text(&format!("ok {emoji}")), "{emoji:?}");
    }
    for text in [
        "pay\u{200d}pal",
        "\u{200d}\u{1f4bb}",
        "\u{1f469}\u{200d}",
        "\u{1f469}\u{200d}\u{200d}\u{1f4bb}",
        "a\u{1f469}\u{200d}x",
        "\u{1f469}\u{e0041}\u{200d}\u{1f4bb}",
    ] {
        assert!(!is_safe_text(text), "{text:?}");
    }
}
