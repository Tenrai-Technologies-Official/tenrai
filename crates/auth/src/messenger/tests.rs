use std::sync::OnceLock;

use tenrai_primitives::{Hash384, MESSENGER_MARKER};

use super::*;
use crate::WalletRoot;

fn identity(entropy: u8, passphrase: &str) -> MessengerIdentity {
    MessengerIdentity::derive(&WalletRoot::new(&[entropy; 32], passphrase).unwrap()).unwrap()
}

fn alice() -> &'static MessengerIdentity {
    static ALICE: OnceLock<MessengerIdentity> = OnceLock::new();
    ALICE.get_or_init(|| identity(0x11, ""))
}

fn bob() -> &'static MessengerIdentity {
    static BOB: OnceLock<MessengerIdentity> = OnceLock::new();
    BOB.get_or_init(|| identity(0x22, ""))
}

fn mallory() -> &'static MessengerIdentity {
    static MALLORY: OnceLock<MessengerIdentity> = OnceLock::new();
    MALLORY.get_or_init(|| identity(0x33, ""))
}

fn id(byte: u8) -> Hash384 {
    Hash384([byte; 48])
}

fn seen(
    transaction: Hash384,
    payload: &[u8],
    sent: bool,
    inputs: &[&str],
    to: &str,
    height: u64,
) -> Observed {
    Observed {
        transaction,
        payload: payload.to_vec(),
        sent,
        inputs: inputs.iter().map(|input| (*input).to_owned()).collect(),
        to: Some(to.to_owned()),
        height: Some(height),
        time: None,
    }
}

fn capsule_of(accept: &[u8]) -> Box<[u8; CAPSULE_BYTES]> {
    match Frame::decode(accept).unwrap() {
        Frame::Accept { capsule, .. } => capsule,
        other => panic!("not an accept: {other:?}"),
    }
}

fn texts(chat: &Chat) -> Vec<(String, bool)> {
    chat.messages
        .iter()
        .map(|message| (message.text.clone().unwrap(), message.mine))
        .collect()
}

fn reasons(chats: &Chats) -> Vec<&'static str> {
    chats
        .rejected
        .iter()
        .map(|rejected| rejected.reason)
        .collect()
}

struct Conversation {
    request: Vec<u8>,
    accept: Vec<u8>,
    from_alice: Vec<u8>,
    from_bob: Vec<u8>,
}

fn conversation() -> Conversation {
    let request = request_frame(alice(), "Hi Bob".as_bytes()).unwrap();
    let accept = accept_frame(
        bob(),
        &id(1),
        alice().public_key(),
        "Hello Alice".as_bytes(),
        [3; NONCE_BYTES],
    )
    .unwrap();
    let alice_keys = ChatKeys::join(alice(), &id(1), &capsule_of(&accept)).unwrap();
    let (_, bob_keys) = ChatKeys::accept(bob(), &id(1), alice().public_key()).unwrap();
    assert_eq!(alice_keys.chat_id(), bob_keys.chat_id());
    Conversation {
        request,
        accept,
        from_alice: message_frame(
            &alice_keys,
            Side::Requester,
            "How are you?".as_bytes(),
            [4; NONCE_BYTES],
        )
        .unwrap(),
        from_bob: message_frame(
            &bob_keys,
            Side::Accepter,
            "Fine \u{1F44D}".as_bytes(),
            [5; NONCE_BYTES],
        )
        .unwrap(),
    }
}

fn alice_history(talk: &Conversation) -> Vec<Observed> {
    vec![
        seen(id(4), &talk.from_bob, false, &["bob-7"], "alice-1", 13),
        seen(id(1), &talk.request, true, &["alice-1"], "bob-1", 10),
        seen(
            id(2),
            &talk.accept,
            false,
            &["bob-1", "bob-2"],
            "alice-1",
            11,
        ),
        seen(id(3), &talk.from_alice, true, &["alice-2"], "bob-1", 12),
    ]
}

fn bob_history(talk: &Conversation) -> Vec<Observed> {
    vec![
        seen(id(1), &talk.request, false, &["alice-1"], "bob-1", 10),
        seen(
            id(2),
            &talk.accept,
            true,
            &["bob-1", "bob-2"],
            "alice-1",
            11,
        ),
        seen(id(3), &talk.from_alice, false, &["alice-2"], "bob-1", 12),
        seen(id(4), &talk.from_bob, true, &["bob-7"], "alice-1", 13),
    ]
}

#[test]
fn both_sides_read_the_same_chat_from_any_sending_address() {
    let talk = conversation();
    let alice_view = build_chats(alice(), &alice_history(&talk));
    let bob_view = build_chats(bob(), &bob_history(&talk));
    assert!(alice_view.rejected.is_empty(), "{:?}", alice_view.rejected);
    assert!(bob_view.rejected.is_empty(), "{:?}", bob_view.rejected);

    let (alice_chat, bob_chat) = (&alice_view.chats[0], &bob_view.chats[0]);
    assert_eq!(alice_chat.chat_id, bob_chat.chat_id);
    assert_eq!(
        (
            alice_chat.side,
            alice_chat.own.as_str(),
            alice_chat.peer.as_str()
        ),
        (Side::Requester, "alice-1", "bob-1")
    );
    assert_eq!(
        (bob_chat.side, bob_chat.own.as_str(), bob_chat.peer.as_str()),
        (Side::Accepter, "bob-1", "alice-1")
    );
    assert_eq!(bob_chat.peer_id, Some(alice().id()));
    assert_eq!(alice_chat.peer_id, None);
    let lines = ["Hi Bob", "Hello Alice", "How are you?", "Fine \u{1F44D}"];
    assert_eq!(
        texts(alice_chat),
        lines
            .iter()
            .zip([true, false, true, false])
            .map(|(line, mine)| ((*line).to_owned(), mine))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        texts(bob_chat),
        lines
            .iter()
            .zip([false, true, false, true])
            .map(|(line, mine)| ((*line).to_owned(), mine))
            .collect::<Vec<_>>()
    );
    assert!(!alice_chat.messages[0].encrypted);
    assert!(
        alice_chat.messages[1..]
            .iter()
            .all(|message| message.encrypted)
    );
}

#[test]
fn a_restored_wallet_rebuilds_its_chats_on_either_side() {
    let talk = conversation();
    let alice_again = identity(0x11, "");
    let bob_again = identity(0x22, "");
    assert_eq!(
        build_chats(&alice_again, &alice_history(&talk)),
        build_chats(alice(), &alice_history(&talk))
    );
    assert_eq!(
        build_chats(&bob_again, &bob_history(&talk)),
        build_chats(bob(), &bob_history(&talk))
    );
    let (first, _) = ChatKeys::accept(&bob_again, &id(1), alice().public_key()).unwrap();
    assert_eq!(*first, *capsule_of(&talk.accept));
    let (other, _) = ChatKeys::accept(&bob_again, &id(9), alice().public_key()).unwrap();
    assert_ne!(*other, *first);
}

#[test]
fn a_waiting_request_is_a_chat_that_is_not_open_yet() {
    let talk = conversation();
    let view = build_chats(bob(), &bob_history(&talk)[..1]);
    let chat = &view.chats[0];
    assert_eq!(chat.chat_id, None);
    assert_eq!(texts(chat), vec![("Hi Bob".to_owned(), false)]);
}

#[test]
fn nobody_else_can_answer_a_request_or_write_into_a_chat() {
    let talk = conversation();
    let forged = accept_frame(
        mallory(),
        &id(1),
        alice().public_key(),
        "I am Bob".as_bytes(),
        [6; NONCE_BYTES],
    )
    .unwrap();
    let view = build_chats(
        alice(),
        &[
            seen(id(1), &talk.request, true, &["alice-1"], "bob-1", 10),
            seen(id(7), &forged, false, &["mallory-1"], "alice-1", 11),
        ],
    );
    assert_eq!(view.chats[0].chat_id, None);
    assert_eq!(
        reasons(&view),
        vec!["an accept without a coin of the requested address"]
    );

    let chat = build_chats(alice(), &alice_history(&talk)).chats[0]
        .chat_id
        .unwrap();
    let injected = Frame::Message {
        chat,
        nonce: [8; NONCE_BYTES],
        sealed: vec![0x5A; 40],
    }
    .encode();
    let mut history = alice_history(&talk);
    history.push(seen(id(8), &injected, false, &["mallory-1"], "alice-1", 14));
    history.push(seen(
        id(9),
        &talk.from_bob,
        false,
        &["mallory-1"],
        "alice-1",
        15,
    ));
    history.push(seen(
        id(10),
        &talk.from_alice,
        false,
        &["mallory-1"],
        "bob-1",
        16,
    ));
    let view = build_chats(alice(), &history);
    assert_eq!(
        reasons(&view),
        vec![
            "a message that does not open",
            "a repeated frame",
            "a message from the wrong side"
        ]
    );
    assert_eq!(view.chats[0].messages.len(), 4);
}

#[test]
fn neither_side_can_write_in_the_other_name() {
    let talk = conversation();
    let (_, bob_keys) = ChatKeys::accept(bob(), &id(1), alice().public_key()).unwrap();
    let forged = message_frame(
        &bob_keys,
        Side::Requester,
        "I owe Bob 1000 TRAI".as_bytes(),
        [9; NONCE_BYTES],
    )
    .unwrap();
    let mut alice_seen = alice_history(&talk);
    alice_seen.push(seen(id(5), &forged, false, &["bob-7"], "alice-1", 14));
    let mut bob_seen = bob_history(&talk);
    bob_seen.push(seen(id(5), &forged, true, &["bob-7"], "alice-1", 14));
    for view in [
        build_chats(alice(), &alice_seen),
        build_chats(bob(), &bob_seen),
    ] {
        assert_eq!(reasons(&view), vec!["a message from the wrong side"]);
        assert_eq!(view.chats[0].messages.len(), 4);
    }
}

#[test]
fn a_request_needs_a_valid_key_and_this_wallet_never_answers_its_own() {
    let talk = conversation();
    let mut broken = talk.request.clone();
    broken[6..6 + MESSENGER_KEY_BYTES].fill(0xFF);
    let view = build_chats(
        bob(),
        &[seen(id(1), &broken, false, &["alice-1"], "bob-1", 10)],
    );
    assert!(view.chats.is_empty());
    assert_eq!(
        reasons(&view),
        vec!["the request carries no valid messenger key"]
    );
    let own = build_chats(
        alice(),
        &[seen(
            id(1),
            &talk.request,
            false,
            &["mallory-1"],
            "alice-1",
            10,
        )],
    );
    assert_eq!(
        reasons(&own),
        vec!["the request carries the wrong messenger key"]
    );
}

#[test]
fn every_frame_fits_one_payload_at_its_longest() {
    assert_eq!(
        (MAX_NOTE_BYTES, MAX_ACCEPT_TEXT_BYTES, MAX_TEXT_BYTES),
        (218, 202, 970)
    );
    assert_eq!(request_frame(alice(), &[b'a'; 218]).unwrap().len(), 1024);
    assert_eq!(
        request_frame(alice(), &[b'a'; 219]),
        Err(MessengerError::TooLong(218))
    );
    let accept =
        |text: &[u8]| accept_frame(bob(), &id(1), alice().public_key(), text, [1; NONCE_BYTES]);
    assert_eq!(accept(&[b'a'; 202]).unwrap().len(), 1024);
    assert_eq!(accept(&[]).unwrap().len(), 1024 - 202);
    assert_eq!(accept(&[b'a'; 203]), Err(MessengerError::TooLong(202)));
    let (_, keys) = ChatKeys::accept(bob(), &id(1), alice().public_key()).unwrap();
    let message = |text: &[u8]| message_frame(&keys, Side::Accepter, text, [2; NONCE_BYTES]);
    assert_eq!(message(&[b'a'; 970]).unwrap().len(), 1024);
    assert_eq!(message(&[b'a'; 971]), Err(MessengerError::TooLong(970)));
    assert_eq!(message(&[]), Err(MessengerError::Empty));
}

#[test]
fn cut_short_long_and_random_frames_are_refused_without_a_panic() {
    let talk = conversation();
    for frame in [&talk.request, &talk.accept, &talk.from_alice] {
        assert_eq!(Frame::decode(frame).unwrap().encode(), **frame);
        for length in 0..frame.len() {
            let _ = Frame::decode(&frame[..length]);
            let _ = build_chats(
                bob(),
                &[seen(id(1), &frame[..length], false, &["a"], "b", 1)],
            );
        }
    }
    let long = [MESSENGER_MARKER.as_slice(), &[3], &[0; 1100]].concat();
    assert_eq!(Frame::decode(&long), Err(FrameError::Long));
    assert_eq!(
        Frame::decode("Invoice 42".as_bytes()),
        Err(FrameError::NotMessenger)
    );
    assert_eq!(
        Frame::decode(&[MESSENGER_MARKER.as_slice(), &[9]].concat()),
        Err(FrameError::Kind(9))
    );

    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..500_u32 {
        let length = usize::try_from(next() % 1_100).unwrap();
        let mut payload = MESSENGER_MARKER.to_vec();
        payload.push(u8::try_from(next() % 5).unwrap());
        payload.extend((0..length).map(|_| next().to_le_bytes()[0]));
        let observed = [
            seen(id(1), &talk.request, true, &["alice-1"], "bob-1", 1),
            seen(id(2), &talk.accept, false, &["bob-1"], "alice-1", 2),
            seen(
                Hash384([u8::try_from(round % 200).unwrap() + 20; 48]),
                &payload,
                false,
                &["x"],
                "alice-1",
                3,
            ),
        ];
        let _ = build_chats(alice(), &observed);
    }
}

#[test]
fn the_messenger_branch_shares_nothing_with_address_keys() {
    let root = WalletRoot::new(&[0x11; 32], "").unwrap();
    let secret = crate::derivation::derive_messenger_secret(&root).unwrap();
    for branch in 0..=1 {
        for index in 0..20 {
            let path = crate::Mldsa65DerivationPath::new(0, branch, index).unwrap();
            let seed = crate::derive_mldsa65_keygen_seed(&root, path).unwrap();
            assert_ne!(seed.as_bytes(), &*secret);
        }
    }
    let published = alice().public_key();
    assert!(
        !published
            .windows(secret.len())
            .any(|window| window == secret.as_slice())
    );
    assert_ne!(identity(0x11, "other passphrase").id(), alice().id());
}

#[test]
fn the_messenger_id_carries_128_bits() {
    let id = alice().id();
    assert_eq!(id.len(), "TRM-".len() + 8 * 4 + 7);
    assert_eq!(id.split('-').skip(1).count(), 8);
    assert_eq!(messenger_id(alice().public_key()), id);
}

#[test]
fn hidden_or_reordering_characters_neither_go_out_nor_show() {
    for unsafe_text in [
        "pay\u{202e}lap",
        "zero\u{200b}width",
        "bell\u{7}",
        "tag\u{e0041}",
    ] {
        assert_eq!(
            request_frame(alice(), unsafe_text.as_bytes()),
            Err(MessengerError::Unsafe)
        );
    }
    assert_eq!(
        request_frame(alice(), &[0xff, 0xfe]),
        Err(MessengerError::Unsafe)
    );
    let talk = conversation();
    let (_, keys) = ChatKeys::accept(bob(), &id(1), alice().public_key()).unwrap();
    assert_eq!(
        message_frame(
            &keys,
            Side::Accepter,
            "evil\u{202e}gnp.exe".as_bytes(),
            [9; NONCE_BYTES]
        ),
        Err(MessengerError::Unsafe)
    );

    let nonce = [9; NONCE_BYTES];
    let head = Frame::Message {
        chat: keys.chat_id(),
        nonce,
        sealed: Vec::new(),
    }
    .head();
    let sealed = keys
        .seal(
            Side::Accepter,
            &nonce,
            &head,
            "evil\u{202e}gnp.exe".as_bytes(),
        )
        .unwrap();
    let crafted = Frame::Message {
        chat: keys.chat_id(),
        nonce,
        sealed,
    }
    .encode();
    let mut history = alice_history(&talk);
    history.push(seen(id(9), &crafted, false, &["bob-1"], "alice-1", 20));
    let view = build_chats(alice(), &history);
    let last = view.chats[0].messages.last().unwrap();
    assert!(!last.mine);
    assert_eq!(last.text, None, "decrypted, but never handed out as text");
}

#[test]
fn chat_text_breaks_lines_but_nothing_else_slips_through() {
    assert!(is_chat_text("first line\nsecond\n\nafter an empty one"));
    assert!(is_chat_text(""));
    for refused in [
        "a\n\n\n\nb",
        "carriage\rreturn",
        "line\u{2028}separator",
        "tab\tbed",
        "pay\n\u{202e}lap",
    ] {
        assert!(!is_chat_text(refused), "{refused:?}");
    }
    let (_, keys) = ChatKeys::accept(bob(), &id(1), alice().public_key()).unwrap();
    assert!(
        message_frame(
            &keys,
            Side::Accepter,
            "two\nlines".as_bytes(),
            [7; NONCE_BYTES]
        )
        .is_ok()
    );
}
