use super::*;
use rand_core::OsRng;

const KEY: [u8; SEALED_STATE_KEY_BYTES] = [0x51; SEALED_STATE_KEY_BYTES];

#[test]
fn a_state_opens_only_as_it_was_sealed() {
    let sealed = seal_state(&KEY, b"context", b"state", &mut OsRng);
    assert_eq!(
        open_state(&KEY, b"context", &sealed).unwrap().as_slice(),
        b"state"
    );
    assert!(open_state(&KEY, b"other", &sealed).is_none());
    assert!(open_state(&[0x52; SEALED_STATE_KEY_BYTES], b"context", &sealed).is_none());
    for position in [0, NONCE_BYTES, sealed.len() - 1] {
        let mut changed = sealed.clone();
        changed[position] ^= 1;
        assert!(open_state(&KEY, b"context", &changed).is_none());
    }
    assert!(open_state(&KEY, b"context", &sealed[..NONCE_BYTES - 1]).is_none());
    assert!(open_state(&KEY, b"context", &sealed[..NONCE_BYTES]).is_none());
}

#[test]
fn every_seal_takes_a_fresh_nonce() {
    let first = seal_state(&KEY, b"context", b"state", &mut OsRng);
    let second = seal_state(&KEY, b"context", b"state", &mut OsRng);
    assert_ne!(first, second);
}
