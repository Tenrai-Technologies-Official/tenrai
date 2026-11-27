use super::*;
use crate::{Address, AddressNetwork, ThresholdDescriptor};

const SWAP_SECRET: [u8; HTLC_PREIMAGE_BYTES] = [42; HTLC_PREIMAGE_BYTES];

fn owner(marker: u8) -> SpendLock {
    SpendLock::key_mldsa65([marker; SPEND_LOCK_COMMITMENT_BYTES]).unwrap()
}

fn timelock(height: u64) -> NativeLock {
    NativeLock::Timelock {
        owner: owner(0x11),
        not_before_height: height,
    }
}

fn hashlock(secret: &[u8]) -> NativeLock {
    NativeLock::Hashlock {
        owner: owner(0x11),
        hash: native_hash(secret),
    }
}

fn htlc(height: u64) -> NativeLock {
    NativeLock::Htlc {
        claim: owner(0x11),
        refund: owner(0x22),
        hash: native_hash(&SWAP_SECRET),
        refund_height: height,
    }
}

#[test]
fn plain_sha256_matches_external_atomic_swap_vector() {
    assert_eq!(
        hex::encode(native_hash(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn descriptor_and_commitment_match_independent_python_hashlib_vector() {
    let descriptor = timelock(0x0102_0304_0506_0708);
    assert_eq!(
        hex::encode(descriptor.canonical_bytes()),
        concat!(
            "010101",
            "1111111111111111111111111111111111111111",
            "1111111111111111111111111111111111111111",
            "0102030405060708"
        )
    );
    assert_eq!(
        hex::encode(descriptor.lock().commitment()),
        "de32afda07444582360f034383ecce5e4ee23de9abf6683cf76de5118ea7fde5d4e1c69706e471c1"
    );
    assert_eq!(descriptor.lock().auth_profile(), AuthProfile::NativeV1);
    assert_eq!(descriptor.lock().profile(), 3);
}

#[test]
fn every_descriptor_rejects_all_truncations_and_trailing_bytes() {
    for descriptor in [timelock(100), hashlock(b"secret"), htlc(u64::MAX)] {
        let bytes = descriptor.canonical_bytes();
        assert_eq!(NativeLock::from_bytes(&bytes), Ok(descriptor));
        for length in 0..bytes.len() {
            assert!(NativeLock::from_bytes(&bytes[..length]).is_err());
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert_eq!(
            NativeLock::from_bytes(&trailing),
            Err(NativeLockError::InvalidEncoding)
        );
    }
}

#[test]
fn unknown_versions_opcodes_and_branches_fail_closed() {
    let mut bytes = timelock(100).canonical_bytes();
    bytes[0] = 2;
    assert_eq!(
        NativeLock::from_bytes(&bytes),
        Err(NativeLockError::UnsupportedVersion)
    );
    bytes[0] = 1;
    for opcode in [0, 4, 255] {
        bytes[1] = opcode;
        assert_eq!(
            NativeLock::from_bytes(&bytes),
            Err(NativeLockError::UnsupportedOpcode)
        );
    }
    assert_eq!(NativeBranch::from_byte(0), Ok(NativeBranch::Claim));
    assert_eq!(NativeBranch::from_byte(1), Ok(NativeBranch::Refund));
    for branch in 2..=u8::MAX {
        assert_eq!(
            NativeBranch::from_byte(branch),
            Err(NativeLockError::InvalidBranch)
        );
    }
}

#[test]
fn zero_heights_and_nested_or_threshold_owners_are_rejected() {
    for descriptor in [timelock(0), htlc(0)] {
        assert_eq!(descriptor.validate(), Err(NativeLockError::ZeroHeight));
        assert_eq!(
            NativeLock::from_bytes(&descriptor.canonical_bytes()),
            Err(NativeLockError::ZeroHeight)
        );
    }
    let threshold = ThresholdDescriptor::new(2, vec![[1; 1952], [2; 1952], [3; 1952]]).unwrap();
    for forbidden in [
        timelock(100).lock(),
        SpendLock::for_threshold_mldsa65(&threshold),
    ] {
        let descriptor = NativeLock::Hashlock {
            owner: forbidden,
            hash: native_hash(b"secret"),
        };
        assert_eq!(descriptor.validate(), Err(NativeLockError::InvalidOwner));
        assert_eq!(
            NativeLock::from_bytes(&descriptor.canonical_bytes()),
            Err(NativeLockError::InvalidOwner)
        );
    }
    let mut bytes = timelock(100).canonical_bytes();
    bytes[2] = 255;
    assert_eq!(
        NativeLock::from_bytes(&bytes),
        Err(NativeLockError::InvalidOwner)
    );
}

#[test]
fn timelock_checks_the_entire_signed_interval_including_maximum_height() {
    let descriptor = timelock(100);
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Claim, b"", 99, 101),
        Err(NativeLockError::Timelocked)
    );
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Claim, b"", 100, 100),
        Ok(owner(0x11))
    );
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Claim, b"", 100, u64::MAX),
        Ok(owner(0x11))
    );
    assert_eq!(
        timelock(u64::MAX).authorization_lock(NativeBranch::Claim, b"", u64::MAX, u64::MAX),
        Ok(owner(0x11))
    );
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Claim, b"", 101, 100),
        Err(NativeLockError::InvalidValidityInterval)
    );
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Refund, b"", 100, 100),
        Err(NativeLockError::InvalidBranch)
    );
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Claim, b"padding", 100, 100),
        Err(NativeLockError::UnexpectedPreimage)
    );
}

#[test]
fn hashlock_requires_bounded_matching_secret_and_the_claim_branch() {
    for length in [1, 32, MAX_NATIVE_PREIMAGE_BYTES] {
        let secret = vec![42; length];
        assert_eq!(
            hashlock(&secret).authorization_lock(NativeBranch::Claim, &secret, 0, u64::MAX),
            Ok(owner(0x11))
        );
    }
    for length in [0, MAX_NATIVE_PREIMAGE_BYTES + 1, 1024] {
        let secret = vec![42; length];
        assert_eq!(
            hashlock(&secret).authorization_lock(NativeBranch::Claim, &secret, 100, 101),
            Err(NativeLockError::PreimageLength)
        );
    }
    let descriptor = hashlock(b"secret");
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Claim, b"wrong", 100, 101),
        Err(NativeLockError::PreimageMismatch)
    );
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Refund, b"secret", 100, 101),
        Err(NativeLockError::InvalidBranch)
    );
}

#[test]
fn htlc_claim_and_refund_intervals_never_overlap() {
    let descriptor = htlc(100);
    for (from, until, claim_ok, refund_ok) in [
        (0, 99, true, false),
        (99, 99, true, false),
        (99, 100, false, false),
        (100, 100, false, true),
        (100, 101, false, true),
        (100, u64::MAX, false, true),
    ] {
        assert_eq!(
            descriptor
                .authorization_lock(NativeBranch::Claim, &SWAP_SECRET, from, until)
                .is_ok(),
            claim_ok
        );
        assert_eq!(
            descriptor
                .authorization_lock(NativeBranch::Refund, b"", from, until)
                .is_ok(),
            refund_ok
        );
        assert!(!(claim_ok && refund_ok));
    }
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Claim, &SWAP_SECRET, 99, 99),
        Ok(owner(0x11))
    );
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Refund, b"", 100, 100),
        Ok(owner(0x22))
    );
    assert_eq!(
        descriptor.authorization_lock(NativeBranch::Refund, b"padding", 100, 100),
        Err(NativeLockError::UnexpectedPreimage)
    );
}

#[test]
fn htlc_claim_rejects_other_secret_sizes_even_when_the_sha256_hash_matches() {
    for length in [0, 1, 31, 33, 64, 65] {
        let secret = vec![42; length];
        let descriptor = NativeLock::Htlc {
            claim: owner(0x11),
            refund: owner(0x22),
            hash: native_hash(&secret),
            refund_height: 100,
        };
        assert_eq!(
            descriptor.authorization_lock(NativeBranch::Claim, &secret, 99, 99),
            Err(NativeLockError::HtlcPreimageLength),
            "matching secret of length {length} must not authorize an atomic swap"
        );
        assert_eq!(
            descriptor.authorization_lock(NativeBranch::Refund, b"", 100, 100),
            Ok(owner(0x22))
        );
    }
    assert_eq!(
        htlc(100).authorization_lock(NativeBranch::Claim, &SWAP_SECRET, 99, 99),
        Ok(owner(0x11))
    );
}

#[test]
fn commitment_binds_opcode_owner_hash_and_height() {
    let base = htlc(100).lock();
    for changed in [
        htlc(101),
        NativeLock::Htlc {
            claim: owner(0x12),
            refund: owner(0x22),
            hash: native_hash(&SWAP_SECRET),
            refund_height: 100,
        },
        NativeLock::Htlc {
            claim: owner(0x11),
            refund: owner(0x23),
            hash: native_hash(&SWAP_SECRET),
            refund_height: 100,
        },
        NativeLock::Htlc {
            claim: owner(0x11),
            refund: owner(0x22),
            hash: native_hash(b"other secret"),
            refund_height: 100,
        },
        hashlock(&SWAP_SECRET),
        timelock(100),
    ] {
        assert_ne!(base, changed.lock());
    }
}

#[test]
fn native_lock_addresses_round_trip_on_every_network() {
    let lock = htlc(100).lock();
    for network in [
        AddressNetwork::Mainnet,
        AddressNetwork::Testnet,
        AddressNetwork::Development,
    ] {
        let text = Address::new(lock).to_text(network);
        assert_eq!(
            Address::parse_for_network(&text, network).unwrap().lock(),
            lock
        );
    }
}
