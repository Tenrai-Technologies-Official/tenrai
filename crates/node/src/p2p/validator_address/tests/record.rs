use super::*;
use tenrai_auth::MlDsa65KeygenSeed;

const CHAIN: Hash384 = Hash384([0x41; 48]);
const VALIDATOR: Hash384 = Hash384([0x42; 48]);

fn signer(byte: u8) -> NodeAuthenticator {
    NodeAuthenticator::new(MlDsa65KeygenSeed::from_bytes([byte; 32]))
}

fn relay() -> PeerId {
    PeerId::from(libp2p::identity::Keypair::generate_ed25519().public())
}

fn fields(addresses: Vec<Multiaddr>) -> RecordFields {
    RecordFields {
        chain_id: CHAIN,
        validator_id: VALIDATOR,
        sequence: 7,
        issued_at: 1_000,
        expires_at: 1_000 + 3_600,
        addresses,
    }
}

fn direct() -> Multiaddr {
    "/ip4/203.0.113.9/udp/28704/quic-v1".parse().unwrap()
}

fn circuit(relay: PeerId) -> Multiaddr {
    format!("/ip4/198.51.100.4/tcp/28700/p2p/{relay}/p2p-circuit")
        .parse()
        .unwrap()
}

#[test]
fn a_signed_record_survives_the_wire_and_names_its_key() {
    let signer = signer(1);
    let record = AddressRecord::sign(&signer, fields(vec![direct(), circuit(relay())])).unwrap();

    let decoded = AddressRecord::decode(&record.encode()).unwrap();

    assert_eq!(decoded, record);
    assert!(decoded.signature_is_valid());
    assert_eq!(decoded.node_identity(), signer.identity_id());
    assert_eq!(decoded.addresses().len(), 2);
}

#[test]
fn any_changed_byte_breaks_the_signature_or_the_record() {
    let record = AddressRecord::sign(&signer(2), fields(vec![direct()])).unwrap();
    let bytes = record.encode();

    for index in (0..bytes.len()).step_by(97) {
        let mut changed = bytes.clone();
        changed[index] ^= 0x01;
        if let Ok(decoded) = AddressRecord::decode(&changed) {
            assert!(
                !decoded.signature_is_valid() || decoded.node_identity() != record.node_identity(),
                "byte {index} changed without notice"
            );
        }
    }
}

#[test]
fn another_key_cannot_take_over_a_record() {
    let record = AddressRecord::sign(&signer(3), fields(vec![direct()])).unwrap();
    let forged = AddressRecord::sign(&signer(4), fields(vec![direct()])).unwrap();

    assert_ne!(record.node_identity(), forged.node_identity());
    let mut swapped = forged.encode();
    let key_at = 1 + 2 * 48 + 3 * 8;
    let key_end = key_at + ML_DSA65_PUBLIC_KEY_BYTES;
    swapped[key_at..key_end].copy_from_slice(&record.encode()[key_at..key_end]);
    let swapped = AddressRecord::decode(&swapped).unwrap();
    assert_eq!(swapped.node_identity(), record.node_identity());
    assert!(!swapped.signature_is_valid());
}

#[test]
fn only_plain_and_circuit_addresses_fit() {
    let relay = relay();
    let fits = |text: &str| address_kind(&text.parse().unwrap());

    assert_eq!(
        fits("/ip4/203.0.113.9/tcp/28704"),
        Some(AddressKind::Direct)
    );
    assert_eq!(
        fits("/ip6/2001:db8::1/udp/28704/quic-v1"),
        Some(AddressKind::Direct)
    );
    assert_eq!(
        fits(&format!(
            "/ip4/203.0.113.9/udp/28700/quic-v1/p2p/{relay}/p2p-circuit"
        )),
        Some(AddressKind::Circuit(relay))
    );
    for refused in [
        "/dns4/example.org/tcp/28704",
        "/ip4/0.0.0.0/tcp/28704",
        "/ip4/203.0.113.9/tcp/0",
        "/ip4/203.0.113.9/udp/28704",
        "/ip4/224.0.0.1/tcp/28704",
        &format!("/ip4/203.0.113.9/tcp/28704/p2p/{relay}"),
        &format!("/ip4/203.0.113.9/tcp/28704/p2p/{relay}/p2p-circuit/p2p/{relay}"),
    ] {
        assert_eq!(fits(refused), None, "{refused}");
    }
}

#[test]
fn long_lives_crowded_lists_and_repeats_are_refused() {
    let signer = signer(5);
    let mut long = fields(vec![direct()]);
    long.expires_at = long.issued_at + MAX_RECORD_LIFETIME_SECS + 1;
    assert!(AddressRecord::sign(&signer, long).is_err());

    let mut backwards = fields(vec![direct()]);
    backwards.expires_at = backwards.issued_at;
    assert!(AddressRecord::sign(&signer, backwards).is_err());

    let crowded = (0..=MAX_RECORD_ADDRESSES as u16)
        .map(|port| {
            format!("/ip4/203.0.113.9/tcp/{}", 1_000 + port)
                .parse()
                .unwrap()
        })
        .collect();
    assert!(AddressRecord::sign(&signer, fields(crowded)).is_err());
    assert!(AddressRecord::sign(&signer, fields(vec![direct(), direct()])).is_err());
}

#[test]
fn trailing_or_missing_bytes_are_malformed() {
    let bytes = AddressRecord::sign(&signer(6), fields(vec![direct()]))
        .unwrap()
        .encode();
    let mut longer = bytes.clone();
    longer.push(0);

    assert!(AddressRecord::decode(&longer).is_err());
    assert!(AddressRecord::decode(&bytes[..bytes.len() - 1]).is_err());
    assert!(AddressRecord::decode(&[]).is_err());
}
