use super::*;

fn head(marker: u8) -> FinalizedHead {
    let mut encoded = [0_u8; FINALIZED_HEAD_RECORD_BYTES];
    encoded[0..48].copy_from_slice(Hash384([1; 48]).as_bytes());
    encoded[48..50].copy_from_slice(&1_u16.to_be_bytes());
    encoded[50..58].copy_from_slice(&7_u64.to_be_bytes());
    encoded[58..66].copy_from_slice(&7_u64.to_be_bytes());
    encoded[66..114].copy_from_slice(Hash384([marker; 48]).as_bytes());
    encoded[114..162].copy_from_slice(Hash384([3; 48]).as_bytes());
    encoded[162..210].copy_from_slice(Hash384([4; 48]).as_bytes());
    encoded[210..258].copy_from_slice(Hash384([5; 48]).as_bytes());
    FinalizedHead::decode_record(&encoded).unwrap().into_head()
}

fn source(genesis_id: Hash384, head: FinalizedHead) -> String {
    let encoded = head.encode();
    let mut encoded_hex = String::with_capacity(encoded.len() * 2);
    for byte in encoded {
        use std::fmt::Write;
        write!(&mut encoded_hex, "{byte:02x}").unwrap();
    }
    format!("{CHECKPOINT_FORMAT}\ngenesis_id={genesis_id}\nfinalized_head={encoded_hex}\n")
}

#[test]
fn no_checkpoint_leaves_the_first_mainnet_release_bootstrappable() {
    assert_eq!(checkpoint_for(Network::Mainnet, "NONE\n"), Ok(None));
}

#[test]
fn a_placeholder_is_no_checkpoint_and_fails_closed() {
    for placeholder in ["UNSET\n", "\n", "none\n"] {
        assert_eq!(
            checkpoint_for(Network::Mainnet, placeholder),
            Err(MainnetCheckpointError::Malformed)
        );
    }
}

#[test]
fn a_checkpoint_binds_every_finalized_head_field() {
    let expected = head(2);
    let checkpoint = parse_checkpoint(&source(Hash384([6; 48]), expected)).unwrap();
    assert_eq!(checkpoint.genesis_id(), Hash384([6; 48]));
    assert_eq!(checkpoint.head(), expected);
    assert!(checkpoint.require_head(expected).is_ok());
    assert_eq!(
        checkpoint.require_head(head(7)),
        Err(MainnetCheckpointError::Mismatch { height: 7 })
    );
}

#[test]
fn checkpoint_records_require_a_non_genesis_finalized_head() {
    let mut encoded = head(2).encode();
    encoded[50..58].copy_from_slice(&0_u64.to_be_bytes());
    let zero = FinalizedHead::decode_record(&encoded).unwrap().into_head();
    assert_eq!(
        parse_checkpoint(&source(Hash384([6; 48]), zero)),
        Err(MainnetCheckpointError::Malformed)
    );
}

#[test]
fn checkpoint_records_require_the_canonical_pacing_slot() {
    let mut encoded = head(2).encode();
    encoded[58..66].copy_from_slice(&8_u64.to_be_bytes());
    let wrong_slot = FinalizedHead::decode_record(&encoded).unwrap().into_head();
    assert_eq!(
        parse_checkpoint(&source(Hash384([6; 48]), wrong_slot)),
        Err(MainnetCheckpointError::Malformed)
    );
}

#[test]
fn non_mainnet_networks_do_not_read_the_compiled_checkpoint() {
    assert_eq!(
        checkpoint_for(Network::Development, "not a checkpoint"),
        Ok(None)
    );
    assert_eq!(
        checkpoint_for(Network::Testnet, "not a checkpoint"),
        Ok(None)
    );
    assert_eq!(
        checkpoint_for(Network::Testnet100, "not a checkpoint"),
        Ok(None)
    );
}
