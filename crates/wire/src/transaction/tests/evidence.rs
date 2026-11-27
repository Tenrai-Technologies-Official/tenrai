use super::*;

#[test]
fn fixed_evidence_encodes_with_one_canonical_ordering() {
    let evidence =
        EquivocationEvidence::vote([1; EQUIVOCATION_VOTE_BYTES], [2; EQUIVOCATION_VOTE_BYTES]);
    assert!(evidence.is_canonical());
    assert_eq!(evidence.encoded_len(), 1 + EQUIVOCATION_VOTE_BYTES * 2);

    let mut encoder = Encoder::default();
    evidence.encode(&mut encoder);
    let bytes = encoder.finish();
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(EquivocationEvidence::decode(&mut decoder), Ok(evidence));
    assert!(decoder.is_finished());
}

#[test]
fn reversed_or_duplicate_messages_are_not_canonical() {
    assert!(
        !EquivocationEvidence::vote([2; EQUIVOCATION_VOTE_BYTES], [1; EQUIVOCATION_VOTE_BYTES],)
            .is_canonical()
    );
    assert!(
        !EquivocationEvidence::vote([1; EQUIVOCATION_VOTE_BYTES], [1; EQUIVOCATION_VOTE_BYTES],)
            .is_canonical()
    );
}
