use super::*;

#[test]
fn parent_encoding_has_an_explicit_small_count() {
    let parents = ParentSet::new(vec![Hash384([1; 48]), Hash384([2; 48])]).unwrap();
    let mut encoder = Encoder::default();
    parents.encode(&mut encoder);
    let bytes = encoder.finish();

    assert_eq!(bytes.len(), 1 + 2 * 48);
    assert_eq!(bytes[0], 2);
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(ParentSet::decode(&mut decoder), Ok(parents));
    assert_eq!(decoder.ensure_finished(), Ok(()));
}

#[test]
fn duplicates_and_unsorted_sets_are_not_canonical() {
    assert_eq!(
        ParentSet::new(vec![Hash384([2; 48]), Hash384([1; 48])]),
        Err(ParentSetError::NotSorted)
    );
    assert_eq!(
        ParentSet::new(vec![Hash384([1; 48]), Hash384([1; 48])]),
        Err(ParentSetError::Duplicate)
    );
}
