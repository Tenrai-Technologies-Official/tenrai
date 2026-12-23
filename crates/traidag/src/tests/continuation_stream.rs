use super::*;
use std::io;

const V2: &[u8] = &[
    0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 2, 1, 2, 0, 0, 0, 3, 3, 4, 5, 0, 0, 0, 0, 1, 2, 0, 0, 0, 1, 6, 9,
    0, 0, 0, 1, 1, 0, 0, 0, 1, 7,
];
const COMMITMENT: &str = "557041b3d4b69efffa56b69b860403f6900333027d0af3204cc95c43aca7fee8c844843c43f5c0f5dd357a81b546a7a6";
fn limits() -> BootstrapContinuationLimits {
    BootstrapContinuationLimits::new(4, 2, 3, 64).unwrap()
}

fn scan(bytes: &[u8]) -> Result<ContinuationSummary, ContinuationStreamError> {
    BootstrapContinuation::scan(bytes, bytes.len() as u64, limits(), |_| Ok(()))
}

#[test]
fn stream_matches_existing_v2_bytes_and_commitment() {
    let source = BootstrapContinuation::decode(V2, limits()).unwrap();
    let mut records = vec![];
    let input = io::BufReader::with_capacity(1, V2);
    let summary = BootstrapContinuation::scan(input, V2.len() as u64, limits(), |record| {
        records.push(record);
        Ok(())
    })
    .unwrap();
    assert_eq!(source.records(), records);
    assert_eq!(source.encode().unwrap(), V2);
    assert_eq!(summary.commitment.to_hex(), COMMITMENT);
    assert_eq!(summary.commitment, source.commitment());
    let mut bytes = vec![];
    let result =
        BootstrapContinuation::write_records(&mut bytes, 3, limits(), records.into_iter().map(Ok))
            .unwrap();
    assert_eq!(summary, result);
    assert_eq!(bytes, V2);
}

#[test]
fn partial_or_extended_input_never_returns_a_summary() {
    for end in 0..V2.len() {
        assert!(scan(&V2[..end]).is_err());
        assert!(
            BootstrapContinuation::scan(&V2[..end], V2.len() as u64, limits(), |_| Ok(())).is_err()
        );
    }
    let mut bytes = V2.to_vec();
    bytes.push(0);
    assert!(scan(&bytes).is_err());
    assert!(
        BootstrapContinuation::scan(&bytes[..], V2.len() as u64, limits(), |_| Ok(())).is_err()
    );
}

#[test]
fn stream_checks_order_lengths_and_limits_before_visiting() {
    for (offset, byte) in [
        (1, 1),
        (5, 0),
        (5, 5),
        (6, 255),
        (7, 255),
        (10, 0),
        (13, 255),
        (16, 0),
        (16, 4),
    ] {
        let mut bytes = V2.to_vec();
        bytes[offset] = byte;
        let mut seen = 0;
        assert!(
            BootstrapContinuation::scan(&bytes[..], V2.len() as u64, limits(), |_| {
                seen += 1;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(seen, 0);
    }
    let mut bytes = V2.to_vec();
    bytes[25] = 1;
    assert!(matches!(
        scan(&bytes),
        Err(ContinuationStreamError::Continuation(
            BootstrapContinuationError::NonCanonicalOrder
        ))
    ));
    let budget = BootstrapContinuationLimits::new(4, 2, 3, V2.len() as u64 - 1).unwrap();
    assert!(
        BootstrapContinuation::scan(V2, V2.len() as u64, budget, |_| panic!("over budget"))
            .is_err()
    );
}

#[test]
fn changed_values_change_the_commitment_and_staging_errors_propagate() {
    let mut bytes = V2.to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    assert_ne!(scan(&bytes).unwrap().commitment.to_hex(), COMMITMENT);
    assert!(matches!(
        BootstrapContinuation::scan(V2, V2.len() as u64, limits(), |_| Err(io::Error::other(
            "staging"
        ))),
        Err(ContinuationStreamError::Io(_))
    ));
    let c = BootstrapContinuation::decode(V2, limits()).unwrap();
    for count in [1, 2, 4] {
        assert!(
            BootstrapContinuation::write_records(
                io::sink(),
                count,
                limits(),
                c.records().iter().cloned().map(Ok)
            )
            .is_err()
        );
    }
    assert!(
        BootstrapContinuation::write_records(
            io::sink(),
            1,
            limits(),
            [Err(io::Error::other("source"))]
        )
        .is_err()
    );
}
