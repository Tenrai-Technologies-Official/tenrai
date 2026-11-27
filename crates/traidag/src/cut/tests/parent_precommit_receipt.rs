use super::*;
use crate::{CertificateSignature, VoteBody, VotePhase};

fn certificate(phase: VotePhase) -> Certificate {
    Certificate::new(
        VoteBody::new(
            Hash384([1; 48]),
            2,
            Hash384([3; 48]),
            4,
            5,
            phase,
            Hash384([6; 48]),
        ),
        vec![CertificateSignature {
            signer_index: 0,
            signature: [7; ML_DSA65_SIGNATURE_BYTES],
        }],
    )
    .unwrap()
}

#[test]
fn not_sampled_receipt_has_a_stable_nonzero_id() {
    let receipt = ParentPrecommitReceipt::not_sampled();

    assert_eq!(receipt.encode(), vec![0, 1, NOT_SAMPLED]);
    assert_eq!(
        ParentPrecommitReceipt::from_bytes(&receipt.encode(), 0),
        Ok(receipt.clone())
    );
    assert_eq!(receipt.certificate(), None);
    assert_eq!(
        receipt.id().to_hex(),
        "84fbee8763a855d7bca4ff466db87712b5becce80444ce50e7dd28cad6f4396eeb26ef6dda2b2e323ab5ee76ef5daaf6"
    );
    assert_ne!(receipt.id(), Hash384::ZERO);
}

#[test]
fn sampled_receipt_round_trips_with_its_exact_frame() {
    let certificate = certificate(VotePhase::Precommit);
    let receipt = ParentPrecommitReceipt::sampled(certificate.clone(), 1).unwrap();
    let encoded = receipt.encode();

    assert_eq!(ParentPrecommitReceipt::maximum_encoded_bytes(1), Ok(3_487));
    assert_eq!(&encoded[..3], &[0, 1, SAMPLED]);
    assert_eq!(
        u32::from_be_bytes(encoded[3..7].try_into().unwrap()) as usize,
        certificate.encode().len()
    );
    assert_eq!(receipt.certificate(), Some(&certificate));
    assert_eq!(ParentPrecommitReceipt::from_bytes(&encoded, 1), Ok(receipt));
}

#[test]
fn decoder_rejects_noncanonical_and_over_bound_frames() {
    assert_eq!(
        ParentPrecommitReceipt::from_bytes(&[0, 2, NOT_SAMPLED], 1),
        Err(ParentPrecommitReceiptError::UnsupportedVersion)
    );
    assert_eq!(
        ParentPrecommitReceipt::from_bytes(&[0, 1, 2], 1),
        Err(ParentPrecommitReceiptError::UnsupportedKind)
    );
    assert_eq!(
        ParentPrecommitReceipt::from_bytes(&[0, 1, SAMPLED, 0, 0, 0, 0], 1),
        Err(ParentPrecommitReceiptError::NonCanonicalEncoding)
    );
    assert_eq!(
        ParentPrecommitReceipt::from_bytes(&[0, 1, SAMPLED, 0, 0, 0, 1], 1),
        Err(ParentPrecommitReceiptError::NonCanonicalEncoding)
    );
    assert_eq!(
        ParentPrecommitReceipt::from_bytes(&[0, 1, SAMPLED, 0, 0, 13, 153], 1),
        Err(ParentPrecommitReceiptError::EncodingLimit)
    );

    let mut trailing = ParentPrecommitReceipt::not_sampled().encode();
    trailing.push(0);
    assert_eq!(
        ParentPrecommitReceipt::from_bytes(&trailing, 1),
        Err(ParentPrecommitReceiptError::NonCanonicalEncoding)
    );
}

#[test]
fn sampled_receipt_requires_precommits() {
    assert_eq!(
        ParentPrecommitReceipt::sampled(certificate(VotePhase::Prevote), 1),
        Err(ParentPrecommitReceiptError::WrongPhase)
    );
}
