use super::*;

#[test]
fn referenced_witnesses_require_every_member_at_one_admission_anchor() {
    let descriptor = ThresholdDescriptor::new(
        2,
        vec![
            [1; MLDSA65_PUBLIC_KEY_BYTES],
            [2; MLDSA65_PUBLIC_KEY_BYTES],
            [3; MLDSA65_PUBLIC_KEY_BYTES],
        ],
    )
    .unwrap();
    let addresses = member_key_addresses(&descriptor, AddressNetwork::Development);
    let all = addresses.iter().cloned().collect::<BTreeSet<_>>();
    assert!(matches!(
        witness_profile_for_registered_members(&descriptor, AddressNetwork::Development, &all),
        MultisigWitnessProfile::Referenced { .. }
    ));

    let partial = addresses.into_iter().take(2).collect::<BTreeSet<_>>();
    assert!(matches!(
        witness_profile_for_registered_members(&descriptor, AddressNetwork::Development, &partial,),
        MultisigWitnessProfile::Inline
    ));
}

#[test]
fn referenced_witnesses_are_bound_to_the_selected_utxo_snapshot() {
    let descriptor = ThresholdDescriptor::new(
        2,
        vec![
            [1; MLDSA65_PUBLIC_KEY_BYTES],
            [2; MLDSA65_PUBLIC_KEY_BYTES],
            [3; MLDSA65_PUBLIC_KEY_BYTES],
        ],
    )
    .unwrap();
    let snapshot = UtxoPageAnchor {
        height: 42,
        cut_id: tenrai_client_api::Hash384Hex::new(Hash384([4; 48])),
        state_root: tenrai_client_api::Hash384Hex::new(Hash384([5; 48])),
    };
    let availability = RegisteredKeyAvailability {
        admission_anchor: AdmissionAnchor {
            height: snapshot.height,
            cut_id: snapshot.cut_id,
            work_ref: snapshot.cut_id,
            state_root: snapshot.state_root,
        },
        addresses: member_key_addresses(&descriptor, AddressNetwork::Development)
            .into_iter()
            .collect(),
    };
    assert!(matches!(
        witness_profile_for_admission(
            &descriptor,
            AddressNetwork::Development,
            snapshot,
            &availability,
        ),
        MultisigWitnessProfile::Referenced { .. }
    ));

    let hash = |marker| tenrai_client_api::Hash384Hex::new(Hash384([marker; 48]));
    let stale_anchors = [
        AdmissionAnchor {
            height: snapshot.height + 1,
            ..availability.admission_anchor.clone()
        },
        AdmissionAnchor {
            cut_id: hash(6),
            work_ref: hash(6),
            ..availability.admission_anchor.clone()
        },
        AdmissionAnchor {
            state_root: hash(7),
            ..availability.admission_anchor.clone()
        },
        AdmissionAnchor {
            work_ref: hash(8),
            ..availability.admission_anchor.clone()
        },
    ];
    for admission_anchor in stale_anchors {
        let mut stale = availability.clone();
        stale.admission_anchor = admission_anchor;
        assert!(matches!(
            witness_profile_for_admission(
                &descriptor,
                AddressNetwork::Development,
                snapshot,
                &stale,
            ),
            MultisigWitnessProfile::Inline
        ));
    }
}
