use super::*;

fn id(marker: u8) -> Hash384 {
    Hash384([marker; 48])
}

fn window(cuts: &[(u64, u64, &[u32])], committees: &[(u64, &[u8])]) -> UptimeWindow {
    UptimeWindow {
        cuts: cuts
            .iter()
            .map(|(height, epoch, signers)| {
                (
                    *height,
                    Signed {
                        epoch: *epoch,
                        signers: signers.to_vec(),
                    },
                )
            })
            .collect(),
        committees: committees
            .iter()
            .map(|(epoch, members)| (*epoch, Arc::new(members.iter().map(|m| id(*m)).collect())))
            .collect(),
    }
}

#[test]
fn uptime_counts_committee_cuts_and_signatures_per_validator() {
    let report = window(
        &[(8, 1, &[0, 1]), (9, 1, &[0]), (10, 2, &[1, 2])],
        &[(1, &[0xa1, 0xa2]), (2, &[0xa1, 0xa2, 0xa3])],
    )
    .report(10, 2_000);
    assert_eq!((report.from_height, report.cuts), (8, 3));
    assert_eq!(report.target_cut_interval_millis, 2_000);
    let row = |marker: u8| {
        report
            .validators
            .iter()
            .find(|row| row.validator_id == Hash384Hex::new(id(marker)))
            .map(|row| {
                (
                    row.committee_cuts,
                    row.signed_cuts,
                    row.first_signed_height,
                    row.last_signed_height,
                )
            })
            .unwrap()
    };
    assert_eq!(row(0xa1), (3, 2, Some(8), Some(9)));
    assert_eq!(row(0xa2), (3, 2, Some(8), Some(10)));
    assert_eq!(row(0xa3), (1, 1, Some(10), Some(10)));
}

#[test]
fn uptime_reports_only_the_run_that_ends_at_the_head() {
    let report =
        window(&[(5, 1, &[0]), (9, 1, &[0]), (10, 1, &[])], &[(1, &[0xa1])]).report(10, 2_000);
    assert_eq!((report.from_height, report.cuts), (9, 2));
    assert_eq!(report.validators[0].committee_cuts, 2);
    assert_eq!(report.validators[0].signed_cuts, 1);
    let empty = UptimeWindow::default().report(10, 2_000);
    assert_eq!((empty.cuts, empty.validators.len()), (0, 0));
}
