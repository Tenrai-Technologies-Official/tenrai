use super::*;
#[test]
fn retained_main_and_worst_case_rollback_journal_fit_the_configured_byte_budget() {
    let maximum = 128 * GIB;
    for page in [512u64, 1024, 2048, 4096, 8192, 16384, 32768, 65536] {
        for sector in [512u64, 1024, 2048, 4096, 8192, 16384, 32768, 65536] {
            let pages = page_budget(maximum, page, Some(sector)).unwrap();
            let main = pages * page;
            let rollback = pages * (page + 8 + sector) + sector + 8 * 1024 * 1024;
            assert!(main + rollback <= maximum, "page={page} sector={sector}");
            assert!(main >= page);
        }
    }
    let pages = page_budget(maximum, 4096, Some(4096)).unwrap();
    let main = pages * 4096;
    assert!(
        main > 40 * GIB && main < 44 * GIB,
        "ordinary4KiB VFS must not be charged as64KiB perpage"
    );
    assert_eq!(page_budget(maximum, 4096, None).unwrap(), maximum / 4096);
    assert!(page_budget(1, 4096, Some(4096)).is_err());
    assert!(page_budget(maximum, 0, Some(4096)).is_err());
}
