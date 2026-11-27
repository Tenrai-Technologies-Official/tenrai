/// Local resource limits do not affect accepted blocks or state commitments.
const MAXIMUM_STORE_FILES: u64 = 4_096;
const FILES_BESIDE_THE_STORE: u64 = 2_048;
const FEWEST_STORE_FILES: u64 = 256;

pub(super) fn for_limit(limit: Option<u64>) -> i32 {
    let available = limit
        .map(|limit| limit.saturating_sub(FILES_BESIDE_THE_STORE))
        .unwrap_or(MAXIMUM_STORE_FILES);
    // The fixed maximum makes the conversion exact on every supported host architecture.
    available.clamp(FEWEST_STORE_FILES, MAXIMUM_STORE_FILES) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreported_or_very_high_os_limit_never_makes_table_readers_unbounded() {
        for limit in [
            None,
            Some(u64::MAX),
            Some(u32::MAX.into()),
            Some(i32::MAX as u64),
        ] {
            assert_eq!(for_limit(limit), 4_096);
        }
        let actual = super::super::open_files();
        assert!((256..=4_096).contains(&actual));
    }

    #[test]
    fn finite_os_limits_keep_the_existing_descriptor_reserve_and_minimum() {
        for (os_limit, expected) in [
            (0, 256),
            (1024, 256),
            (2048, 256),
            (2304, 256),
            (3072, 1024),
            (6143, 4095),
            (6144, 4096),
        ] {
            assert_eq!(for_limit(Some(os_limit)), expected);
        }
    }

    #[test]
    fn monotone_host_limits_cannot_wrap_or_remove_the_finite_ceiling() {
        let mut previous = 256;
        for limit in 0..=100_000 {
            let admitted = for_limit(Some(limit));
            assert!((previous..=4096).contains(&admitted));
            previous = admitted;
        }
    }
}
