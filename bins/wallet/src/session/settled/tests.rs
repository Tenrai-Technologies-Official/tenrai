use super::*;

const CHAIN: Hash384 = Hash384([7; 48]);

fn point(marker: u8, index: u32) -> OutPoint {
    OutPoint {
        transaction_id: Hash384([marker; 48]),
        output_index: index,
    }
}

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tenrai-settled-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn vault(&self) -> PathBuf {
        self.0.join("pool.vault")
    }

    fn log(&self) -> PathBuf {
        suffixed(
            self.vault().as_os_str(),
            &format!(".settled-0-{}.log", &CHAIN.to_hex()[..16]),
        )
    }

    fn open(&self) -> SettledSpends {
        let settled = SettledSpends::open(&self.vault(), 0, CHAIN);
        assert!(settled.log.is_some(), "the log beside the vault opens");
        settled
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn header() -> String {
    format!("{FORMAT} {}\n", CHAIN.to_hex())
}

fn line(kind: char, point: &OutPoint) -> String {
    format!(
        "{kind}{}:{}\n",
        point.transaction_id.to_hex(),
        point.output_index
    )
}

#[test]
fn settled_spends_outlive_a_restart_and_a_change_only_appends_its_record() {
    let folder = Folder::new("restart");
    let mut first = folder.open();
    first.settle([point(1, 0), point(2, 1), point(3, 2)]);
    first.save();
    let before = fs::read(folder.log()).unwrap();
    assert!(first.take(&point(2, 1)));
    assert!(
        !first.take(&point(9, 0)),
        "an output no settled send of this wallet spent"
    );
    first.save();
    let after = fs::read(folder.log()).unwrap();
    assert!(
        after.starts_with(&before),
        "a change never rewrites what the log already holds"
    );
    assert_eq!(
        &after[before.len()..],
        line('-', &point(2, 1)).as_bytes(),
        "one change is one appended record"
    );
    let restarted = folder.open();
    assert_eq!(restarted.points, BTreeSet::from([point(1, 0), point(3, 2)]));
}

#[test]
fn a_save_without_a_change_writes_nothing() {
    let folder = Folder::new("idle");
    let mut settled = folder.open();
    settled.save();
    assert!(!folder.log().exists(), "no log before the first change");
    settled.settle([point(1, 0)]);
    settled.save();
    let written = fs::read(folder.log()).unwrap();
    settled.settle([point(1, 0)]);
    settled.save();
    assert_eq!(
        fs::read(folder.log()).unwrap(),
        written,
        "settling a known input again changes nothing"
    );
}

#[test]
fn a_torn_last_record_is_dropped_and_the_log_written_whole_again() {
    let folder = Folder::new("torn");
    let mut first = folder.open();
    first.settle([point(1, 0), point(2, 0)]);
    first.save();
    let mut file = OpenOptions::new().append(true).open(folder.log()).unwrap();
    file.write_all(&line('+', &point(3, 0)).as_bytes()[..40])
        .unwrap();
    drop(file);
    let mut second = folder.open();
    assert_eq!(second.points, BTreeSet::from([point(1, 0), point(2, 0)]));
    let bytes = fs::read(folder.log()).unwrap();
    assert_eq!(
        replay(&bytes, &header()),
        (BTreeSet::from([point(1, 0), point(2, 0)]), true),
        "the torn record is gone before anything follows it"
    );
    second.settle([point(4, 0)]);
    second.save();
    assert_eq!(
        folder.open().points,
        BTreeSet::from([point(1, 0), point(2, 0), point(4, 0)])
    );
}

#[test]
fn a_log_of_another_format_or_with_a_broken_line_is_not_trusted_as_is() {
    let folder = Folder::new("foreign");
    let other = Hash384([8; 48]);
    fs::write(
        folder.log(),
        format!("{FORMAT} {}\n{}", other.to_hex(), line('+', &point(1, 0))),
    )
    .unwrap();
    assert!(
        folder.open().points.is_empty(),
        "a log that names another chain is not read"
    );
    assert_eq!(fs::read(folder.log()).unwrap(), header().as_bytes());
    fs::write(
        folder.log(),
        format!(
            "{}{}+zz:1\n{}",
            header(),
            line('+', &point(1, 0)),
            line('+', &point(2, 0))
        ),
    )
    .unwrap();
    assert_eq!(
        folder.open().points,
        BTreeSet::from([point(1, 0), point(2, 0)]),
        "only the broken line is skipped"
    );
    assert!(
        replay(&fs::read(folder.log()).unwrap(), &header()).1,
        "and the log is written whole again"
    );
}

#[test]
fn a_grown_log_is_rewritten_with_only_its_live_entries() {
    let folder = Folder::new("rewrite");
    let mut settled = folder.open();
    let log = settled.log.as_mut().unwrap();
    log.floor = 4_096;
    log.limit = 4_096;
    for round in 0..40u8 {
        settled.settle([point(round, 0), point(round, 1)]);
        settled.save();
        assert!(settled.take(&point(round, 0)));
        settled.save();
    }
    let bytes = fs::read(folder.log()).unwrap();
    let live = (0..40u8)
        .map(|round| point(round, 1))
        .collect::<BTreeSet<_>>();
    let live_bytes = header().len()
        + live
            .iter()
            .map(|point| line('+', point).len())
            .sum::<usize>();
    assert!(
        bytes.len() <= 2 * live_bytes,
        "the log stays within twice its live entries instead of growing with every change"
    );
    assert_eq!(replay(&bytes, &header()), (live.clone(), true));
    assert_eq!(folder.open().points, live);
}

#[test]
fn two_sessions_on_one_vault_keep_both_their_spends_through_a_rewrite() {
    let folder = Folder::new("two");
    let mut first = folder.open();
    let mut second = folder.open();
    first.settle([point(1, 0)]);
    first.save();
    second.settle([point(2, 0)]);
    second.save();
    first.log.as_mut().unwrap().limit = 0;
    first.settle([point(3, 0)]);
    first.save();
    assert_eq!(
        replay(&fs::read(folder.log()).unwrap(), &header()),
        (
            BTreeSet::from([point(1, 0), point(2, 0), point(3, 0)]),
            true
        ),
        "the rewrite keeps what the other session appended"
    );
    second.settle([point(4, 0)]);
    second.save();
    assert_eq!(
        folder.open().points,
        BTreeSet::from([point(1, 0), point(2, 0), point(3, 0), point(4, 0)]),
        "an append after another session's rewrite lands in the new log"
    );
}

#[test]
fn a_failed_append_rewrites_the_log_from_memory_once_it_works_again() {
    let folder = Folder::new("failed");
    let mut settled = folder.open();
    settled.settle([point(1, 0)]);
    settled.save();
    fs::remove_file(folder.log()).unwrap();
    fs::create_dir(folder.log()).unwrap();
    settled.settle([point(2, 0)]);
    settled.save();
    assert!(settled.log.as_ref().unwrap().stale);
    fs::remove_dir(folder.log()).unwrap();
    settled.settle([point(3, 0)]);
    settled.save();
    assert!(!settled.log.as_ref().unwrap().stale);
    assert_eq!(
        folder.open().points,
        BTreeSet::from([point(1, 0), point(2, 0), point(3, 0)])
    );
}

#[test]
fn past_the_cap_the_list_starts_over_also_after_a_restart() {
    let folder = Folder::new("cap");
    let mut settled = folder.open();
    settled.settle((0..=MAX_SETTLED_SPENDS as u32).map(|index| point(1, index)));
    settled.save();
    settled.settle([point(2, 0)]);
    settled.save();
    assert_eq!(settled.points, BTreeSet::from([point(2, 0)]));
    assert_eq!(folder.open().points, BTreeSet::from([point(2, 0)]));
}

#[test]
fn without_a_usable_log_the_list_lives_in_memory() {
    let folder = Folder::new("memory");
    let vault = folder.0.join("missing").join("pool.vault");
    let mut settled = SettledSpends::open(&vault, 0, CHAIN);
    assert!(settled.log.is_none());
    settled.settle([point(1, 0)]);
    settled.save();
    assert!(settled.take(&point(1, 0)));
}
