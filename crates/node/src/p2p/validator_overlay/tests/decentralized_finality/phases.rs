use super::*;
use std::path::Path;

const PHASE_DIR: &str = "TENRAI_TEST_PHASE_DIR";
const STATE: &str = "phase.json";
/// A waiting phase stops at the next point it can write down after this long.
pub(super) const PHASE_BUDGET: Duration = Duration::from_secs(42 * 60);
const MOST_PHASES: u64 = 16;

pub(super) struct Phases {
    dir: PathBuf,
    state: serde_json::Map<String, Value>,
    started: std::time::Instant,
}

impl Phases {
    fn open(dir: PathBuf) -> Self {
        std::fs::create_dir_all(&dir).unwrap();
        let state = match std::fs::read(dir.join(STATE)) {
            Ok(bytes) => serde_json::from_slice(&bytes).expect("a readable phase state"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(error) => panic!("the phase state in {}: {error}", dir.display()),
        };
        Self {
            dir,
            state,
            started: std::time::Instant::now(),
        }
    }

    pub(super) fn stage(&self) -> String {
        self.state
            .get("stage")
            .and_then(Value::as_str)
            .unwrap_or("start")
            .to_owned()
    }

    fn phase(&self) -> u64 {
        self.state.get("phase").and_then(Value::as_u64).unwrap_or(0)
    }

    pub(super) fn path(&self, label: &str) -> PathBuf {
        self.dir.join(label)
    }

    pub(super) fn address(&mut self, label: &str) -> Multiaddr {
        let key = format!("address {label}");
        if let Some(address) = self.state.get(&key).and_then(Value::as_str) {
            return address.parse().unwrap();
        }
        let address = listen_addr(Transport::Tcp);
        self.set(&key, address.to_string());
        address
    }

    pub(super) fn same_genesis(&mut self, genesis: Hash384) {
        match self.state.get("genesis").and_then(Value::as_str) {
            Some(first) => assert_eq!(first, genesis.to_hex(), "a phase built another genesis"),
            None => self.set("genesis", genesis.to_hex()),
        }
    }

    pub(super) fn set(&mut self, key: &str, value: impl Into<Value>) {
        self.state.insert(key.to_owned(), value.into());
    }

    pub(super) fn value(&self, key: &str) -> &Value {
        self.state
            .get(key)
            .unwrap_or_else(|| panic!("no phase before wrote down {key}"))
    }

    pub(super) fn number(&self, key: &str) -> u64 {
        self.value(key).as_u64().expect("a number")
    }

    pub(super) fn text(&self, key: &str) -> &str {
        self.value(key).as_str().expect("a text")
    }

    pub(super) fn deadline(&self) -> Instant {
        Instant::from_std(self.started + PHASE_BUDGET)
    }

    pub(super) fn next(&mut self, stage: &str) {
        let phase = self.phase() + 1;
        self.set("phase", phase);
        self.set("stage", stage);
        let written = self.dir.join(format!("{STATE}.new"));
        std::fs::write(&written, serde_json::to_vec_pretty(&self.state).unwrap()).unwrap();
        std::fs::rename(&written, self.dir.join(STATE)).unwrap();
        println!(
            "phase {phase} of {} ended after {} s, the next takes: {stage}",
            self.dir.display(),
            self.started.elapsed().as_secs()
        );
    }
}

/// Runs a test in phases: one phase with TENRAI_TEST_PHASE_DIR, every phase without it.
pub(super) fn in_phases(name: &str, phase: impl Fn(&mut Phases)) {
    match std::env::var_os(PHASE_DIR) {
        Some(root) => one_phase(Path::new(&root).join(name), &phase),
        None => every_phase(directory(name), &phase),
    }
}

/// Tests that begin alike share their phases up to `fork`; each goes on from a copy of its own.
pub(super) fn in_phases_from(common: &str, fork: &str, name: &str, phase: impl Fn(&mut Phases)) {
    let Some(root) = std::env::var_os(PHASE_DIR) else {
        return every_phase(directory(name), &phase);
    };
    let (common, own) = (Path::new(&root).join(common), Path::new(&root).join(name));
    if !own.join(STATE).exists() {
        if Phases::open(common.clone()).stage() != fork {
            return one_phase(common, &phase);
        }
        let copying = own.with_extension("copying");
        if copying.exists() {
            std::fs::remove_dir_all(&copying).unwrap();
        }
        copy_tree(&common, &copying);
        std::fs::rename(&copying, &own).unwrap();
        println!(
            "{} goes on from a copy of {} at {fork}",
            own.display(),
            common.display()
        );
    }
    one_phase(own, &phase);
}

fn one_phase(dir: PathBuf, phase: &impl Fn(&mut Phases)) {
    let mut phases = Phases::open(dir);
    let (stage, before) = (phases.stage(), phases.phase());
    assert_ne!(stage, "done", "every phase of {} ran", phases.dir.display());
    assert!(before < MOST_PHASES, "{} phases and no end", before);
    phase(&mut phases);
    assert_eq!(
        phases.phase(),
        before + 1,
        "the phase that took {stage} wrote down no next one"
    );
}

fn every_phase(dir: PathBuf, phase: &impl Fn(&mut Phases)) {
    while Phases::open(dir.clone()).stage() != "done" {
        one_phase(dir.clone(), phase);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    if tenrai_platform::validate_private_directory(from).is_ok() {
        tenrai_platform::create_private_directory(to).unwrap();
    } else {
        std::fs::create_dir_all(to).unwrap();
    }
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&source, &target);
        } else if is_private(&source) {
            // A copy takes the access rules of its new directory, and a node refuses such keys.
            let mut copy = tenrai_platform::create_private_file(&target).unwrap();
            std::io::copy(&mut std::fs::File::open(&source).unwrap(), &mut copy).unwrap();
            copy.sync_all().unwrap();
        } else {
            std::fs::copy(&source, &target).unwrap();
        }
    }
}

fn is_private(path: &Path) -> bool {
    tenrai_platform::open_private_read_file(path)
        .and_then(|file| tenrai_platform::validate_private_file(&file))
        .is_ok()
}

#[test]
fn a_copy_of_the_phases_keeps_the_private_files_private() {
    use std::io::Write;
    let root = directory("phase-copy");
    let (from, to) = (root.join("from"), root.join("to"));
    std::fs::create_dir_all(from.join("network")).unwrap();
    let mut key = tenrai_platform::create_private_file(&from.join("network").join("key")).unwrap();
    key.write_all(b"fixture").unwrap();
    drop(key);
    std::fs::write(from.join("plain"), b"plain").unwrap();
    copy_tree(&from, &to);
    let copied = tenrai_platform::open_private_read_file(&to.join("network").join("key")).unwrap();
    tenrai_platform::validate_private_file(&copied).expect("the copied key stays private");
    drop(copied);
    assert_eq!(
        std::fs::read(to.join("network").join("key")).unwrap(),
        b"fixture"
    );
    assert_eq!(std::fs::read(to.join("plain")).unwrap(), b"plain");
    std::fs::remove_dir_all(&root).unwrap();
}
