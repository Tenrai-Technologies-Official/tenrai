use super::*;
use std::{
    fs,
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// A folder in the temp directory whose files lie past MAX_PATH, and the folder to remove.
fn deep() -> (PathBuf, PathBuf) {
    let top = std::env::temp_dir().join(format!(
        "tenrai-long-path-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut path = top.clone();
    while path.as_os_str().len() < 280 {
        path.push("a-folder-name-of-forty-characters-ending");
    }
    fs::create_dir_all(&path).unwrap();
    (path, top)
}

fn private_file(path: &Path, bytes: &[u8]) {
    let mut file = crate::create_private_file(path).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn a_short_path_goes_through_as_it_is() {
    for path in [r"X:\wallet.vault", "relative/name", r"\\server\share\file"] {
        assert_eq!(win32_path(Path::new(path)).unwrap(), wide(path));
    }
}

#[test]
fn a_long_path_takes_its_verbatim_form() {
    let name = "d".repeat(300);
    let drive = format!(r"C:\{name}\file");
    assert_eq!(
        win32_path(Path::new(&drive)).unwrap(),
        wide(&format!(r"\\?\{drive}"))
    );
    let slashed = format!("C:/{name}/file");
    assert_eq!(
        win32_path(Path::new(&slashed)).unwrap(),
        wide(&format!(r"\\?\{drive}"))
    );
    let share = format!(r"\\server\share\{name}");
    assert_eq!(
        win32_path(Path::new(&share)).unwrap(),
        wide(&format!(r"\\?\UNC\server\share\{name}"))
    );
    let already = format!(r"\\?\C:\{name}");
    assert_eq!(win32_path(Path::new(&already)).unwrap(), wide(&already));
}

#[test]
fn a_nul_is_refused() {
    assert!(win32_path(Path::new("a\0b")).is_err());
}

#[test]
fn files_and_folders_past_max_path_are_moved_replaced_and_measured() {
    let (deep, top) = deep();
    let staging = deep.join("staging-file.new");
    let private = deep.join("private-file");
    assert!(private.as_os_str().len() > 260);
    private_file(&staging, b"first");
    crate::put_private_file_atomically(&staging, &private).unwrap();
    private_file(&staging, b"second");
    crate::put_private_file_atomically(&staging, &private).unwrap();
    assert_eq!(fs::read(&private).unwrap(), b"second");

    let installed = deep.join("installed-file");
    fs::write(&staging, b"installed").unwrap();
    crate::install_file_atomically(&staging, &installed).unwrap();
    fs::write(&staging, b"replaced").unwrap();
    crate::replace_file_atomically(&staging, &installed).unwrap();
    assert_eq!(fs::read(&installed).unwrap(), b"replaced");

    let staged = deep.join("staged-folder");
    fs::create_dir(&staged).unwrap();
    fs::write(staged.join("inside"), b"kept").unwrap();
    let folder = deep.join("installed-folder");
    crate::install_directory_durably(&staged, &folder).unwrap();
    assert_eq!(fs::read(folder.join("inside")).unwrap(), b"kept");

    assert!(crate::available_disk_bytes(&deep).unwrap() > 0);
    fs::remove_dir_all(top).unwrap();
}
