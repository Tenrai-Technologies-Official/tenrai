//! Destructive cache maintenance must never operate on an aliased regular file.
use std::{fs::File, io};

pub fn validate_single_link_file(file: &File) -> io::Result<()> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    if links(file)? != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private cache file has more than one filesystem link",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn links(file: &File) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(file.metadata()?.nlink())
}
#[cfg(windows)]
fn links(file: &File) -> io::Result<u64> {
    use std::{mem::MaybeUninit, os::windows::io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut information = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // The borrowed File owns this valid handle throughout the synchronous metadata query.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle().cast(), information.as_mut_ptr()) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(u64::from(
        unsafe { information.assume_init() }.nNumberOfLinks,
    ))
}
#[cfg(not(any(unix, windows)))]
fn links(_: &File) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "single-link validation is unavailable",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_second_link_is_rejected_and_removing_it_restores_exclusive_file_identity() {
        let root = std::env::temp_dir().join(format!(
            "tenrai-single-link-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("original");
        let alias = root.join("alias");
        let file = File::create(&path).unwrap();
        validate_single_link_file(&file).unwrap();
        std::fs::hard_link(&path, &alias).unwrap();
        assert_eq!(
            validate_single_link_file(&file).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let other = File::open(&alias).unwrap();
        assert!(validate_single_link_file(&other).is_err());
        drop(other);
        std::fs::remove_file(alias).unwrap();
        validate_single_link_file(&file).unwrap();
        drop(file);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
