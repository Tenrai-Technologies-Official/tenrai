//! Query the live bundled SQLite VFS without retaining its borrowed native file pointer.
use rusqlite::{Connection, ffi};
use std::io;

/// The connection stays borrowed for the entire synchronous call. No native pointer escapes.
pub fn sqlite_sector_size(connection: &Connection) -> io::Result<u64> {
    let mut file: *mut ffi::sqlite3_file = std::ptr::null_mut();
    // Connection is not Sync; safe Rust cannot close or concurrently access it while borrowed.
    // SQLITE_FCNTL_FILE_POINTER writes one sqlite3_file* belonging to this live connection.
    let status = unsafe {
        ffi::sqlite3_file_control(
            connection.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_FILE_POINTER,
            std::ptr::from_mut(&mut file).cast(),
        )
    };
    if status != ffi::SQLITE_OK || file.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SQLite VFS file pointer is unavailable",
        ));
    }
    // The SQLite VFS owns both structures until connection close, excluded by the borrow above.
    let methods = unsafe { (*file).pMethods };
    if methods.is_null() || unsafe { (*methods).iVersion } < 1 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SQLite VFS methods are unavailable",
        ));
    }
    let sector = unsafe { (*methods).xSectorSize }.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "SQLite VFS sector size is unavailable",
        )
    })?;
    let value = unsafe { sector(file) };
    checked_sector(value)
}
fn checked_sector(value: i32) -> io::Result<u64> {
    let size = u64::try_from(value).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid SQLite VFS sector size")
    })?;
    if !(512..=65536).contains(&size) || !size.is_power_of_two() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SQLite VFS sector size",
        ));
    }
    Ok(size)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_vfs_sector_values_never_weaken_the_rollback_bound() {
        for value in [-1, 0, 1, 511, 513, 4095, 65537, 131072] {
            assert!(checked_sector(value).is_err());
        }
        for value in [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536] {
            assert_eq!(checked_sector(value).unwrap(), value as u64);
        }
    }
    #[test]
    fn actual_disk_connection_reports_a_bounded_sector_and_no_pointer_escapes() {
        let path = std::env::temp_dir().join(format!(
            "tenrai-sqlite-sector-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("CREATE TABLE local(value INTEGER)")
            .unwrap();
        let first = sqlite_sector_size(&connection).unwrap();
        assert_eq!(first, sqlite_sector_size(&connection).unwrap());
        assert!((512..=65536).contains(&first));
        drop(connection);
        std::fs::remove_file(path).unwrap();
    }
}
