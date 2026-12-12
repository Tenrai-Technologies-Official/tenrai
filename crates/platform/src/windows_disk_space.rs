use std::{io, path::Path};
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

pub(super) fn available_disk_bytes(path: &Path) -> io::Result<u64> {
    Ok(space(path)?.0)
}

pub(super) fn total_disk_bytes(path: &Path) -> io::Result<u64> {
    Ok(space(path)?.1)
}

fn space(path: &Path) -> io::Result<(u64, u64)> {
    let path = crate::long_path::win32_path(path)?;
    let (mut available, mut total) = (0_u64, 0_u64);
    if unsafe {
        GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut available,
            &mut total,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((available, total))
}
