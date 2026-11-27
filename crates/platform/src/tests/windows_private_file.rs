use super::*;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

fn test_path() -> std::path::PathBuf {
    let suffix = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "tenrai-windows-acl-{}-{suffix}.secret",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

#[test]
fn unprotected_dacl_is_rejected() {
    let path = test_path();
    let file = crate::create_private_file(&path).unwrap();
    let descriptor = SecurityDescriptor::from_file(&file).unwrap();
    let status = unsafe {
        SetSecurityInfo(
            file_handle(&file),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION
                | windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            descriptor.dacl,
            std::ptr::null_mut(),
        )
    };
    drop(descriptor);
    assert_eq!(status, 0);
    assert_eq!(
        validate_current_user_file(&file).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    drop(file);
    let _ = std::fs::remove_file(path);
}

#[test]
fn read_handle_can_inspect_private_file_controls() {
    let path = test_path();
    let file = crate::create_private_file(&path).unwrap();
    drop(file);
    let file = crate::open_private_read_file(&path).unwrap();
    validate_current_user_file(&file).unwrap();
    drop(file);
    let _ = std::fs::remove_file(path);
}

#[test]
fn a_foreign_owner_sid_is_rejected_before_any_acl_change() {
    let user = CurrentUser::load().unwrap();
    let system = [
        u32::from_ne_bytes([1, 1, 0, 0]),
        u32::from_ne_bytes([0, 0, 0, 5]),
        18,
    ];
    let service = [
        u32::from_ne_bytes([1, 1, 0, 0]),
        u32::from_ne_bytes([0, 0, 0, 5]),
        19,
    ];
    let other = if unsafe { EqualSid(system.as_ptr().cast_mut().cast(), user.sid()) } == 0 {
        &system
    } else {
        &service
    };
    assert_eq!(
        validate_owner_sid(other.as_ptr().cast_mut().cast(), &user)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}
