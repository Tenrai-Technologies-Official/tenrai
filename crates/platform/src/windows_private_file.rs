use std::{
    fs::{File, OpenOptions},
    io,
    mem::size_of,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    ptr::{self, addr_of},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GENERIC_WRITE, HANDLE, LocalFree},
    Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
    Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetTokenInformation,
        InitializeAcl, IsValidSid, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSID, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{FILE_ALL_ACCESS, READ_CONTROL, WRITE_DAC},
    System::{
        SystemServices::ACCESS_ALLOWED_ACE_TYPE,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

const MAX_TOKEN_USER_BYTES: usize = 64 * 1024;

pub(super) fn configure_private_open(options: &mut OpenOptions) {
    options.access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC);
}

pub(super) fn configure_private_read_open(options: &mut OpenOptions) {
    options.access_mode(windows_sys::Win32::Foundation::GENERIC_READ | READ_CONTROL);
}

pub(super) fn validate_current_user_owner(file: &File) -> io::Result<()> {
    let user = CurrentUser::load()?;
    let descriptor = SecurityDescriptor::from_file(file)?;
    validate_owner_sid(descriptor.owner, &user)
}
fn validate_owner_sid(owner: PSID, user: &CurrentUser) -> io::Result<()> {
    if owner.is_null()
        || unsafe { IsValidSid(owner) } == 0
        || unsafe { EqualSid(owner, user.sid()) } == 0
    {
        return Err(insecure(
            "private object is not owned by the current Windows user",
        ));
    }
    Ok(())
}

pub(super) fn validate_current_user_file(file: &File) -> io::Result<()> {
    let user = CurrentUser::load()?;
    let descriptor = SecurityDescriptor::from_file(file)?;
    descriptor.validate(&user)
}

fn restrict_to_current_user(file: &File, user: &CurrentUser) -> io::Result<()> {
    let acl = OwnerOnlyAcl::new(user)?;
    let status = unsafe {
        SetSecurityInfo(
            file_handle(file),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl.as_ptr(),
            ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(win32_error(status));
    }
    Ok(())
}

pub(super) fn secure_new_file(file: &File) -> io::Result<()> {
    let user = CurrentUser::load()?;
    restrict_to_current_user(file, &user)?;
    let descriptor = SecurityDescriptor::from_file(file)?;
    descriptor.validate(&user)
}

struct CurrentUser {
    sid: AlignedBytes,
}

impl CurrentUser {
    fn load() -> io::Result<Self> {
        let token = TokenHandle::open()?;
        let mut needed = 0_u32;
        let _ = unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed) };
        let size = usize::try_from(needed).map_err(|_| invalid_data("token user is too large"))?;
        if size == 0 || size > MAX_TOKEN_USER_BYTES {
            return Err(invalid_data("could not read the current Windows user"));
        }

        let mut token_user = AlignedBytes::new(size)?;
        if unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                token_user.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = unsafe { &*token_user.as_ptr().cast::<TOKEN_USER>() };
        if user.User.Sid.is_null() || unsafe { IsValidSid(user.User.Sid) } == 0 {
            return Err(invalid_data("current Windows user has an invalid SID"));
        }
        let sid_size = unsafe { GetLengthSid(user.User.Sid) };
        let sid_size =
            usize::try_from(sid_size).map_err(|_| invalid_data("user SID is too large"))?;
        if sid_size == 0 || sid_size > MAX_TOKEN_USER_BYTES {
            return Err(invalid_data("current Windows user has an invalid SID"));
        }

        let mut sid = AlignedBytes::new(sid_size)?;
        if unsafe {
            windows_sys::Win32::Security::CopySid(
                u32::try_from(sid_size).map_err(|_| invalid_data("user SID is too large"))?,
                sid.as_mut_ptr().cast(),
                user.User.Sid,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { sid })
    }

    fn sid(&self) -> PSID {
        self.sid.as_ptr().cast_mut().cast()
    }

    fn sid_len(&self) -> usize {
        self.sid.len
    }
}

struct TokenHandle(HANDLE);

impl TokenHandle {
    fn open() -> io::Result<Self> {
        let mut token = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(token))
    }
}

impl Drop for TokenHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct SecurityDescriptor {
    raw: *mut core::ffi::c_void,
    owner: PSID,
    dacl: *mut ACL,
}

impl SecurityDescriptor {
    fn from_file(file: &File) -> io::Result<Self> {
        let mut owner = ptr::null_mut();
        let mut dacl = ptr::null_mut();
        let mut raw = ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(
                file_handle(file),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut raw,
            )
        };
        if status != 0 {
            return Err(win32_error(status));
        }
        if raw.is_null() {
            return Err(invalid_data(
                "Windows returned an empty security descriptor",
            ));
        }
        Ok(Self { raw, owner, dacl })
    }

    fn validate(&self, user: &CurrentUser) -> io::Result<()> {
        if self.owner.is_null() || unsafe { EqualSid(self.owner, user.sid()) } == 0 {
            return Err(insecure(
                "private file is not owned by the current Windows user",
            ));
        }

        let mut control = 0_u16;
        let mut revision = 0_u32;
        if unsafe { GetSecurityDescriptorControl(self.raw, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if control & SE_DACL_PROTECTED == 0 {
            return Err(insecure("private file inherits Windows access rules"));
        }

        let mut present = 0_i32;
        let mut dacl = ptr::null_mut();
        let mut defaulted = 0_i32;
        if unsafe { GetSecurityDescriptorDacl(self.raw, &mut present, &mut dacl, &mut defaulted) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || self.dacl.is_null() || dacl != self.dacl {
            return Err(insecure("private file has no explicit Windows access list"));
        }

        let mut size = ACL_SIZE_INFORMATION::default();
        if unsafe {
            GetAclInformation(
                self.dacl,
                (&mut size as *mut ACL_SIZE_INFORMATION).cast(),
                u32::try_from(size_of::<ACL_SIZE_INFORMATION>())
                    .map_err(|_| invalid_data("ACL size is unsupported"))?,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if size.AceCount != 1 {
            return Err(insecure("private file access list has unexpected entries"));
        }

        let mut ace = ptr::null_mut();
        if unsafe { GetAce(self.dacl, 0, &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if ace.is_null() {
            return Err(invalid_data("Windows returned an empty ACL entry"));
        }
        let header = unsafe { &*ace.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        let expected_size = size_of::<ACCESS_ALLOWED_ACE>()
            .checked_sub(size_of::<u32>())
            .and_then(|prefix| prefix.checked_add(user.sid_len()))
            .ok_or_else(|| invalid_data("ACL entry is too large"))?;
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8
            || header.AceFlags != 0
            || usize::from(header.AceSize) != expected_size
        {
            return Err(insecure("private file access list is not owner-only"));
        }
        let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = addr_of!(allowed.SidStart).cast_mut().cast();
        if allowed.Mask != FILE_ALL_ACCESS
            || unsafe { IsValidSid(sid) } == 0
            || unsafe { EqualSid(sid, user.sid()) } == 0
        {
            return Err(insecure("private file access list is not owner-only"));
        }
        Ok(())
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                let _ = LocalFree(self.raw);
            }
        }
    }
}

struct OwnerOnlyAcl {
    storage: AlignedBytes,
}

impl OwnerOnlyAcl {
    fn new(user: &CurrentUser) -> io::Result<Self> {
        let bytes = size_of::<ACL>()
            .checked_add(size_of::<ACCESS_ALLOWED_ACE>())
            .and_then(|size| size.checked_sub(size_of::<u32>()))
            .and_then(|size| size.checked_add(user.sid_len()))
            .ok_or_else(|| invalid_data("ACL is too large"))?;
        let mut storage = AlignedBytes::new(bytes)?;
        let acl = storage.as_mut_ptr().cast::<ACL>();
        if unsafe {
            InitializeAcl(
                acl,
                u32::try_from(bytes).map_err(|_| invalid_data("ACL is too large"))?,
                ACL_REVISION,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            windows_sys::Win32::Security::AddAccessAllowedAceEx(
                acl,
                ACL_REVISION,
                0,
                FILE_ALL_ACCESS,
                user.sid(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { storage })
    }

    fn as_ptr(&self) -> *const ACL {
        self.storage.as_ptr().cast()
    }
}

struct AlignedBytes {
    words: Vec<usize>,
    len: usize,
}

impl AlignedBytes {
    fn new(len: usize) -> io::Result<Self> {
        let word = size_of::<usize>();
        let words = len
            .checked_add(word.saturating_sub(1))
            .ok_or_else(|| invalid_data("allocation size overflow"))?
            / word;
        let mut storage = Vec::new();
        storage
            .try_reserve_exact(words)
            .map_err(|_| io::Error::other("could not allocate Windows security data"))?;
        storage.resize(words, 0);
        Ok(Self {
            words: storage,
            len,
        })
    }

    fn as_ptr(&self) -> *const u8 {
        self.words.as_ptr().cast()
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.words.as_mut_ptr().cast()
    }
}

fn file_handle(file: &File) -> HANDLE {
    file.as_raw_handle().cast()
}

fn insecure(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn win32_error(status: u32) -> io::Error {
    io::Error::from_raw_os_error(status as i32)
}

#[cfg(test)]
#[path = "tests/windows_private_file.rs"]
mod tests;
