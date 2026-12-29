#![cfg(windows)]

use anyhow::{Result, anyhow, ensure};
use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};

struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn to_wide_null(s: &std::ffi::OsStr) -> Result<Vec<u16>> {
    let mut wide: Vec<u16> = s.encode_wide().collect();
    ensure!(!wide.contains(&0), "path contains interior NUL");
    wide.push(0);
    Ok(wide)
}

/// Apply an owner-only protected DACL (`OWNER RIGHTS:(F)`) directly in-process
/// via Win32 `SetNamedSecurityInfoW` without spawning `icacls.exe`.
pub(super) fn apply_owner_only(path: &Path) -> Result<()> {
    let sddl = if path.is_dir() {
        "D:P(A;OICI;FA;;;OW)"
    } else {
        "D:P(A;;FA;;;OW)"
    };
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let path_wide = to_wide_null(path.as_os_str())?;

    let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl_wide` is NUL-terminated UTF-16 and `raw_sd` is a valid out-pointer.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut raw_sd,
            null_mut(),
        )
    };
    if converted == 0 || raw_sd.is_null() {
        return Err(anyhow!("owner-only ACL descriptor could not be created"));
    }
    let _sd_guard = OwnedSecurityDescriptor(raw_sd);

    let mut dacl = null_mut();
    let mut dacl_present = 0;
    let mut dacl_defaulted = 0;
    // SAFETY: `raw_sd` is a valid security descriptor owned by `_sd_guard`.
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(raw_sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if got_dacl == 0 || dacl_present == 0 || dacl.is_null() {
        return Err(anyhow!("owner-only ACL DACL could not be extracted"));
    }

    // SAFETY: `path_wide` is NUL-terminated UTF-16 and `dacl` points inside `_sd_guard`.
    let status = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(anyhow!("owner-only ACL could not be applied"))
    }
}
