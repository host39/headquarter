//! The system's folders, and folders only some accounts may open.
#![expect(unsafe_code, reason = "calls into shell32, kernel32 and advapi32")]

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath,
};
use windows_sys::core::GUID;

use crate::windows::wide;

/// `C:\ProgramData`, as Windows has it and not as the environment says.
pub fn program_data() -> io::Result<PathBuf> {
    known(&FOLDERID_ProgramData)
}

/// `C:\Program Files`, as Windows has it and not as the environment says.
pub fn program_files() -> io::Result<PathBuf> {
    known(&FOLDERID_ProgramFiles)
}

/// `C:\Windows\System32`.
pub fn system() -> io::Result<PathBuf> {
    let mut buffer = [0_u16; 512];
    // SAFETY: the length is the buffer's, in units.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), 512) } as usize;
    match buffer.get(..length) {
        Some(path) if length > 0 => Ok(PathBuf::from(OsString::from_wide(path))),
        _ => Err(io::Error::last_os_error()),
    }
}

fn known(folder: &GUID) -> io::Result<PathBuf> {
    let mut path = ptr::null_mut();
    // SAFETY: a valid id and out pointer; no token means the calling user.
    let result = unsafe { SHGetKnownFolderPath(folder, 0, ptr::null_mut(), &raw mut path) };
    let found = if result == 0 && !path.is_null() {
        let mut length = 0;
        // SAFETY: the path is NUL-terminated, and `length` units were read when the slice is made.
        let units = unsafe {
            while *path.add(length) != 0 {
                length += 1;
            }
            std::slice::from_raw_parts(path, length)
        };
        Ok(PathBuf::from(OsString::from_wide(units)))
    } else {
        Err(io::Error::other(format!("no such folder: {result:#x}")))
    };
    // SAFETY: allocated by the call (or null, which is allowed) and not used again.
    unsafe { CoTaskMemFree(path.cast()) };
    found
}

/// A security descriptor parsed from its text form.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn parse(sddl: &str) -> io::Result<Self> {
        let mut descriptor = ptr::null_mut();
        // SAFETY: the text is NUL-terminated; the size is optional.
        let done = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                ptr::null_mut(),
            )
        };
        if done == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    fn dacl(&self) -> io::Result<*const ACL> {
        let (mut present, mut dacl, mut defaulted) = (0, ptr::null_mut(), 0);
        // SAFETY: the descriptor is valid while `self` lives, as is the list inside it.
        let done = unsafe {
            GetSecurityDescriptorDacl(self.0, &raw mut present, &raw mut dacl, &raw mut defaulted)
        };
        // A missing list would open the folder to everyone.
        if done == 0 || present == 0 || dacl.is_null() {
            return Err(io::Error::other("the access rules are empty"));
        }
        Ok(dacl)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by `parse` or `GetNamedSecurityInfoW`, which say to free it this way.
        unsafe { LocalFree(self.0) };
    }
}

/// Makes `path` a folder that only the accounts in `sddl` may open; what is created inside
/// inherits its rules. A folder that exists gets the rules too, but only when it is a real folder
/// that the system or the administrators own: under `C:\ProgramData` any user can create one
/// first.
pub fn private_directory(path: &Path, sddl: &str) -> io::Result<()> {
    let descriptor = Descriptor::parse(sddl)?;
    let name = wide(path);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: a NUL-terminated path and attributes that outlive the call.
    if unsafe { CreateDirectoryW(name.as_ptr(), &raw const attributes) } != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
        return Err(error);
    }
    if !fs::symlink_metadata(path)?.is_dir() || !trusted_owner(&name)? {
        return Err(io::Error::other(format!(
            "{} exists and is not the administrators' own folder",
            path.display()
        )));
    }
    // SAFETY: a NUL-terminated path and a list that lives in `descriptor`.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            descriptor.dacl()?,
            ptr::null(),
        )
    };
    done(status)
}

/// Whether the system or the administrators own the file or folder at `name`.
fn trusted_owner(name: &[u16]) -> io::Result<bool> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: a NUL-terminated path and valid out pointers.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    done(status)?;
    let _descriptor = Descriptor(descriptor);
    // SAFETY: the owner points into the descriptor, which is freed after this.
    Ok(!owner.is_null()
        && [WinBuiltinAdministratorsSid, WinLocalSystemSid]
            .into_iter()
            .any(|sid| unsafe { IsWellKnownSid(owner, sid) } != 0))
}

fn done(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status.cast_signed()))
    }
}
