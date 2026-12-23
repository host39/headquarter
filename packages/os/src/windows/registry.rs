//! Values under `HKEY_LOCAL_MACHINE`, and the computer's name.
#![expect(unsafe_code, reason = "calls into advapi32 and kernel32")]

use std::ptr;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey,
    RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNamePhysicalDnsHostname, GetComputerNameExW,
};

use crate::windows::{narrow, wide};

/// Longest text value read, in UTF-16 units.
const TEXT: usize = 1024;
/// Longest key name plus its NUL.
const NAME: usize = 256;

/// A text value (`REG_SZ`) of a key under `HKEY_LOCAL_MACHINE`.
pub fn text(key: &str, value: &str) -> Option<String> {
    let mut buffer = [0_u16; TEXT];
    let mut size = u32::try_from(size_of_val(&buffer)).ok()?;
    // SAFETY: both names are NUL-terminated, and `size` is the buffer's length in bytes, which
    // the call never writes past.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(key).as_ptr(),
            wide(value).as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    (status == ERROR_SUCCESS).then(|| narrow(&buffer))
}

/// A number (`REG_DWORD`) of a key under `HKEY_LOCAL_MACHINE`.
pub fn number(key: &str, value: &str) -> Option<u32> {
    let mut number = 0_u32;
    let mut size = 4;
    // SAFETY: both names are NUL-terminated, and `size` is the four bytes of `number`.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(key).as_ptr(),
            wide(value).as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&raw mut number).cast(),
            &raw mut size,
        )
    };
    (status == ERROR_SUCCESS).then_some(number)
}

/// The names of the keys inside a key under `HKEY_LOCAL_MACHINE`; empty when it is missing.
pub fn keys(key: &str) -> Vec<String> {
    let mut opened: HKEY = ptr::null_mut();
    // SAFETY: the name is NUL-terminated and `opened` outlives the call.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(key).as_ptr(),
            0,
            KEY_ENUMERATE_SUB_KEYS,
            &raw mut opened,
        )
    };
    if status != ERROR_SUCCESS {
        return Vec::new();
    }
    let mut names = Vec::new();
    for index in 0.. {
        let mut buffer = [0_u16; NAME];
        let mut length = NAME as u32;
        // SAFETY: `opened` is open until below, and `length` is the buffer's length in units.
        let status = unsafe {
            RegEnumKeyExW(
                opened,
                index,
                buffer.as_mut_ptr(),
                &raw mut length,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            break;
        }
        names.push(narrow(&buffer));
    }
    // SAFETY: opened above and not used again.
    unsafe { RegCloseKey(opened) };
    names
}

/// The computer's own DNS name, without a domain.
pub fn hostname() -> Option<String> {
    let mut buffer = [0_u16; NAME];
    let mut length = NAME as u32;
    // SAFETY: `length` is the buffer's length in units.
    let done = unsafe {
        GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            buffer.as_mut_ptr(),
            &raw mut length,
        )
    };
    (done != 0).then(|| narrow(&buffer))
}
