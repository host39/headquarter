//! Windows through the Win32 API: no WMI, no PowerShell, no process.

mod folders;
mod health;
mod network;
mod registry;

pub use crate::windows::folders::{private_directory, program_data, program_files, system};
pub use crate::windows::health::{Drive, Memory, Times, battery, drives, memory, times, uptime};
pub use crate::windows::network::{Adapter, adapters};
pub use crate::windows::registry::{hostname, keys, number, text};

/// `text` as the NUL-terminated UTF-16 Win32 takes.
fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;

    text.as_ref().encode_wide().chain([0]).collect()
}

/// The text before the first NUL.
fn narrow(wide: &[u16]) -> String {
    let end = wide
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(wide.len());
    String::from_utf16_lossy(&wide[..end])
}
