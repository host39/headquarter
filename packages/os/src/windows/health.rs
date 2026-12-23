//! Processor time, memory, drives, battery and uptime.
#![expect(unsafe_code, reason = "calls into kernel32")]

use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
};
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::SystemInformation::{
    GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};
use windows_sys::Win32::System::Threading::GetSystemTimes;

use crate::windows::wide;

/// `DRIVE_FIXED`: a disk that is part of the machine, not a USB stick, disc or network share.
const FIXED: u32 = 3;
/// `BatteryFlag` when there is no system battery, and when its state is unknown.
const NO_BATTERY: u8 = 128;
const UNKNOWN: u8 = 255;

/// Processor time of all processors since start, in 100 ns units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    pub idle: u64,
    /// Idle time included.
    pub total: u64,
}

/// Physical memory in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Memory {
    pub total: u64,
    pub available: u64,
}

/// A fixed drive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drive {
    /// `C:`.
    pub name: String,
    pub total: u64,
    pub free: u64,
}

/// Processor time since start.
pub fn times() -> Option<Times> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut idle, mut kernel, mut user) = (zero, zero, zero);
    // SAFETY: the three out pointers are valid for the call.
    let done = unsafe { GetSystemTimes(&raw mut idle, &raw mut kernel, &raw mut user) };
    let units =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    // Kernel time includes idle time.
    (done != 0).then(|| Times {
        idle: units(idle),
        total: units(kernel) + units(user),
    })
}

pub fn memory() -> Option<Memory> {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: `dwLength` names the struct's size, as the call requires.
    let done = unsafe { GlobalMemoryStatusEx(&raw mut status) };
    (done != 0).then_some(Memory {
        total: status.ullTotalPhys,
        available: status.ullAvailPhys,
    })
}

/// The fixed drives with a letter. One that cannot be read (locked by BitLocker) is left out.
pub fn drives() -> Vec<Drive> {
    // SAFETY: takes nothing.
    let letters = unsafe { GetLogicalDrives() };
    ('A'..='Z')
        .enumerate()
        .filter(|(index, _)| letters & (1 << index) != 0)
        .filter_map(|(_, letter)| {
            let root = wide(format!("{letter}:\\"));
            // SAFETY: a NUL-terminated root path.
            if unsafe { GetDriveTypeW(root.as_ptr()) } != FIXED {
                return None;
            }
            let (mut total, mut free) = (0, 0);
            // SAFETY: a NUL-terminated path and two valid out pointers; the first is optional.
            let done = unsafe {
                GetDiskFreeSpaceExW(
                    root.as_ptr(),
                    ptr::null_mut(),
                    &raw mut total,
                    &raw mut free,
                )
            };
            (done != 0).then(|| Drive {
                name: format!("{letter}:"),
                total,
                free,
            })
        })
        .collect()
}

/// Charge of the system battery in percent; `None` without one.
pub fn battery() -> Option<u8> {
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: a valid out pointer.
    let done = unsafe { GetSystemPowerStatus(&raw mut status) };
    let present =
        done != 0 && status.BatteryFlag != UNKNOWN && status.BatteryFlag & NO_BATTERY == 0;
    (present && status.BatteryLifePercent <= 100).then_some(status.BatteryLifePercent)
}

/// Time since Windows started, sleep included.
pub fn uptime() -> Duration {
    // SAFETY: takes nothing.
    Duration::from_millis(unsafe { GetTickCount64() })
}
